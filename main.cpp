#include <fstream>
#include <iostream>
#include <map>

#include <algorithm>
#include <csignal>
#include <cctype>
#include <cstring>
#include <cstdint>
#include <thread>

extern "C" {
#include <sys/stat.h>
}

#include "gpu_backend.hpp"
#include "gpg_helper.hpp"
#include "benchmark.hpp"
#include "backends.hpp"

volatile sig_atomic_t cleanup_flag = 0;

void signal_handler(int sig) {
    (void)sig;
    cleanup_flag = 1;
}

struct Config {
    std::string pattern;
    std::string output;
    std::string algorithm;
    unsigned long time_offset;
    unsigned long thread_per_block;
    unsigned long gpg_thread;
    unsigned long base_time;
    bool batch_mode;
};

int _main(const Config &conf) {
    signal(SIGINT, signal_handler); 
    signal(SIGTERM, signal_handler); 
    umask(0077);

    const int thread_per_block = conf.thread_per_block;
    const int time_offset = conf.time_offset;

    const int num_block = time_offset / thread_per_block;

    const bool gnupg_v5 = GPGKey::fingerprint_version(conf.algorithm) == 5;

    GPGWorker key_worker(conf.gpg_thread, conf.algorithm);
    auto manager = make_gpu_backend(
        num_block, thread_per_block, conf.base_time,
        gnupg_v5 ? FingerprintKind::V5 : FingerprintKind::V4);
    manager->load_patterns(conf.pattern);
    printf("Backend: %s\n", manager->device_name().c_str());

    unsigned long long count = 0ULL;
    auto t0 = std::chrono::steady_clock::now();

    while (true) {
        if (cleanup_flag) {
            fprintf(stderr, "\nSignal caught! Let's exit...\n");
            break;
        }

        // generate key
        auto key = key_worker.recv_key();
        manager->test_key(key.load_fpr_hash_packet());
        u32 result_time = manager->get_result_time();

        if (result_time != UINT32_MAX) {
            key.set_creation_time(result_time);
            auto packet = key.load_seckey_packet();
            // add random to avoid collision
            auto filename = conf.output + "/" + std::to_string(result_time) +
                            "." + std::to_string(rand()) + ".gpg";
            std::ofstream fout(filename, std::ios::binary);
            fout.write((char*)packet.data(), packet.size());

            // user-id packet
            fout.write("\xb4\x06NONAME", 8);

            puts("\nResult found!");
            printf("GPG key written to %s\n", filename.c_str());
            if (gnupg_v5)
                printf("The fingerprint matches once GnuPG adds this key as a "
                       "subkey created at %u (see README).\n", result_time);

            if (!conf.batch_mode)
                break;
        }

        auto t1 = std::chrono::steady_clock::now();
        std::chrono::duration<double> elapsed = t1 - t0;
        count += num_block * thread_per_block;
        printf("\rSpeed: %.4lf hashes / sec", count / elapsed.count());
        // The line ends in \r, not \n, so stdout would otherwise hold it
        // back until its buffer fills.
        fflush(stdout);
    }

    key_worker.shutdown();
    return 0;
}

void print_help(std::map<std::string, std::string> arg_map) {
    printf("  gpg-fingerprint-filter-gpu [OPTIONS] <pattern> <output>\n\n");
    printf("  <pattern>                   "
           "Fingerprint pattern to match, for example 'X{8}|(AB){4}'\n");
    printf("  <output>                    "
           "Save the secret key(s) to this folder\n");
    printf("  -a, --algorithm <ALGO>      "
           "PGP key algorithm [default: %s]\n",
           arg_map["algorithm"].c_str());
    printf("  -b, --base-time <N>         "
           "Base key timestamp in UNIX epoch [default: %s]\n",
           "now");
    printf("  -t, --time-offset <N>       "
           "Max key timestamp offset in seconds [default: %s]\n",
           arg_map["time-offset"].c_str());
    printf("  -w, --thread-per-block <N>  "
           "GPU threads per block/threadgroup [default: %s]\n",
           arg_map["thread-per-block"].c_str());
    printf("  -j, --gpg-thread <N>        "
           "Number of threads to generate keys [default: %s]\n",
           "# of CPUs");
    printf("  -m, --batch-mode <Y/N>      "
           "Continue to generate keys even if a match is found [default: %s]\n",
           "N");
    printf("      --backend <NAME>        "
           "Search backend [default: auto]; see --list-backends\n");
    printf("      --device <N>            "
           "Device index within the backend [default: 0]\n");
    printf("      --list-backends         "
           "List the backends in this build and their devices\n");
    printf("      --device-info           "
           "Initialize the backend and print the selected device\n");
    printf("      --benchmark [SECONDS]   "
           "Measure key generation and GPU speed for every algorithm\n"
           "                              "
           "(or only -a ALGO), with the -t/-w/-j settings [default: 3 s]\n");
    printf("  -h, --help\n");
}

int main(int argc, char* argv[]) {
    const std::string positional_args[] = { "pattern", "output" };
    const std::string named_args[][2] = {
        { "a", "algorithm" },
        { "b", "base-time" },
        { "t", "time-offset" },
        { "w", "thread-per-block" },
        { "j", "gpg-thread" },
        { "m", "batch-mode" },
    };

    // default args
    std::map<std::string, std::string> arg_map_default;
    arg_map_default["algorithm"] = "rsa";
    arg_map_default["base-time"] = std::to_string(time(NULL));
    arg_map_default["time-offset"] = "15552000";
#ifdef __APPLE__
    arg_map_default["thread-per-block"] = "256";
#else
    arg_map_default["thread-per-block"] = "512";
#endif
    arg_map_default["gpg-thread"] = std::to_string(
        std::max(std::thread::hardware_concurrency(), 1u));
    arg_map_default["batch-mode"] = "N";

    auto arg_map = arg_map_default;
    std::string next_key = "";
    bool benchmark = false;
    bool device_info = false;
    bool list_backends = false;
    std::string backend_name = "auto";
    std::string backend_device = "0";
    std::string *next_string = nullptr;
    bool algorithm_given = false;
    double benchmark_seconds = 3.0;

    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];

        if (arg == "-h" || arg == "--help") {
            print_help(arg_map_default);
            return 0;
        }

        if (next_string != nullptr) {
            *next_string = arg;
            next_string = nullptr;
            continue;
        }

        if (arg == "--device-info") {
            device_info = true;
            continue;
        }
        if (arg == "--list-backends") {
            list_backends = true;
            continue;
        }
        if (arg == "--backend") {
            next_string = &backend_name;
            continue;
        }
        if (arg == "--device") {
            next_string = &backend_device;
            continue;
        }

        if (next_key != "") {
            arg_map[next_key] = arg;
            algorithm_given |= next_key == "algorithm";
            next_key = "";
            continue;
        }

        if (arg == "--benchmark") {
            benchmark = true;
            // optional number of seconds per phase
            if (i + 1 < argc && std::isdigit(static_cast<unsigned char>(argv[i + 1][0])))
                benchmark_seconds = std::stod(argv[++i]);
            continue;
        }

        for (auto &row: named_args)
            if (arg == "-" + row[0] || arg == "--" + row[1]) {
                next_key = row[1];
                break;
            }

        if (next_key == "") {
            bool parsed = false;

            for (auto &pos_arg: positional_args)
                if (arg_map.count(pos_arg) == 0) {
                    arg_map[pos_arg] = arg;
                    parsed = true;
                    break;
                }

            if (!parsed) {
                fprintf(stderr, "Unknown argument: %s\n\n", arg.c_str());
                print_help(arg_map_default);
                return EXIT_FAILURE;
            }
        }
    }

    try {
        select_backend(backend_name, std::stoi(backend_device));
    } catch (const std::exception &e) {
        std::cerr << e.what() << std::endl;
        return EXIT_FAILURE;
    }

    if (list_backends) {
        for (auto &name: compiled_backends()) {
            printf("%s\n", name.c_str());
            std::vector<std::string> devices;
            try {
                if (name == "opencl")
                    devices = list_opencl_devices();
                else if (name == "vulkan")
                    devices = list_vulkan_devices();
                else {
                    select_backend(name, 0);
                    devices.push_back(make_gpu_backend(1, 1, time(NULL))->device_name());
                }
            } catch (const std::exception &e) {
                printf("  unavailable: %s\n", e.what());
            }
            for (std::size_t i = 0; i < devices.size(); i++)
                printf("  device %zu: %s\n", i, devices[i].c_str());
        }
        return 0;
    }

    if (device_info) {
        try {
            auto backend = make_gpu_backend(1, 1, time(NULL));
            printf("GPU device: %s\n", backend->device_name().c_str());
            return 0;
        } catch (const std::runtime_error &e) {
            std::cerr << e.what() << std::endl;
            return EXIT_FAILURE;
        }
    }

    if (benchmark) {
        try {
            BenchmarkConfig bench;
            bench.algorithm = algorithm_given ? arg_map.at("algorithm") : "";
            bench.time_offset = std::stoul(arg_map.at("time-offset"));
            bench.thread_per_block = std::stoul(arg_map.at("thread-per-block"));
            bench.gpg_thread = std::stoul(arg_map.at("gpg-thread"));
            bench.seconds = benchmark_seconds;
            return run_benchmark(bench);
        } catch (const std::exception &e) {
            std::cerr << e.what() << std::endl;
            return EXIT_FAILURE;
        }
    }

    Config config;
    try {
        config.pattern = arg_map.at("pattern");
        config.output = arg_map.at("output");
        config.algorithm = arg_map.at("algorithm");
        config.base_time = std::stoul(arg_map.at("base-time"));
        config.time_offset = std::stoul(arg_map.at("time-offset"));
        config.thread_per_block = std::stoul(arg_map.at("thread-per-block"));
        config.gpg_thread = std::stoul(arg_map.at("gpg-thread"));
        config.batch_mode = arg_map.at("batch-mode")[0] == 'Y' ||
                            arg_map.at("batch-mode")[0] == 'y';
    } catch (const std::out_of_range &e) {
        fprintf(stderr, "Missing argument!\n\n");
        print_help(arg_map_default);
        return EXIT_FAILURE;
    }

    try {
        mkdir(config.output.c_str(), 0700);
        return _main(config);
    } catch (const std::runtime_error &e) {
        // avoid annoying SIGABRT
        std::cerr << e.what() << std::endl;
        return EXIT_FAILURE;
    }
}
