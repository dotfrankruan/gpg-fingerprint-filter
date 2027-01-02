// `--benchmark`: measure key generation, GPU search and the combined rate
// for every supported key algorithm (or the one given with -a), using the
// same GPU backend, launch size (-t, -w) and key threads (-j) as a search.
#include "benchmark.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <vector>

#include <gcrypt.h>

#include "gpg_helper.hpp"
#include "gpu_backend.hpp"

namespace {

using steady = std::chrono::steady_clock;

double seconds_since(steady::time_point t) {
    return std::chrono::duration<double>(steady::now() - t).count();
}

// Uppercase hex fingerprint of PACKET with creation time T, on the CPU.
std::string cpu_fingerprint(std::vector<u8> packet, u32 t, bool v5) {
    const std::size_t off = v5 ? 6 : 4;
    for (int i = 0; i < 4; i++)
        packet.at(off + i) = static_cast<u8>(t >> (24 - 8 * i));
    unsigned char digest[32];
    gcry_md_hash_buffer(v5 ? GCRY_MD_SHA256 : GCRY_MD_SHA1, digest, packet.data(), packet.size());
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    for (int i = 0; i < (v5 ? 32 : 20); i++) {
        out.push_back(hex[digest[i] >> 4]);
        out.push_back(hex[digest[i] & 15]);
    }
    return out;
}

std::string format_rate(double per_second) {
    const char *units[] = { "", "K", "M", "G", "T" };
    int u = 0;
    while (per_second >= 1000 && u < 4) {
        per_second /= 1000;
        u++;
    }
    char buf[32];
    std::snprintf(buf, sizeof buf, "%.2f%s", per_second, units[u]);
    return buf;
}

}  // namespace

int run_benchmark(const BenchmarkConfig &conf) {
    const std::vector<std::string> all = {
        "rsa2048", "rsa3072", "rsa4096", "nistp256", "nistp384", "nistp521",
        "ed25519", "cv25519", "mlkem768x25519", "mlkem768x25519-gnupg" };
    std::vector<std::string> algorithms = conf.algorithm.empty()
        ? all : std::vector<std::string>{ conf.algorithm };

    const int tpb = static_cast<int>(conf.thread_per_block);
    const int n_block = static_cast<int>(conf.time_offset / conf.thread_per_block);
    if (n_block <= 0)
        throw std::runtime_error("time offset must be at least the threads per block");
    const double candidates = static_cast<double>(n_block) * tpb;
    const u32 base_time = 1800000000u;

    std::string device;
    {
        auto probe = make_gpu_backend(1, 1, base_time);
        device = probe->device_name();
    }
    std::printf("Backend: %s\n", device.c_str());
    std::printf("Candidates per key: %.0f (-t %lu, -w %d), key threads: %lu, %.1f s per phase\n",
                candidates, conf.time_offset, tpb, conf.gpg_thread, conf.seconds);
    std::printf("GPU results are checked against a CPU fingerprint during the run.\n\n");
    std::printf("%-22s %7s %12s %14s %14s %14s  %s\n", "algorithm", "packet", "keygen",
                "GPU search", "GPU search", "combined", "limited by");
    std::printf("%-22s %7s %12s %14s %14s %14s\n", "", "bytes", "keys/s",
                "keys/s", "hashes/s", "hashes/s");

    int failures = 0;
    for (const auto &algorithm: algorithms) {
        const bool v5 = GPGKey::fingerprint_version(algorithm) == 5;
        std::vector<std::vector<u8>> packets;
        double keygen_rate = 0;

        // 1. Key generation on the CPU, as the search runs it.
        try {
            GPGWorker worker(conf.gpg_thread, algorithm);
            worker.recv_key();   // warm-up
            double keys = 0;
            auto t = steady::now();
            do {
                GPGKey key = worker.recv_key();
                if (packets.size() < 8)
                    packets.push_back(key.load_fpr_hash_packet());
                keys++;
            } while (seconds_since(t) < conf.seconds || packets.size() < 2);
            keygen_rate = keys / seconds_since(t);
            worker.shutdown();
        } catch (const std::runtime_error &e) {
            std::printf("%-22s skipped: %s\n", algorithm.c_str(), e.what());
            std::fflush(stdout);
            continue;
        }

        // 2. GPU search over pre-generated keys. The pattern is the full
        // fingerprint of key 0 at a planted candidate, so every round must
        // report exactly that time for key 0 and nothing for the others.
        const u32 planted = static_cast<u32>(candidates / 2);
        auto backend = make_gpu_backend(n_block, tpb, base_time,
                                        v5 ? FingerprintKind::V5 : FingerprintKind::V4);
        backend->load_patterns(cpu_fingerprint(packets[0], base_time - planted, v5));

        std::size_t next = 0;
        bool ok = true;
        auto one_key = [&]() {
            std::size_t i = next++ % packets.size();
            backend->test_key(packets[i]);
            u32 got = backend->get_result_time();
            u32 want = i == 0 ? base_time - planted : UINT32_MAX;
            if (got != want)
                ok = false;
        };
        for (int i = 0; i < 2; i++)
            one_key();   // warm-up
        double keys = 0;
        auto t = steady::now();
        do {
            one_key();
            keys++;
        } while (seconds_since(t) < conf.seconds);
        const double gpu_rate = keys / seconds_since(t);

        if (!ok) {
            failures++;
            std::printf("%-22s %7zu  GPU RESULT MISMATCH: the GPU fingerprint does not "
                        "match the CPU reference\n", algorithm.c_str(), packets[0].size());
            std::fflush(stdout);
            continue;
        }

        // 3. Combined: the search can only go as fast as the slower side.
        const double combined = std::min(keygen_rate, gpu_rate);
        std::printf("%-22s %7zu %12s %14s %14s %14s  %s\n", algorithm.c_str(),
                    packets[0].size(), format_rate(keygen_rate).c_str(),
                    format_rate(gpu_rate).c_str(), format_rate(gpu_rate * candidates).c_str(),
                    format_rate(combined * candidates).c_str(),
                    keygen_rate < gpu_rate ? "key generation (CPU)" : "search backend");
        std::fflush(stdout);
    }

    std::printf("\nkeygen: keys/s from %lu key threads. GPU search: hashing all candidates of a "
                "pre-generated key, including upload and readback. combined: what a search with "
                "these settings reaches (the slower of the two).\n", conf.gpg_thread);
    return failures == 0 ? 0 : 1;
}
