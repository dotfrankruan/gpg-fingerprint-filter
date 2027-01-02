// CUDA backend benchmark.
//
//   cuda-benchmark [options]
//     --seconds S          measured time per configuration (default 5)
//     --warmup S           warm-up time per configuration (default 1)
//     --candidates N       candidates per key, like -t (default 15552000)
//     --block-sizes A,B    threads per block to test (default 128,256,512,1024)
//     --algorithms A,B     key types (default ed25519,cv25519,nistp256,
//                          mlkem768x25519,mlkem768x25519-gnupg)
//     --keygen-threads N   also measure the full pipeline with N key
//                          generation threads, as the program runs (0 = skip;
//                          default: number of CPUs)
//     --pattern P          search pattern (default: see below)
//
// Pattern and result check: by default the pattern is the full 40- or
// 64-digit fingerprint of the first key at one planted candidate. Every time
// that key comes round, the backend must report exactly that timestamp, and
// no other key may match; any difference aborts the run. This checks that
// the GPU really computed every candidate during the measurement, for both
// backends. A full-length pattern keeps every hash state word live, so it is
// also the most expensive pattern for the fused kernel (a worst case). With
// --pattern, results are not checked; a short suffix pattern lets the fused
// kernel skip the final rounds that only feed unused state words.
//
// Each configuration cycles through 32 pre-generated keys of the algorithm.
// Per key the backend uploads the key data, runs the search over all
// candidates and reads the result back, exactly as the main program does.
//
// Reported times:
//   gpu_ms     CUDA events recorded on the default stream right before
//              test_key() and right after get_result_time(): all GPU work
//              for one key, including the small uploads and readback and
//              any idle gaps between launches.
//   kernel_ms  CUDA events around the search kernel launch only (fused
//              backend only; the original backend launches several kernels).
//   host_ms    std::chrono::steady_clock around test_key() and
//              get_result_time(): end-to-end time for one key as the host
//              sees it.
// Hash rates divide the candidates actually dispatched (grid size times
// block size) by these times.
//
// Build with -DCUDA_BENCH_BASELINE to benchmark the original backend (see
// tools/cuda-benchmark-compare.sh); fused-backend-only columns print "n/a".
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <cuda.h>

#include "gpg_helper.hpp"
#include "gpu_backend.hpp"
#ifndef CUDA_BENCH_BASELINE
#include "key_test.hpp"   // CU(): libcuda loaded at run time
#else
#include <cuda_runtime_api.h>
#define CU(f) f            // the original backend links libcuda directly
#endif

namespace {

using steady = std::chrono::steady_clock;

#define BENCH_CU(call) do { CUresult r_ = (call); if (r_ != CUDA_SUCCESS) { \
    const char *m_ = nullptr; CU(cuGetErrorName)(r_, &m_); \
    throw std::runtime_error(std::string(#call) + " failed: " + (m_ ? m_ : "?")); } } while (0)

std::vector<std::string> split(const std::string &s) {
    std::vector<std::string> out;
    std::stringstream ss(s);
    std::string item;
    while (std::getline(ss, item, ','))
        if (!item.empty())
            out.push_back(item);
    return out;
}

double seconds_since(steady::time_point t) {
    return std::chrono::duration<double>(steady::now() - t).count();
}

size_t free_device_memory() {
    size_t free_bytes = 0, total = 0;
    BENCH_CU(CU(cuMemGetInfo)(&free_bytes, &total));
    return free_bytes;
}

// Uppercase hex fingerprint of PACKET with creation time T, computed on the
// CPU with libgcrypt.
std::string cpu_fingerprint(std::vector<u8> packet, u32 t, FingerprintKind kind) {
    const bool v5 = kind == FingerprintKind::V5;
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

const u32 bench_base_time = 1800000000u;

struct Result {
    double keys = 0;
    double candidates = 0;
    double gpu_ms = 0, kernel_ms = 0, host_s = 0;
    size_t peak_bytes = 0;
    std::string regs = "n/a", local = "n/a", occupancy = "n/a", target = "n/a";
};

Result run(const std::string &algorithm, int tpb, unsigned long candidates,
           double warmup_s, double measure_s, const std::vector<std::vector<u8>> &keys,
           const std::string &custom_pattern) {
    const FingerprintKind kind = GPGKey::fingerprint_version(algorithm) == 5
        ? FingerprintKind::V5 : FingerprintKind::V4;
    const int n_block = static_cast<int>(candidates / tpb);   // as in main.cpp
    const double dispatched = static_cast<double>(n_block) * tpb;

    // Plant a match for key 0 in the middle of the candidate range.
    const u32 planted = static_cast<u32>(dispatched / 2);
    const bool verify = custom_pattern.empty();
    const std::string pattern = verify
        ? cpu_fingerprint(keys[0], bench_base_time - planted, kind) : custom_pattern;

    size_t free_before = free_device_memory();
    auto backend = make_gpu_backend(n_block, tpb, bench_base_time, kind);
    backend->load_patterns(pattern);

    Result r;
#ifndef CUDA_BENCH_BASELINE
    auto *cuda = dynamic_cast<CudaManager *>(backend.get());
    cuda->enable_kernel_timing();
    r.target = cuda->compile_target();
    std::string regs, local, occ;
    for (auto &k: cuda->kernel_info()) {
        const char *tag = k.name == "fingerprint_search_single" ? "1blk:" : "nblk:";
        regs += std::string(regs.empty() ? "" : " ") + tag + std::to_string(k.registers);
        local += std::string(local.empty() ? "" : " ") + tag + std::to_string(k.local_bytes);
        occ += std::string(occ.empty() ? "" : " ") + tag + std::to_string(k.blocks_per_sm * tpb);
    }
    r.regs = regs;
    r.local = local;
    r.occupancy = occ;
#endif

    CUevent start, stop;
    BENCH_CU(CU(cuEventCreate)(&start, CU_EVENT_DEFAULT));
    BENCH_CU(CU(cuEventCreate)(&stop, CU_EVENT_DEFAULT));

    size_t next = 0;
    auto one_key = [&](bool record) {
        const size_t key_index = next++ % keys.size();
        const auto &packet = keys[key_index];
        auto t0 = steady::now();
        BENCH_CU(CU(cuEventRecord)(start, nullptr));
        backend->test_key(packet);
        u32 found = backend->get_result_time();
        BENCH_CU(CU(cuEventRecord)(stop, nullptr));
        double host = seconds_since(t0);
        BENCH_CU(CU(cuEventSynchronize)(stop));
        float gpu = 0;
        BENCH_CU(CU(cuEventElapsedTime)(&gpu, start, stop));
#ifndef CUDA_BENCH_BASELINE
        float kernel = cuda->last_kernel_ms();
#else
        float kernel = 0;
#endif
#ifdef CUDA_BENCH_BASELINE
        // The original backend launches its hash kernels without checking.
        cudaError_t launch = cudaGetLastError();
        if (launch != cudaSuccess)
            throw std::runtime_error(std::string("kernel launch failed: ") + cudaGetErrorString(launch));
#endif
        if (verify) {
            u32 expected = key_index == 0 ? bench_base_time - planted : UINT32_MAX;
            if (found != expected)
                throw std::runtime_error(
                    "result check failed for key " + std::to_string(key_index) +
                    ": expected " + std::to_string(expected) + ", got " + std::to_string(found));
        }
        if (record) {
            r.keys++;
            r.candidates += dispatched;
            r.gpu_ms += gpu;
            r.kernel_ms += kernel;
            r.host_s += host;
            r.peak_bytes = std::max(r.peak_bytes, free_before - std::min(free_before, free_device_memory()));
        }
    };

    auto t = steady::now();
    do
        one_key(false);
    while (seconds_since(t) < warmup_s);
    t = steady::now();
    do
        one_key(true);
    while (seconds_since(t) < measure_s);

    CU(cuEventDestroy)(start);
    CU(cuEventDestroy)(stop);
    return r;
}

// Full program pipeline: keys come from GPGWorker threads as in main.cpp.
void run_pipeline(const std::string &algorithm, int tpb, unsigned long candidates,
                  double seconds, int threads) {
    const FingerprintKind kind = GPGKey::fingerprint_version(algorithm) == 5
        ? FingerprintKind::V5 : FingerprintKind::V4;
    const int n_block = static_cast<int>(candidates / tpb);
    GPGWorker worker(threads, algorithm);
    auto backend = make_gpu_backend(n_block, tpb, bench_base_time, kind);
    // Full length, so it practically never matches and never stops early.
    backend->load_patterns(kind == FingerprintKind::V5 ? std::string(64, 'f') : std::string(40, 'f'));
    for (int i = 0; i < 4; i++) {   // warm-up
        auto key = worker.recv_key();
        backend->test_key(key.load_fpr_hash_packet());
        backend->get_result_time();
    }
    double keys = 0;
    auto t = steady::now();
    do {
        auto key = worker.recv_key();
        backend->test_key(key.load_fpr_hash_packet());
        backend->get_result_time();
        keys++;
    } while (seconds_since(t) < seconds);
    double s = seconds_since(t);
    worker.shutdown();
    std::printf("pipeline,%s,%d,%d,%.0f,%.3e\n", algorithm.c_str(), tpb, threads,
                keys / s, keys * n_block * tpb / s);
}

}  // namespace

int main(int argc, char **argv) {
    double seconds = 5, warmup = 1;
    unsigned long candidates = 15552000;
    std::vector<int> block_sizes = { 128, 256, 512, 1024 };
    std::vector<std::string> algorithms = {
        "ed25519", "cv25519", "nistp256", "mlkem768x25519", "mlkem768x25519-gnupg" };
    int keygen_threads = static_cast<int>(std::max(std::thread::hardware_concurrency(), 1u));
    std::string custom_pattern;

    for (int i = 1; i + 1 < argc; i += 2) {
        std::string opt = argv[i], val = argv[i + 1];
        if (opt == "--seconds") seconds = std::stod(val);
        else if (opt == "--warmup") warmup = std::stod(val);
        else if (opt == "--candidates") candidates = std::stoul(val);
        else if (opt == "--block-sizes") { block_sizes.clear(); for (auto &s: split(val)) block_sizes.push_back(std::stoi(s)); }
        else if (opt == "--algorithms") algorithms = split(val);
        else if (opt == "--keygen-threads") keygen_threads = std::stoi(val);
        else if (opt == "--pattern") custom_pattern = val;
        else { std::fprintf(stderr, "unknown option %s\n", opt.c_str()); return 2; }
    }

    try {
        // Create the context up front so the memory figures below only count
        // what the backend allocates.
        BENCH_CU(CU(cuInit)(0));
        CUdevice dev;
        CUcontext ctx;
        BENCH_CU(CU(cuDeviceGet)(&dev, 0));
        BENCH_CU(CU(cuDevicePrimaryCtxRetain)(&ctx, dev));
        BENCH_CU(CU(cuCtxSetCurrent)(ctx));
        char name[256] = {};
        BENCH_CU(CU(cuDeviceGetName)(name, sizeof(name), dev));
        int major = 0, minor = 0, sms = 0, drv = 0;
        CU(cuDeviceGetAttribute)(&major, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR, dev);
        CU(cuDeviceGetAttribute)(&minor, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR, dev);
        CU(cuDeviceGetAttribute)(&sms, CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT, dev);
        CU(cuDriverGetVersion)(&drv);

#ifdef CUDA_BENCH_BASELINE
        const char *impl = "original";
#else
        const char *impl = "fused";
#endif
        std::printf("# backend=%s device=\"%s\" sm_%d%d SMs=%d driver=%d candidates/key=%lu "
                    "warmup=%.1fs measure=%.1fs pattern=%s\n",
                    impl, name, major, minor, sms, drv, candidates, warmup, seconds,
                    custom_pattern.empty() ? "full-length, results checked" : custom_pattern.c_str());

        NULLABLE_CALL(gcry_check_version, GCRYPT_VERSION);
        gcry_control(GCRYCTL_DISABLE_SECMEM, 0);
        gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);

        std::printf("kernel,algorithm,packet_bytes,block_size,keys,hashes_per_s_host,"
                    "hashes_per_s_gpu,hashes_per_s_kernel,host_ms_per_key,gpu_ms_per_key,"
                    "kernel_ms_per_key,registers,local_bytes,resident_threads_per_sm,"
                    "peak_device_mem_mib,target\n");
        for (auto &algorithm: algorithms) {
            std::vector<std::vector<u8>> keys;
            for (int i = 0; i < 32; i++) {
                GPGKey key(algorithm);
                keys.push_back(key.load_fpr_hash_packet());
            }
            for (int tpb: block_sizes) {
                Result r;
                try {
                    r = run(algorithm, tpb, candidates, warmup, seconds, keys, custom_pattern);
                } catch (const std::runtime_error &e) {
                    std::printf("kernel,%s,%zu,%d,skipped: %s\n", algorithm.c_str(),
                                keys[0].size(), tpb, e.what());
                    continue;
                }
                std::string kernel_rate = "n/a", kernel_ms = "n/a";
#ifndef CUDA_BENCH_BASELINE
                char buf[64];
                std::snprintf(buf, sizeof buf, "%.3e", r.candidates / (r.kernel_ms / 1e3));
                kernel_rate = buf;
                std::snprintf(buf, sizeof buf, "%.4f", r.kernel_ms / r.keys);
                kernel_ms = buf;
#endif
                std::printf("kernel,%s,%zu,%d,%.0f,%.3e,%.3e,%s,%.4f,%.4f,%s,%s,%s,%s,%.1f,%s\n",
                            algorithm.c_str(), keys[0].size(), tpb, r.keys,
                            r.candidates / r.host_s, r.candidates / (r.gpu_ms / 1e3),
                            kernel_rate.c_str(), r.host_s * 1e3 / r.keys, r.gpu_ms / r.keys,
                            kernel_ms.c_str(), r.regs.c_str(), r.local.c_str(),
                            r.occupancy.c_str(), r.peak_bytes / 1048576.0, r.target.c_str());
                std::fflush(stdout);
            }
        }

        if (keygen_threads > 0) {
            std::printf("pipeline,algorithm,block_size,keygen_threads,keys_per_s,hashes_per_s\n");
            int tpb = block_sizes.empty() ? 512 : block_sizes[0];
            if (std::find(block_sizes.begin(), block_sizes.end(), 512) != block_sizes.end())
                tpb = 512;   // the CLI default
            for (auto &algorithm: algorithms) {
                run_pipeline(algorithm, tpb, candidates, seconds, keygen_threads);
                std::fflush(stdout);
            }
        }
        CU(cuDevicePrimaryCtxRelease)(dev);
    } catch (const std::runtime_error &e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }
    return 0;
}
