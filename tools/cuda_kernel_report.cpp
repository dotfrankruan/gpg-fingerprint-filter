// Compiles the fused search kernel with NVRTC for a list of GPU
// architectures and prints ptxas resource usage (registers, spills, stack).
// Needs no GPU, so it can run on build machines and in CI.
//
//   cuda-kernel-report [pattern] [output-dir]
//
// With OUTPUT-DIR, the cubins are written there for inspection with
// `cuobjdump -sass` or `nvdisasm`.
#include <cstdio>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <nvrtc.h>

#include "cuda_kernel_source.hpp"

int main(int argc, char **argv) {
    std::string pattern = argc > 1 ? argv[1] : "deadbeef";
    std::string out_dir = argc > 2 ? argv[2] : "";

    int count = 0;
    nvrtcGetNumSupportedArchs(&count);
    std::vector<int> supported(count);
    nvrtcGetSupportedArchs(supported.data());
    int major = 0, minor = 0;
    nvrtcVersion(&major, &minor);
    std::printf("NVRTC %d.%d, pattern \"%s\"\n", major, minor, pattern.c_str());

    // Turing, Ampere (A100, consumer), Ada, Hopper, Blackwell (datacenter, consumer).
    const int archs[] = { 75, 80, 86, 89, 90, 100, 120 };
    int failures = 0;
    for (FingerprintKind kind: { FingerprintKind::V4, FingerprintKind::V5 }) {
        const char *kind_name = kind == FingerprintKind::V5 ? "v5-sha256" : "v4-sha1";
        std::string src;
        try {
            src = cuda_search_kernel_source(pattern, kind);
        } catch (const std::runtime_error &e) {
            // e.g. a 64-digit pattern is only valid for v5 fingerprints
            std::printf("%s: skipped: %s\n", kind_name, e.what());
            continue;
        }
        for (int arch: archs) {
            bool known = false;
            for (int a: supported)
                known |= a == arch;
            if (!known) {
                std::printf("%s sm_%d: not supported by this NVRTC\n", kind_name, arch);
                continue;
            }
            nvrtcProgram prog;
            nvrtcCreateProgram(&prog, src.c_str(), "fingerprint_search.cu", 0, nullptr, nullptr);
            std::string arch_opt = "-arch=sm_" + std::to_string(arch);
            const char *opts[] = { arch_opt.c_str(), "-std=c++14", "--ptxas-options=-v" };
            nvrtcResult res = nvrtcCompileProgram(prog, 3, opts);
            size_t log_size = 0;
            nvrtcGetProgramLogSize(prog, &log_size);
            std::string log(log_size, '\0');
            nvrtcGetProgramLog(prog, &log[0]);
            std::printf("== %s sm_%d: %s\n%s", kind_name, arch,
                        res == NVRTC_SUCCESS ? "ok" : nvrtcGetErrorString(res), log.c_str());
            if (res != NVRTC_SUCCESS)
                failures++;
            else if (!out_dir.empty()) {
                size_t size = 0;
                nvrtcGetCUBINSize(prog, &size);
                std::vector<char> cubin(size);
                nvrtcGetCUBIN(prog, cubin.data());
                std::ofstream(out_dir + "/" + kind_name + "_sm" + std::to_string(arch) + ".cubin",
                              std::ios::binary).write(cubin.data(), cubin.size());
            }
            nvrtcDestroyProgram(&prog);
        }
    }
    return failures != 0;
}
