// Prints the NVRTC source of the fused search kernel for a pattern:
//   cuda-kernel-source <4|5> <pattern>
// Used by tests/run_cuda_host_tests.sh and for inspecting generated code.
#include <cstdio>
#include <stdexcept>
#include <string>

#include "cuda_kernel_source.hpp"

int main(int argc, char **argv) {
    if (argc != 3) {
        std::fprintf(stderr, "usage: %s <4|5> <pattern>\n", argv[0]);
        return 2;
    }
    try {
        FingerprintKind kind = std::string(argv[1]) == "5" ? FingerprintKind::V5 : FingerprintKind::V4;
        std::fputs(cuda_search_kernel_source(argv[2], kind).c_str(), stdout);
    } catch (const std::runtime_error &e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }
    return 0;
}
