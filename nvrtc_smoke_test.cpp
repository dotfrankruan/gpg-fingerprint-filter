// Compile a small kernel shaped like the generated pattern_check kernel with
// NVRTC, the way CudaManager::load_patterns does. It needs no GPU or driver,
// so CI can check that NVRTC (including a static NVRTC build) works.
#include <cstdio>
#include <string>
#include <vector>

#include <nvrtc.h>

int main() {
    const char *src =
        "typedef unsigned int u32;\n"
        "extern \"C\" __global__\n"
        "void pattern_check(u32 *result, const u32* __restrict__ h0) {\n"
        "  size_t index = blockIdx.x * blockDim.x + threadIdx.x;\n"
        "  unsigned char w[8];\n"
        "  u32 tmp = h0[index];\n"
        "  for (int j = 0; j < 8; j++) w[j] = (tmp >> (7 - j) * 4) & 0x0F;\n"
        "  if (w[7] == 0xA && w[6] == w[5]) *result = index;\n"
        "}\n";

    int major = 0, minor = 0;
    nvrtcVersion(&major, &minor);

    nvrtcProgram prog;
    if (nvrtcCreateProgram(&prog, src, "smoke.cu", 0, nullptr, nullptr) != NVRTC_SUCCESS) {
        std::fprintf(stderr, "nvrtcCreateProgram failed\n");
        return 1;
    }

    const char *opts[] = { "-arch=compute_75" };
    nvrtcResult res = nvrtcCompileProgram(prog, 1, opts);
    if (res != NVRTC_SUCCESS) {
        size_t log_size = 0;
        nvrtcGetProgramLogSize(prog, &log_size);
        std::vector<char> log(log_size + 1);
        nvrtcGetProgramLog(prog, log.data());
        std::fprintf(stderr, "nvrtcCompileProgram failed: %s\n%s\n",
                     nvrtcGetErrorString(res), log.data());
        return 1;
    }

    size_t ptx_size = 0;
    nvrtcGetPTXSize(prog, &ptx_size);
    std::vector<char> ptx(ptx_size);
    nvrtcGetPTX(prog, ptx.data());
    nvrtcDestroyProgram(&prog);

    if (std::string(ptx.data()).find(".entry pattern_check") == std::string::npos) {
        std::fprintf(stderr, "PTX does not contain the pattern_check entry\n");
        return 1;
    }
    std::printf("NVRTC %d.%d compiled pattern_check to %zu bytes of PTX\n",
                major, minor, ptx_size);
    return 0;
}
