// NVRTC compilation of the fused search kernel (cuda_search_kernel.cuh).

#include "key_test.hpp"
#include "cuda_kernel_source.hpp"

#include <algorithm>
#include <cstdio>
#include <vector>

#include <nvrtc.h>
#define NVRTC_CALL(func, args...) error_wrapper<nvrtcResult>(#func, (func)(args), NVRTC_SUCCESS, nvrtcGetErrorString)

namespace {

// Choose what NVRTC generates for a device of compute capability CC
// (major * 10 + minor). If NVRTC knows the exact architecture, compile to a
// cubin (native SASS): it loads without the driver's PTX JIT, so it also
// works with drivers older than the NVRTC version. Otherwise emit PTX for
// the newest architecture NVRTC supports below CC and let the driver JIT it.
struct CompileTarget {
    std::string option;
    bool cubin;
};

CompileTarget choose_target(int cc) {
    int count = 0;
    NVRTC_CALL(nvrtcGetNumSupportedArchs, &count);
    std::vector<int> archs(count);
    NVRTC_CALL(nvrtcGetSupportedArchs, archs.data());

    if (std::find(archs.begin(), archs.end(), cc) != archs.end())
        return { "-arch=sm_" + std::to_string(cc), true };

    int best = -1;
    for (int arch: archs)
        if (arch <= cc)
            best = std::max(best, arch);
    if (best < 0)
        throw std::runtime_error(
            "this GPU (compute capability " + std::to_string(cc / 10) + "." +
            std::to_string(cc % 10) + ") is older than NVRTC supports");
    return { "-arch=compute_" + std::to_string(best), false };
}

}  // namespace

void CudaManager::load_patterns(const std::string &input) {
    if (cu_module != nullptr)
        throw std::runtime_error("fingerprint patterns are already loaded");

    const std::string cuda_src = cuda_search_kernel_source(input, kind_);

    int dev_major, dev_minor;
    CU_CALL(cuDeviceGetAttribute, &dev_major, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR, cu_device);
    CU_CALL(cuDeviceGetAttribute, &dev_minor, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR, cu_device);
    CompileTarget target = choose_target(dev_major * 10 + dev_minor);
    compile_target_ = target.option.substr(6);

    nvrtcProgram prog;
    NVRTC_CALL(nvrtcCreateProgram, &prog, cuda_src.c_str(), "fingerprint_search.cu", 0, NULL, NULL);

    std::vector<char> image;
    std::string key_table_name;
    try {
        NVRTC_CALL(nvrtcAddNameExpression, prog, "&fpr_key");
        const char *opts[] = { target.option.c_str(), "-std=c++14" };
        nvrtcResult res = nvrtcCompileProgram(prog, 2, opts);
        if (res != NVRTC_SUCCESS) {
            size_t log_size = 0;
            nvrtcGetProgramLogSize(prog, &log_size);
            std::vector<char> log(log_size + 1);
            nvrtcGetProgramLog(prog, log.data());
            fprintf(stderr, "nvrtcCompileProgram failed:\n%s\n", log.data());
            throw std::runtime_error(
                std::string("nvrtcCompileProgram failed: ") + nvrtcGetErrorString(res));
        }
        const char *lowered = nullptr;
        NVRTC_CALL(nvrtcGetLoweredName, prog, "&fpr_key", &lowered);
        key_table_name = lowered;

        size_t size = 0;
        if (target.cubin) {
            NVRTC_CALL(nvrtcGetCUBINSize, prog, &size);
            image.resize(size);
            NVRTC_CALL(nvrtcGetCUBIN, prog, image.data());
        } else {
            NVRTC_CALL(nvrtcGetPTXSize, prog, &size);
            image.resize(size);
            NVRTC_CALL(nvrtcGetPTX, prog, image.data());
        }
    } catch (...) {
        nvrtcDestroyProgram(&prog);
        throw;
    }
    NVRTC_CALL(nvrtcDestroyProgram, &prog);

    CU_CALL(cuModuleLoadData, &cu_module, image.data());
    CU_CALL(cuModuleGetFunction, &kernel_single_, cu_module, "fingerprint_search_single");
    CU_CALL(cuModuleGetFunction, &kernel_multi_, cu_module, "fingerprint_search");
    CU_CALL(cuModuleGetGlobal, &key_table_, &key_table_bytes_, cu_module, key_table_name.c_str());
    CU_CALL(cuMemAllocHost, reinterpret_cast<void **>(&host_key_), key_table_bytes_);
}
