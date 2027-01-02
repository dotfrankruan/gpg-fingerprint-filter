#include "cuda_driver.hpp"

#include <dlfcn.h>

#include <stdexcept>
#include <string>

#define FPR_STR2(x) #x
#define FPR_STR(x) FPR_STR2(x)   // stringize after macro expansion (_v2 names)

const CudaDriver &cuda_driver() {
    static CudaDriver d;
    static std::string error;
    static bool loaded = false;
    if (!loaded) {
        loaded = true;
        void *lib = dlopen("libcuda.so.1", RTLD_NOW | RTLD_LOCAL);
        if (lib == nullptr)
            lib = dlopen("libcuda.so", RTLD_NOW | RTLD_LOCAL);
        if (lib == nullptr) {
            error = "NVIDIA driver (libcuda.so.1) not found";
        } else {
#define FPR_CUDA_LOAD(f) \
            d.f = reinterpret_cast<decltype(d.f)>(dlsym(lib, FPR_STR(f))); \
            if (d.f == nullptr && error.empty()) error = "libcuda lacks " FPR_STR(f);
            FPR_CUDA_FUNCS(FPR_CUDA_LOAD)
#undef FPR_CUDA_LOAD
        }
    }
    if (!error.empty())
        throw std::runtime_error(error);
    return d;
}
