#ifndef CUDA_DRIVER_HPP
#define CUDA_DRIVER_HPP

// The CUDA driver API (libcuda.so.1, part of the NVIDIA driver) is loaded at
// run time, so the program starts on machines without an NVIDIA driver and
// uses another backend there.
//
// Call driver functions as CU(cuName)(...). cuda.h maps many names to
// versioned symbols (cuMemAlloc -> cuMemAlloc_v2); those macros also apply
// to the member names below, so the table holds exactly the symbols the
// headers would have linked against.

#include <cuda.h>

#define FPR_CUDA_FUNCS(X) \
    X(cuInit) X(cuDriverGetVersion) X(cuGetErrorName) X(cuDeviceGet) X(cuDeviceGetCount) \
    X(cuDeviceGetName) X(cuDeviceGetAttribute) X(cuDevicePrimaryCtxRetain) \
    X(cuDevicePrimaryCtxRelease) X(cuCtxSetCurrent) X(cuCtxSynchronize) X(cuMemAlloc) \
    X(cuMemFree) X(cuMemAllocHost) X(cuMemFreeHost) X(cuMemcpyHtoDAsync) X(cuMemcpyDtoHAsync) \
    X(cuMemsetD32) X(cuMemsetD32Async) X(cuMemGetInfo) X(cuModuleLoadData) X(cuModuleUnload) \
    X(cuModuleGetFunction) X(cuModuleGetGlobal) X(cuFuncGetAttribute) \
    X(cuOccupancyMaxActiveBlocksPerMultiprocessor) X(cuLaunchKernel) X(cuStreamSynchronize) \
    X(cuEventCreate) X(cuEventDestroy) X(cuEventRecord) X(cuEventSynchronize) X(cuEventElapsedTime)

struct CudaDriver {
#define FPR_CUDA_MEMBER(f) decltype(&::f) f = nullptr;
    FPR_CUDA_FUNCS(FPR_CUDA_MEMBER)
#undef FPR_CUDA_MEMBER
};

// Loads libcuda on first use; throws std::runtime_error if it is missing.
const CudaDriver &cuda_driver();

#define CU(f) (cuda_driver().f)

#endif
