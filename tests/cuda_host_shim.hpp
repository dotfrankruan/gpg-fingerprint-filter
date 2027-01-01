// Lets cuda_search_kernel.cuh compile as plain C++ so the exact kernel code
// can be checked on a CPU. Only what the kernel uses is provided.
#ifndef CUDA_HOST_SHIM_HPP
#define CUDA_HOST_SHIM_HPP

#define __global__
#define __device__
#define __constant__
#define __forceinline__ inline
#define __launch_bounds__(n)

struct shim_dim3 { unsigned int x, y, z; };
static shim_dim3 blockIdx, blockDim, threadIdx;

static inline unsigned int __funnelshift_l(unsigned int lo, unsigned int hi, unsigned int shift) {
    shift &= 31;
    return shift ? (hi << shift) | (lo >> (32 - shift)) : hi;
}

static inline unsigned int __funnelshift_r(unsigned int lo, unsigned int hi, unsigned int shift) {
    shift &= 31;
    return shift ? (lo >> shift) | (hi << (32 - shift)) : lo;
}

static inline unsigned int atomicMin(unsigned int *address, unsigned int value) {
    unsigned int old = *address;
    if (value < old)
        *address = value;
    return old;
}

#endif
