#include "gpu_backend.hpp"
#include "key_test.hpp"

std::unique_ptr<GpuBackend> make_gpu_backend(
        int n_block,
        int thread_per_block,
        unsigned long base_time,
        FingerprintKind kind) {
    return std::unique_ptr<GpuBackend>(
        new CudaManager(n_block, thread_per_block, base_time, kind));
}
