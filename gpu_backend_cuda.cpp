#include "backends.hpp"
#include "key_test.hpp"

std::unique_ptr<GpuBackend> make_cuda_backend(const BackendArgs &a) {
    return std::unique_ptr<GpuBackend>(
        new CudaManager(a.n_block, a.thread_per_block, a.base_time, a.kind, a.device));
}
