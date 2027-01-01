#ifndef _KEY_TEST_HPP_
#define _KEY_TEST_HPP_

#include <vector>
#include <cstdint>

#include <cuda.h>
#include <cuda_runtime_api.h>

#include "error_check.hpp"
#include "gpu_backend.hpp"
#define CUDA_CALL(func, args...) error_wrapper<cudaError_t>(#func, (func)(args), cudaSuccess, cudaGetErrorString)
#define CU_CALL(func, args...) error_wrapper<CUresult>(#func, (func)(args), CUDA_SUCCESS, cuGetErrorName_wrapper)

class CudaManager final : public GpuBackend {
private:
    // Per-candidate hash state: 5 words for SHA-1, 8 for SHA-256.
    u32 *h[8] = {};
    u32 key_time0 = 0;

    int n_block_;
    int thread_per_block_;
    unsigned long base_time_;
    FingerprintKind kind_;
    int n_hash_words_;

    u32 load_key(const std::vector<u8> &pubkey) const;
    void gpu_proc_chunk(u32 n_chunk, u32 key_time0) const;
    void gpu_pattern_check();

    CUcontext cu_context = nullptr;
    CUdevice cu_device;
    CUmodule cu_module = nullptr;
    CUfunction cu_kernel = nullptr;
    CUdeviceptr cu_result = 0;

public:
    CudaManager(int n_block, int thread_per_block, unsigned long base_time,
                FingerprintKind kind);

    CudaManager(const CudaManager&) = delete;
    CudaManager& operator= (const CudaManager&) = delete;

    ~CudaManager() override;

    void load_patterns(const std::string &input) override;
    void test_key(const std::vector<u8> &key) override;
    u32 get_result_time() const override;
    std::string device_name() const override;
};

const char *cuGetErrorName_wrapper(CUresult);

#endif
