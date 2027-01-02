#ifndef _KEY_TEST_HPP_
#define _KEY_TEST_HPP_

#include <string>
#include <vector>
#include <cstdint>

#include "cuda_driver.hpp"

#include "error_check.hpp"
#include "gpu_backend.hpp"
#define CU_CALL(func, args...) error_wrapper<CUresult>(#func, (CU(func))(args), CUDA_SUCCESS, cuGetErrorName_wrapper)

// Resource usage of a compiled search kernel, for benchmarks and diagnostics.
struct CudaKernelInfo {
    std::string name;
    int registers;           // per thread
    int local_bytes;         // per thread; non-zero means stack or spills
    int max_threads;         // per block, for this kernel
    int blocks_per_sm;       // resident blocks per SM at the current block size
};

// CUDA backend. For each key it uploads the padded first message block and
// the precomputed schedules of the later blocks to constant memory, then runs
// one fused kernel that hashes every candidate timestamp and checks the
// pattern in registers (cuda_search_kernel.cuh). The kernel is compiled with
// NVRTC once the patterns are known.
class CudaManager final : public GpuBackend {
private:
    int n_block_;
    int thread_per_block_;
    unsigned long base_time_;
    FingerprintKind kind_;
    u32 key_time0_ = 0;

    CUdevice cu_device = 0;
    CUcontext cu_context = nullptr;
    CUmodule cu_module = nullptr;
    CUfunction kernel_single_ = nullptr;   // packets of one block
    CUfunction kernel_multi_ = nullptr;    // packets of two or more blocks
    CUdeviceptr key_table_ = 0;            // fpr_key in the module
    size_t key_table_bytes_ = 0;
    CUdeviceptr cu_result = 0;
    std::string compile_target_;

    // Page-locked staging buffers, so the per-key upload and the result
    // readback are asynchronous copies followed by a single synchronization.
    u32 *host_key_ = nullptr;      // key_table_bytes_ bytes
    u32 *host_result_ = nullptr;   // one word
    mutable bool pending_ = false; // a search was launched and not waited for

    void wait_for_search() const;

    // Optional kernel timing with CUDA events (see enable_kernel_timing).
    CUevent timing_start_ = nullptr;
    CUevent timing_stop_ = nullptr;
    bool timing_pending_ = false;

public:
    CudaManager(int n_block, int thread_per_block, unsigned long base_time,
                FingerprintKind kind, int device = 0);

    CudaManager(const CudaManager&) = delete;
    CudaManager& operator= (const CudaManager&) = delete;

    ~CudaManager() override;

    void load_patterns(const std::string &input) override;
    void test_key(const std::vector<u8> &key) override;
    u32 get_result_time() const override;
    std::string device_name() const override;

    // Benchmark support. With timing enabled, test_key() records CUDA events
    // around the kernel launch and last_kernel_ms() returns its GPU time
    // (it synchronizes on the stop event).
    void enable_kernel_timing();
    float last_kernel_ms();
    std::vector<CudaKernelInfo> kernel_info() const;
    const std::string &compile_target() const { return compile_target_; }
};

const char *cuGetErrorName_wrapper(CUresult);

#endif
