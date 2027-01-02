#include "key_test.hpp"
#include "cuda_kernel_source.hpp"

#include <cstring>

const char *cuGetErrorName_wrapper(CUresult err) {
    const char *msg = nullptr;
    if (CU(cuGetErrorName)(err, &msg) != CUDA_SUCCESS || msg == nullptr)
        return "unknown CUDA error";
    return msg;
}

CudaManager::CudaManager(int n_block, int thread_per_block, unsigned long base_time,
                         FingerprintKind kind, int device):
        n_block_(n_block), thread_per_block_(thread_per_block), base_time_(base_time),
        kind_(kind) {
    if (n_block <= 0 || thread_per_block <= 0)
        throw std::runtime_error("CUDA launch dimensions must be positive");

    CU_CALL(cuInit, 0);
    int n_devices = 0;
    CU_CALL(cuDeviceGetCount, &n_devices);
    if (device < 0 || device >= n_devices)
        throw std::runtime_error("CUDA device " + std::to_string(device) + " does not exist (" +
                                 std::to_string(n_devices) + " found)");
    CU_CALL(cuDeviceGet, &cu_device, device);
    CU_CALL(cuDevicePrimaryCtxRetain, &cu_context, cu_device);
    CU_CALL(cuCtxSetCurrent, cu_context);

    // The only global memory: one word for the best match.
    CU_CALL(cuMemAlloc, &cu_result, sizeof(u32));
    CU_CALL(cuMemsetD32, cu_result, UINT32_MAX, 1);
    CU_CALL(cuMemAllocHost, reinterpret_cast<void **>(&host_result_), sizeof(u32));
    *host_result_ = UINT32_MAX;
}

CudaManager::~CudaManager() {
    CU(cuCtxSynchronize)();
    if (timing_start_ != nullptr)
        CU(cuEventDestroy)(timing_start_);
    if (timing_stop_ != nullptr)
        CU(cuEventDestroy)(timing_stop_);
    if (cu_module != nullptr)
        CU(cuModuleUnload)(cu_module);
    if (cu_result)
        CU(cuMemFree)(cu_result);
    if (host_key_ != nullptr)
        CU(cuMemFreeHost)(host_key_);
    if (host_result_ != nullptr)
        CU(cuMemFreeHost)(host_result_);
    if (cu_context != nullptr)
        CU(cuDevicePrimaryCtxRelease)(cu_device);
}

void CudaManager::wait_for_search() const {
    if (!pending_)
        return;
    CU_CALL(cuStreamSynchronize, nullptr);
    pending_ = false;
}

void CudaManager::test_key(const std::vector<u8> &key) {
    if (cu_module == nullptr)
        throw std::runtime_error("fingerprint patterns have not been loaded");

    CudaKeyData data = cuda_prepare_key(key, kind_);
    const size_t bytes = data.words.size() * sizeof(u32);
    DIE_ON_ERR(bytes <= key_table_bytes_);

    // The staging buffer may still be in use by the previous upload if the
    // caller did not read that result.
    wait_for_search();
    std::memcpy(host_key_, data.words.data(), bytes);

    key_time0_ = static_cast<u32>(base_time_);
    u32 n_blocks = data.n_blocks;
    void *args_single[] = { &key_time0_, &cu_result };
    void *args_multi[] = { &key_time0_, &n_blocks, &cu_result };

    // Everything is queued on the default stream in order: upload, search,
    // readback. get_result_time() waits once for all of it.
    CU_CALL(cuMemcpyHtoDAsync, key_table_, host_key_, bytes, nullptr);
    if (timing_start_ != nullptr)
        CU_CALL(cuEventRecord, timing_start_, nullptr);
    CU_CALL(cuLaunchKernel,
            n_blocks == 1 ? kernel_single_ : kernel_multi_,
            n_block_, 1, 1,
            thread_per_block_, 1, 1,
            0, nullptr,
            n_blocks == 1 ? args_single : args_multi, nullptr);
    if (timing_stop_ != nullptr) {
        CU_CALL(cuEventRecord, timing_stop_, nullptr);
        timing_pending_ = true;
    }
    CU_CALL(cuMemcpyDtoHAsync, host_result_, cu_result, sizeof(u32), nullptr);
    pending_ = true;
}

u32 CudaManager::get_result_time() const {
    wait_for_search();
    u32 offset = *host_result_;

    // Reset for the next key; ordered before the next launch on the stream.
    if (offset != UINT32_MAX) {
        CU_CALL(cuMemsetD32Async, cu_result, UINT32_MAX, 1, nullptr);
        *host_result_ = UINT32_MAX;
    }

    return offset == UINT32_MAX ? UINT32_MAX : key_time0_ - offset;
}

std::string CudaManager::device_name() const {
    char name[256] = {};
    CU_CALL(cuDeviceGetName, name, sizeof(name), cu_device);
    return name;
}

void CudaManager::enable_kernel_timing() {
    if (timing_start_ == nullptr) {
        CU_CALL(cuEventCreate, &timing_start_, CU_EVENT_DEFAULT);
        CU_CALL(cuEventCreate, &timing_stop_, CU_EVENT_DEFAULT);
    }
}

float CudaManager::last_kernel_ms() {
    if (!timing_pending_)
        return 0.0f;
    float ms = 0.0f;
    CU_CALL(cuEventSynchronize, timing_stop_);
    CU_CALL(cuEventElapsedTime, &ms, timing_start_, timing_stop_);
    timing_pending_ = false;
    return ms;
}

std::vector<CudaKernelInfo> CudaManager::kernel_info() const {
    std::vector<CudaKernelInfo> info;
    const std::pair<const char *, CUfunction> kernels[] = {
        { "fingerprint_search_single", kernel_single_ },
        { "fingerprint_search", kernel_multi_ },
    };
    for (auto &k: kernels) {
        if (k.second == nullptr)
            continue;
        CudaKernelInfo item;
        item.name = k.first;
        CU_CALL(cuFuncGetAttribute, &item.registers, CU_FUNC_ATTRIBUTE_NUM_REGS, k.second);
        CU_CALL(cuFuncGetAttribute, &item.local_bytes, CU_FUNC_ATTRIBUTE_LOCAL_SIZE_BYTES, k.second);
        CU_CALL(cuFuncGetAttribute, &item.max_threads, CU_FUNC_ATTRIBUTE_MAX_THREADS_PER_BLOCK, k.second);
        CU_CALL(cuOccupancyMaxActiveBlocksPerMultiprocessor, &item.blocks_per_sm,
                k.second, thread_per_block_, 0);
        info.push_back(item);
    }
    return info;
}
