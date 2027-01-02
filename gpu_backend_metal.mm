// Metal backend. The kernel (gpu_search_core.h with the entry point in
// metal_search_kernel.metal) is compiled by Metal at run time when the
// patterns are loaded, with the pattern built into the code, the same way
// as the OpenCL and CUDA backends. Blocks after the first use the
// schedules precomputed on the host for both SHA-1 and SHA-256.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

#include "backends.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <string>

#include "cuda_kernel_source.hpp"
#include "gpu_kernel_source.hpp"

namespace {

const char entry_source[] =
#include "metal_search_kernel.inc"
;

struct SearchParams {
    u32 key_time0;
    u32 n_blocks;
    u32 count;
};

std::runtime_error metal_error(const std::string &message, NSError *error) {
    if (error == nil)
        return std::runtime_error(message);
    return std::runtime_error(
        message + ": " + std::string([[error localizedDescription] UTF8String]));
}

class MetalBackend final : public GpuBackend {
    id<MTLDevice> device_;
    id<MTLCommandQueue> queue_;
    id<MTLComputePipelineState> pipeline_;
    id<MTLBuffer> key_buffer_;
    id<MTLBuffer> result_buffer_;
    std::string name_;
    u32 count_;
    u32 group_size_;
    u32 base_time_;
    FingerprintKind kind_;

public:
    MetalBackend(const BackendArgs &a)
            : count_(static_cast<u32>(a.n_block) * static_cast<u32>(a.thread_per_block)),
              group_size_(static_cast<u32>(a.thread_per_block)),
              base_time_(static_cast<u32>(a.base_time)), kind_(a.kind) {
        if (a.n_block <= 0 || a.thread_per_block <= 0)
            throw std::runtime_error("Metal dispatch dimensions must be positive");
        if (a.base_time > UINT32_MAX)
            throw std::runtime_error("base time exceeds the OpenPGP timestamp range");

        // Device 0 is the system default GPU; others follow MTLCopyAllDevices.
        if (a.device == 0) {
            device_ = MTLCreateSystemDefaultDevice();
        } else {
            NSArray<id<MTLDevice>> *all = MTLCopyAllDevices();
            if (a.device < 0 || static_cast<NSUInteger>(a.device) >= [all count])
                throw std::runtime_error("Metal device " + std::to_string(a.device) + " does not exist");
            device_ = all[static_cast<NSUInteger>(a.device)];
        }
        if (device_ == nil)
            throw std::runtime_error("no Metal device is available");
        name_ = [[device_ name] UTF8String];

        queue_ = [device_ newCommandQueue];
        key_buffer_ = [device_ newBufferWithLength:cuda_key_table_words(kind_) * sizeof(u32)
                                           options:MTLResourceStorageModeShared];
        result_buffer_ = [device_ newBufferWithLength:sizeof(u32)
                                              options:MTLResourceStorageModeShared];
        if (queue_ == nil || key_buffer_ == nil || result_buffer_ == nil)
            throw std::runtime_error("failed to create Metal queue or buffers");
    }

    void load_patterns(const std::string &input) override {
        std::string src = assemble_kernel_source(entry_source, input, kind_);
        NSError *error = nil;
        MTLCompileOptions *options = [MTLCompileOptions new];
        id<MTLLibrary> library =
            [device_ newLibraryWithSource:[NSString stringWithUTF8String:src.c_str()]
                                  options:options
                                    error:&error];
        if (library == nil)
            throw metal_error("failed to compile the Metal search kernel", error);
        id<MTLFunction> function = [library newFunctionWithName:@"fingerprint_search"];
        if (function == nil)
            throw std::runtime_error("fingerprint_search is missing from the Metal library");
        pipeline_ = [device_ newComputePipelineStateWithFunction:function error:&error];
        if (pipeline_ == nil)
            throw metal_error("failed to create the Metal compute pipeline", error);
        // Reduce the threadgroup to the pipeline's limit; the number of
        // candidates is unchanged.
        group_size_ = std::min<u32>(group_size_,
                                    static_cast<u32>([pipeline_ maxTotalThreadsPerThreadgroup]));
    }

    void test_key(const std::vector<u8> &key) override {
        if (pipeline_ == nil)
            throw std::runtime_error("fingerprint patterns have not been loaded");
        KeyData data = prepare_key_data(key, kind_);
        // The previous command buffer has completed (waitUntilCompleted
        // below), so the shared buffers can be rewritten.
        std::memcpy([key_buffer_ contents], data.words.data(), data.words.size() * sizeof(u32));
        *static_cast<u32 *>([result_buffer_ contents]) = UINT32_MAX;
        SearchParams params = { base_time_, data.n_blocks, count_ };

        id<MTLCommandBuffer> cmd = [queue_ commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (cmd == nil || enc == nil)
            throw std::runtime_error("failed to create a Metal command encoder");
        [enc setComputePipelineState:pipeline_];
        [enc setBuffer:key_buffer_ offset:0 atIndex:0];
        [enc setBytes:&params length:sizeof params atIndex:1];
        [enc setBuffer:result_buffer_ offset:0 atIndex:2];
        [enc dispatchThreads:MTLSizeMake(count_, 1, 1)
            threadsPerThreadgroup:MTLSizeMake(group_size_, 1, 1)];
        [enc endEncoding];
        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] == MTLCommandBufferStatusError)
            throw metal_error("Metal fingerprint dispatch failed", [cmd error]);
    }

    u32 get_result_time() const override {
        u32 offset = *static_cast<const u32 *>([result_buffer_ contents]);
        return offset == UINT32_MAX ? UINT32_MAX : base_time_ - offset;
    }

    std::string device_name() const override {
        return name_;
    }
};

}  // namespace

std::unique_ptr<GpuBackend> make_metal_backend(const BackendArgs &a) {
    @autoreleasepool {
        return std::unique_ptr<GpuBackend>(new MetalBackend(a));
    }
}
