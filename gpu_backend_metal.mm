#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

#include "gpu_backend.hpp"

#include <stdexcept>

class MetalManager final : public GpuBackend {
private:
    id<MTLDevice> device_;
    id<MTLCommandQueue> command_queue_;
    id<MTLLibrary> library_;
    id<MTLComputePipelineState> pipeline_;
    std::string device_name_;
    std::string pattern_;

public:
    MetalManager(int n_block, int thread_per_block, unsigned long base_time) {
        (void)base_time;
        if (n_block <= 0 || thread_per_block <= 0)
            throw std::runtime_error("Metal dispatch dimensions must be positive");

        device_ = MTLCreateSystemDefaultDevice();
        if (device_ == nil)
            throw std::runtime_error("no Metal device is available");

        command_queue_ = [device_ newCommandQueue];
        if (command_queue_ == nil)
            throw std::runtime_error("failed to create a Metal command queue");

        NSError *error = nil;
        NSURL *library_url = [NSURL fileURLWithPath:@"fingerprint_metal.metallib"];
        library_ = [device_ newLibraryWithURL:library_url error:&error];
        if (library_ == nil)
            throw std::runtime_error(
                "failed to load fingerprint_metal.metallib: " +
                std::string([[error localizedDescription] UTF8String]));

        id<MTLFunction> function = [library_ newFunctionWithName:@"fingerprint_search"];
        if (function == nil)
            throw std::runtime_error("fingerprint_search is missing from Metal library");

        pipeline_ = [device_ newComputePipelineStateWithFunction:function error:&error];
        if (pipeline_ == nil)
            throw std::runtime_error(
                "failed to create Metal compute pipeline: " +
                std::string([[error localizedDescription] UTF8String]));

        device_name_ = [[device_ name] UTF8String];
    }

    void load_patterns(const std::string &input) override {
        if (input.empty())
            throw std::runtime_error("fingerprint pattern must not be empty");
        pattern_ = input;
    }

    void test_key(const std::vector<u8> &key) override {
        (void)key;
        throw std::runtime_error("Metal fingerprint dispatch is not implemented yet");
    }

    u32 get_result_time() const override {
        return UINT32_MAX;
    }

    std::string device_name() const override {
        return device_name_;
    }
};

std::unique_ptr<GpuBackend> make_gpu_backend(
        int n_block,
        int thread_per_block,
        unsigned long base_time) {
    return std::unique_ptr<GpuBackend>(
        new MetalManager(n_block, thread_per_block, base_time));
}
