#ifndef BACKENDS_HPP
#define BACKENDS_HPP

// Backend registry. Each backend is compiled in or out with FPR_HAVE_<NAME>
// (see the Makefile's BACKENDS variable); backend_registry.cpp implements
// make_gpu_backend() on top of these factories.

#include <memory>
#include <string>
#include <vector>

#include "gpu_backend.hpp"

struct BackendArgs {
    int n_block;
    int thread_per_block;
    unsigned long base_time;
    FingerprintKind kind;
    int device;   // index among the backend's devices
    bool auto_selected;   // chosen by --backend auto: refuse CPU-emulated devices
};

std::unique_ptr<GpuBackend> make_cuda_backend(const BackendArgs &);
std::unique_ptr<GpuBackend> make_metal_backend(const BackendArgs &);
std::unique_ptr<GpuBackend> make_opencl_backend(const BackendArgs &);
std::unique_ptr<GpuBackend> make_vulkan_backend(const BackendArgs &);
std::unique_ptr<GpuBackend> make_cpu_backend(const BackendArgs &, bool simd);

// Device names of a backend, for --list-devices. Empty if unavailable.
std::vector<std::string> list_opencl_devices();
std::vector<std::string> list_vulkan_devices();

#endif
