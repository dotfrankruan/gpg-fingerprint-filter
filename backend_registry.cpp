#include "backends.hpp"

#include <stdexcept>

namespace {

std::string selected_name = "auto";
int selected_device = 0;

struct Entry {
    const char *name;
    std::unique_ptr<GpuBackend> (*make)(const BackendArgs &);
};

std::unique_ptr<GpuBackend> cpu_simd(const BackendArgs &a) { return make_cpu_backend(a, true); }
std::unique_ptr<GpuBackend> cpu_scalar(const BackendArgs &a) { return make_cpu_backend(a, false); }

// "auto" order: GPU backends first.
const Entry entries[] = {
#ifdef FPR_HAVE_CUDA
    { "cuda", make_cuda_backend },
#endif
#ifdef FPR_HAVE_METAL
    { "metal", make_metal_backend },
#endif
#ifdef FPR_HAVE_VULKAN
    { "vulkan", make_vulkan_backend },
#endif
#ifdef FPR_HAVE_OPENCL
    { "opencl", make_opencl_backend },
#endif
    { "cpu-simd", cpu_simd },
    { "cpu-scalar", cpu_scalar },
};

}  // namespace

void select_backend(const std::string &name, int device) {
    std::string n = name == "cpu" ? "cpu-simd" : name;
    if (n != "auto") {
        bool known = false;
        for (auto &e: entries)
            known |= n == e.name;
        if (!known) {
            std::string list;
            for (auto &b: compiled_backends())
                list += " " + b;
            throw std::runtime_error("unknown or not compiled-in backend \"" + name +
                                     "\"; available: auto" + list);
        }
    }
    selected_name = n;
    selected_device = device;
}

std::vector<std::string> compiled_backends() {
    std::vector<std::string> out;
    for (auto &e: entries)
        out.push_back(e.name);
    return out;
}

std::unique_ptr<GpuBackend> make_gpu_backend(int n_block, int thread_per_block,
                                             unsigned long base_time, FingerprintKind kind) {
    BackendArgs args { n_block, thread_per_block, base_time, kind, selected_device, false };
    if (selected_name != "auto") {
        for (auto &e: entries)
            if (selected_name == e.name)
                return e.make(args);
    }
    // auto: the first backend that initializes. CPU backends always do.
    args.auto_selected = true;
    std::string errors;
    for (auto &e: entries) {
        try {
            return e.make(args);
        } catch (const std::exception &ex) {
            errors += std::string("\n  ") + e.name + ": " + ex.what();
        }
    }
    throw std::runtime_error("no backend could be initialized:" + errors);
}

#ifndef FPR_HAVE_OPENCL
std::vector<std::string> list_opencl_devices() { return {}; }
#endif
#ifndef FPR_HAVE_VULKAN
std::vector<std::string> list_vulkan_devices() { return {}; }
#endif
