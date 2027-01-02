// OpenCL backend. The OpenCL library is loaded at run time with dlopen, so
// the program starts (and other backends work) on machines without OpenCL,
// and building needs no OpenCL headers: the few declarations used are below
// (values from the Khronos CL/cl.h).
//
// The kernel (opencl_search_kernel.cl) is compiled by the driver when the
// patterns are loaded, with the pattern built in as in the CUDA backend.
#include "backends.hpp"

#include <dlfcn.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#include "cuda_kernel_source.hpp"

namespace {

// ---- minimal OpenCL 1.2 declarations ----
typedef int cl_int;
typedef unsigned int cl_uint;
typedef unsigned long long cl_ulong;
typedef cl_ulong cl_bitfield;
typedef cl_bitfield cl_device_type;
typedef cl_bitfield cl_mem_flags;
typedef cl_bitfield cl_command_queue_properties;
typedef cl_uint cl_bool;
typedef cl_uint cl_info;
typedef struct _cl_platform_id *cl_platform_id;
typedef struct _cl_device_id *cl_device_id;
typedef struct _cl_context *cl_context;
typedef struct _cl_command_queue *cl_command_queue;
typedef struct _cl_mem *cl_mem;
typedef struct _cl_program *cl_program;
typedef struct _cl_kernel *cl_kernel;
typedef struct _cl_event *cl_event;
typedef intptr_t cl_context_properties;

const cl_int CL_SUCCESS = 0;
const cl_device_type CL_DEVICE_TYPE_GPU = 1 << 2;
const cl_device_type CL_DEVICE_TYPE_ACCELERATOR = 1 << 3;
const cl_device_type CL_DEVICE_TYPE_ALL = 0xFFFFFFFF;
const cl_info CL_PLATFORM_NAME = 0x0902;
const cl_info CL_DEVICE_TYPE = 0x1000;
const cl_info CL_DEVICE_MAX_WORK_GROUP_SIZE = 0x1004;
const cl_info CL_DEVICE_NAME = 0x102B;
const cl_info CL_PROGRAM_BUILD_LOG = 0x1183;
const cl_info CL_KERNEL_WORK_GROUP_SIZE = 0x11B0;
const cl_mem_flags CL_MEM_READ_WRITE = 1 << 0;
const cl_mem_flags CL_MEM_READ_ONLY = 1 << 2;
const cl_bool CL_TRUE = 1;

struct Api {
    cl_int (*GetPlatformIDs)(cl_uint, cl_platform_id *, cl_uint *);
    cl_int (*GetPlatformInfo)(cl_platform_id, cl_info, size_t, void *, size_t *);
    cl_int (*GetDeviceIDs)(cl_platform_id, cl_device_type, cl_uint, cl_device_id *, cl_uint *);
    cl_int (*GetDeviceInfo)(cl_device_id, cl_info, size_t, void *, size_t *);
    cl_context (*CreateContext)(const cl_context_properties *, cl_uint, const cl_device_id *,
                                void (*)(const char *, const void *, size_t, void *), void *, cl_int *);
    cl_command_queue (*CreateCommandQueue)(cl_context, cl_device_id, cl_command_queue_properties, cl_int *);
    cl_program (*CreateProgramWithSource)(cl_context, cl_uint, const char **, const size_t *, cl_int *);
    cl_int (*BuildProgram)(cl_program, cl_uint, const cl_device_id *, const char *,
                           void (*)(cl_program, void *), void *);
    cl_int (*GetProgramBuildInfo)(cl_program, cl_device_id, cl_info, size_t, void *, size_t *);
    cl_kernel (*CreateKernel)(cl_program, const char *, cl_int *);
    cl_int (*GetKernelWorkGroupInfo)(cl_kernel, cl_device_id, cl_info, size_t, void *, size_t *);
    cl_mem (*CreateBuffer)(cl_context, cl_mem_flags, size_t, void *, cl_int *);
    cl_int (*SetKernelArg)(cl_kernel, cl_uint, size_t, const void *);
    cl_int (*EnqueueWriteBuffer)(cl_command_queue, cl_mem, cl_bool, size_t, size_t, const void *,
                                 cl_uint, const cl_event *, cl_event *);
    cl_int (*EnqueueReadBuffer)(cl_command_queue, cl_mem, cl_bool, size_t, size_t, void *,
                                cl_uint, const cl_event *, cl_event *);
    cl_int (*EnqueueNDRangeKernel)(cl_command_queue, cl_kernel, cl_uint, const size_t *, const size_t *,
                                   const size_t *, cl_uint, const cl_event *, cl_event *);
    cl_int (*Finish)(cl_command_queue);
    cl_int (*ReleaseMemObject)(cl_mem);
    cl_int (*ReleaseKernel)(cl_kernel);
    cl_int (*ReleaseProgram)(cl_program);
    cl_int (*ReleaseCommandQueue)(cl_command_queue);
    cl_int (*ReleaseContext)(cl_context);
};

const Api &api() {
    static Api a;
    static std::string error;
    static bool loaded = false;
    if (!loaded) {
        loaded = true;
        const char *names[] = {
#ifdef __APPLE__
            "/System/Library/Frameworks/OpenCL.framework/OpenCL",
#endif
            "libOpenCL.so.1", "libOpenCL.so" };
        void *lib = nullptr;
        for (const char *n: names)
            if ((lib = dlopen(n, RTLD_NOW | RTLD_LOCAL)) != nullptr)
                break;
        if (lib == nullptr) {
            error = "OpenCL library (libOpenCL.so.1) not found";
        } else {
#define LOAD(f) if (!(*reinterpret_cast<void **>(&a.f) = dlsym(lib, "cl" #f))) error = "cl" #f " missing";
            LOAD(GetPlatformIDs) LOAD(GetPlatformInfo) LOAD(GetDeviceIDs) LOAD(GetDeviceInfo)
            LOAD(CreateContext) LOAD(CreateCommandQueue) LOAD(CreateProgramWithSource)
            LOAD(BuildProgram) LOAD(GetProgramBuildInfo) LOAD(CreateKernel) LOAD(GetKernelWorkGroupInfo)
            LOAD(CreateBuffer) LOAD(SetKernelArg) LOAD(EnqueueWriteBuffer) LOAD(EnqueueReadBuffer)
            LOAD(EnqueueNDRangeKernel) LOAD(Finish) LOAD(ReleaseMemObject) LOAD(ReleaseKernel)
            LOAD(ReleaseProgram) LOAD(ReleaseCommandQueue) LOAD(ReleaseContext)
#undef LOAD
        }
    }
    if (!error.empty())
        throw std::runtime_error(error);
    return a;
}

void check(cl_int err, const char *what) {
    if (err != CL_SUCCESS)
        throw std::runtime_error(std::string(what) + " failed (OpenCL error " + std::to_string(err) + ")");
}

std::string info_string(cl_device_id dev, cl_info what) {
    size_t n = 0;
    api().GetDeviceInfo(dev, what, 0, nullptr, &n);
    std::string s(n, '\0');
    api().GetDeviceInfo(dev, what, n, &s[0], nullptr);
    while (!s.empty() && s.back() == '\0')
        s.pop_back();
    return s;
}

struct DeviceEntry {
    cl_device_id id;
    std::string name;
    bool gpu;   // GPU or accelerator
};

// All devices, GPUs and accelerators first (in platform order), then the
// rest (CPU devices such as PoCL).
std::vector<DeviceEntry> all_devices() {
    const Api &cl = api();
    cl_uint np = 0;
    if (cl.GetPlatformIDs(0, nullptr, &np) != CL_SUCCESS || np == 0)
        return {};
    std::vector<cl_platform_id> platforms(np);
    cl.GetPlatformIDs(np, platforms.data(), nullptr);
    std::vector<DeviceEntry> gpus, others;
    for (auto p: platforms) {
        char pname[256] = {};
        cl.GetPlatformInfo(p, CL_PLATFORM_NAME, sizeof pname - 1, pname, nullptr);
        cl_uint nd = 0;
        if (cl.GetDeviceIDs(p, CL_DEVICE_TYPE_ALL, 0, nullptr, &nd) != CL_SUCCESS || nd == 0)
            continue;
        std::vector<cl_device_id> devs(nd);
        cl.GetDeviceIDs(p, CL_DEVICE_TYPE_ALL, nd, devs.data(), nullptr);
        for (auto d: devs) {
            cl_device_type type = 0;
            cl.GetDeviceInfo(d, CL_DEVICE_TYPE, sizeof type, &type, nullptr);
            const bool gpu = (type & (CL_DEVICE_TYPE_GPU | CL_DEVICE_TYPE_ACCELERATOR)) != 0;
            DeviceEntry e { d, info_string(d, CL_DEVICE_NAME) + " (" + pname + ")", gpu };
            (gpu ? gpus : others).push_back(e);
        }
    }
    gpus.insert(gpus.end(), others.begin(), others.end());
    return gpus;
}

class OpenClBackend final : public GpuBackend {
    const Api &cl_;
    u32 count_;
    size_t local_;
    u32 base_time_;
    FingerprintKind kind_;
    DeviceEntry dev_;
    cl_context ctx_ = nullptr;
    cl_command_queue queue_ = nullptr;
    cl_program program_ = nullptr;
    cl_kernel kernel_ = nullptr;
    cl_mem key_buf_ = nullptr;
    cl_mem result_buf_ = nullptr;
    u32 result_ = UINT32_MAX;

public:
    OpenClBackend(const BackendArgs &a)
            : cl_(api()), count_(static_cast<u32>(a.n_block) * static_cast<u32>(a.thread_per_block)),
              local_(static_cast<size_t>(a.thread_per_block)),
              base_time_(static_cast<u32>(a.base_time)), kind_(a.kind) {
        auto devices = all_devices();
        if (devices.empty())
            throw std::runtime_error("no OpenCL device found");
        if (a.device < 0 || static_cast<size_t>(a.device) >= devices.size())
            throw std::runtime_error("OpenCL device " + std::to_string(a.device) + " does not exist (" +
                                     std::to_string(devices.size()) + " found)");
        dev_ = devices[a.device];
        if (a.auto_selected && !dev_.gpu)
            throw std::runtime_error("only a CPU OpenCL device (" + dev_.name + "); the cpu-simd "
                                     "backend is faster (use --backend opencl to force it)");
        cl_int err;
        ctx_ = cl_.CreateContext(nullptr, 1, &dev_.id, nullptr, nullptr, &err);
        check(err, "clCreateContext");
        queue_ = cl_.CreateCommandQueue(ctx_, dev_.id, 0, &err);
        check(err, "clCreateCommandQueue");
        key_buf_ = cl_.CreateBuffer(ctx_, CL_MEM_READ_ONLY,
                                    cuda_key_table_words(kind_) * sizeof(u32), nullptr, &err);
        check(err, "clCreateBuffer");
        result_buf_ = cl_.CreateBuffer(ctx_, CL_MEM_READ_WRITE, sizeof(u32), nullptr, &err);
        check(err, "clCreateBuffer");
    }

    ~OpenClBackend() override {
        if (key_buf_) cl_.ReleaseMemObject(key_buf_);
        if (result_buf_) cl_.ReleaseMemObject(result_buf_);
        if (kernel_) cl_.ReleaseKernel(kernel_);
        if (program_) cl_.ReleaseProgram(program_);
        if (queue_) cl_.ReleaseCommandQueue(queue_);
        if (ctx_) cl_.ReleaseContext(ctx_);
    }

    void load_patterns(const std::string &input) override {
        static const char body[] =
#include "opencl_search_kernel.inc"
            ;
        const bool v5 = kind_ == FingerprintKind::V5;
        std::string src = std::string("#define FPR_SHA256 ") + (v5 ? "1" : "0") + "\n" +
                          "#define FPR_MATCH(h) (" + cuda_pattern_expression(input, v5 ? 64 : 40) + ")\n" +
                          body;
        const char *p = src.c_str();
        cl_int err;
        program_ = cl_.CreateProgramWithSource(ctx_, 1, &p, nullptr, &err);
        check(err, "clCreateProgramWithSource");
        err = cl_.BuildProgram(program_, 1, &dev_.id, "-cl-std=CL1.2", nullptr, nullptr);
        if (err != CL_SUCCESS) {
            size_t n = 0;
            cl_.GetProgramBuildInfo(program_, dev_.id, CL_PROGRAM_BUILD_LOG, 0, nullptr, &n);
            std::string log(n, '\0');
            cl_.GetProgramBuildInfo(program_, dev_.id, CL_PROGRAM_BUILD_LOG, n, &log[0], nullptr);
            std::fprintf(stderr, "OpenCL build log:\n%s\n", log.c_str());
            check(err, "clBuildProgram");
        }
        kernel_ = cl_.CreateKernel(program_, "fingerprint_search", &err);
        check(err, "clCreateKernel");
        size_t max_local = 0;
        cl_.GetKernelWorkGroupInfo(kernel_, dev_.id, CL_KERNEL_WORK_GROUP_SIZE, sizeof max_local, &max_local, nullptr);
        if (max_local > 0)
            local_ = std::min(local_, max_local);
    }

    void test_key(const std::vector<u8> &key) override {
        if (kernel_ == nullptr)
            throw std::runtime_error("fingerprint patterns have not been loaded");
        KeyData data = prepare_key_data(key, kind_);
        const u32 none = UINT32_MAX;
        check(cl_.EnqueueWriteBuffer(queue_, key_buf_, CL_TRUE, 0, data.words.size() * sizeof(u32),
                                     data.words.data(), 0, nullptr, nullptr), "clEnqueueWriteBuffer");
        check(cl_.EnqueueWriteBuffer(queue_, result_buf_, CL_TRUE, 0, sizeof none, &none, 0, nullptr, nullptr),
              "clEnqueueWriteBuffer");
        u32 t0 = base_time_, nb = data.n_blocks, count = count_;
        check(cl_.SetKernelArg(kernel_, 0, sizeof key_buf_, &key_buf_), "clSetKernelArg");
        check(cl_.SetKernelArg(kernel_, 1, sizeof t0, &t0), "clSetKernelArg");
        check(cl_.SetKernelArg(kernel_, 2, sizeof nb, &nb), "clSetKernelArg");
        check(cl_.SetKernelArg(kernel_, 3, sizeof count, &count), "clSetKernelArg");
        check(cl_.SetKernelArg(kernel_, 4, sizeof result_buf_, &result_buf_), "clSetKernelArg");
        size_t global = (static_cast<size_t>(count_) + local_ - 1) / local_ * local_;
        check(cl_.EnqueueNDRangeKernel(queue_, kernel_, 1, nullptr, &global, &local_, 0, nullptr, nullptr),
              "clEnqueueNDRangeKernel");
        check(cl_.EnqueueReadBuffer(queue_, result_buf_, CL_TRUE, 0, sizeof result_, &result_, 0, nullptr, nullptr),
              "clEnqueueReadBuffer");
    }

    u32 get_result_time() const override {
        return result_ == UINT32_MAX ? UINT32_MAX : base_time_ - result_;
    }

    std::string device_name() const override {
        return "OpenCL: " + dev_.name;
    }
};

}  // namespace

std::unique_ptr<GpuBackend> make_opencl_backend(const BackendArgs &a) {
    return std::unique_ptr<GpuBackend>(new OpenClBackend(a));
}

std::vector<std::string> list_opencl_devices() {
    std::vector<std::string> out;
    for (auto &d: all_devices())
        out.push_back(d.name);
    return out;
}
