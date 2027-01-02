// Vulkan compute backend. Works with any Vulkan 1.1 driver that supports
// compute, including Mesa's v3dv on Raspberry Pi 4/5 (VideoCore VI/VII),
// RADV, ANV, NVIDIA, Mali/Adreno drivers and lavapipe (CPU).
//
// libvulkan is loaded at run time with dlopen, so the program starts without
// it; building needs the Vulkan headers and glslangValidator (the shader,
// vulkan_search.comp, is embedded as SPIR-V).
#define VK_NO_PROTOTYPES
#include <vulkan/vulkan.h>

#include "backends.hpp"

#include <dlfcn.h>

#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#include "cuda_kernel_source.hpp"

namespace {

const uint32_t shader_spirv[] = {
#include "vulkan_search.spv.inc"
};

void check(VkResult r, const char *what) {
    if (r != VK_SUCCESS)
        throw std::runtime_error(std::string(what) + " failed (VkResult " + std::to_string(r) + ")");
}

// ---- loader ----

struct Loader {
    PFN_vkGetInstanceProcAddr gipa = nullptr;
    std::string error;
    Loader() {
        const char *names[] = {
#ifdef __APPLE__
            "libvulkan.1.dylib", "libMoltenVK.dylib",
#endif
            "libvulkan.so.1", "libvulkan.so" };
        void *lib = nullptr;
        for (const char *n: names)
            if ((lib = dlopen(n, RTLD_NOW | RTLD_LOCAL)) != nullptr)
                break;
        if (lib == nullptr) {
            error = "Vulkan library (libvulkan.so.1) not found";
            return;
        }
        gipa = reinterpret_cast<PFN_vkGetInstanceProcAddr>(dlsym(lib, "vkGetInstanceProcAddr"));
        if (gipa == nullptr)
            error = "vkGetInstanceProcAddr missing";
    }
};

const Loader &loader() {
    static Loader l;
    if (!l.error.empty())
        throw std::runtime_error(l.error);
    return l;
}

#define VK_INSTANCE_FUNCS(X) \
    X(vkDestroyInstance) X(vkEnumeratePhysicalDevices) X(vkGetPhysicalDeviceProperties) \
    X(vkGetPhysicalDeviceQueueFamilyProperties) X(vkGetPhysicalDeviceMemoryProperties) \
    X(vkCreateDevice) X(vkGetDeviceProcAddr)

#define VK_DEVICE_FUNCS(X) \
    X(vkDestroyDevice) X(vkGetDeviceQueue) X(vkCreateBuffer) X(vkDestroyBuffer) \
    X(vkGetBufferMemoryRequirements) X(vkAllocateMemory) X(vkFreeMemory) X(vkBindBufferMemory) \
    X(vkMapMemory) X(vkUnmapMemory) X(vkFlushMappedMemoryRanges) X(vkInvalidateMappedMemoryRanges) \
    X(vkCreateDescriptorSetLayout) X(vkDestroyDescriptorSetLayout) X(vkCreatePipelineLayout) \
    X(vkDestroyPipelineLayout) X(vkCreateShaderModule) X(vkDestroyShaderModule) \
    X(vkCreateComputePipelines) X(vkDestroyPipeline) X(vkCreateDescriptorPool) \
    X(vkDestroyDescriptorPool) X(vkAllocateDescriptorSets) X(vkUpdateDescriptorSets) \
    X(vkCreateCommandPool) X(vkDestroyCommandPool) X(vkAllocateCommandBuffers) \
    X(vkBeginCommandBuffer) X(vkEndCommandBuffer) X(vkResetCommandBuffer) X(vkCmdBindPipeline) \
    X(vkCmdBindDescriptorSets) X(vkCmdPushConstants) X(vkCmdDispatch) X(vkCmdPipelineBarrier) \
    X(vkCreateFence) X(vkDestroyFence) X(vkResetFences) X(vkWaitForFences) X(vkQueueSubmit)

// An instance and its physical devices, shared by the backend and listing.
struct Instance {
    VkInstance instance = VK_NULL_HANDLE;
#define DECL(f) PFN_##f f = nullptr;
    VK_INSTANCE_FUNCS(DECL)
    std::vector<VkPhysicalDevice> devices;   // GPUs first, then CPU devices

    Instance() {
        PFN_vkGetInstanceProcAddr gipa = loader().gipa;
        auto create = reinterpret_cast<PFN_vkCreateInstance>(gipa(nullptr, "vkCreateInstance"));
        if (create == nullptr)
            throw std::runtime_error("vkCreateInstance missing");
        VkApplicationInfo app = {};
        app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
        app.pApplicationName = "gpg-fingerprint-filter";
        app.apiVersion = VK_API_VERSION_1_1;
        VkInstanceCreateInfo ci = {};
        ci.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
        ci.pApplicationInfo = &app;
#ifdef __APPLE__
        const char *ext[] = { "VK_KHR_portability_enumeration" };
        ci.flags = 0x00000001;   // VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT_KHR
        ci.enabledExtensionCount = 1;
        ci.ppEnabledExtensionNames = ext;
#endif
        check(create(&ci, nullptr, &instance), "vkCreateInstance");
#define LOADI(f) f = reinterpret_cast<PFN_##f>(gipa(instance, #f)); \
        if (f == nullptr) throw std::runtime_error(#f " missing");
        VK_INSTANCE_FUNCS(LOADI)
        uint32_t n = 0;
        vkEnumeratePhysicalDevices(instance, &n, nullptr);
        std::vector<VkPhysicalDevice> all(n);
        vkEnumeratePhysicalDevices(instance, &n, all.data());
        std::vector<VkPhysicalDevice> cpus;
        for (auto d: all) {
            if (compute_queue(d) < 0)
                continue;
            VkPhysicalDeviceProperties p;
            vkGetPhysicalDeviceProperties(d, &p);
            (p.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU ? cpus : devices).push_back(d);
        }
        devices.insert(devices.end(), cpus.begin(), cpus.end());
    }
    ~Instance() {
        if (instance != VK_NULL_HANDLE)
            vkDestroyInstance(instance, nullptr);
    }
    Instance(const Instance &) = delete;
    Instance &operator=(const Instance &) = delete;

    int compute_queue(VkPhysicalDevice d) const {
        uint32_t n = 0;
        vkGetPhysicalDeviceQueueFamilyProperties(d, &n, nullptr);
        std::vector<VkQueueFamilyProperties> q(n);
        vkGetPhysicalDeviceQueueFamilyProperties(d, &n, q.data());
        for (uint32_t i = 0; i < n; i++)
            if (q[i].queueFlags & VK_QUEUE_COMPUTE_BIT)
                return static_cast<int>(i);
        return -1;
    }

    std::string name(VkPhysicalDevice d) const {
        VkPhysicalDeviceProperties p;
        vkGetPhysicalDeviceProperties(d, &p);
        return p.deviceName;
    }
};

struct HostBuffer {
    VkBuffer buffer = VK_NULL_HANDLE;
    VkDeviceMemory memory = VK_NULL_HANDLE;
    void *mapped = nullptr;
    VkDeviceSize size = 0;
    bool coherent = false;
};

class VulkanBackend final : public GpuBackend {
    Instance inst_;
    VkPhysicalDevice phys_ = VK_NULL_HANDLE;
    VkDevice dev_ = VK_NULL_HANDLE;
#define DECLD(f) PFN_##f f = nullptr;
    VK_DEVICE_FUNCS(DECLD)
    VkQueue queue_ = VK_NULL_HANDLE;
    HostBuffer key_, pattern_, result_;
    VkDescriptorSetLayout set_layout_ = VK_NULL_HANDLE;
    VkPipelineLayout pipeline_layout_ = VK_NULL_HANDLE;
    VkShaderModule shader_ = VK_NULL_HANDLE;
    VkPipeline pipeline_ = VK_NULL_HANDLE;
    VkDescriptorPool pool_ = VK_NULL_HANDLE;
    VkDescriptorSet set_ = VK_NULL_HANDLE;
    VkCommandPool cmd_pool_ = VK_NULL_HANDLE;
    VkCommandBuffer cmd_ = VK_NULL_HANDLE;
    VkFence fence_ = VK_NULL_HANDLE;

    u32 count_;
    u32 local_;
    u32 max_groups_;
    u32 base_time_;
    FingerprintKind kind_;
    std::string name_;
    u32 found_ = UINT32_MAX;
    bool loaded_ = false;

    HostBuffer make_buffer(VkDeviceSize size) {
        HostBuffer b;
        b.size = size;
        VkBufferCreateInfo bi = {};
        bi.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
        bi.size = size;
        bi.usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT;
        bi.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        check(vkCreateBuffer(dev_, &bi, nullptr, &b.buffer), "vkCreateBuffer");
        VkMemoryRequirements req;
        vkGetBufferMemoryRequirements(dev_, b.buffer, &req);
        VkPhysicalDeviceMemoryProperties mp;
        inst_.vkGetPhysicalDeviceMemoryProperties(phys_, &mp);
        // Host-visible memory; coherent preferred, otherwise flush/invalidate.
        int chosen = -1;
        for (int pass = 0; pass < 2 && chosen < 0; pass++) {
            VkMemoryPropertyFlags want = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                         (pass == 0 ? VK_MEMORY_PROPERTY_HOST_COHERENT_BIT : 0);
            for (uint32_t i = 0; i < mp.memoryTypeCount; i++)
                if ((req.memoryTypeBits & (1u << i)) && (mp.memoryTypes[i].propertyFlags & want) == want) {
                    chosen = static_cast<int>(i);
                    b.coherent = (mp.memoryTypes[i].propertyFlags & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT) != 0;
                    break;
                }
        }
        if (chosen < 0)
            throw std::runtime_error("no host-visible Vulkan memory type");
        VkMemoryAllocateInfo ai = {};
        ai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
        ai.allocationSize = req.size;
        ai.memoryTypeIndex = static_cast<uint32_t>(chosen);
        check(vkAllocateMemory(dev_, &ai, nullptr, &b.memory), "vkAllocateMemory");
        check(vkBindBufferMemory(dev_, b.buffer, b.memory, 0), "vkBindBufferMemory");
        check(vkMapMemory(dev_, b.memory, 0, VK_WHOLE_SIZE, 0, &b.mapped), "vkMapMemory");
        return b;
    }

    void write(HostBuffer &b, const void *data, size_t bytes) {
        std::memcpy(b.mapped, data, bytes);
        if (!b.coherent) {
            VkMappedMemoryRange r = {};
            r.sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
            r.memory = b.memory;
            r.size = VK_WHOLE_SIZE;
            check(vkFlushMappedMemoryRanges(dev_, 1, &r), "vkFlushMappedMemoryRanges");
        }
    }

    // After the pattern buffer exists (load_patterns).
    void update_descriptors() {
        VkDescriptorBufferInfo infos[3] = {
            { key_.buffer, 0, VK_WHOLE_SIZE }, { pattern_.buffer, 0, VK_WHOLE_SIZE },
            { result_.buffer, 0, VK_WHOLE_SIZE } };
        VkWriteDescriptorSet writes[3] = {};
        for (uint32_t i = 0; i < 3; i++) {
            writes[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
            writes[i].dstSet = set_;
            writes[i].dstBinding = i;
            writes[i].descriptorCount = 1;
            writes[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            writes[i].pBufferInfo = &infos[i];
        }
        vkUpdateDescriptorSets(dev_, 3, writes, 0, nullptr);

    }

    void free_buffer(HostBuffer &b) {
        if (b.buffer) vkDestroyBuffer(dev_, b.buffer, nullptr);
        if (b.memory) vkFreeMemory(dev_, b.memory, nullptr);
    }

public:
    explicit VulkanBackend(const BackendArgs &a)
            : count_(static_cast<u32>(a.n_block) * static_cast<u32>(a.thread_per_block)),
              base_time_(static_cast<u32>(a.base_time)), kind_(a.kind) {
        if (inst_.devices.empty())
            throw std::runtime_error("no Vulkan device with compute support found");
        if (a.device < 0 || static_cast<size_t>(a.device) >= inst_.devices.size())
            throw std::runtime_error("Vulkan device " + std::to_string(a.device) + " does not exist (" +
                                     std::to_string(inst_.devices.size()) + " found)");
        phys_ = inst_.devices[a.device];
        name_ = inst_.name(phys_);
        VkPhysicalDeviceProperties props;
        inst_.vkGetPhysicalDeviceProperties(phys_, &props);
        if (a.auto_selected && props.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU)
            throw std::runtime_error("only a CPU Vulkan device (" + name_ + "); the cpu-simd "
                                     "backend is faster (use --backend vulkan to force it)");
        local_ = std::min<u32>(static_cast<u32>(a.thread_per_block),
                               std::min(props.limits.maxComputeWorkGroupSize[0],
                                        props.limits.maxComputeWorkGroupInvocations));
        max_groups_ = props.limits.maxComputeWorkGroupCount[0];

        float priority = 1.0f;
        VkDeviceQueueCreateInfo qi = {};
        qi.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
        qi.queueFamilyIndex = static_cast<uint32_t>(inst_.compute_queue(phys_));
        qi.queueCount = 1;
        qi.pQueuePriorities = &priority;
        VkDeviceCreateInfo di = {};
        di.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
        di.queueCreateInfoCount = 1;
        di.pQueueCreateInfos = &qi;
        check(inst_.vkCreateDevice(phys_, &di, nullptr, &dev_), "vkCreateDevice");
#define LOADD(f) f = reinterpret_cast<PFN_##f>(inst_.vkGetDeviceProcAddr(dev_, #f)); \
        if (f == nullptr) throw std::runtime_error(#f " missing");
        VK_DEVICE_FUNCS(LOADD)
        vkGetDeviceQueue(dev_, qi.queueFamilyIndex, 0, &queue_);

        key_ = make_buffer(cuda_key_table_words(kind_) * sizeof(u32));
        result_ = make_buffer(sizeof(u32));

        VkDescriptorSetLayoutBinding bindings[3] = {};
        for (uint32_t i = 0; i < 3; i++) {
            bindings[i].binding = i;
            bindings[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            bindings[i].descriptorCount = 1;
            bindings[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
        }
        VkDescriptorSetLayoutCreateInfo li = {};
        li.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
        li.bindingCount = 3;
        li.pBindings = bindings;
        check(vkCreateDescriptorSetLayout(dev_, &li, nullptr, &set_layout_), "vkCreateDescriptorSetLayout");

        VkPushConstantRange pcr = { VK_SHADER_STAGE_COMPUTE_BIT, 0, 4 * sizeof(u32) };
        VkPipelineLayoutCreateInfo pli = {};
        pli.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
        pli.setLayoutCount = 1;
        pli.pSetLayouts = &set_layout_;
        pli.pushConstantRangeCount = 1;
        pli.pPushConstantRanges = &pcr;
        check(vkCreatePipelineLayout(dev_, &pli, nullptr, &pipeline_layout_), "vkCreatePipelineLayout");

        VkShaderModuleCreateInfo si = {};
        si.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
        si.codeSize = sizeof shader_spirv;
        si.pCode = shader_spirv;
        check(vkCreateShaderModule(dev_, &si, nullptr, &shader_), "vkCreateShaderModule");

        const uint32_t spec_values[2] = { local_, kind_ == FingerprintKind::V5 ? 1u : 0u };
        VkSpecializationMapEntry entries[2] = { { 0, 0, 4 }, { 1, 4, 4 } };
        VkSpecializationInfo spec = { 2, entries, sizeof spec_values, spec_values };
        VkComputePipelineCreateInfo ci = {};
        ci.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
        ci.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        ci.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
        ci.stage.module = shader_;
        ci.stage.pName = "main";
        ci.stage.pSpecializationInfo = &spec;
        ci.layout = pipeline_layout_;
        check(vkCreateComputePipelines(dev_, VK_NULL_HANDLE, 1, &ci, nullptr, &pipeline_), "vkCreateComputePipelines");

        VkDescriptorPoolSize ps = { VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 3 };
        VkDescriptorPoolCreateInfo dpi = {};
        dpi.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
        dpi.maxSets = 1;
        dpi.poolSizeCount = 1;
        dpi.pPoolSizes = &ps;
        check(vkCreateDescriptorPool(dev_, &dpi, nullptr, &pool_), "vkCreateDescriptorPool");
        VkDescriptorSetAllocateInfo dai = {};
        dai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
        dai.descriptorPool = pool_;
        dai.descriptorSetCount = 1;
        dai.pSetLayouts = &set_layout_;
        check(vkAllocateDescriptorSets(dev_, &dai, &set_), "vkAllocateDescriptorSets");
        VkCommandPoolCreateInfo cpi = {};
        cpi.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
        cpi.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
        cpi.queueFamilyIndex = qi.queueFamilyIndex;
        check(vkCreateCommandPool(dev_, &cpi, nullptr, &cmd_pool_), "vkCreateCommandPool");
        VkCommandBufferAllocateInfo cai = {};
        cai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
        cai.commandPool = cmd_pool_;
        cai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
        cai.commandBufferCount = 1;
        check(vkAllocateCommandBuffers(dev_, &cai, &cmd_), "vkAllocateCommandBuffers");
        VkFenceCreateInfo fi = {};
        fi.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
        check(vkCreateFence(dev_, &fi, nullptr, &fence_), "vkCreateFence");
    }

    ~VulkanBackend() override {
        if (dev_ == VK_NULL_HANDLE)
            return;
        if (fence_) vkDestroyFence(dev_, fence_, nullptr);
        if (cmd_pool_) vkDestroyCommandPool(dev_, cmd_pool_, nullptr);
        if (pool_) vkDestroyDescriptorPool(dev_, pool_, nullptr);
        if (pipeline_) vkDestroyPipeline(dev_, pipeline_, nullptr);
        if (shader_) vkDestroyShaderModule(dev_, shader_, nullptr);
        if (pipeline_layout_) vkDestroyPipelineLayout(dev_, pipeline_layout_, nullptr);
        if (set_layout_) vkDestroyDescriptorSetLayout(dev_, set_layout_, nullptr);
        free_buffer(key_);
        free_buffer(pattern_);
        free_buffer(result_);
        vkDestroyDevice(dev_, nullptr);
    }

    void load_patterns(const std::string &input) override {
        auto alts = pattern_constraints(input, kind_ == FingerprintKind::V5 ? 64 : 40);
        std::vector<u32> data;
        data.push_back(static_cast<u32>(alts.size()));
        u32 k = 0;
        for (auto &alt: alts) {
            data.push_back(k);
            k += static_cast<u32>(alt.size());
        }
        data.push_back(k);
        for (auto &alt: alts)
            for (auto &c: alt) {
                data.push_back(c.digit);
                data.push_back(c.value);
                data.push_back(c.is_literal ? 1u : 0u);
            }
        if (loaded_)
            throw std::runtime_error("fingerprint patterns are already loaded");
        pattern_ = make_buffer(data.size() * sizeof(u32));
        write(pattern_, data.data(), data.size() * sizeof(u32));
        update_descriptors();
        loaded_ = true;
    }

    void test_key(const std::vector<u8> &key) override {
        if (!loaded_)
            throw std::runtime_error("fingerprint patterns have not been loaded");
        KeyData data = prepare_key_data(key, kind_);
        write(key_, data.words.data(), data.words.size() * sizeof(u32));
        const u32 none = UINT32_MAX;
        write(result_, &none, sizeof none);

        check(vkResetCommandBuffer(cmd_, 0), "vkResetCommandBuffer");
        VkCommandBufferBeginInfo bi = {};
        bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        bi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
        check(vkBeginCommandBuffer(cmd_, &bi), "vkBeginCommandBuffer");
        vkCmdBindPipeline(cmd_, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline_);
        vkCmdBindDescriptorSets(cmd_, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline_layout_, 0, 1, &set_, 0, nullptr);
        // Split into dispatches that respect maxComputeWorkGroupCount.
        const unsigned long long per_dispatch = static_cast<unsigned long long>(max_groups_) * local_;
        for (unsigned long long base = 0; base < count_; base += per_dispatch) {
            u32 pc[4] = { base_time_, data.n_blocks, count_, static_cast<u32>(base) };
            vkCmdPushConstants(cmd_, pipeline_layout_, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof pc, pc);
            unsigned long long left = count_ - base;
            u32 groups = static_cast<u32>((std::min(left, per_dispatch) + local_ - 1) / local_);
            vkCmdDispatch(cmd_, groups, 1, 1);
        }
        VkMemoryBarrier mb = {};
        mb.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
        mb.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
        mb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
        vkCmdPipelineBarrier(cmd_, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_HOST_BIT,
                             0, 1, &mb, 0, nullptr, 0, nullptr);
        check(vkEndCommandBuffer(cmd_), "vkEndCommandBuffer");

        VkSubmitInfo submit = {};
        submit.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        submit.commandBufferCount = 1;
        submit.pCommandBuffers = &cmd_;
        check(vkResetFences(dev_, 1, &fence_), "vkResetFences");
        check(vkQueueSubmit(queue_, 1, &submit, fence_), "vkQueueSubmit");
        check(vkWaitForFences(dev_, 1, &fence_, VK_TRUE, UINT64_MAX), "vkWaitForFences");
        if (!result_.coherent) {
            VkMappedMemoryRange r = {};
            r.sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
            r.memory = result_.memory;
            r.size = VK_WHOLE_SIZE;
            check(vkInvalidateMappedMemoryRanges(dev_, 1, &r), "vkInvalidateMappedMemoryRanges");
        }
        std::memcpy(&found_, result_.mapped, sizeof found_);
    }

    u32 get_result_time() const override {
        return found_ == UINT32_MAX ? UINT32_MAX : base_time_ - found_;
    }

    std::string device_name() const override {
        return "Vulkan: " + name_;
    }
};

}  // namespace

std::unique_ptr<GpuBackend> make_vulkan_backend(const BackendArgs &a) {
    return std::unique_ptr<GpuBackend>(new VulkanBackend(a));
}

std::vector<std::string> list_vulkan_devices() {
    Instance inst;
    std::vector<std::string> out;
    for (auto d: inst.devices)
        out.push_back(inst.name(d));
    return out;
}
