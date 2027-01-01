#ifndef GPU_BACKEND_HPP
#define GPU_BACKEND_HPP

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

using u32 = std::uint32_t;
using u8 = std::uint8_t;

// Capacity, in 32-bit words, for the SHA-1 padded fingerprint packet. The
// largest supported key is ML-KEM-768+X25519 (1225 bytes, 320 words padded).
constexpr u32 max_fpr_chunk_words = 512;

class GpuBackend {
public:
    virtual ~GpuBackend() = default;

    virtual void load_patterns(const std::string &input) = 0;
    virtual void test_key(const std::vector<u8> &key) = 0;
    virtual u32 get_result_time() const = 0;
    virtual std::string device_name() const = 0;
};

std::unique_ptr<GpuBackend> make_gpu_backend(
    int n_block,
    int thread_per_block,
    unsigned long base_time);

#endif
