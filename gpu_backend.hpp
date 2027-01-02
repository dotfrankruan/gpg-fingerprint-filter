#ifndef GPU_BACKEND_HPP
#define GPU_BACKEND_HPP

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

using u32 = std::uint32_t;
using u8 = std::uint8_t;

// Capacity, in 32-bit words, for the padded fingerprint packet. The largest
// supported packet is the GnuPG Kyber one (1249 bytes, 320 words padded).
constexpr u32 max_fpr_chunk_words = 512;

// How a fingerprint is computed from the packet passed to test_key():
//   V4: SHA-1, creation time at byte offset 4, 40 hex digits.
//   V5: SHA-256, creation time at byte offset 6, 64 hex digits.
enum class FingerprintKind { V4, V5 };

class GpuBackend {
public:
    virtual ~GpuBackend() = default;

    virtual void load_patterns(const std::string &input) = 0;
    virtual void test_key(const std::vector<u8> &key) = 0;
    virtual u32 get_result_time() const = 0;
    virtual std::string device_name() const = 0;
};

// Backend selection for make_gpu_backend(). NAME is "auto" (the first
// compiled-in backend that initializes, GPUs before CPUs) or one of
// compiled_backends(); DEVICE is an index among that backend's devices.
void select_backend(const std::string &name, int device = 0);

// Backend names compiled into this build, in "auto" order.
std::vector<std::string> compiled_backends();

// Creates the selected backend (see select_backend).
std::unique_ptr<GpuBackend> make_gpu_backend(
    int n_block,
    int thread_per_block,
    unsigned long base_time,
    FingerprintKind kind = FingerprintKind::V4);

#endif
