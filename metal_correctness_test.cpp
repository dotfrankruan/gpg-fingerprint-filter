#include "gpu_backend.hpp"

#include <gcrypt.h>

#include <array>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <vector>

static std::string fingerprint_for(
        std::vector<u8> packet,
        u32 timestamp) {
    if (packet.size() < 8)
        throw std::runtime_error("test packet is too short");

    packet[4] = static_cast<u8>(timestamp >> 24);
    packet[5] = static_cast<u8>(timestamp >> 16);
    packet[6] = static_cast<u8>(timestamp >> 8);
    packet[7] = static_cast<u8>(timestamp);

    std::array<u8, 20> digest = {};
    gcry_md_hash_buffer(
        GCRY_MD_SHA1,
        digest.data(),
        packet.data(),
        packet.size());

    static const char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(40);
    for (u8 value: digest) {
        result.push_back(digits[value >> 4]);
        result.push_back(digits[value & 0x0f]);
    }
    return result;
}

int main() {
    if (gcry_check_version(GCRYPT_VERSION) == nullptr) {
        std::fprintf(stderr, "libgcrypt version mismatch\n");
        return 1;
    }

    constexpr u32 base_time = 1700000000;
    constexpr u32 expected_offset = 173;
    constexpr u32 candidate_count = 256;

    std::vector<u8> packet(137);
    for (std::size_t i = 0; i < packet.size(); ++i)
        packet[i] = static_cast<u8>((i * 37 + 11) & 0xff);

    auto expected_fingerprint = fingerprint_for(
        packet,
        base_time - expected_offset);
    auto backend = make_gpu_backend(1, candidate_count, base_time);
    backend->load_patterns(expected_fingerprint);
    backend->test_key(packet);

    u32 result = backend->get_result_time();
    if (result != base_time - expected_offset) {
        std::fprintf(
            stderr,
            "Metal mismatch: expected timestamp %u, got %u\n",
            base_time - expected_offset,
            result);
        return 1;
    }

    std::printf(
        "Metal correctness passed on %s: offset %u, fingerprint %s\n",
        backend->device_name().c_str(),
        expected_offset,
        expected_fingerprint.c_str());
    return 0;
}
