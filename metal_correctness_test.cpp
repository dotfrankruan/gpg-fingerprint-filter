#include "gpu_backend.hpp"

#include <gcrypt.h>

#include <array>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <vector>

static std::string fingerprint_for(
        std::vector<u8> packet,
        u32 timestamp,
        FingerprintKind kind) {
    // v4: SHA-1, time at offset 4. v5: SHA-256, time at offset 6.
    const bool v5 = kind == FingerprintKind::V5;
    const std::size_t time_offset = v5 ? 6 : 4;
    if (packet.size() < time_offset + 4)
        throw std::runtime_error("test packet is too short");

    packet[time_offset] = static_cast<u8>(timestamp >> 24);
    packet[time_offset + 1] = static_cast<u8>(timestamp >> 16);
    packet[time_offset + 2] = static_cast<u8>(timestamp >> 8);
    packet[time_offset + 3] = static_cast<u8>(timestamp);

    std::array<u8, 32> digest = {};
    gcry_md_hash_buffer(
        v5 ? GCRY_MD_SHA256 : GCRY_MD_SHA1,
        digest.data(),
        packet.data(),
        packet.size());

    static const char digits[] = "0123456789abcdef";
    std::string result;
    std::size_t digest_size = v5 ? 32 : 20;
    result.reserve(digest_size * 2);
    for (std::size_t i = 0; i < digest_size; ++i) {
        u8 value = digest[i];
        result.push_back(digits[value >> 4]);
        result.push_back(digits[value & 0x0f]);
    }
    return result;
}

static bool run_case(const char *name, FingerprintKind kind, std::size_t packet_size) {
    constexpr u32 base_time = 1700000000;
    constexpr u32 expected_offset = 173;
    constexpr u32 candidate_count = 256;

    std::vector<u8> packet(packet_size);
    for (std::size_t i = 0; i < packet.size(); ++i)
        packet[i] = static_cast<u8>((i * 37 + 11) & 0xff);

    auto expected_fingerprint = fingerprint_for(
        packet,
        base_time - expected_offset,
        kind);
    auto backend = make_gpu_backend(1, candidate_count, base_time, kind);
    backend->load_patterns(expected_fingerprint);
    backend->test_key(packet);

    u32 result = backend->get_result_time();
    if (result != base_time - expected_offset) {
        std::fprintf(
            stderr,
            "Metal mismatch (%s, %zu bytes): expected timestamp %u, got %u\n",
            name,
            packet_size,
            base_time - expected_offset,
            result);
        return false;
    }

    std::printf(
        "Metal correctness passed on %s (%s, %zu bytes): offset %u, fingerprint %s\n",
        backend->device_name().c_str(),
        name,
        packet_size,
        expected_offset,
        expected_fingerprint.c_str());
    return true;
}

int main() {
    if (gcry_check_version(GCRYPT_VERSION) == nullptr) {
        std::fprintf(stderr, "libgcrypt version mismatch\n");
        return 1;
    }

    try {
        bool ok = true;
        ok &= run_case("v4 SHA-1", FingerprintKind::V4, 137);
        // ML-KEM-768+X25519 v4 packet size
        ok &= run_case("v4 SHA-1", FingerprintKind::V4, 1225);
        // GnuPG v5 Kyber packet size
        ok &= run_case("v5 SHA-256", FingerprintKind::V5, 1249);
        ok &= run_case("v5 SHA-256", FingerprintKind::V5, 137);
        return ok ? 0 : 1;
    } catch (const std::runtime_error &error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
}
