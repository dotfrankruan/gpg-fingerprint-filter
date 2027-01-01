#include "gpu_backend.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <stdexcept>
#include <vector>

static double benchmark(
        u32 candidate_count,
        u32 threadgroup_size,
        FingerprintKind kind,
        std::size_t packet_size,
        int iterations) {
    u32 group_count =
        (candidate_count + threadgroup_size - 1) / threadgroup_size;
    u32 dispatched_count = group_count * threadgroup_size;

    std::vector<u8> packet(packet_size);
    for (std::size_t i = 0; i < packet.size(); ++i)
        packet[i] = static_cast<u8>((i * 29 + 7) & 0xff);

    auto backend = make_gpu_backend(
        static_cast<int>(group_count),
        static_cast<int>(threadgroup_size),
        1800000000,
        kind);
    backend->load_patterns("ffffffffffffffffffffffffffffffffffffffff");

    backend->test_key(packet);
    auto begin = std::chrono::steady_clock::now();
    for (int i = 0; i < iterations; ++i)
        backend->test_key(packet);
    auto end = std::chrono::steady_clock::now();

    std::chrono::duration<double> elapsed = end - begin;
    return static_cast<double>(dispatched_count) * iterations / elapsed.count();
}

int main(int argc, char **argv) {
    u32 candidate_count = 32 * 1024 * 1024;
    int iterations = 3;
    if (argc > 1)
        candidate_count = static_cast<u32>(std::stoul(argv[1]));
    if (argc > 2)
        iterations = std::stoi(argv[2]);
    if (candidate_count == 0 || iterations <= 0) {
        std::fprintf(stderr, "candidate count and iterations must be positive\n");
        return 1;
    }

    const u32 threadgroup_sizes[] = {64, 128, 256, 512, 1024};
    struct Case {
        const char *hash;
        FingerprintKind kind;
        std::size_t packet_size;
    };
    // 53/137/275 bytes: ed25519, cv25519 and RSA-2048 style v4 packets.
    // 1225 bytes: mlkem768x25519 (v4). 1249 bytes: mlkem768x25519-gnupg (v5).
    const Case cases[] = {
        {"sha1", FingerprintKind::V4, 53},
        {"sha1", FingerprintKind::V4, 137},
        {"sha1", FingerprintKind::V4, 275},
        {"sha1", FingerprintKind::V4, 1225},
        {"sha256", FingerprintKind::V5, 1249},
    };

    std::printf("candidates=%u iterations=%d\n", candidate_count, iterations);
    std::printf("hash,packet_bytes,blocks,threadgroup,candidates_per_second\n");
    try {
        for (const Case &c: cases) {
            std::size_t blocks = (c.packet_size + 9 + 63) / 64;
            for (u32 threadgroup_size: threadgroup_sizes) {
                double rate;
                try {
                    rate = benchmark(
                        candidate_count,
                        threadgroup_size,
                        c.kind,
                        c.packet_size,
                        iterations);
                } catch (const std::runtime_error &error) {
                    // A kernel that needs many registers can have a lower
                    // threadgroup limit than the others; report and go on.
                    std::printf(
                        "%s,%zu,%zu,%u,skipped: %s\n",
                        c.hash,
                        c.packet_size,
                        blocks,
                        threadgroup_size,
                        error.what());
                    continue;
                }
                std::printf(
                    "%s,%zu,%zu,%u,%.0f\n",
                    c.hash,
                    c.packet_size,
                    blocks,
                    threadgroup_size,
                    rate);
            }
        }
    } catch (const std::runtime_error &error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
    return 0;
}
