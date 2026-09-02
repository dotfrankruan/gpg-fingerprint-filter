#include "gpu_backend.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <stdexcept>
#include <vector>

static double benchmark(
        u32 candidate_count,
        u32 threadgroup_size,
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
        1800000000);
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
    const std::size_t packet_sizes[] = {53, 137, 275};

    std::printf("candidates=%u iterations=%d\n", candidate_count, iterations);
    std::printf("packet_bytes,sha1_blocks,threadgroup,candidates_per_second\n");
    try {
        for (std::size_t packet_size: packet_sizes) {
            std::size_t sha1_blocks = (packet_size + 9 + 63) / 64;
            for (u32 threadgroup_size: threadgroup_sizes) {
                double rate = benchmark(
                    candidate_count,
                    threadgroup_size,
                    packet_size,
                    iterations);
                std::printf(
                    "%zu,%zu,%u,%.0f\n",
                    packet_size,
                    sha1_blocks,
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
