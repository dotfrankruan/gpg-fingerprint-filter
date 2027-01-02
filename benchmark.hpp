#ifndef BENCHMARK_HPP
#define BENCHMARK_HPP

#include <string>

struct BenchmarkConfig {
    std::string algorithm;          // empty: all supported algorithms
    unsigned long time_offset;      // candidates per key (-t)
    unsigned long thread_per_block; // -w
    unsigned long gpg_thread;       // -j
    double seconds;                 // measured time per phase
};

// Prints a table and returns 0, or 1 if a GPU result was wrong.
int run_benchmark(const BenchmarkConfig &conf);

#endif
