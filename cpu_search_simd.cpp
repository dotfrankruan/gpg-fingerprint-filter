// Baseline SIMD CPU search: 8 candidates per vector. Compiled without extra
// target flags, so it uses SSE2 on x86_64 (two 128-bit registers per
// vector) and NEON on ARM64.
#include <cstdint>
typedef std::uint32_t cpu_search_v8 __attribute__((vector_size(32)));
#define CPU_SEARCH_FUNCTION cpu_search_simd
#define CPU_SEARCH_LANES 8
#define CPU_SEARCH_VECTOR cpu_search_v8
#include "cpu_search_impl.hpp"
