// AVX2 CPU search (x86_64 only; compiled with -mavx2): 8 candidates per
// 256-bit vector. Only called if the CPU supports AVX2.
#include <cstdint>
typedef std::uint32_t cpu_search_v8 __attribute__((vector_size(32)));
#define CPU_SEARCH_FUNCTION cpu_search_avx2
#define CPU_SEARCH_LANES 8
#define CPU_SEARCH_VECTOR cpu_search_v8
#include "cpu_search_impl.hpp"
