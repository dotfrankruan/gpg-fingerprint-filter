// AVX-512 CPU search (x86_64 only; compiled with -mavx512f -mavx512vl): 16
// candidates per 512-bit vector, rotates as VPROLD/VPRORD and three-input
// logic as VPTERNLOGD. Only called if the CPU supports AVX-512F and VL.
#include <cstdint>
typedef std::uint32_t cpu_search_v16 __attribute__((vector_size(64)));
#define CPU_SEARCH_FUNCTION cpu_search_avx512
#define CPU_SEARCH_LANES 16
#define CPU_SEARCH_VECTOR cpu_search_v16
#include "cpu_search_impl.hpp"
