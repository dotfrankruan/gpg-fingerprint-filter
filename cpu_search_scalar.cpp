// Scalar CPU search: one candidate at a time.
#define CPU_SEARCH_FUNCTION cpu_search_scalar
#define CPU_SEARCH_LANES 1
#define CPU_SEARCH_VECTOR u32
#include "cpu_search_impl.hpp"
