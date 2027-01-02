// Metal entry point for gpu_search_core.h (see there).

#include <metal_stdlib>
using namespace metal;

#define FPR_CONSTANT constant
#define FPR_THREAD thread
#define ROTL(x, n) rotate((uint)(x), (uint)(n))
#define ROTR(x, n) rotate((uint)(x), (uint)(32 - (n)))
#include "gpu_search_core.h"

struct SearchParams {
    u32 key_time0;   // candidate i tests creation time key_time0 - i
    u32 n_blocks;
    u32 count;       // number of candidates
};

kernel void fingerprint_search(constant u32 *key [[buffer(0)]],
                               constant SearchParams &p [[buffer(1)]],
                               device atomic_uint *result [[buffer(2)]],
                               uint index [[thread_position_in_grid]]) {
    if (index >= p.count)
        return;

    u32 w[16];
    u32 h[STATE_WORDS];
    for (int i = 0; i < 16; i++)
        w[i] = key[i];
    set_time(w, p.key_time0 - index);
    init_state(h);
    hash_first_block(w, h);
    for (u32 block = 1; block < p.n_blocks; block++)
        hash_scheduled_block(key + 16 + (block - 1) * SCHEDULE_WORDS, h);

    if (FPR_MATCH(h))
        atomic_fetch_min_explicit(result, index, memory_order_relaxed);
}
