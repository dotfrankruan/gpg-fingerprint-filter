// OpenCL entry point for gpu_search_core.h (see there).

#define FPR_CONSTANT __constant
#define FPR_THREAD
#define ROTL(x, n) rotate((uint)(x), (uint)(n))
#define ROTR(x, n) rotate((uint)(x), (uint)(32 - (n)))
#include "gpu_search_core.h"

// Candidate INDEX (< COUNT) tests creation time KEY_TIME0 - INDEX. RESULT
// receives the smallest matching index; the host resets it to 0xFFFFFFFF.
__kernel void fingerprint_search(__constant const u32 *key, u32 key_time0, u32 n_blocks,
                                 u32 count, __global volatile u32 *result) {
    const u32 index = (u32)get_global_id(0);
    if (index >= count)
        return;

    u32 w[16];
    u32 h[STATE_WORDS];
    for (int i = 0; i < 16; i++)
        w[i] = key[i];
    set_time(w, key_time0 - index);
    init_state(h);
    hash_first_block(w, h);
    for (u32 block = 1; block < n_blocks; block++)
        hash_scheduled_block(key + 16 + (block - 1) * SCHEDULE_WORDS, h);

    if (FPR_MATCH(h))
        atomic_min(result, index);
}
