// Fused fingerprint search kernel for the CUDA backend.
//
// This file is embedded into the program as a string and compiled at run
// time with NVRTC (see cuda_kernel_source.cpp). The host prepends:
//
//   #define FPR_SHA256 0 or 1     v4 (SHA-1) or v5 (SHA-256) fingerprints
//   #define FPR_KEY_WORDS N       size of the fpr_key constant table
//   #define FPR_MATCH(h) ...      the compiled fingerprint pattern, an
//                                 expression over the final state words h[]
//
// One thread tests one candidate creation time. The whole fingerprint is
// computed in registers: all message blocks and the pattern check run in
// this single kernel, and the only global memory access is the atomicMin on
// RESULT for a match.
//
// The same file also compiles as plain C++ with a small shim (see
// tests/cuda_host_shim.hpp), so CI checks it against libgcrypt without a GPU.

typedef unsigned int u32;

#define FPR_ROTL(x, n) __funnelshift_l((x), (x), (n))
#define FPR_ROTR(x, n) __funnelshift_r((x), (x), (n))

// Hex digit D (0 = leftmost) of the fingerprint in state words H.
#define FPR_NIB(h, d) (((h)[(d) >> 3] >> (28 - 4 * ((d) & 7))) & 0xFu)

// Per-key data, uploaded by the host once per key:
//   fpr_key[0..15]   first message block (big-endian words); the creation
//                    time bytes are overwritten per candidate
//   fpr_key[16..]    for every later block, its expanded message schedule
//                    with the round constants added (W[t] + K[t]): 80 words
//                    per block for SHA-1, 64 for SHA-256. Those blocks are the
//                    same for every candidate.
__constant__ u32 fpr_key[FPR_KEY_WORDS];

#if FPR_SHA256

#define FPR_STATE_WORDS 8
#define FPR_SCHEDULE_WORDS 64

__device__ __forceinline__ u32 sha256_k(int i) {
    const u32 k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
    };
    return k[i];
}

// One round; WK is the schedule word plus the round constant.
__device__ __forceinline__ void sha256_round(
        u32 wk, u32 &a, u32 &b, u32 &c, u32 &d, u32 &e, u32 &f, u32 &g, u32 &h) {
    u32 t1 = h + (FPR_ROTR(e, 6) ^ FPR_ROTR(e, 11) ^ FPR_ROTR(e, 25)) +
             (g ^ (e & (f ^ g))) + wk;
    u32 t2 = (FPR_ROTR(a, 2) ^ FPR_ROTR(a, 13) ^ FPR_ROTR(a, 22)) +
             ((a & b) | (c & (a | b)));
    h = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
}

// First block: expands the schedule from W in registers.
__device__ __forceinline__ void hash_first_block(u32 w[16], u32 s[8]) {
    u32 a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
#pragma unroll
    for (int i = 0; i < 64; i++) {
        u32 wi;
        if (i < 16) {
            wi = w[i];
        } else {
            u32 w15 = w[(i - 15) & 15], w2 = w[(i - 2) & 15];
            wi = w[i & 15] = w[i & 15] + w[(i - 7) & 15] +
                 (FPR_ROTR(w15, 7) ^ FPR_ROTR(w15, 18) ^ (w15 >> 3)) +
                 (FPR_ROTR(w2, 17) ^ FPR_ROTR(w2, 19) ^ (w2 >> 10));
        }
        sha256_round(wi + sha256_k(i), a, b, c, d, e, f, g, h);
    }
    s[0] += a; s[1] += b; s[2] += c; s[3] += d;
    s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

// Later block from a precomputed schedule in constant memory. BASE is 64-bit
// on purpose: with a 32-bit index the compiler must allow for wrap-around in
// BASE + I, computes every address separately and uses per-thread LDC loads.
// With a 64-bit index it folds I into an immediate offset and loads the
// (warp-uniform) values with ULDC on the uniform datapath.
__device__ __forceinline__ void hash_scheduled_block(unsigned long long base, u32 s[8]) {
    u32 a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
#pragma unroll
    for (int i = 0; i < 64; i++)
        sha256_round(fpr_key[base + i], a, b, c, d, e, f, g, h);
    s[0] += a; s[1] += b; s[2] += c; s[3] += d;
    s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

__device__ __forceinline__ void init_state(u32 s[8]) {
    s[0] = 0x6a09e667u; s[1] = 0xbb67ae85u; s[2] = 0x3c6ef372u; s[3] = 0xa54ff53au;
    s[4] = 0x510e527fu; s[5] = 0x9b05688cu; s[6] = 0x1f83d9abu; s[7] = 0x5be0cd19u;
}

// v5 packets: the creation time is at bytes 6..9, the low half of word 1
// and the high half of word 2.
__device__ __forceinline__ void load_first_block(u32 w[16], u32 key_time) {
#pragma unroll
    for (int i = 0; i < 16; i++)
        w[i] = fpr_key[i];
    w[1] = (w[1] & 0xFFFF0000u) | (key_time >> 16);
    w[2] = (key_time << 16) | (w[2] & 0x0000FFFFu);
}

#else  // SHA-1

#define FPR_STATE_WORDS 5
#define FPR_SCHEDULE_WORDS 80

// Round function and constant for round I (compile-time after unrolling).
__device__ __forceinline__ u32 sha1_f(int i, u32 b, u32 c, u32 d) {
    if (i < 20)
        return d ^ (b & (c ^ d));
    if (i < 40 || i >= 60)
        return b ^ c ^ d;
    return (b & c) | (d & (b | c));
}

__device__ __forceinline__ u32 sha1_k(int i) {
    return i < 20 ? 0x5A827999u : i < 40 ? 0x6ED9EBA1u : i < 60 ? 0x8F1BBCDCu : 0xCA62C1D6u;
}

__device__ __forceinline__ void sha1_round(
        int i, u32 wk, u32 &a, u32 &b, u32 &c, u32 &d, u32 &e) {
    u32 t = FPR_ROTL(a, 5) + sha1_f(i, b, c, d) + e + wk;
    e = d;
    d = c;
    c = FPR_ROTL(b, 30);
    b = a;
    a = t;
}

__device__ __forceinline__ void hash_first_block(u32 w[16], u32 s[5]) {
    u32 a = s[0], b = s[1], c = s[2], d = s[3], e = s[4];
#pragma unroll
    for (int i = 0; i < 80; i++) {
        u32 wi;
        if (i < 16)
            wi = w[i];
        else
            wi = w[i & 15] = FPR_ROTL(w[(i - 3) & 15] ^ w[(i - 8) & 15] ^
                                      w[(i - 14) & 15] ^ w[i & 15], 1);
        sha1_round(i, wi + sha1_k(i), a, b, c, d, e);
    }
    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e;
}

__device__ __forceinline__ void hash_scheduled_block(unsigned long long base, u32 s[5]) {
    u32 a = s[0], b = s[1], c = s[2], d = s[3], e = s[4];
#pragma unroll
    for (int i = 0; i < 80; i++)
        sha1_round(i, fpr_key[base + i], a, b, c, d, e);
    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e;
}

__device__ __forceinline__ void init_state(u32 s[5]) {
    s[0] = 0x67452301u; s[1] = 0xEFCDAB89u; s[2] = 0x98BADCFEu;
    s[3] = 0x10325476u; s[4] = 0xC3D2E1F0u;
}

// v4 packets: the creation time is at bytes 4..7, exactly word 1.
__device__ __forceinline__ void load_first_block(u32 w[16], u32 key_time) {
#pragma unroll
    for (int i = 0; i < 16; i++)
        w[i] = fpr_key[i];
    w[1] = key_time;
}

#endif

// Candidate INDEX tests creation time KEY_TIME0 - INDEX. RESULT receives the
// smallest matching index (it is reset to 0xFFFFFFFF by the host).

// Packets that fit in one 64-byte block (short ECC keys). With the first
// block being the last one, the compiler can drop the rounds that only feed
// state words the pattern does not read.
extern "C" __global__ void __launch_bounds__(1024)
fingerprint_search_single(u32 key_time0, u32 *result) {
    const u32 index = blockIdx.x * blockDim.x + threadIdx.x;
    u32 w[16];
    u32 h[FPR_STATE_WORDS];

    init_state(h);
    load_first_block(w, key_time0 - index);
    hash_first_block(w, h);

    if (FPR_MATCH(h))
        atomicMin(result, index);
}

// Packets of N_BLOCKS >= 2 blocks.
extern "C" __global__ void __launch_bounds__(1024)
fingerprint_search(u32 key_time0, u32 n_blocks, u32 *result) {
    const u32 index = blockIdx.x * blockDim.x + threadIdx.x;
    u32 w[16];
    u32 h[FPR_STATE_WORDS];

    init_state(h);
    load_first_block(w, key_time0 - index);
    hash_first_block(w, h);

    // The final block is written out separately from the loop. Only the
    // state words that the pattern reads are live after it, so the compiler
    // drops the work that feeds the other words (the last few rounds when
    // the pattern only covers the end of the fingerprint). The loop over the
    // middle blocks is kept rolled to bound code size.
    const unsigned long long last = 16ull + (n_blocks - 2ull) * FPR_SCHEDULE_WORDS;
#pragma unroll 1
    for (unsigned long long base = 16; base < last; base += FPR_SCHEDULE_WORDS)
        hash_scheduled_block(base, h);
    hash_scheduled_block(last, h);

    if (FPR_MATCH(h))
        atomicMin(result, index);
}
