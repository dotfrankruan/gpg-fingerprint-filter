#include <metal_stdlib>

using namespace metal;

struct DispatchParams {
    uint key_time0;
    uint chunk_count;
    uint candidate_count;
    uint pattern_count;
};

struct PatternDescriptor {
    uint constraint_offset;
    uint constraint_count;
};

struct PatternConstraint {
    uint lhs;
    uint rhs;
    uint rhs_is_literal;
};

static inline uint rotate_left(uint value, uint amount) {
    return (value << amount) | (value >> (32 - amount));
}

static inline uint schedule_word(thread uint words[16], uint round) {
    uint slot = round & 15u;
    uint word = rotate_left(
        words[(round - 3) & 15u] ^
        words[(round - 8) & 15u] ^
        words[(round - 14) & 15u] ^
        words[slot],
        1);
    words[slot] = word;
    return word;
}

static inline void sha1_step(
        uint word,
        uint f,
        uint k,
        thread uint &a,
        thread uint &b,
        thread uint &c,
        thread uint &d,
        thread uint &e) {
    uint temp = rotate_left(a, 5) + f + e + k + word;
    e = d;
    d = c;
    c = rotate_left(b, 30);
    b = a;
    a = temp;
}

static inline void sha1_block(
        thread uint words[16],
        thread uint &h0,
        thread uint &h1,
        thread uint &h2,
        thread uint &h3,
        thread uint &h4) {
    uint a = h0;
    uint b = h1;
    uint c = h2;
    uint d = h3;
    uint e = h4;

    for (uint round = 0; round < 16; ++round)
        sha1_step(
            words[round], d ^ (b & (c ^ d)), 0x5a827999u,
            a, b, c, d, e);
    for (uint round = 16; round < 20; ++round)
        sha1_step(
            schedule_word(words, round), d ^ (b & (c ^ d)), 0x5a827999u,
            a, b, c, d, e);
    for (uint round = 20; round < 40; ++round)
        sha1_step(
            schedule_word(words, round), b ^ c ^ d, 0x6ed9eba1u,
            a, b, c, d, e);
    for (uint round = 40; round < 60; ++round)
        sha1_step(
            schedule_word(words, round),
            (b & c) | (b & d) | (c & d),
            0x8f1bbcdcu,
            a, b, c, d, e);
    for (uint round = 60; round < 80; ++round)
        sha1_step(
            schedule_word(words, round), b ^ c ^ d, 0xca62c1d6u,
            a, b, c, d, e);

    h0 += a;
    h1 += b;
    h2 += c;
    h3 += d;
    h4 += e;
}

static inline uint rotate_right(uint value, uint amount) {
    return (value >> amount) | (value << (32 - amount));
}

constant uint sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static inline void sha256_round(
        uint word_plus_k,
        thread uint &a, thread uint &b, thread uint &c, thread uint &d,
        thread uint &e, thread uint &f, thread uint &g, thread uint &h) {
    uint t1 = h + (rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25)) +
              ((e & f) ^ (~e & g)) + word_plus_k;
    uint t2 = (rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22)) +
              ((a & b) ^ (a & c) ^ (b & c));
    h = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
}

// Full SHA-256 block including the message schedule. Only used for the
// first block, the one that holds the per-candidate creation time.
static inline void sha256_block(thread uint words[16], thread uint state[8]) {
    uint a = state[0];
    uint b = state[1];
    uint c = state[2];
    uint d = state[3];
    uint e = state[4];
    uint f = state[5];
    uint g = state[6];
    uint h = state[7];

#pragma unroll
    for (uint round = 0; round < 64; ++round) {
        uint word;
        if (round < 16) {
            word = words[round];
        } else {
            uint w15 = words[(round - 15) & 15u];
            uint w2 = words[(round - 2) & 15u];
            uint s0 = rotate_right(w15, 7) ^ rotate_right(w15, 18) ^ (w15 >> 3);
            uint s1 = rotate_right(w2, 17) ^ rotate_right(w2, 19) ^ (w2 >> 10);
            word = words[round & 15u] =
                words[round & 15u] + s0 + words[(round - 7) & 15u] + s1;
        }
        sha256_round(word + sha256_k[round], a, b, c, d, e, f, g, h);
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

// SHA-256 block whose message schedule was expanded on the CPU. SCHEDULE
// holds the 64 values W[t] + K[t]; they are the same for every candidate.
static inline void sha256_block_scheduled(
        constant uint *schedule,
        thread uint state[8]) {
    uint a = state[0];
    uint b = state[1];
    uint c = state[2];
    uint d = state[3];
    uint e = state[4];
    uint f = state[5];
    uint g = state[6];
    uint h = state[7];

#pragma unroll
    for (uint round = 0; round < 64; ++round)
        sha256_round(schedule[round], a, b, c, d, e, f, g, h);

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

// Constraint indices address the fingerprint as hex digits, 40 for SHA-1 and
// 64 for SHA-256.
static inline bool matches_pattern(
        thread const uchar *fingerprint,
        device const PatternDescriptor *patterns,
        device const PatternConstraint *constraints,
        uint pattern_count) {
    for (uint pattern_index = 0; pattern_index < pattern_count; ++pattern_index) {
        PatternDescriptor pattern = patterns[pattern_index];
        bool matches = true;
        for (uint i = 0; i < pattern.constraint_count; ++i) {
            PatternConstraint constraint =
                constraints[pattern.constraint_offset + i];
            uchar rhs = constraint.rhs_is_literal
                ? static_cast<uchar>(constraint.rhs)
                : fingerprint[constraint.rhs];
            if (fingerprint[constraint.lhs] != rhs) {
                matches = false;
                break;
            }
        }
        if (matches)
            return true;
    }
    return false;
}

kernel void fingerprint_search(
        device const uint *chunks [[buffer(0)]],
        constant DispatchParams &params [[buffer(1)]],
        device atomic_uint *result [[buffer(2)]],
        device const PatternDescriptor *patterns [[buffer(3)]],
        device const PatternConstraint *constraints [[buffer(4)]],
        uint index [[thread_position_in_grid]]) {
    if (index >= params.candidate_count)
        return;

    uint h0 = 0x67452301u;
    uint h1 = 0xefcdab89u;
    uint h2 = 0x98badcfeu;
    uint h3 = 0x10325476u;
    uint h4 = 0xc3d2e1f0u;

    for (uint chunk_index = 0; chunk_index < params.chunk_count; ++chunk_index) {
        uint words[16];
        for (uint i = 0; i < 16; ++i)
            words[i] = chunks[chunk_index * 16 + i];
        if (chunk_index == 0)
            words[1] = params.key_time0 - index;
        sha1_block(words, h0, h1, h2, h3, h4);
    }

    uchar fingerprint[40];
    uint digest[5] = { h0, h1, h2, h3, h4 };
    for (uint word_index = 0; word_index < 5; ++word_index) {
        for (uint nibble = 0; nibble < 8; ++nibble) {
            fingerprint[word_index * 8 + nibble] = static_cast<uchar>(
                (digest[word_index] >> ((7 - nibble) * 4)) & 0x0fu);
        }
    }

    if (matches_pattern(fingerprint, patterns, constraints, params.pattern_count))
        atomic_fetch_min_explicit(result, index, memory_order_relaxed);
}

// v5 fingerprints: SHA-256 with the creation time at packet bytes 6..9, the
// low half of word 1 and the high half of word 2 of the first block. Only
// that block differs between candidates. The message schedules of all later
// blocks are expanded once on the CPU and passed in SCHEDULE (64 words per
// block, starting with block 1).
kernel void fingerprint_search_sha256(
        device const uint *chunks [[buffer(0)]],
        constant DispatchParams &params [[buffer(1)]],
        device atomic_uint *result [[buffer(2)]],
        device const PatternDescriptor *patterns [[buffer(3)]],
        device const PatternConstraint *constraints [[buffer(4)]],
        constant uint *schedule [[buffer(5)]],
        uint index [[thread_position_in_grid]]) {
    if (index >= params.candidate_count)
        return;

    uint state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };

    uint words[16];
    for (uint i = 0; i < 16; ++i)
        words[i] = chunks[i];
    uint key_time = params.key_time0 - index;
    words[1] = (words[1] & 0xffff0000u) | (key_time >> 16);
    words[2] = (key_time << 16) | (words[2] & 0x0000ffffu);
    sha256_block(words, state);

    for (uint chunk_index = 1; chunk_index < params.chunk_count; ++chunk_index)
        sha256_block_scheduled(schedule + (chunk_index - 1) * 64, state);

    uchar fingerprint[64];
    for (uint word_index = 0; word_index < 8; ++word_index) {
        for (uint nibble = 0; nibble < 8; ++nibble) {
            fingerprint[word_index * 8 + nibble] = static_cast<uchar>(
                (state[word_index] >> ((7 - nibble) * 4)) & 0x0fu);
        }
    }

    if (matches_pattern(fingerprint, patterns, constraints, params.pattern_count))
        atomic_fetch_min_explicit(result, index, memory_order_relaxed);
}
