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

static inline bool matches_pattern(
        thread const uchar fingerprint[40],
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
