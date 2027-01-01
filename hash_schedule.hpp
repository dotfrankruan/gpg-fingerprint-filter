#ifndef HASH_SCHEDULE_HPP
#define HASH_SCHEDULE_HPP

// Host-side message schedule expansion for blocks that are the same for
// every candidate (every block after the first one). The GPU kernels read
// OUT[t] = W[t] + K[t] and only run the compression rounds for those blocks.

#include <cstdint>

#define HASH_SCHEDULE_ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define HASH_SCHEDULE_ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

inline std::uint32_t sha256_k(int i) {
    static const std::uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    };
    return k[i];
}

// SHA-256: 16 big-endian message words in, 64 values W[t] + K[t] out.
inline void sha256_expand_schedule(const std::uint32_t w_in[16], std::uint32_t out[64]) {
    std::uint32_t w[64];
    for (int t = 0; t < 16; t++)
        w[t] = w_in[t];
    for (int t = 16; t < 64; t++) {
        std::uint32_t s0 = HASH_SCHEDULE_ROTR(w[t - 15], 7) ^ HASH_SCHEDULE_ROTR(w[t - 15], 18) ^ (w[t - 15] >> 3);
        std::uint32_t s1 = HASH_SCHEDULE_ROTR(w[t - 2], 17) ^ HASH_SCHEDULE_ROTR(w[t - 2], 19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16] + s0 + w[t - 7] + s1;
    }
    for (int t = 0; t < 64; t++)
        out[t] = w[t] + sha256_k(t);
}

// SHA-1: 16 big-endian message words in, 80 values W[t] + K[t] out.
inline void sha1_expand_schedule(const std::uint32_t w_in[16], std::uint32_t out[80]) {
    std::uint32_t w[80];
    for (int t = 0; t < 16; t++)
        w[t] = w_in[t];
    for (int t = 16; t < 80; t++) {
        std::uint32_t x = w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16];
        w[t] = HASH_SCHEDULE_ROTL(x, 1);
    }
    for (int t = 0; t < 80; t++) {
        std::uint32_t k = t < 20 ? 0x5A827999u : t < 40 ? 0x6ED9EBA1u
                        : t < 60 ? 0x8F1BBCDCu : 0xCA62C1D6u;
        out[t] = w[t] + k;
    }
}

#undef HASH_SCHEDULE_ROTL
#undef HASH_SCHEDULE_ROTR

#endif
