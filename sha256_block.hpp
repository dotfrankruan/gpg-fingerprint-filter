#ifndef SHA256_BLOCK_HPP
#define SHA256_BLOCK_HPP

// SHA-256 helpers. They are marked for both host and device: the CUDA
// kernels use them on the GPU, the CUDA and Metal backends use
// sha256_expand_schedule on the host, and the same code can be checked
// against a CPU reference implementation.

#ifdef __CUDACC__
#define SHA256_HD __host__ __device__ __forceinline__
#else
#define SHA256_HD inline
#endif

#define SHA256_ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

SHA256_HD
unsigned int sha256_k(int i) {
    const unsigned int k[64] = {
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

// One compression round. WK is the schedule word plus the round constant.
SHA256_HD
void sha256_round(unsigned int wk, unsigned int &a, unsigned int &b, unsigned int &c,
                  unsigned int &d, unsigned int &e, unsigned int &f, unsigned int &g,
                  unsigned int &h) {
    unsigned int t1 = h + (SHA256_ROTR(e, 6) ^ SHA256_ROTR(e, 11) ^ SHA256_ROTR(e, 25)) +
                      ((e & f) ^ (~e & g)) + wk;
    unsigned int t2 = (SHA256_ROTR(a, 2) ^ SHA256_ROTR(a, 13) ^ SHA256_ROTR(a, 22)) +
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

// Process one 64-byte block held in W (big-endian words; W is clobbered)
// and add the result to the eight state words in S.
SHA256_HD
void sha256_block(unsigned int w[16], unsigned int s[8]) {
    unsigned int a = s[0], b = s[1], c = s[2], d = s[3];
    unsigned int e = s[4], f = s[5], g = s[6], h = s[7];

#ifdef __CUDACC__
#pragma unroll
#endif
    for (int i = 0; i < 64; i++) {
        unsigned int wi;
        if (i < 16) {
            wi = w[i];
        } else {
            unsigned int w15 = w[(i - 15) % 16];
            unsigned int w2 = w[(i - 2) % 16];
            unsigned int s0 = SHA256_ROTR(w15, 7) ^ SHA256_ROTR(w15, 18) ^ (w15 >> 3);
            unsigned int s1 = SHA256_ROTR(w2, 17) ^ SHA256_ROTR(w2, 19) ^ (w2 >> 10);
            wi = w[i % 16] = w[i % 16] + s0 + w[(i - 7) % 16] + s1;
        }
        sha256_round(wi + sha256_k(i), a, b, c, d, e, f, g, h);
    }

    s[0] += a; s[1] += b; s[2] += c; s[3] += d;
    s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

// Expand the message schedule of one block (W, 16 big-endian words) and add
// the round constants: OUT[t] = W[t] + K[t] for t = 0..63. Blocks that are
// the same for every candidate are expanded once on the host this way.
SHA256_HD
void sha256_expand_schedule(const unsigned int w_in[16], unsigned int out[64]) {
    unsigned int w[64];
    for (int t = 0; t < 16; t++)
        w[t] = w_in[t];
    for (int t = 16; t < 64; t++) {
        unsigned int s0 = SHA256_ROTR(w[t - 15], 7) ^ SHA256_ROTR(w[t - 15], 18) ^ (w[t - 15] >> 3);
        unsigned int s1 = SHA256_ROTR(w[t - 2], 17) ^ SHA256_ROTR(w[t - 2], 19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16] + s0 + w[t - 7] + s1;
    }
    for (int t = 0; t < 64; t++)
        out[t] = w[t] + sha256_k(t);
}

// Process one block from a schedule made by sha256_expand_schedule.
SHA256_HD
void sha256_block_scheduled(const unsigned int wk[64], unsigned int s[8]) {
    unsigned int a = s[0], b = s[1], c = s[2], d = s[3];
    unsigned int e = s[4], f = s[5], g = s[6], h = s[7];

#ifdef __CUDACC__
#pragma unroll
#endif
    for (int i = 0; i < 64; i++)
        sha256_round(wk[i], a, b, c, d, e, f, g, h);

    s[0] += a; s[1] += b; s[2] += c; s[3] += d;
    s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

// Put a v5 creation time into the first block. It occupies bytes 6..9 of
// the packet: the low half of word 1 and the high half of word 2.
SHA256_HD
void sha256_set_v5_time(unsigned int w[16], unsigned int t) {
    w[1] = (w[1] & 0xFFFF0000u) | (t >> 16);
    w[2] = (t << 16) | (w[2] & 0x0000FFFFu);
}

#undef SHA256_ROTR

#endif
