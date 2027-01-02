// Fingerprint search core shared by the OpenCL and Metal backends: the
// fused design of cuda_search_kernel.cuh in the common subset of OpenCL C
// and the Metal Shading Language. Both are compiled at run time by the
// driver; the host prepends an API prelude and
//
//   #define FPR_SHA256 0 or 1
//   #define FPR_MATCH(h) ...      the compiled fingerprint pattern
//
// and appends the API's kernel entry point (opencl_search_kernel.cl,
// metal_search_kernel.metal). The prelude defines FPR_CONSTANT (constant
// address space), FPR_THREAD (private address space, empty in OpenCL), ROTL
// and ROTR.
//
// KEY holds block 0 of the padded packet (16 words) followed by W[t] + K[t]
// of every later block (80 words per block for SHA-1, 64 for SHA-256).

typedef uint u32;

#define FPR_NIB(h, d) (((h)[(d) >> 3] >> (28 - 4 * ((d) & 7))) & 0xFu)

// Rounds are unrolled by the preprocessor instead of #pragma unroll, which
// some compilers ignore (Metal's did). Every array index is then a constant,
// so the message schedule w[] and the state stay in registers rather than
// in per-thread memory. FPR_REPn(M, o) expands to M(o) M(o+1) ... M(o+n-1).
#define FPR_REP4(M, o) M((o) + 0) M((o) + 1) M((o) + 2) M((o) + 3)
#define FPR_REP16(M, o) FPR_REP4(M, o) FPR_REP4(M, (o) + 4) FPR_REP4(M, (o) + 8) FPR_REP4(M, (o) + 12)
#define FPR_REP64(M) FPR_REP16(M, 0) FPR_REP16(M, 16) FPR_REP16(M, 32) FPR_REP16(M, 48)
#define FPR_REP80(M) FPR_REP64(M) FPR_REP16(M, 64)

// Block 0 from the key table.
#define FPR_LOAD_W(i) w[(i)] = key[(i)];
inline void load_first_block(FPR_THREAD u32 w[16], FPR_CONSTANT const u32 *key) {
    FPR_REP16(FPR_LOAD_W, 0)
}

#if FPR_SHA256

#define STATE_WORDS 8
#define SCHEDULE_WORDS 64

FPR_CONSTANT u32 sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

#define SHA256_ROUND(wk) do { \
    u32 t1 = h + (ROTR(e, 6) ^ ROTR(e, 11) ^ ROTR(e, 25)) + (g ^ (e & (f ^ g))) + (wk); \
    u32 t2 = (ROTR(a, 2) ^ ROTR(a, 13) ^ ROTR(a, 22)) + ((a & b) | (c & (a | b))); \
    h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2; } while (0)

#define FPR_SHA256_FIRST(i) { \
    u32 wi; \
    if ((i) < 16) { \
        wi = w[(i) & 15]; \
    } else { \
        u32 w15 = w[((i) - 15) & 15], w2 = w[((i) - 2) & 15]; \
        wi = w[(i) & 15] + w[((i) - 7) & 15] + \
             (ROTR(w15, 7) ^ ROTR(w15, 18) ^ (w15 >> 3)) + \
             (ROTR(w2, 17) ^ ROTR(w2, 19) ^ (w2 >> 10)); \
        w[(i) & 15] = wi; \
    } \
    SHA256_ROUND(wi + sha256_k[(i)]); }

#define FPR_SHA256_SCHED(i) SHA256_ROUND(wk[(i)]);

inline void hash_first_block(FPR_THREAD u32 w[16], FPR_THREAD u32 s[8]) {
    u32 a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    FPR_REP64(FPR_SHA256_FIRST)
    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

inline void hash_scheduled_block(FPR_CONSTANT const u32 *wk, FPR_THREAD u32 s[8]) {
    u32 a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    FPR_REP64(FPR_SHA256_SCHED)
    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

inline void init_state(FPR_THREAD u32 s[8]) {
    s[0] = 0x6a09e667u; s[1] = 0xbb67ae85u; s[2] = 0x3c6ef372u; s[3] = 0xa54ff53au;
    s[4] = 0x510e527fu; s[5] = 0x9b05688cu; s[6] = 0x1f83d9abu; s[7] = 0x5be0cd19u;
}

inline void set_time(FPR_THREAD u32 w[16], u32 t) {
    w[1] = (w[1] & 0xFFFF0000u) | (t >> 16);
    w[2] = (t << 16) | (w[2] & 0x0000FFFFu);
}

#else  // SHA-1

#define STATE_WORDS 5
#define SCHEDULE_WORDS 80

#define SHA1_F(i, b, c, d) ((i) < 20 ? ((d) ^ ((b) & ((c) ^ (d)))) : \
    ((i) < 40 || (i) >= 60) ? ((b) ^ (c) ^ (d)) : (((b) & (c)) | ((d) & ((b) | (c)))))
#define SHA1_K(i) ((i) < 20 ? 0x5A827999u : (i) < 40 ? 0x6ED9EBA1u : (i) < 60 ? 0x8F1BBCDCu : 0xCA62C1D6u)
#define SHA1_ROUND(i, wk) do { \
    u32 t = ROTL(a, 5) + SHA1_F(i, b, c, d) + e + (wk); \
    e = d; d = c; c = ROTL(b, 30); b = a; a = t; } while (0)

#define FPR_SHA1_FIRST(i) { \
    u32 wi; \
    if ((i) < 16) { \
        wi = w[(i) & 15]; \
    } else { \
        wi = ROTL(w[((i) - 3) & 15] ^ w[((i) - 8) & 15] ^ w[((i) - 14) & 15] ^ w[(i) & 15], 1); \
        w[(i) & 15] = wi; \
    } \
    SHA1_ROUND((i), wi + SHA1_K(i)); }

#define FPR_SHA1_SCHED(i) SHA1_ROUND((i), wk[(i)]);

inline void hash_first_block(FPR_THREAD u32 w[16], FPR_THREAD u32 s[5]) {
    u32 a = s[0], b = s[1], c = s[2], d = s[3], e = s[4];
    FPR_REP80(FPR_SHA1_FIRST)
    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e;
}

inline void hash_scheduled_block(FPR_CONSTANT const u32 *wk, FPR_THREAD u32 s[5]) {
    u32 a = s[0], b = s[1], c = s[2], d = s[3], e = s[4];
    FPR_REP80(FPR_SHA1_SCHED)
    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e;
}

inline void init_state(FPR_THREAD u32 s[5]) {
    s[0] = 0x67452301u; s[1] = 0xEFCDAB89u; s[2] = 0x98BADCFEu;
    s[3] = 0x10325476u; s[4] = 0xC3D2E1F0u;
}

inline void set_time(FPR_THREAD u32 w[16], u32 t) {
    w[1] = t;
}

#endif

