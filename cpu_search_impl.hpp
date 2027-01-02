// CPU fingerprint search, written once for a lane type V holding L 32-bit
// candidates: std::uint32_t for the scalar backend, or a GCC/Clang vector
// type (vector_size) for SIMD. The compiler maps the vector operations to
// SSE2, AVX2 or AVX-512 on x86_64 and to NEON on ARM64.
//
// Included by cpu_search_*.cpp, each compiled with its own target flags and
// defining CPU_SEARCH_FUNCTION, CPU_SEARCH_LANES and CPU_SEARCH_VECTOR.
//
// The algorithm matches the GPU kernels: block 0 (which holds the creation
// time) is hashed with its schedule expanded per candidate, later blocks use
// the host-precomputed W[t] + K[t] values, and the pattern is checked on the
// final state.

#include <cstring>
#include <cstdint>

#include "cpu_search.hpp"

namespace {

using V = CPU_SEARCH_VECTOR;
constexpr int L = CPU_SEARCH_LANES;

inline V splat(u32 x) {
    V v;
    u32 a[L];
    for (int i = 0; i < L; i++)
        a[i] = x;
    std::memcpy(&v, a, sizeof v);
    return v;
}

template <int N> inline V rotl(V x) { return (x << N) | (x >> (32 - N)); }
template <int N> inline V rotr(V x) { return (x >> N) | (x << (32 - N)); }

// ---- SHA-1 ----

template <int I> inline V sha1_f(V b, V c, V d) {
    if (I < 20) return d ^ (b & (c ^ d));
    if (I < 40 || I >= 60) return b ^ c ^ d;
    return (b & c) | (d & (b | c));
}

constexpr u32 sha1_k(int i) {
    return i < 20 ? 0x5A827999u : i < 40 ? 0x6ED9EBA1u : i < 60 ? 0x8F1BBCDCu : 0xCA62C1D6u;
}

template <int I> inline void sha1_round(V wk, V &a, V &b, V &c, V &d, V &e) {
    V t = rotl<5>(a) + sha1_f<I>(b, c, d) + e + wk;
    e = d; d = c; c = rotl<30>(b); b = a; a = t;
}

template <int I> struct Sha1First {
    static inline void run(V w[16], V &a, V &b, V &c, V &d, V &e) {
        V wi;
        if (I < 16)
            wi = w[I];
        else
            wi = w[I & 15] = rotl<1>(w[(I - 3) & 15] ^ w[(I - 8) & 15] ^ w[(I - 14) & 15] ^ w[I & 15]);
        sha1_round<I>(wi + sha1_k(I), a, b, c, d, e);
        Sha1First<I + 1>::run(w, a, b, c, d, e);
    }
};
template <> struct Sha1First<80> { static inline void run(V *, V &, V &, V &, V &, V &) {} };

template <int I> struct Sha1Sched {
    static inline void run(const u32 *wk, V &a, V &b, V &c, V &d, V &e) {
        sha1_round<I>(splat(wk[I]), a, b, c, d, e);
        Sha1Sched<I + 1>::run(wk, a, b, c, d, e);
    }
};
template <> struct Sha1Sched<80> { static inline void run(const u32 *, V &, V &, V &, V &, V &) {} };

// ---- SHA-256 ----

constexpr u32 sha256_k_table[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

inline void sha256_round(V wk, V s[8]) {
    V &a = s[0], &b = s[1], &c = s[2], &d = s[3], &e = s[4], &f = s[5], &g = s[6], &h = s[7];
    V t1 = h + (rotr<6>(e) ^ rotr<11>(e) ^ rotr<25>(e)) + (g ^ (e & (f ^ g))) + wk;
    V t2 = (rotr<2>(a) ^ rotr<13>(a) ^ rotr<22>(a)) + ((a & b) | (c & (a | b)));
    h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
}

inline void sha256_first(V w[16], V st[8]) {
    V s[8];
    for (int i = 0; i < 8; i++) s[i] = st[i];
    for (int i = 0; i < 64; i++) {
        V wi;
        if (i < 16) {
            wi = w[i];
        } else {
            V w15 = w[(i - 15) & 15], w2 = w[(i - 2) & 15];
            wi = w[i & 15] = w[i & 15] + w[(i - 7) & 15] +
                 (rotr<7>(w15) ^ rotr<18>(w15) ^ (w15 >> 3)) +
                 (rotr<17>(w2) ^ rotr<19>(w2) ^ (w2 >> 10));
        }
        sha256_round(wi + sha256_k_table[i], s);
    }
    for (int i = 0; i < 8; i++) st[i] += s[i];
}

inline void sha256_sched(const u32 *wk, V st[8]) {
    V s[8];
    for (int i = 0; i < 8; i++) s[i] = st[i];
    for (int i = 0; i < 64; i++)
        sha256_round(splat(wk[i]), s);
    for (int i = 0; i < 8; i++) st[i] += s[i];
}

// ---- pattern ----

inline u32 nibble(const u32 *h, u32 digit) {
    return (h[digit >> 3] >> (28 - 4 * (digit & 7))) & 0xFu;
}

inline bool matches(const u32 *h, const CpuSearchInput &in) {
    for (u32 j = 0; j < in.n_alternatives; j++) {
        bool ok = true;
        for (u32 k = in.alt_begin[j]; k < in.alt_begin[j + 1]; k++) {
            const CpuConstraint &c = in.constraints[k];
            u32 rhs = c.is_literal ? c.value : nibble(h, c.value);
            if (nibble(h, c.digit) != rhs) {
                ok = false;
                break;
            }
        }
        if (ok)
            return true;
    }
    return false;
}

}  // namespace

// Smallest index in [BEGIN, END) whose candidate matches, or UINT32_MAX.
u32 CPU_SEARCH_FUNCTION(const CpuSearchInput &in, u32 begin, u32 end) {
    const u32 *key = in.key;
    const int words = in.sha256 ? 8 : 5;
    for (u32 base = begin; base < end; base += L) {
        u32 t[L];
        for (int i = 0; i < L; i++)
            t[i] = in.key_time0 - (base + static_cast<u32>(i));
        V time;
        std::memcpy(&time, t, sizeof time);

        V w[16];
        for (int i = 0; i < 16; i++)
            w[i] = splat(key[i]);
        V h[8];

        if (!in.sha256) {
            w[1] = time;
            V a = splat(0x67452301u), b = splat(0xEFCDAB89u), c = splat(0x98BADCFEu);
            V d = splat(0x10325476u), e = splat(0xC3D2E1F0u);
            h[0] = a; h[1] = b; h[2] = c; h[3] = d; h[4] = e;
            Sha1First<0>::run(w, a, b, c, d, e);
            h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
            for (u32 block = 1; block < in.n_blocks; block++) {
                a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4];
                Sha1Sched<0>::run(key + 16 + (block - 1) * 80, a, b, c, d, e);
                h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
            }
        } else {
            w[1] = (w[1] & splat(0xFFFF0000u)) | (time >> 16);
            w[2] = (time << 16) | (w[2] & splat(0x0000FFFFu));
            const u32 iv[8] = { 0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u };
            for (int i = 0; i < 8; i++)
                h[i] = splat(iv[i]);
            sha256_first(w, h);
            for (u32 block = 1; block < in.n_blocks; block++)
                sha256_sched(key + 16 + (block - 1) * 64, h);
        }

        u32 lanes[8][L];
        for (int i = 0; i < words; i++)
            std::memcpy(lanes[i], &h[i], sizeof h[i]);
        for (int lane = 0; lane < L && base + static_cast<u32>(lane) < end; lane++) {
            u32 state[8];
            for (int i = 0; i < words; i++)
                state[i] = lanes[i][lane];
            if (matches(state, in))
                return base + static_cast<u32>(lane);
        }
    }
    return UINT32_MAX;
}
