#include "key_test.hpp"
#include "sha256_block.hpp"

#ifndef LROT32
#define LROT32(x, n) (((x)<<(n))|((x)>>(32-(n))))
#endif

__constant__ static u32 chunk_buffer[max_fpr_chunk_words];

// SHA-256 only: W[t] + K[t] for every block after the first, 64 words per
// block. Those blocks are the same for every candidate, so their message
// schedules are expanded once on the host.
constexpr u32 max_sha256_schedule_words = (max_fpr_chunk_words / 16 - 1) * 64;
__constant__ static u32 sha256_schedule[max_sha256_schedule_words];

__forceinline__ __device__ static
void sha1_main_loop(u32 w[16], u32 &a, u32 &b, u32 &c, u32 &d, u32 &e) {
#pragma unroll
    for (int i=0; i<80; i++) {
        u32 f, k;

        if (i < 20) {
            f = d ^ (b & (c ^ d));
            k = 0x5A827999;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDC;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6;
        }

        u32 wi;
        if (i < 16)
            wi = w[i];
        else
            wi = w[i%16] = LROT32(w[(i-3)%16] ^ w[(i-8)%16] ^ w[(i-14)%16] ^ w[i%16], 1);

        u32 temp = LROT32(a, 5) + f + e + k + wi;
        e = d;
        d = c;
        c = LROT32(b, 30);
        b = a;
        a = temp;
    }
}

__global__ static
void proc_chunk0(u32 t0, u32* __restrict__ h0, u32* __restrict__ h1, u32* __restrict__ h2, u32* __restrict__ h3, u32* __restrict__ h4) {
    constexpr u32 a0 = 0x67452301;
    constexpr u32 b0 = 0xEFCDAB89;
    constexpr u32 c0 = 0x98BADCFE;
    constexpr u32 d0 = 0x10325476;
    constexpr u32 e0 = 0xC3D2E1F0;

    size_t index = blockIdx.x * blockDim.x + threadIdx.x;
    u32 a, b, c, d, e;

    u32 w[16];
    memcpy(w, chunk_buffer, sizeof(w));
    w[1] = t0 - index;

    a = a0;
    b = b0;
    c = c0;
    d = d0;
    e = e0;

    sha1_main_loop(w, a, b, c, d, e);

    h0[index] = a + a0;
    h1[index] = b + b0;
    h2[index] = c + c0;
    h3[index] = d + d0;
    h4[index] = e + e0;
}

__global__ static
void proc_chunk(size_t chunk_idx, u32 *h0, u32 *h1, u32 *h2, u32 *h3, u32 *h4) {
    size_t index = blockIdx.x * blockDim.x + threadIdx.x;
    u32 a, b, c, d, e;

    u32 w[16];
    memcpy(w, chunk_buffer + chunk_idx * 16, sizeof(w));

    a = h0[index];
    b = h1[index];
    c = h2[index];
    d = h3[index];
    e = h4[index];

    sha1_main_loop(w, a, b, c, d, e);

    h0[index] += a;
    h1[index] += b;
    h2[index] += c;
    h3[index] += d;
    h4[index] += e;
}

struct Sha256State {
    u32 *h[8];
};

__global__ static
void proc_chunk0_sha256(u32 t0, Sha256State state) {
    size_t index = blockIdx.x * blockDim.x + threadIdx.x;

    u32 w[16];
    memcpy(w, chunk_buffer, sizeof(w));
    sha256_set_v5_time(w, t0 - index);

    u32 s[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    };
    sha256_block(w, s);

#pragma unroll
    for (int i = 0; i < 8; i++)
        state.h[i][index] = s[i];
}

__global__ static
void proc_chunk_sha256(size_t chunk_idx, Sha256State state) {
    size_t index = blockIdx.x * blockDim.x + threadIdx.x;
    const size_t base = (chunk_idx - 1) * 64;

    u32 s[8];
#pragma unroll
    for (int i = 0; i < 8; i++)
        s[i] = state.h[i][index];

    u32 a = s[0], b = s[1], c = s[2], d = s[3];
    u32 e = s[4], f = s[5], g = s[6], h = s[7];
#pragma unroll
    for (int i = 0; i < 64; i++)
        sha256_round(sha256_schedule[base + i], a, b, c, d, e, f, g, h);

    state.h[0][index] = s[0] + a;
    state.h[1][index] = s[1] + b;
    state.h[2][index] = s[2] + c;
    state.h[3][index] = s[3] + d;
    state.h[4][index] = s[4] + e;
    state.h[5][index] = s[5] + f;
    state.h[6][index] = s[6] + g;
    state.h[7][index] = s[7] + h;
}

void CudaManager::gpu_proc_chunk(u32 n_chunk, u32 key_time0) const {
    if (kind_ == FingerprintKind::V5) {
        Sha256State state;
        for (int i = 0; i < 8; i++)
            state.h[i] = h[i];
        proc_chunk0_sha256<<<n_block_, thread_per_block_>>>(key_time0, state);
        for (u32 i = 1; i < n_chunk; i++)
            proc_chunk_sha256<<<n_block_, thread_per_block_>>>(i, state);
        return;
    }

    proc_chunk0<<<n_block_, thread_per_block_>>>(key_time0, h[0], h[1], h[2], h[3], h[4]);
    for (u32 i = 1; i < n_chunk; i++)
        proc_chunk<<<n_block_, thread_per_block_>>>(i, h[0], h[1], h[2], h[3], h[4]);
}

u32 CudaManager::load_key(const std::vector<u8> &pubkey) const {
    std::vector<u8> buf = pubkey;
    u32 buf_len = buf.size();

    // sha-1 padding
    int pad_zero = (56 - (buf_len + 1) % 64) % 64;
    u32 buf_len2 = buf_len + 1 + pad_zero + 8;

    buf.push_back(0x80);
    buf.resize(buf_len2, 0);

    buf_len *= 8;
    for (auto it = buf.rbegin(); buf_len && it != buf.rend(); it++) {
        *it = buf_len & 0xff;
        buf_len >>= 8;
    }

    // group buffer to 32-bit words
    for (u32 i = 0; i < buf_len2; i += 4) {
        std::swap(buf[i], buf[i + 3]);
        std::swap(buf[i + 1], buf[i + 2]);
    }

    DIE_ON_ERR(sizeof(chunk_buffer) >= buf_len2);
    CUDA_CALL(cudaMemcpyToSymbol, chunk_buffer, buf.data(), buf_len2);  

    if (kind_ == FingerprintKind::V5 && buf_len2 > 64) {
        std::vector<u32> words(buf_len2 / 4);
        memcpy(words.data(), buf.data(), buf_len2);
        std::vector<u32> schedule((buf_len2 / 64 - 1) * 64);
        for (u32 i = 1; i < buf_len2 / 64; i++)
            sha256_expand_schedule(&words[i * 16], &schedule[(i - 1) * 64]);
        DIE_ON_ERR(schedule.size() <= max_sha256_schedule_words);
        CUDA_CALL(cudaMemcpyToSymbol, sha256_schedule, schedule.data(),
                  schedule.size() * sizeof(u32));
    }

    return buf_len2 / 64;
}
