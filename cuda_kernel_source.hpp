#ifndef CUDA_KERNEL_SOURCE_HPP
#define CUDA_KERNEL_SOURCE_HPP

// Host-side pieces of the CUDA backend that do not need the CUDA toolkit:
// building the NVRTC source of the fused search kernel and preparing the
// per-key constant data. Kept separate so tests can run them without a GPU.

#include <string>
#include <vector>

#include "gpu_backend.hpp"

// Maximum number of 64-byte message blocks in a fingerprint packet.
constexpr u32 cuda_max_blocks = max_fpr_chunk_words / 16;

// Words in the fpr_key constant table: the first block plus the expanded
// schedules of all later blocks.
u32 cuda_key_table_words(FingerprintKind kind);

// The C expression (over state words h[]) that the pattern INPUT compiles
// to, for a fingerprint of DIGITS hex digits. Alternatives are separated by
// '|'. Throws std::runtime_error for an invalid pattern.
std::string cuda_pattern_expression(const std::string &input, int digits);

// Complete NVRTC source: configuration macros followed by
// cuda_search_kernel.cuh.
std::string cuda_search_kernel_source(const std::string &patterns, FingerprintKind kind);

// Per-key data for the fpr_key table.
struct CudaKeyData {
    std::vector<u32> words;  // first block, then W[t] + K[t] of later blocks
    u32 n_blocks;            // 64-byte blocks in the padded packet
};

// Pad PACKET for SHA-1/SHA-256 and expand the schedules of blocks 1..n-1.
CudaKeyData cuda_prepare_key(const std::vector<u8> &packet, FingerprintKind kind);

#endif
