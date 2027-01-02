#ifndef CPU_SEARCH_HPP
#define CPU_SEARCH_HPP

// Deliberately free of std:: containers: the cpu_search_*.cpp files are
// compiled with different -m flags, and inline library templates
// instantiated there could be picked by the linker for other files and run
// AVX2/AVX-512 code on CPUs without it.
#include <cstdint>

typedef std::uint32_t u32;

struct CpuConstraint {
    u32 digit;       // fingerprint hex digit, 0 = leftmost
    u32 value;       // literal value, or the digit it must equal
    u32 is_literal;
};

struct CpuSearchInput {
    const u32 *key;          // KeyData::words
    u32 n_blocks;
    bool sha256;             // v5 fingerprint
    u32 key_time0;           // candidate i has creation time key_time0 - i
    // Pattern alternative j is constraints[alt_begin[j] .. alt_begin[j+1]).
    const CpuConstraint *constraints;
    const u32 *alt_begin;    // n_alternatives + 1 entries
    u32 n_alternatives;
};

// One implementation per instruction set (cpu_search_*.cpp). Each returns
// the smallest matching index in [begin, end), or UINT32_MAX.
u32 cpu_search_scalar(const CpuSearchInput &in, u32 begin, u32 end);   // 1 lane
u32 cpu_search_simd(const CpuSearchInput &in, u32 begin, u32 end);     // baseline SIMD
#if defined(__x86_64__) || defined(_M_X64)
u32 cpu_search_avx2(const CpuSearchInput &in, u32 begin, u32 end);
u32 cpu_search_avx512(const CpuSearchInput &in, u32 begin, u32 end);
#endif

#endif
