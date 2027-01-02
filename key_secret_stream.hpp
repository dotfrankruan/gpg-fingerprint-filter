#ifndef KEY_SECRET_STREAM_HPP
#define KEY_SECRET_STREAM_HPP

// Secret key material for the ECC key types.
//
// Why: libgcrypt's GCRY_VERY_STRONG_RANDOM level (what gcry_pk_genkey uses
// for long-term keys) gathers fresh entropy for every byte under a global
// lock. It delivers about 350 requests of 32 bytes per second in total, no
// matter how many threads ask, which made key generation the limit of the
// search for every ECC key type.
//
// How: each thread draws a 32-byte master secret at GCRY_VERY_STRONG_RANDOM
// and derives the secrets of the next KEYS_PER_MASTER keys from it with the
// KDF in counter mode of NIST SP 800-108r1 (section 4.1), using HMAC-SHA256
// as the PRF:
//
//   K(i) = HMAC-SHA256(master, [i]_32 || label || 0x00 || [n]_64 || [L]_32)
//
// where n numbers the keys derived from this master and L is the output
// length in bits. Each derived secret is computationally indistinguishable
// from random as long as the master is secret, i.e. it has the same 256-bit
// security as a fresh VERY_STRONG draw. The master is wiped when it is
// replaced and when the thread exits. Only one key of all the candidates is
// ever saved.

#include <cstddef>
#include <cstdint>

class KeySecretStream {
public:
    static constexpr unsigned keys_per_master = 1024;

    // Fill OUT with LEN bytes of secret material for one key.
    void next(std::uint8_t *out, std::size_t len);

    // The calling thread's stream.
    static KeySecretStream &for_this_thread();

    ~KeySecretStream();

private:
    std::uint8_t master_[32];
    std::uint64_t used_ = keys_per_master;   // forces a master on first use

    void new_master();
};

#endif
