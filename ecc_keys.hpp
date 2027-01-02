#ifndef ECC_KEYS_HPP
#define ECC_KEYS_HPP

// ECC key pairs from a given secret, encoded exactly like the parameters
// that gcry_pk_genkey produces for the same curve and flags (OpenPGP MPI
// format). The public key is computed by libgcrypt.

#include <cstdint>
#include <string>
#include <vector>

struct EccKeyParams {
    std::vector<std::uint8_t> q;   // public point, OpenPGP MPI
    std::vector<std::uint8_t> d;   // secret, OpenPGP MPI
};

// Curves handled here: "ed25519", "cv25519", "nistp256", "nistp384",
// "nistp521". Returns false for other algorithms.
bool is_ecc_algorithm(const std::string &algorithm);

// Bytes of secret D_BYTES (big-endian, as libgcrypt stores d for the curve).
std::size_t ecc_secret_bytes(const std::string &algorithm);

// A new secret from KeySecretStream: the Ed25519 seed, the clamped
// Curve25519 scalar, or a NIST scalar in [1, n-1] by rejection sampling.
std::vector<std::uint8_t> ecc_random_secret(const std::string &algorithm);

// The key pair for secret D (as returned by ecc_random_secret, or the d
// value of a libgcrypt key of that curve, left-padded to ecc_secret_bytes).
EccKeyParams ecc_key_from_secret(const std::string &algorithm,
                                 const std::vector<std::uint8_t> &d);

#endif
