#include "ecc_keys.hpp"

#include <algorithm>
#include <memory>
#include <stdexcept>

#include <gcrypt.h>

#include "key_secret_stream.hpp"

namespace {

using sexp_ptr = std::unique_ptr<gcry_sexp, decltype(&gcry_sexp_release)>;

struct Curve {
    const char *algorithm;
    const char *libgcrypt_name;
    std::size_t bytes;   // secret size
};

const Curve curves[] = {
    { "ed25519", "Ed25519", 32 },
    { "cv25519", "Curve25519", 32 },
    { "nistp256", "NIST P-256", 32 },
    { "nistp384", "NIST P-384", 48 },
    { "nistp521", "NIST P-521", 66 },
};

const Curve &curve_for(const std::string &algorithm) {
    for (auto &c: curves)
        if (algorithm == c.algorithm)
            return c;
    throw std::runtime_error("not an ECC algorithm: " + algorithm);
}

void check(gcry_error_t err, const char *what) {
    if (err)
        throw std::runtime_error(std::string(what) + " failed: " + gcry_strerror(err));
}

// OpenPGP MPI of an unsigned big-endian byte string (leading zeros dropped).
std::vector<std::uint8_t> to_pgp_mpi(const std::uint8_t *p, std::size_t n) {
    gcry_mpi_t m = nullptr;
    check(gcry_mpi_scan(&m, GCRYMPI_FMT_USG, p, n, nullptr), "gcry_mpi_scan");
    unsigned char *buf = nullptr;
    std::size_t len = 0;
    gcry_error_t err = gcry_mpi_aprint(GCRYMPI_FMT_PGP, &buf, &len, m);
    gcry_mpi_release(m);
    check(err, "gcry_mpi_aprint");
    std::vector<std::uint8_t> out(buf, buf + len);
    gcry_free(buf);
    return out;
}

// Encoded public point from a context built from the secret.
// EDDSA selects the (flags eddsa) form. (gcry_sexp_build's %s inserts a
// string atom, not an expression, so the two forms are spelled out.)
std::vector<std::uint8_t> public_from_context(const char *curve, bool eddsa,
                                              const std::vector<std::uint8_t> &d,
                                              const char *q_name) {
    gcry_sexp_t tmp = nullptr;
    check(gcry_sexp_build(&tmp, nullptr,
                          eddsa ? "(private-key(ecc(curve %s)(flags eddsa)(d %b)))"
                                : "(private-key(ecc(curve %s)(d %b)))",
                          curve, static_cast<int>(d.size()), d.data()),
          "gcry_sexp_build");
    sexp_ptr key(tmp, gcry_sexp_release);
    gcry_ctx_t ctx = nullptr;
    check(gcry_mpi_ec_new(&ctx, key.get(), nullptr), "gcry_mpi_ec_new");
    gcry_mpi_t q = gcry_mpi_ec_get_mpi(q_name, ctx, 1);
    gcry_ctx_release(ctx);
    if (q == nullptr)
        throw std::runtime_error("could not compute the ECC public key");
    unsigned int nbits = 0;
    std::vector<std::uint8_t> out;
    if (gcry_mpi_get_flag(q, GCRYMPI_FLAG_OPAQUE)) {
        const std::uint8_t *p = static_cast<const std::uint8_t *>(gcry_mpi_get_opaque(q, &nbits));
        out.assign(p, p + (nbits + 7) / 8);
    } else {
        unsigned char *buf = nullptr;
        std::size_t len = 0;
        gcry_error_t err = gcry_mpi_aprint(GCRYMPI_FMT_USG, &buf, &len, q);
        gcry_mpi_release(q);
        check(err, "gcry_mpi_aprint");
        out.assign(buf, buf + len);
        gcry_free(buf);
        return out;
    }
    gcry_mpi_release(q);
    return out;
}

void wipe(std::vector<std::uint8_t> &v) {
    volatile std::uint8_t *p = v.data();
    for (std::size_t i = 0; i < v.size(); i++)
        p[i] = 0;
}

}  // namespace

bool is_ecc_algorithm(const std::string &algorithm) {
    for (auto &c: curves)
        if (algorithm == c.algorithm)
            return true;
    return false;
}

std::size_t ecc_secret_bytes(const std::string &algorithm) {
    return curve_for(algorithm).bytes;
}

std::vector<std::uint8_t> ecc_random_secret(const std::string &algorithm) {
    const Curve &c = curve_for(algorithm);
    std::vector<std::uint8_t> d(c.bytes);
    KeySecretStream &stream = KeySecretStream::for_this_thread();

    if (algorithm == "ed25519") {
        stream.next(d.data(), d.size());   // the seed itself
    } else if (algorithm == "cv25519") {
        // Same clamping as libgcrypt's djb-tweak key generation, applied to
        // the big-endian form it stores: bit 254 set, bit 255 and the low
        // three bits cleared.
        stream.next(d.data(), d.size());
        d[0] &= 0x7f;
        d[0] |= 0x40;
        d[31] &= 0xf8;
    } else {
        // Uniform in [1, n-1] by rejection sampling, as libgcrypt does.
        gcry_ctx_t ctx = nullptr;
        check(gcry_mpi_ec_new(&ctx, nullptr, c.libgcrypt_name), "gcry_mpi_ec_new");
        gcry_mpi_t n = gcry_mpi_ec_get_mpi("n", ctx, 1);
        gcry_ctx_release(ctx);
        const unsigned nbits = gcry_mpi_get_nbits(n);
        const unsigned excess = static_cast<unsigned>(c.bytes * 8 - nbits);
        gcry_mpi_t k = nullptr;
        while (true) {
            stream.next(d.data(), d.size());
            d[0] &= static_cast<std::uint8_t>(0xff >> excess);
            gcry_mpi_release(k);
            k = nullptr;
            check(gcry_mpi_scan(&k, GCRYMPI_FMT_USG, d.data(), d.size(), nullptr), "gcry_mpi_scan");
            if (gcry_mpi_cmp_ui(k, 0) != 0 && gcry_mpi_cmp(k, n) < 0)
                break;
        }
        gcry_mpi_release(k);
        gcry_mpi_release(n);
    }
    return d;
}

EccKeyParams ecc_key_from_secret(const std::string &algorithm,
                                 const std::vector<std::uint8_t> &d) {
    const Curve &c = curve_for(algorithm);
    if (d.size() != c.bytes)
        throw std::runtime_error("wrong ECC secret size");

    std::vector<std::uint8_t> q;
    if (algorithm == "ed25519") {
        // 0x40 || the 32-byte EdDSA encoding, as with (flags eddsa comp).
        q = public_from_context("Ed25519", true, d, "q@eddsa");
        if (q.size() == 32)
            q.insert(q.begin(), 0x40);
    } else if (algorithm == "cv25519") {
        // X25519 takes the scalar little-endian; q is 0x40 || u
        // (little-endian), as with (flags djb-tweak comp).
        std::vector<std::uint8_t> scalar(d.rbegin(), d.rend());
        std::vector<std::uint8_t> u(32);
        check(gcry_ecc_mul_point(GCRY_ECC_CURVE25519, u.data(), scalar.data(), nullptr),
              "gcry_ecc_mul_point");
        wipe(scalar);
        q.push_back(0x40);
        q.insert(q.end(), u.begin(), u.end());
    } else {
        // Uncompressed 0x04 || x || y, as with (flags nocomp).
        q = public_from_context(c.libgcrypt_name, false, d, "q");
    }

    EccKeyParams params;
    params.q = to_pgp_mpi(q.data(), q.size());
    params.d = to_pgp_mpi(d.data(), d.size());
    return params;
}
