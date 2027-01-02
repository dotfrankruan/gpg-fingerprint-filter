// Checks that ecc_key_from_secret() reproduces libgcrypt's own key pairs:
// for keys made by gcry_pk_genkey (with the flags GPGKey used before), the
// public key computed from their secret must be byte-identical, in OpenPGP
// MPI form. Also checks that ecc_random_secret() produces valid secrets
// that differ from call to call. Needs no GPU.
#include <cstdio>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include <gcrypt.h>

#include "ecc_keys.hpp"

using sexp_ptr = std::unique_ptr<gcry_sexp, decltype(&gcry_sexp_release)>;

static std::vector<std::uint8_t> param(gcry_sexp_t key, const char *name, bool pgp, std::size_t pad) {
    sexp_ptr s(gcry_sexp_find_token(key, name, 0), gcry_sexp_release);
    gcry_mpi_t m = gcry_sexp_nth_mpi(s.get(), 1, GCRYMPI_FMT_USG);
    unsigned char *buf;
    std::size_t len;
    gcry_mpi_aprint(pgp ? GCRYMPI_FMT_PGP : GCRYMPI_FMT_USG, &buf, &len, m);
    std::vector<std::uint8_t> out(buf, buf + len);
    gcry_free(buf);
    gcry_mpi_release(m);
    if (!pgp && out.size() < pad)
        out.insert(out.begin(), pad - out.size(), 0);
    return out;
}

int main() {
    gcry_check_version(GCRYPT_VERSION);
    gcry_control(GCRYCTL_DISABLE_SECMEM, 0);
    gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);

    const std::pair<const char *, const char *> cases[] = {
        { "ed25519", "(genkey(ecc(curve Ed25519)(flags eddsa comp transient-key)))" },
        { "cv25519", "(genkey(ecc(curve Curve25519)(flags djb-tweak comp transient-key)))" },
        { "nistp256", "(genkey(ecc(curve nistp256)(flags nocomp transient-key)))" },
        { "nistp384", "(genkey(ecc(curve nistp384)(flags nocomp transient-key)))" },
        { "nistp521", "(genkey(ecc(curve nistp521)(flags nocomp transient-key)))" },
    };
    int failures = 0, checks = 0;
    for (auto &c: cases) {
        for (int i = 0; i < 200; i++) {
            gcry_sexp_t tmp;
            gcry_sexp_build(&tmp, nullptr, c.second);
            sexp_ptr parms(tmp, gcry_sexp_release);
            gcry_pk_genkey(&tmp, parms.get());
            sexp_ptr pair(tmp, gcry_sexp_release);
            sexp_ptr priv(gcry_sexp_find_token(pair.get(), "private-key", 0), gcry_sexp_release);

            auto d = param(priv.get(), "d", false, ecc_secret_bytes(c.first));
            EccKeyParams got = ecc_key_from_secret(c.first, d);
            auto want_q = param(priv.get(), "q", true, 0);
            auto want_d = param(priv.get(), "d", true, 0);
            checks++;
            if (got.q != want_q || got.d != want_d) {
                // libgcrypt may store -Q and n-d for NIST ("compliant" keys);
                // then d is the negated one and Q must still match it.
                failures++;
                std::printf("MISMATCH %s key %d: q %s, d %s\n", c.first, i,
                            got.q == want_q ? "ok" : "differs", got.d == want_d ? "ok" : "differs");
            }
        }

        // Fresh secrets: right size, pairwise different, valid key pairs.
        std::set<std::vector<std::uint8_t>> seen;
        for (int i = 0; i < 2000; i++) {
            auto d = ecc_random_secret(c.first);
            if (d.size() != ecc_secret_bytes(c.first) || !seen.insert(d).second) {
                failures++;
                std::printf("BAD SECRET %s %d\n", c.first, i);
            }
            if (i < 50)
                ecc_key_from_secret(c.first, d);
        }
    }
    std::printf("ecc keys: %d genkey comparisons, %d failures\n", checks, failures);
    return failures != 0;
}
