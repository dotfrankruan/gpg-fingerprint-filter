// Correctness test for any search backend: runs the real backend on its
// hardware and compares the reported match with the independent CPU
// reference (libgcrypt hashes, std::regex patterns) in
// fingerprint_reference.hpp.
//
//   backend-correctness-test [backend] [device]
//
// The backend defaults to DEFAULT_BACKEND ("auto" unless set at build time).
//
// Covers v4 and v5 fingerprints, real packets of every tested key type,
// synthetic packets of 1 to 20 blocks, several block sizes, timestamps and
// pattern types, and full-length patterns that pin every hex digit.
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "fingerprint_reference.hpp"
#include "gpg_helper.hpp"
#include "gpu_backend.hpp"

namespace {

int failures = 0;
int checks = 0;

void check(const std::string &what, FingerprintKind kind, int n_block, int tpb,
           u32 base_time, const std::string &pattern,
           const std::vector<std::vector<u8>> &packets) {
    auto backend = make_gpu_backend(n_block, tpb, base_time, kind);
    backend->load_patterns(pattern);
    reference::Matcher match(pattern);
    const u32 count = static_cast<u32>(n_block) * static_cast<u32>(tpb);
    for (std::size_t i = 0; i < packets.size(); i++) {
        backend->test_key(packets[i]);
        u32 got = backend->get_result_time();
        u32 want_index = reference::first_match(packets[i], base_time, count, kind, match);
        u32 want = want_index == UINT32_MAX ? UINT32_MAX : base_time - want_index;
        checks++;
        if (got != want) {
            failures++;
            std::printf("FAIL %s packet %zu (%zu bytes) pattern \"%s\" block %d: GPU %u, CPU %u\n",
                        what.c_str(), i, packets[i].size(), pattern.c_str(), tpb, got, want);
        }
    }
}

std::vector<u8> key_packet(const char *algorithm) {
    GPGKey key(algorithm);
    key.set_creation_time(0);
    return key.load_fpr_hash_packet();
}

}  // namespace

#ifndef DEFAULT_BACKEND
#define DEFAULT_BACKEND "auto"
#endif

int main(int argc, char **argv) {
    if (gcry_check_version(GCRYPT_VERSION) == nullptr) {
        std::fprintf(stderr, "libgcrypt version mismatch\n");
        return 1;
    }
    gcry_control(GCRYCTL_DISABLE_SECMEM, 0);
    gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);

    try {
        select_backend(argc > 1 ? argv[1] : DEFAULT_BACKEND, argc > 2 ? std::atoi(argv[2]) : 0);
        std::printf("backend: %s\n", make_gpu_backend(1, 1, 1700000000u)->device_name().c_str());
        for (FingerprintKind kind: { FingerprintKind::V4, FingerprintKind::V5 }) {
            const bool v5 = kind == FingerprintKind::V5;
            const char *name = v5 ? "v5" : "v4";

            std::vector<std::vector<u8>> packets;
            if (v5) {
                packets.push_back(key_packet("mlkem768x25519-gnupg"));
                packets.push_back(key_packet("mlkem768x25519-gnupg"));
            } else {
                for (const char *algo: { "ed25519", "cv25519", "nistp256", "rsa2048", "mlkem768x25519" })
                    packets.push_back(key_packet(algo));
            }
            for (std::size_t size: { 12, 55, 56, 64, 120, 300, 1249 }) {
                std::vector<u8> p(size);
                for (auto &b: p)
                    b = static_cast<u8>(std::rand());
                packets.push_back(p);
            }

            // Pattern types at several block sizes and base times.
            for (const char *pattern: { "a", "xx", "(xy){2}", "ab|x{3}", "xyx", "deadbeefdeadbeef" })
                for (int tpb: { 64, 256, 1024 })
                    check(name, kind, 16384 / tpb, tpb, 1700000000u + tpb, pattern, packets);

            // A full-length pattern for one planted offset: every hex digit
            // of the fingerprint must come out right.
            const u32 base = 1800000000u, offset = 12345;
            for (std::size_t i = 0; i < packets.size(); i++) {
                std::string fpr = reference::fingerprint(packets[i], base - offset, kind);
                check(std::string(name) + " full", kind, 64, 256, base, fpr, { packets[i] });
            }
        }
    } catch (const std::runtime_error &e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }

    std::printf("correctness: %d checks, %d failures\n", checks, failures);
    return failures != 0;
}
