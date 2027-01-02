#include "gpg_helper.hpp"
#include "ecc_keys.hpp"
#include "key_secret_stream.hpp"

#include <csignal>
#include <fstream>

using sexp_ptr = std::unique_ptr<gcry_sexp, decltype(&gcry_sexp_release)>;
using mpi_ptr = std::unique_ptr<gcry_mpi, decltype(&gcry_free)>;

static std::vector<uint8_t> load_key_param(const sexp_ptr &key, char name) {
    char tmp[2] = { name, 0 };
    sexp_ptr n_sexp(gcry_sexp_find_token(key.get(), tmp, 0), gcry_sexp_release);

    if (n_sexp == nullptr)
        throw std::runtime_error(std::string("bad key parameter: ") + name);

    mpi_ptr mp(gcry_sexp_nth_mpi(n_sexp.get(), 1, GCRYMPI_FMT_USG), gcry_free);
    if (mp == nullptr)
        throw std::runtime_error(std::string("bad key parameter: ") + name);

    uint8_t *buf;
    size_t nbytes;
    GCRY_CALL(gcry_mpi_aprint, GCRYMPI_FMT_PGP, &buf, &nbytes, mp.get());
    std::vector<uint8_t> ret(buf, buf + nbytes);
    gcry_free(buf);

    return ret;
}

static void wipe_buffer(std::vector<uint8_t> &buf) {
    volatile uint8_t *p = buf.data();
    for (size_t i = 0; i < buf.size(); i++)
        p[i] = 0;
}

// ML-KEM-768+X25519 (RFC 9980, algorithm 35). Both components are stored as
// fixed-length octet strings without MPI length headers: the public key is
// X25519 public (32) || ML-KEM-768 public (1184), the secret key is
// X25519 secret (32) || ML-KEM seed d||z (64).
static void generate_mlkem768_x25519(
        std::vector<std::vector<uint8_t>> &public_params,
        std::vector<std::vector<uint8_t>> &private_params) {
#if GCRYPT_VERSION_NUMBER >= 0x010c00
    // Secrets come from KeySecretStream (see key_secret_stream.hpp).
    KeySecretStream &stream = KeySecretStream::for_this_thread();

    // X25519: native little-endian secret with the usual clamping (the same
    // as libgcrypt's raw X25519 key pairs), public key = X25519(secret, 9).
    std::vector<uint8_t> x25519_pub(GCRY_KEM_ECC_X25519_PUBKEY_LEN);
    std::vector<uint8_t> x25519_sec(GCRY_KEM_ECC_X25519_SECKEY_LEN);
    stream.next(x25519_sec.data(), x25519_sec.size());
    x25519_sec[0] &= 0xf8;
    x25519_sec[31] &= 0x7f;
    x25519_sec[31] |= 0x40;
    GCRY_CALL(gcry_ecc_mul_point, GCRY_ECC_CURVE25519,
              x25519_pub.data(), x25519_sec.data(), nullptr);

    // RFC 9980 stores the ML-KEM secret key in seed format, so pick the
    // seed here and let libgcrypt expand it.
    std::vector<uint8_t> mlkem_seed(2 * GCRY_KEM_MLKEM_RANDOM_LEN);
    stream.next(mlkem_seed.data(), mlkem_seed.size());

    std::vector<uint8_t> mlkem_pub(GCRY_KEM_MLKEM768_PUBKEY_LEN);
    std::vector<uint8_t> mlkem_expanded(GCRY_KEM_MLKEM768_SECKEY_LEN);
    GCRY_CALL(gcry_kem_genkey, GCRY_KEM_MLKEM768,
              mlkem_pub.data(), mlkem_pub.size(),
              mlkem_expanded.data(), mlkem_expanded.size(),
              mlkem_seed.data(), mlkem_seed.size());
    // Only the seed is kept.
    wipe_buffer(mlkem_expanded);

    public_params.push_back(std::move(x25519_pub));
    public_params.push_back(std::move(mlkem_pub));
    private_params.push_back(std::move(x25519_sec));
    private_params.push_back(std::move(mlkem_seed));
#else
    (void)public_params;
    (void)private_params;
    throw std::runtime_error(
        "mlkem768x25519 requires libgcrypt >= 1.12.0 at build time (found "
        GCRYPT_VERSION ")");
#endif
}

GPGKey::GPGKey(const std::string &algorithm) {
    std::string s_expr;
    std::vector<uint8_t> curve_oid;

    if (algorithm == "rsa") {
        s_expr = "(genkey(rsa(nbits 4:2048)))";
        pk_algo = PK_RSA;
    } else if (algorithm == "rsa2048") {
        s_expr = "(genkey(rsa(nbits 4:2048)))";
        pk_algo = PK_RSA;
    } else if (algorithm == "rsa3072") {
        s_expr = "(genkey(rsa(nbits 4:3072)))";
        pk_algo = PK_RSA;
    } else if (algorithm == "rsa4096") {
        s_expr = "(genkey(rsa(nbits 4:4096)))";
        pk_algo = PK_RSA;
    } else if (algorithm == "nistp256") {
        s_expr = "(genkey(ecc(curve nistp256)(flags nocomp)))";
        curve_oid = { 8, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
        pk_algo = PK_ECDSA;
    } else if (algorithm == "nistp384") {
        s_expr = "(genkey(ecc(curve nistp384)(flags nocomp)))";
        curve_oid = { 5, 0x2B, 0x81, 0x04, 0x00, 0x22 };
        pk_algo = PK_ECDSA;
    } else if (algorithm == "nistp521") {
        s_expr = "(genkey(ecc(curve nistp521)(flags nocomp)))";
        curve_oid = { 5, 0x2B, 0x81, 0x04, 0x00, 0x23 };
        pk_algo = PK_ECDSA;
    } else if (algorithm == "ed25519") {
        s_expr = "(genkey(ecc(curve Ed25519)(flags eddsa comp)))";
        curve_oid = { 9, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01 };
        pk_algo = PK_EDDSA;
    } else if (algorithm == "cv25519") {
        s_expr = "(genkey(ecc(curve Curve25519)(flags djb-tweak comp)))";
        curve_oid = { 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01 };
        pk_algo = PK_ECDH;
    } else if (algorithm == "mlkem768x25519") {
        pk_algo = PK_MLKEM768_X25519;
    } else if (algorithm == "mlkem768x25519-gnupg") {
        // Same key file as mlkem768x25519, but search for the fingerprint
        // of the subkey GnuPG creates from it (see load_fpr_hash_packet).
        pk_algo = PK_MLKEM768_X25519;
        fpr_version = 5;
    } else {
        throw std::runtime_error("unsupported algorithm: " + algorithm);
    }

    creation_time = 0;

    if (pk_algo == PK_MLKEM768_X25519) {
        generate_mlkem768_x25519(public_params, private_params);
        return;
    }

    if (is_ecc_algorithm(algorithm)) {
        // The public key is computed by libgcrypt from a secret drawn from
        // KeySecretStream; the encoding matches gcry_pk_genkey's exactly
        // (tests/ecc_keys_test.cpp).
        std::vector<uint8_t> d = ecc_random_secret(algorithm);
        EccKeyParams key = ecc_key_from_secret(algorithm, d);
        wipe_buffer(d);
        public_params.push_back(curve_oid);
        public_params.push_back(std::move(key.q));
        if (pk_algo == PK_ECDH)
            public_params.push_back({0x03, 0x01, 0x08, 0x07});
        private_params.push_back(std::move(key.d));
        return;
    }

    gcry_sexp_t tmp;

    GCRY_CALL(gcry_sexp_build, &tmp, NULL, s_expr.c_str());
    sexp_ptr genkey_param(tmp, gcry_sexp_release);

    GCRY_CALL(gcry_pk_genkey, &tmp, genkey_param.get());
    sexp_ptr keypair(tmp, gcry_sexp_release);

    sexp_ptr public_key(gcry_sexp_find_token(keypair.get(), "public-key", 0), gcry_sexp_release);
    sexp_ptr private_key(gcry_sexp_find_token(keypair.get(), "private-key", 0), gcry_sexp_release);

    std::string private_param_names;
    std::string public_param_names;

    // DSA: pqgy / +x, but I don't want to implement
    if (pk_algo == PK_RSA) {
        public_param_names = "ne";
        private_param_names = "dpqu";
    } else if (pk_algo == PK_ECDSA || pk_algo == PK_EDDSA || pk_algo == PK_ECDH) {
        public_params.push_back(curve_oid);
        public_param_names = "q";
        private_param_names = "d";
    }

    for (auto k: public_param_names)
        public_params.emplace_back(load_key_param(public_key, k));

    // secret sauce
    if (pk_algo == PK_ECDH)
        public_params.push_back({0x03, 0x01, 0x08, 0x07});

    for (auto k: private_param_names)
        private_params.emplace_back(load_key_param(private_key, k));
}

std::vector<uint8_t> GPGKey::load_fpr_hash_packet() const {
    if (fpr_version == 5)
        return load_gnupg_kyber_fpr_packet();

    std::vector<uint8_t> buf;
    uint16_t octet_count;

    buf.push_back(0x99);

    // octet_count
    octet_count = 6;
    for (auto &item: public_params)
        octet_count += item.size();

    buf.reserve(octet_count + 3);
    buf.push_back(octet_count >> 8);
    buf.push_back(octet_count & 0xFF);

    // version
    buf.push_back(0x04);

    // key creation time
    buf.push_back(creation_time >> 24);
    buf.push_back((creation_time >> 16) & 0xFF);
    buf.push_back((creation_time >> 8) & 0xFF);
    buf.push_back(creation_time & 0xFF);

    // algorithm
    buf.push_back(pk_algo);

    for (auto &item: public_params)
        buf.insert(buf.end(), item.begin(), item.end());

    return buf;
}

std::vector<uint8_t> GPGKey::load_seckey_packet() const {
    std::vector<uint8_t> buf;
    uint32_t octet_count;

    octet_count = 9;
    for (auto &params: { public_params, private_params })
        for (auto &item: params)
            octet_count += item.size();

    // header & octet_count
    if (octet_count < 192) {
        buf.reserve(octet_count + 2);
        buf.push_back(0x94);
        buf.push_back(octet_count & 0xFF);
    } else if (octet_count < 8384) {
        buf.reserve(octet_count + 3);
        buf.push_back(0x95);
        buf.push_back(octet_count >> 8);
        buf.push_back(octet_count & 0xFF);
    } else {
        buf.reserve(octet_count + 5);
        buf.push_back(0x96);
        buf.push_back(octet_count >> 24);
        buf.push_back((octet_count >> 16) & 0xFF);
        buf.push_back((octet_count >> 8) & 0xFF);
        buf.push_back(octet_count & 0xFF);
    }

    // version
    buf.push_back(0x04);

    // key creation time
    buf.push_back(creation_time >> 24);
    buf.push_back((creation_time >> 16) & 0xFF);
    buf.push_back((creation_time >> 8) & 0xFF);
    buf.push_back(creation_time & 0xFF);

    // algorithm
    buf.push_back(pk_algo);

    // public params
    for (auto &item: public_params)
        buf.insert(buf.end(), item.begin(), item.end());

    // string-to-key usage
    buf.push_back(0);

    // private params
    uint16_t csum = 0;
    for (auto &item: private_params)
        for (auto n: item) {
            csum += n;
            buf.push_back(n);
        }

    // checksum
    buf.push_back(csum >> 8);
    buf.push_back(csum & 0xFF);

    return buf;
}

static void push_be32(std::vector<uint8_t> &buf, uint32_t value) {
    buf.push_back(value >> 24);
    buf.push_back((value >> 16) & 0xFF);
    buf.push_back((value >> 8) & 0xFF);
    buf.push_back(value & 0xFF);
}

// GnuPG (checked with 2.5.25) imports the RFC 9980 key file, but its addkey
// "existing key" command turns the key material into a v5 Kyber subkey
// (algorithm 8). Build the input of that subkey's SHA-256 fingerprint:
//
//   0x9A, 4-octet length, version 5, 4-octet creation time, algorithm 8,
//   4-octet key material length, key material
//
// where the key material is the curve OID GnuPG uses for "ietf25"
// (1.3.6.1.4.1.11591.15.25), the X25519 public key as an SOS value (2-octet
// bit count, then the value) and the ML-KEM-768 public key with a 4-octet
// length prefix. The creation time is at byte offset 6.
std::vector<uint8_t> GPGKey::load_gnupg_kyber_fpr_packet() const {
    const std::vector<uint8_t> &x25519_pub = public_params.at(0);
    const std::vector<uint8_t> &mlkem_pub = public_params.at(1);
    static const uint8_t ietf25_oid[] = {
        0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x19 };

    std::vector<uint8_t> material(ietf25_oid, ietf25_oid + sizeof(ietf25_oid));

    // SOS bit count: leading zero bits of the first octet are not counted.
    uint16_t nbits = x25519_pub.size() * 8;
    if (x25519_pub[0])
        for (uint8_t mask = 0x80; !(x25519_pub[0] & mask); mask >>= 1)
            nbits--;
    material.push_back(nbits >> 8);
    material.push_back(nbits & 0xFF);
    material.insert(material.end(), x25519_pub.begin(), x25519_pub.end());

    push_be32(material, mlkem_pub.size());
    material.insert(material.end(), mlkem_pub.begin(), mlkem_pub.end());

    std::vector<uint8_t> buf;
    buf.reserve(material.size() + 15);
    buf.push_back(0x9A);
    push_be32(buf, material.size() + 10);
    buf.push_back(0x05);
    push_be32(buf, creation_time);
    buf.push_back(8);
    push_be32(buf, material.size());
    buf.insert(buf.end(), material.begin(), material.end());
    return buf;
}

int GPGKey::fingerprint_version(const std::string &algorithm) {
    return algorithm == "mlkem768x25519-gnupg" ? 5 : 4;
}

void GPGKey::set_creation_time(uint32_t timestamp) {
    creation_time = timestamp;
}

GPGWorker::GPGWorker(size_t n_thread, const std::string &algo):
        algorithm(algo),
        key_stack(n_thread * 2) {
    // initialize gcrypt
    NULLABLE_CALL(gcry_check_version, GCRYPT_VERSION);
    GCRY_CALL(gcry_control, GCRYCTL_DISABLE_SECMEM, 0);
    GCRY_CALL(gcry_control, GCRYCTL_INITIALIZATION_FINISHED, 0);

    // Generate the first key on the calling thread so an unsupported
    // algorithm is reported as an error instead of aborting a worker.
    key_stack.emplace(algorithm);

    for (size_t i = 0; i < n_thread; i++) {
        threads.emplace_back([this]() {
            sigset_t signal_mask;
            sigemptyset(&signal_mask);
            sigaddset(&signal_mask, SIGINT);
            sigaddset(&signal_mask, SIGTERM);
            DIE_ON_ERR(pthread_sigmask(SIG_BLOCK, &signal_mask, NULL) == 0);
            worker();
        });
    }
}

GPGWorker::~GPGWorker() {
    if (!shutdown_flag)
        shutdown();
}

void GPGWorker::worker() {
    while (!shutdown_flag)
        key_stack.emplace(algorithm);
}

GPGKey GPGWorker::recv_key() {
    return key_stack.pop();
}

void GPGWorker::shutdown() {
    shutdown_flag = true;

    while (!key_stack.empty())
        key_stack.pop();

    for (auto &t: threads)
        t.join();
}
