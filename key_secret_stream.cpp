#include "key_secret_stream.hpp"

#include <cstring>
#include <stdexcept>

#include <gcrypt.h>

namespace {

const char kdf_label[] = "gpg-fingerprint-filter key secret v1";

void wipe(void *p, std::size_t n) {
    volatile std::uint8_t *v = static_cast<volatile std::uint8_t *>(p);
    while (n--)
        *v++ = 0;
}

void put_be(std::uint8_t *out, std::uint64_t v, int bytes) {
    for (int i = bytes - 1; i >= 0; i--) {
        out[i] = static_cast<std::uint8_t>(v);
        v >>= 8;
    }
}

}  // namespace

KeySecretStream &KeySecretStream::for_this_thread() {
    static thread_local KeySecretStream stream;
    return stream;
}

KeySecretStream::~KeySecretStream() {
    wipe(master_, sizeof master_);
}

void KeySecretStream::new_master() {
    gcry_randomize(master_, sizeof master_, GCRY_VERY_STRONG_RANDOM);
    used_ = 0;
}

void KeySecretStream::next(std::uint8_t *out, std::size_t len) {
    if (len == 0 || len > 255 * 32)
        throw std::runtime_error("invalid key secret length");
    if (used_ >= keys_per_master)
        new_master();
    const std::uint64_t n = used_++;

    gcry_md_hd_t md;
    if (gcry_md_open(&md, GCRY_MD_SHA256, GCRY_MD_FLAG_HMAC) != 0)
        throw std::runtime_error("gcry_md_open failed");
    if (gcry_md_setkey(md, master_, sizeof master_) != 0) {
        gcry_md_close(md);
        throw std::runtime_error("gcry_md_setkey failed");
    }

    // [i]_32 || label || 0x00 || context = [n]_64 || [L]_32
    std::uint8_t input[4 + sizeof kdf_label + 8 + 4];
    std::memcpy(input + 4, kdf_label, sizeof kdf_label);   // includes the 0x00
    put_be(input + 4 + sizeof kdf_label, n, 8);
    put_be(input + 4 + sizeof kdf_label + 8, static_cast<std::uint64_t>(len) * 8, 4);

    for (std::uint32_t i = 1; len > 0; i++) {
        put_be(input, i, 4);
        gcry_md_reset(md);
        gcry_md_write(md, input, sizeof input);
        const std::uint8_t *block = gcry_md_read(md, GCRY_MD_SHA256);
        std::size_t take = len < 32 ? len : 32;
        std::memcpy(out, block, take);
        out += take;
        len -= take;
    }
    gcry_md_close(md);
}
