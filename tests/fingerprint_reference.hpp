#ifndef FINGERPRINT_REFERENCE_HPP
#define FINGERPRINT_REFERENCE_HPP

// Independent CPU reference for the fingerprint search, used by the CUDA
// tests. Fingerprints come from libgcrypt's SHA-1/SHA-256. Patterns are
// matched with std::regex after translating them as the README documents
// (e.g. "x{8}" is "([0-9a-f])\1{7}$"), not with the backend's own parser.

#include <gcrypt.h>

#include <cctype>
#include <cstdint>
#include <map>
#include <regex>
#include <stdexcept>
#include <string>
#include <vector>

#include "gpu_backend.hpp"

namespace reference {

// Uppercase hex fingerprint of PACKET with creation time T written at the
// version's offset (4 for v4 / SHA-1, 6 for v5 / SHA-256).
inline std::string fingerprint(std::vector<u8> packet, u32 t, FingerprintKind kind) {
    const bool v5 = kind == FingerprintKind::V5;
    const std::size_t off = v5 ? 6 : 4;
    packet.at(off) = static_cast<u8>(t >> 24);
    packet.at(off + 1) = static_cast<u8>(t >> 16);
    packet.at(off + 2) = static_cast<u8>(t >> 8);
    packet.at(off + 3) = static_cast<u8>(t);
    unsigned char digest[32];
    gcry_md_hash_buffer(v5 ? GCRY_MD_SHA256 : GCRY_MD_SHA1, digest, packet.data(), packet.size());
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    for (int i = 0; i < (v5 ? 32 : 20); i++) {
        out.push_back(hex[digest[i] >> 4]);
        out.push_back(hex[digest[i] & 15]);
    }
    return out;
}

// Translate one pattern alternative into a regular expression anchored at
// the end. Tokens are expanded first ("(..)" groups and "{N}" repeats), then
// each hex digit becomes itself, the first use of another letter a capture
// group and every later use a back-reference.
inline std::string pattern_to_regex(const std::string &pattern) {
    std::vector<char> tokens;
    int group_begin = -1, group_end = -1;
    for (std::size_t i = 0; i < pattern.size(); i++) {
        char c = pattern[i];
        if (c == '(') {
            group_begin = static_cast<int>(tokens.size());
            group_end = -1;
        } else if (c == ')') {
            group_end = static_cast<int>(tokens.size());
        } else if (c == '{') {
            std::size_t close = pattern.find('}', i);
            int n = std::stoi(pattern.substr(i + 1, close - i - 1));
            std::vector<char> unit;
            if (group_end >= 0)
                unit.assign(tokens.begin() + group_begin, tokens.begin() + group_end);
            else
                unit.assign(1, tokens.back());
            for (int k = 1; k < n; k++)
                tokens.insert(tokens.end(), unit.begin(), unit.end());
            group_begin = group_end = -1;
            i = close;
        } else {
            tokens.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
            if (group_end >= 0)
                group_begin = group_end = -1;
        }
    }

    std::map<char, int> groups;
    std::string re;
    for (char t: tokens) {
        if (std::isdigit(static_cast<unsigned char>(t)) || (t >= 'A' && t <= 'F')) {
            re.push_back(t);
        } else if (groups.count(t)) {
            re += "\\" + std::to_string(groups[t]);
        } else {
            int n = static_cast<int>(groups.size()) + 1;
            groups[t] = n;
            re += "([0-9A-F])";
        }
    }
    return re + "$";
}

class Matcher {
    std::vector<std::regex> alternatives_;
public:
    explicit Matcher(const std::string &patterns) {
        std::size_t begin = 0;
        while (true) {
            std::size_t end = patterns.find('|', begin);
            alternatives_.emplace_back(pattern_to_regex(
                patterns.substr(begin, end == std::string::npos ? end : end - begin)));
            if (end == std::string::npos)
                break;
            begin = end + 1;
        }
    }
    bool operator()(const std::string &fpr) const {
        for (auto &re: alternatives_)
            if (std::regex_search(fpr, re))
                return true;
        return false;
    }
};

// Smallest candidate index in [0, COUNT) whose fingerprint (time T0 - index)
// matches, or UINT32_MAX.
inline u32 first_match(const std::vector<u8> &packet, u32 t0, u32 count,
                       FingerprintKind kind, const Matcher &match) {
    for (u32 i = 0; i < count; i++)
        if (match(fingerprint(packet, t0 - i, kind)))
            return i;
    return UINT32_MAX;
}

}  // namespace reference

#endif
