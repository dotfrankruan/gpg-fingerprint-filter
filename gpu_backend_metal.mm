#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

#include "gpu_backend.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <map>
#include <stdexcept>

namespace {

struct DispatchParams {
    u32 key_time0;
    u32 chunk_count;
    u32 candidate_count;
    u32 pattern_count;
};

struct PatternDescriptor {
    u32 constraint_offset;
    u32 constraint_count;
};

struct PatternConstraint {
    u32 lhs;
    u32 rhs;
    u32 rhs_is_literal;
};

// DIGITS is the fingerprint length in hex digits (40 or 64).
void parse_single_pattern(
        const std::string &pattern,
        u32 digits,
        std::vector<PatternDescriptor> &patterns,
        std::vector<PatternConstraint> &constraints) {
    if (pattern.empty())
        throw std::runtime_error("fingerprint pattern alternative must not be empty");

    std::vector<int> symbols;
    std::map<char, int> symbol_map;
    for (char value = '0'; value <= '9'; ++value)
        symbol_map[value] = (value - '0') - 100;
    for (char value = 'A'; value <= 'F'; ++value)
        symbol_map[value] = (value - 'A' + 10) - 100;

    int group_begin = -1;
    int group_end = -1;
    for (std::size_t pos = 0; pos < pattern.size(); ++pos) {
        char value = pattern[pos];
        if (value == '(') {
            if (group_begin != -1)
                throw std::runtime_error("nested fingerprint groups are not supported");
            group_begin = static_cast<int>(symbols.size());
        } else if (value == ')') {
            if (group_begin == -1 || group_end != -1)
                throw std::runtime_error("unbalanced fingerprint pattern group");
            group_end = static_cast<int>(symbols.size());
        } else if (value == '{') {
            std::size_t digit_begin = pos + 1;
            std::size_t digit_end = digit_begin;
            while (digit_end < pattern.size() &&
                   std::isdigit(static_cast<unsigned char>(pattern[digit_end])))
                ++digit_end;
            if (digit_begin == digit_end || digit_end >= pattern.size() ||
                    pattern[digit_end] != '}')
                throw std::runtime_error("invalid fingerprint pattern repeat");

            unsigned long repeat = std::stoul(
                pattern.substr(digit_begin, digit_end - digit_begin));
            if (repeat == 0)
                throw std::runtime_error("fingerprint pattern repeat must be positive");

            int repeat_begin;
            int repeat_end;
            if (group_end == -1) {
                if (symbols.empty())
                    throw std::runtime_error("fingerprint repeat has no preceding symbol");
                repeat_begin = static_cast<int>(symbols.size()) - 1;
                repeat_end = static_cast<int>(symbols.size());
            } else {
                repeat_begin = group_begin;
                repeat_end = group_end;
                group_begin = -1;
                group_end = -1;
            }

            std::vector<int> repeated(
                symbols.begin() + repeat_begin,
                symbols.begin() + repeat_end);
            for (unsigned long i = 1; i < repeat; ++i)
                symbols.insert(symbols.end(), repeated.begin(), repeated.end());
            pos = digit_end;
        } else if (std::isalnum(static_cast<unsigned char>(value))) {
            char symbol = static_cast<char>(
                std::toupper(static_cast<unsigned char>(value)));
            if (symbol_map.count(symbol) == 0)
                symbol_map[symbol] = static_cast<int>(symbols.size());
            symbols.push_back(symbol_map[symbol]);
            if (group_end != -1) {
                group_begin = -1;
                group_end = -1;
            }
        } else {
            throw std::runtime_error("invalid character in fingerprint pattern");
        }

        if (symbols.size() > digits)
            throw std::runtime_error(
                "fingerprint pattern exceeds " + std::to_string(digits) +
                " hexadecimal digits");
    }

    if (group_begin != -1 || group_end != -1)
        throw std::runtime_error("unbalanced fingerprint pattern group");

    PatternDescriptor descriptor = {
        static_cast<u32>(constraints.size()),
        0,
    };
    u32 offset = digits - static_cast<u32>(symbols.size());
    for (u32 i = 0; i < symbols.size(); ++i) {
        int rhs = symbols[i];
        if (rhs == static_cast<int>(i))
            continue;

        PatternConstraint constraint = {};
        constraint.lhs = offset + i;
        if (rhs < 0) {
            constraint.rhs = static_cast<u32>(rhs + 100);
            constraint.rhs_is_literal = 1;
        } else {
            constraint.rhs = offset + static_cast<u32>(rhs);
        }
        constraints.push_back(constraint);
        ++descriptor.constraint_count;
    }
    patterns.push_back(descriptor);
}

void parse_patterns(
        const std::string &input,
        u32 digits,
        std::vector<PatternDescriptor> &patterns,
        std::vector<PatternConstraint> &constraints) {
    std::size_t begin = 0;
    while (begin <= input.size()) {
        std::size_t end = input.find('|', begin);
        parse_single_pattern(
            input.substr(begin, end == std::string::npos ? end : end - begin),
            digits,
            patterns,
            constraints);
        if (end == std::string::npos)
            break;
        begin = end + 1;
    }
}

// Expand the SHA-256 message schedule of every block after the first and
// add the round constants, giving the 64 values W[t] + K[t] per block that
// fingerprint_search_sha256 reads. CHUNKS holds the padded message as
// big-endian words.
std::vector<u32> sha256_schedule_after_first_block(const std::vector<u32> &chunks) {
    static const u32 k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    };
    auto rotr = [](u32 x, u32 n) { return (x >> n) | (x << (32 - n)); };

    std::vector<u32> schedule;
    for (std::size_t block = 1; block < chunks.size() / 16; ++block) {
        u32 w[64];
        for (int t = 0; t < 16; ++t)
            w[t] = chunks[block * 16 + t];
        for (int t = 16; t < 64; ++t) {
            u32 s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >> 3);
            u32 s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >> 10);
            w[t] = w[t - 16] + s0 + w[t - 7] + s1;
        }
        for (int t = 0; t < 64; ++t)
            schedule.push_back(w[t] + k[t]);
    }
    return schedule;
}

std::runtime_error metal_error(const std::string &message, NSError *error) {
    if (error == nil)
        return std::runtime_error(message);
    return std::runtime_error(
        message + ": " + std::string([[error localizedDescription] UTF8String]));
}

}  // namespace

class MetalManager final : public GpuBackend {
private:
    id<MTLDevice> device_;
    id<MTLCommandQueue> command_queue_;
    id<MTLLibrary> library_;
    id<MTLComputePipelineState> pipeline_;
    id<MTLBuffer> result_buffer_;
    id<MTLBuffer> pattern_buffer_;
    id<MTLBuffer> constraint_buffer_;
    std::string device_name_;
    u32 candidate_count_;
    u32 thread_per_group_;
    u32 base_time_;
    u32 key_time0_ = 0;
    u32 pattern_count_ = 0;
    u32 fingerprint_digits_;
    bool sha256_;

public:
    MetalManager(int n_block, int thread_per_block, unsigned long base_time,
                 FingerprintKind kind):
            candidate_count_(static_cast<u32>(n_block * thread_per_block)),
            thread_per_group_(static_cast<u32>(thread_per_block)),
            base_time_(static_cast<u32>(base_time)),
            fingerprint_digits_(kind == FingerprintKind::V5 ? 64 : 40),
            sha256_(kind == FingerprintKind::V5) {
        if (n_block <= 0 || thread_per_block <= 0)
            throw std::runtime_error("Metal dispatch dimensions must be positive");
        if (base_time > UINT32_MAX)
            throw std::runtime_error("base time exceeds the OpenPGP timestamp range");

        device_ = MTLCreateSystemDefaultDevice();
        if (device_ == nil)
            throw std::runtime_error("no Metal device is available");

        command_queue_ = [device_ newCommandQueue];
        if (command_queue_ == nil)
            throw std::runtime_error("failed to create a Metal command queue");

        NSError *error = nil;
        NSString *executable_path = [[[NSProcessInfo processInfo] arguments] firstObject];
        if (![executable_path isAbsolutePath]) {
            executable_path = [[[NSFileManager defaultManager] currentDirectoryPath]
                stringByAppendingPathComponent:executable_path];
        }
        NSString *library_path = [[[executable_path stringByStandardizingPath]
            stringByDeletingLastPathComponent]
            stringByAppendingPathComponent:@"fingerprint_metal.metallib"];
        NSURL *library_url = [NSURL fileURLWithPath:library_path];
        library_ = [device_ newLibraryWithURL:library_url error:&error];
        if (library_ == nil)
            throw metal_error(
                "failed to load Metal library next to the executable", error);

        NSString *function_name = kind == FingerprintKind::V5
            ? @"fingerprint_search_sha256"
            : @"fingerprint_search";
        id<MTLFunction> function = [library_ newFunctionWithName:function_name];
        if (function == nil)
            throw std::runtime_error(
                std::string([function_name UTF8String]) +
                " is missing from Metal library");

        pipeline_ = [device_ newComputePipelineStateWithFunction:function error:&error];
        if (pipeline_ == nil)
            throw metal_error("failed to create Metal compute pipeline", error);
        if (thread_per_group_ > [pipeline_ maxTotalThreadsPerThreadgroup])
            throw std::runtime_error("threadgroup size exceeds the Metal device limit");

        result_buffer_ = [device_ newBufferWithLength:sizeof(u32)
                                              options:MTLResourceStorageModeShared];
        if (result_buffer_ == nil)
            throw std::runtime_error("failed to allocate Metal result buffer");

        device_name_ = [[device_ name] UTF8String];
    }

    void load_patterns(const std::string &input) override {
        std::vector<PatternDescriptor> patterns;
        std::vector<PatternConstraint> constraints;
        parse_patterns(input, fingerprint_digits_, patterns, constraints);

        pattern_buffer_ = [device_ newBufferWithBytes:patterns.data()
                                               length:patterns.size() * sizeof(patterns[0])
                                              options:MTLResourceStorageModeShared];
        PatternConstraint placeholder = {};
        const void *constraint_data = constraints.empty()
            ? static_cast<const void *>(&placeholder)
            : static_cast<const void *>(constraints.data());
        std::size_t constraint_size = std::max<std::size_t>(constraints.size(), 1);
        constraint_buffer_ = [device_ newBufferWithBytes:constraint_data
                                                  length:constraint_size * sizeof(placeholder)
                                                 options:MTLResourceStorageModeShared];
        if (pattern_buffer_ == nil || constraint_buffer_ == nil)
            throw std::runtime_error("failed to allocate Metal pattern buffers");
        pattern_count_ = static_cast<u32>(patterns.size());
    }

    void test_key(const std::vector<u8> &key) override {
        if (pattern_count_ == 0)
            throw std::runtime_error("fingerprint patterns have not been loaded");

        std::vector<u8> padded = key;
        std::uint64_t bit_length = padded.size() * 8;
        padded.push_back(0x80);
        while ((padded.size() % 64) != 56)
            padded.push_back(0);
        for (int shift = 56; shift >= 0; shift -= 8)
            padded.push_back(static_cast<u8>(bit_length >> shift));
        if (padded.size() > max_fpr_chunk_words * sizeof(u32))
            throw std::runtime_error("OpenPGP key packet exceeds Metal chunk buffer");

        std::vector<u32> chunks(padded.size() / sizeof(u32));
        for (std::size_t i = 0; i < chunks.size(); ++i) {
            chunks[i] =
                (static_cast<u32>(padded[i * 4]) << 24) |
                (static_cast<u32>(padded[i * 4 + 1]) << 16) |
                (static_cast<u32>(padded[i * 4 + 2]) << 8) |
                static_cast<u32>(padded[i * 4 + 3]);
        }

        id<MTLBuffer> chunk_buffer = [device_ newBufferWithBytes:chunks.data()
                                                           length:chunks.size() * sizeof(chunks[0])
                                                          options:MTLResourceStorageModeShared];
        if (chunk_buffer == nil)
            throw std::runtime_error("failed to allocate Metal key buffer");

        id<MTLBuffer> schedule_buffer = nil;
        if (sha256_) {
            std::vector<u32> schedule = sha256_schedule_after_first_block(chunks);
            if (schedule.empty())
                schedule.push_back(0);  // single-block message; never read
            schedule_buffer = [device_ newBufferWithBytes:schedule.data()
                                                   length:schedule.size() * sizeof(schedule[0])
                                                  options:MTLResourceStorageModeShared];
            if (schedule_buffer == nil)
                throw std::runtime_error("failed to allocate Metal schedule buffer");
        }

        key_time0_ = base_time_;
        *static_cast<u32 *>([result_buffer_ contents]) = UINT32_MAX;
        DispatchParams params = {
            key_time0_,
            static_cast<u32>(padded.size() / 64),
            candidate_count_,
            pattern_count_,
        };

        id<MTLCommandBuffer> command_buffer = [command_queue_ commandBuffer];
        id<MTLComputeCommandEncoder> encoder = [command_buffer computeCommandEncoder];
        if (command_buffer == nil || encoder == nil)
            throw std::runtime_error("failed to create Metal command encoder");

        [encoder setComputePipelineState:pipeline_];
        [encoder setBuffer:chunk_buffer offset:0 atIndex:0];
        [encoder setBytes:&params length:sizeof(params) atIndex:1];
        [encoder setBuffer:result_buffer_ offset:0 atIndex:2];
        [encoder setBuffer:pattern_buffer_ offset:0 atIndex:3];
        [encoder setBuffer:constraint_buffer_ offset:0 atIndex:4];
        if (schedule_buffer != nil)
            [encoder setBuffer:schedule_buffer offset:0 atIndex:5];
        [encoder dispatchThreads:MTLSizeMake(candidate_count_, 1, 1)
              threadsPerThreadgroup:MTLSizeMake(thread_per_group_, 1, 1)];
        [encoder endEncoding];
        [command_buffer commit];
        [command_buffer waitUntilCompleted];
        if ([command_buffer status] == MTLCommandBufferStatusError)
            throw metal_error("Metal fingerprint dispatch failed", [command_buffer error]);
    }

    u32 get_result_time() const override {
        u32 offset = *static_cast<const u32 *>([result_buffer_ contents]);
        return offset == UINT32_MAX ? UINT32_MAX : key_time0_ - offset;
    }

    std::string device_name() const override {
        return device_name_;
    }
};

std::unique_ptr<GpuBackend> make_gpu_backend(
        int n_block,
        int thread_per_block,
        unsigned long base_time,
        FingerprintKind kind) {
    return std::unique_ptr<GpuBackend>(
        new MetalManager(n_block, thread_per_block, base_time, kind));
}
