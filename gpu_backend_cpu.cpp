// CPU backends: "cpu-scalar" (one candidate at a time) and "cpu-simd" (the
// widest vector unit the CPU supports: AVX-512, AVX2 or SSE2 on x86_64,
// NEON on ARM64). Both use all hardware threads.
#include "backends.hpp"

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <string>
#include <stdexcept>
#include <thread>
#include <vector>

#include "cpu_search.hpp"
#include "cuda_kernel_source.hpp"

namespace {

using SearchFn = u32 (*)(const CpuSearchInput &, u32, u32);

struct Isa {
    SearchFn fn;
    const char *name;
};

// FPR_CPU_ISA=avx512|avx2|sse2 forces a narrower instruction set (for tests
// and comparisons); it is ignored if the CPU does not support it.
Isa pick_isa(bool simd) {
    if (!simd)
        return { cpu_search_scalar, "scalar" };
#if defined(__x86_64__) || defined(_M_X64)
    const char *env = std::getenv("FPR_CPU_ISA");
    const std::string force = env ? env : "";
    __builtin_cpu_init();
    if ((force.empty() || force == "avx512") &&
            __builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512vl"))
        return { cpu_search_avx512, "AVX-512, 16 lanes" };
    if ((force.empty() || force == "avx512" || force == "avx2") && __builtin_cpu_supports("avx2"))
        return { cpu_search_avx2, "AVX2, 8 lanes" };
    return { cpu_search_simd, "SSE2, 8 lanes" };
#elif defined(__aarch64__)
    return { cpu_search_simd, "NEON, 8 lanes" };
#else
    return { cpu_search_simd, "generic vectors, 8 lanes" };
#endif
}

class CpuBackend final : public GpuBackend {
    u32 count_;
    u32 base_time_;
    FingerprintKind kind_;
    Isa isa_;
    unsigned threads_;
    std::vector<CpuConstraint> constraints_;
    std::vector<u32> alt_begin_;
    u32 result_ = UINT32_MAX;
    bool loaded_ = false;

public:
    CpuBackend(int n_block, int tpb, unsigned long base_time, FingerprintKind kind, bool simd)
            : count_(static_cast<u32>(n_block) * static_cast<u32>(tpb)),
              base_time_(static_cast<u32>(base_time)), kind_(kind), isa_(pick_isa(simd)),
              threads_(std::max(std::thread::hardware_concurrency(), 1u)) {
        if (n_block <= 0 || tpb <= 0)
            throw std::runtime_error("candidate count must be positive");
    }

    void load_patterns(const std::string &input) override {
        auto alts = pattern_constraints(input, kind_ == FingerprintKind::V5 ? 64 : 40);
        constraints_.clear();
        alt_begin_.assign(1, 0);
        for (auto &alt: alts) {
            for (auto &c: alt)
                constraints_.push_back({ c.digit, c.value, c.is_literal ? 1u : 0u });
            alt_begin_.push_back(static_cast<u32>(constraints_.size()));
        }
        loaded_ = true;
    }

    void test_key(const std::vector<u8> &key) override {
        if (!loaded_)
            throw std::runtime_error("fingerprint patterns have not been loaded");
        KeyData data = prepare_key_data(key, kind_);
        CpuSearchInput in;
        in.key = data.words.data();
        in.n_blocks = data.n_blocks;
        in.sha256 = kind_ == FingerprintKind::V5;
        in.key_time0 = base_time_;
        in.constraints = constraints_.data();
        in.alt_begin = alt_begin_.data();
        in.n_alternatives = static_cast<u32>(alt_begin_.size() - 1);

        // Threads take chunks in order; chunks after a known match are
        // skipped, so the result is still the smallest matching index.
        const u32 chunk = 1u << 14;
        std::atomic<unsigned long long> next(0);
        std::atomic<u32> best(UINT32_MAX);
        auto work = [&]() {
            while (true) {
                unsigned long long start = next.fetch_add(chunk);
                if (start >= count_ || start > best.load(std::memory_order_relaxed))
                    break;
                u32 begin = static_cast<u32>(start);
                u32 end = std::min(count_ - begin, chunk) + begin;
                u32 r = isa_.fn(in, begin, end);
                u32 cur = best.load();
                while (r < cur && !best.compare_exchange_weak(cur, r)) {}
            }
        };
        std::vector<std::thread> pool;
        for (unsigned i = 1; i < threads_; i++)
            pool.emplace_back(work);
        work();
        for (auto &t: pool)
            t.join();
        result_ = best.load();
    }

    u32 get_result_time() const override {
        return result_ == UINT32_MAX ? UINT32_MAX : base_time_ - result_;
    }

    std::string device_name() const override {
        return std::string("CPU (") + isa_.name + ", " + std::to_string(threads_) + " threads)";
    }
};

}  // namespace

std::unique_ptr<GpuBackend> make_cpu_backend(const BackendArgs &a, bool simd) {
    return std::unique_ptr<GpuBackend>(
        new CpuBackend(a.n_block, a.thread_per_block, a.base_time, a.kind, simd));
}
