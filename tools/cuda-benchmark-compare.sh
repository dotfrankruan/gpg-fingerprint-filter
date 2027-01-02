#!/bin/sh
# Benchmark the current CUDA backend against the original one (before the
# fused kernel) with the same benchmark code, on the same GPU.
#
#   tools/cuda-benchmark-compare.sh [--baseline REF] [cuda-benchmark options]
#
# REF defaults to b10746d, the last commit with the multi-kernel backend.
# Uses pkg-config for libgcrypt unless GCRYPT_LIBS is set, and links NVRTC
# with NVRTC_LIBS (default -lnvrtc). make variables for the current build can
# be passed through MAKEFLAGS.
set -eu

baseline=b10746d
if [ "${1:-}" = "--baseline" ]; then
    baseline=$2
    shift 2
fi

root=$(git rev-parse --show-toplevel)
work=$(mktemp -d "${TMPDIR:-/tmp}/fpr-bench.XXXXXX")
trap 'git -C "$root" worktree remove --force "$work/baseline" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

echo "== building current backend"
make -C "$root" cuda-benchmark >/dev/null

echo "== building original backend ($baseline)"
git -C "$root" worktree add --detach "$work/baseline" "$baseline" >/dev/null 2>&1
make -C "$work/baseline" gpu_backend_cuda.o key_test.o key_test_sha1.o key_test_pattern.o gpg_helper.o >/dev/null
inc=$(pkg-config --cflags libgcrypt)
gcrypt=$(pkg-config --libs libgcrypt)
# Copy the benchmark into the worktree so its includes resolve to the
# baseline's own headers.
cp "$root/cuda_benchmark.cpp" "$work/baseline/cuda_benchmark.cpp"
( cd "$work/baseline" &&
  nvcc -o "$work/baseline-benchmark" -O3 -std=c++14 $inc -I. -DCUDA_BENCH_BASELINE \
      cuda_benchmark.cpp gpu_backend_cuda.o key_test.o key_test_sha1.o \
      key_test_pattern.o gpg_helper.o ${GCRYPT_LIBS:-$gcrypt} ${NVRTC_LIBS:--lnvrtc} -lcuda )
# (The current backend loads libcuda at run time; the original links it.)

echo "== original"
"$work/baseline-benchmark" --keygen-threads 0 "$@" | tee "$work/original.csv"
echo "== fused"
"$root/cuda-benchmark" --keygen-threads 0 "$@" | tee "$work/fused.csv"

echo "== speedup (GPU time per key, original / fused)"
awk -F, '
    FNR == 1 { file++ }
    $1 == "kernel" && $4 ~ /^[0-9]+$/ && $10 ~ /^[0-9.]+$/ {
        key = $2 "," $4
        if (file == 1) orig[key] = $10; else fused[key] = $10
        if (file == 2) order[++n] = key
    }
    END {
        print "algorithm,block_size,original_gpu_ms,fused_gpu_ms,speedup"
        for (i = 1; i <= n; i++) {
            k = order[i]
            if (k in orig) printf "%s,%s,%s,%.2fx\n", k, orig[k], fused[k], orig[k] / fused[k]
        }
    }' "$work/original.csv" "$work/fused.csv"
