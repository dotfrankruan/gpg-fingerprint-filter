#!/bin/sh
# Check the fused CUDA search kernel on the CPU, one build per pattern and
# fingerprint version, against the libgcrypt/std::regex reference. No GPU or
# CUDA toolkit needed.
#
# usage: tests/run_cuda_host_tests.sh <build-dir>
# Environment: CXX, INC (libgcrypt cflags), GCRYPT_LIBS.
set -eu

out=${1:-build-host-tests}
mkdir -p "$out"
CXX=${CXX:-g++}
FLAGS="-O2 -std=c++14 -I. -Itests ${INC:-}"

$CXX $FLAGS -o "$out/cuda-kernel-source" tests/cuda_kernel_source_main.cpp cuda_kernel_source.cpp
$CXX $FLAGS -c -o "$out/gpg_helper.o" gpg_helper.cpp
$CXX $FLAGS -c -o "$out/cuda_kernel_source.o" cuda_kernel_source.cpp
$CXX $FLAGS -c -o "$out/ecc_keys.o" ecc_keys.cpp
$CXX $FLAGS -c -o "$out/key_secret_stream.o" key_secret_stream.cpp

# Patterns cover: literals, variables, groups, repeats, alternatives, a
# pattern that is always true, one that is effectively never true, and a
# 21-digit pattern whose literal lands on digit 19 (v4) / 43 (v5).
n=0
for version in 4 5; do
    for pattern in 'a' 'xx' '(xy){2}' 'ab|x{3}' 'C0|0c|xyx' 'x' 'deadbeefdeadbeef' \
                   'aghijklmnopqrstuvwxyz'; do
        n=$((n + 1))
        src="$out/kernel_$n.cu"
        "$out/cuda-kernel-source" "$version" "$pattern" > "$src"
        $CXX $FLAGS -w -DGENERATED_KERNEL="\"$PWD/$src\"" -DTEST_PATTERN="\"$pattern\"" \
            -o "$out/test_$n" tests/cuda_kernel_host_test.cpp \
            "$out/gpg_helper.o" "$out/cuda_kernel_source.o" "$out/ecc_keys.o" \
            "$out/key_secret_stream.o" ${GCRYPT_LIBS:-} -lpthread
        "$out/test_$n"
    done
done

# Invalid patterns must be rejected, not compiled into a kernel.
for pattern in 'x)' '(x' 'x{0}' '{2}' 'x!' 'x{41}'; do
    if "$out/cuda-kernel-source" 4 "$pattern" > /dev/null 2>&1; then
        echo "invalid pattern '$pattern' was accepted" >&2
        exit 1
    fi
done
echo "invalid patterns rejected"
