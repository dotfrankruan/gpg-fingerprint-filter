UNAME_S := $(shell uname -s)
.DEFAULT_GOAL := all

COMMON_FLAGS = -O3 -std=c++14
WARNING_FLAGS = -Wall -Wextra
INC = $(shell pkg-config --cflags libgcrypt)
GCRYPT_LIBS = $(shell pkg-config --libs libgcrypt)

ifeq ($(UNAME_S),Darwin)
CXX = clang++
CXXFLAGS = $(COMMON_FLAGS) $(WARNING_FLAGS) -fobjc-arc
LIBS = $(GCRYPT_LIBS) -framework Foundation -framework Metal
OBJS = gpu_backend_metal.o gpg_helper.o benchmark.o ecc_keys.o key_secret_stream.o
METAL = xcrun -sdk macosx metal
METALLIB = xcrun -sdk macosx metallib

fingerprint_metal.air: fingerprint_metal.metal
	$(METAL) -c -o $@ $<

fingerprint_metal.metallib: fingerprint_metal.air
	$(METALLIB) -o $@ $<

gpu_backend_metal.o: gpu_backend_metal.mm gpu_backend.hpp hash_schedule.hpp
	$(CXX) -c -o $@ $(CXXFLAGS) $(INC) $<

gpg_helper.o: gpg_helper.cpp gpg_helper.hpp
	$(CXX) -c -o $@ $(CXXFLAGS) $(INC) $<

benchmark.o: benchmark.cpp benchmark.hpp gpg_helper.hpp gpu_backend.hpp
	$(CXX) -c -o $@ $(CXXFLAGS) $(INC) $<

ecc_keys.o: ecc_keys.cpp ecc_keys.hpp key_secret_stream.hpp
	$(CXX) -c -o $@ $(CXXFLAGS) $(INC) $<

key_secret_stream.o: key_secret_stream.cpp key_secret_stream.hpp
	$(CXX) -c -o $@ $(CXXFLAGS) $(INC) $<

KEYGEN_TEST_CXX = $(CXX) $(CXXFLAGS)

gpg-fingerprint-filter-gpu: main.cpp $(OBJS) fingerprint_metal.metallib
	$(CXX) -o $@ $(CXXFLAGS) $(INC) main.cpp $(OBJS) $(LIBS)

metal-correctness-test: metal_correctness_test.cpp gpu_backend_metal.o fingerprint_metal.metallib
	$(CXX) -o $@ $(CXXFLAGS) $(INC) metal_correctness_test.cpp gpu_backend_metal.o $(LIBS)

metal-benchmark: metal_benchmark.cpp gpu_backend_metal.o fingerprint_metal.metallib
	$(CXX) -o $@ $(CXXFLAGS) $(INC) metal_benchmark.cpp gpu_backend_metal.o $(LIBS)

test: all metal-correctness-test
	./metal-correctness-test

benchmark: all metal-benchmark
	./metal-benchmark
else
NVCC = nvcc
NVCCFLAGS = $(COMMON_FLAGS) --compiler-options -Wall,-Wextra
# `make STATIC_NVRTC=1` links NVRTC statically (CUDA 12 static libraries), so
# the binary does not need libnvrtc.so at run time. libcuda.so always comes
# from the installed NVIDIA driver.
ifeq ($(STATIC_NVRTC),1)
NVRTC_LIBS = -lnvrtc_static -lnvrtc-builtins_static -lnvptxcompiler_static
else
NVRTC_LIBS = -lnvrtc
endif
LIBS = $(GCRYPT_LIBS) $(NVRTC_LIBS) -lcuda
OBJS = gpu_backend_cuda.o key_test.o key_test_pattern.o cuda_kernel_source.o gpg_helper.o benchmark.o ecc_keys.o key_secret_stream.o
CUDA_HEADERS = key_test.hpp gpu_backend.hpp cuda_kernel_source.hpp error_check.hpp

gpu_backend_cuda.o: gpu_backend_cuda.cpp $(CUDA_HEADERS)
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $<

key_test_pattern.o: key_test_pattern.cpp $(CUDA_HEADERS)
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $<

key_test.o: key_test.cpp $(CUDA_HEADERS)
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $<

cuda_kernel_source.o: cuda_kernel_source.cpp cuda_kernel_source.hpp cuda_search_kernel.inc hash_schedule.hpp gpu_backend.hpp
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $<

gpg_helper.o: gpg_helper.cpp gpg_helper.hpp
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $<

benchmark.o: benchmark.cpp benchmark.hpp gpg_helper.hpp gpu_backend.hpp
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $<

ecc_keys.o: ecc_keys.cpp ecc_keys.hpp key_secret_stream.hpp
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $<

key_secret_stream.o: key_secret_stream.cpp key_secret_stream.hpp
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $<

KEYGEN_TEST_CXX = $(NVCC) $(NVCCFLAGS)

gpg-fingerprint-filter-gpu: main.cpp $(OBJS)
	$(NVCC) -o $@ $(NVCCFLAGS) $(INC) $^ $(LIBS)

# GPU tests and benchmark; they need an NVIDIA GPU to run.
cuda-correctness-test: tests/cuda_correctness_test.cpp $(OBJS)
	$(NVCC) -o $@ $(NVCCFLAGS) $(INC) -Itests -I. $^ $(LIBS)

cuda-benchmark: cuda_benchmark.cpp $(OBJS)
	$(NVCC) -o $@ $(NVCCFLAGS) $(INC) $^ $(LIBS)

# NVRTC resource usage of the search kernel per GPU architecture (no GPU).
cuda-kernel-report: tools/cuda_kernel_report.cpp cuda_kernel_source.o
	$(NVCC) -o $@ $(NVCCFLAGS) -I. $^ $(NVRTC_LIBS)

# Runs the search kernel as plain C++ against a CPU reference (no GPU).
host-test: cuda_search_kernel.inc
	CXX="$(CXX)" INC="$(INC)" GCRYPT_LIBS="$(GCRYPT_LIBS)" tests/run_cuda_host_tests.sh build-host-tests

test: host-test cuda-correctness-test
	./cuda-correctness-test

benchmark: cuda-benchmark
	./cuda-benchmark

# Compiles a pattern-check style kernel with NVRTC. Needs no GPU or driver,
# so it checks the NVRTC linkage on build machines.
nvrtc-smoke-test: nvrtc_smoke_test.cpp
	$(NVCC) -o $@ $(NVCCFLAGS) $< $(NVRTC_LIBS)
endif

.PHONY: all benchmark clean test host-test keygen-test

# ECC key pairs from KeySecretStream secrets vs. libgcrypt's own key
# generation (no GPU).
ecc-keys-test: tests/ecc_keys_test.cpp ecc_keys.o key_secret_stream.o
	$(KEYGEN_TEST_CXX) -o $@ $(INC) -I. $^ $(GCRYPT_LIBS)

keygen-test: ecc-keys-test
	./ecc-keys-test

# The CUDA kernel source, embedded into the program as a string literal.
cuda_search_kernel.inc: cuda_search_kernel.cuh
	{ printf 'R"FPR_CUDA_SRC('; cat $<; printf ')FPR_CUDA_SRC"\n'; } > $@

all: gpg-fingerprint-filter-gpu

clean:
	$(RM) $(OBJS) gpg-fingerprint-filter-gpu metal-correctness-test metal-benchmark nvrtc-smoke-test fingerprint_metal.air fingerprint_metal.metallib
	$(RM) cuda-correctness-test cuda-benchmark cuda-kernel-report cuda_search_kernel.inc ecc-keys-test
	$(RM) -r build-host-tests
