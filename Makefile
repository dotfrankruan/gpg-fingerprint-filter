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
OBJS = gpu_backend_metal.o gpg_helper.o
METAL = xcrun -sdk macosx metal
METALLIB = xcrun -sdk macosx metallib

fingerprint_metal.air: fingerprint_metal.metal
	$(METAL) -c -o $@ $<

fingerprint_metal.metallib: fingerprint_metal.air
	$(METALLIB) -o $@ $<

gpu_backend_metal.o: gpu_backend_metal.mm gpu_backend.hpp sha256_block.hpp
	$(CXX) -c -o $@ $(CXXFLAGS) $(INC) $<

gpg_helper.o: gpg_helper.cpp gpg_helper.hpp
	$(CXX) -c -o $@ $(CXXFLAGS) $(INC) $<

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
OBJS = gpu_backend_cuda.o key_test.o key_test_sha1.o key_test_pattern.o gpg_helper.o

gpu_backend_cuda.o: gpu_backend_cuda.cpp gpu_backend.hpp key_test.hpp
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $<

key_test_sha1.o: key_test_sha1.cu key_test.hpp gpu_backend.hpp sha256_block.hpp
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $<

key_test_pattern.o: key_test_pattern.cpp key_test.hpp gpu_backend.hpp
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $<

key_test.o: key_test.cpp key_test.hpp gpu_backend.hpp
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $<

gpg_helper.o: gpg_helper.cpp gpg_helper.hpp
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $<

gpg-fingerprint-filter-gpu: main.cpp $(OBJS)
	$(NVCC) -o $@ $(NVCCFLAGS) $(INC) $^ $(LIBS)

# Compiles a pattern-check style kernel with NVRTC. Needs no GPU or driver,
# so it checks the NVRTC linkage on build machines.
nvrtc-smoke-test: nvrtc_smoke_test.cpp
	$(NVCC) -o $@ $(NVCCFLAGS) $< $(NVRTC_LIBS)
endif

.PHONY: all benchmark clean test

all: gpg-fingerprint-filter-gpu

clean:
	$(RM) $(OBJS) gpg-fingerprint-filter-gpu metal-correctness-test metal-benchmark nvrtc-smoke-test fingerprint_metal.air fingerprint_metal.metallib
