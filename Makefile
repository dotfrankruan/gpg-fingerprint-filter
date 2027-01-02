UNAME_S := $(shell uname -s)
ARCH ?= $(shell uname -m)
.DEFAULT_GOAL := all

# Backends compiled into the program (see README, "Backends"):
#   cuda    NVIDIA GPUs (needs the CUDA toolkit to build)
#   metal   Apple GPUs (macOS only); the kernel is compiled by Metal at run time
#   opencl  any OpenCL 1.2 device; libOpenCL is loaded at run time
#   vulkan  any Vulkan 1.1 compute device (incl. Raspberry Pi VideoCore VI/VII);
#           libvulkan is loaded at run time; building needs glslangValidator
#   cpu     CPU scalar and SIMD (always included)
ifeq ($(UNAME_S),Darwin)
BACKENDS ?= metal opencl cpu
CXX = clang++
else
BACKENDS ?= cuda cpu
endif

COMMON_FLAGS = -O3 -std=c++14
WARNING_FLAGS = -Wall -Wextra
CXXFLAGS = $(COMMON_FLAGS) $(WARNING_FLAGS) -pthread
INC = $(shell pkg-config --cflags libgcrypt)
GCRYPT_LIBS = $(shell pkg-config --libs libgcrypt)

has = $(filter $(1),$(BACKENDS))

OBJS = gpg_helper.o benchmark.o ecc_keys.o key_secret_stream.o backend_registry.o \
       cuda_kernel_source.o gpu_kernel_source.o gpu_backend_cpu.o cpu_search_scalar.o cpu_search_simd.o
LIBS = $(GCRYPT_LIBS) -lpthread
BACKEND_DEFS = $(foreach b,$(BACKENDS),-DFPR_HAVE_$(shell echo $(b) | tr a-z A-Z))

ifneq ($(filter x86_64 amd64,$(ARCH)),)
OBJS += cpu_search_avx2.o cpu_search_avx512.o
endif

LINK = $(CXX) $(CXXFLAGS)

ifneq ($(call has,cuda),)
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
OBJS += gpu_backend_cuda.o key_test.o key_test_pattern.o cuda_driver.o
# libcuda.so.1 (NVIDIA driver) is loaded at run time (cuda_driver.cpp).
LIBS += $(NVRTC_LIBS) -ldl
LINK = $(NVCC) $(NVCCFLAGS)
endif

ifneq ($(call has,metal),)
OBJS += gpu_backend_metal.o
LIBS += -framework Foundation -framework Metal
endif

ifneq ($(call has,opencl),)
OBJS += gpu_backend_opencl.o
LIBS += -ldl
endif

ifneq ($(call has,vulkan),)
OBJS += gpu_backend_vulkan.o
LIBS += -ldl
GLSLANG ?= glslangValidator
endif

CUDA_HEADERS = key_test.hpp gpu_backend.hpp backends.hpp cuda_kernel_source.hpp error_check.hpp cuda_driver.hpp

all: gpg-fingerprint-filter-gpu

gpg-fingerprint-filter-gpu: main.cpp $(OBJS)
	$(LINK) -o $@ $(INC) main.cpp $(OBJS) $(LIBS)

# ---- shared objects ----

%.o: %.cpp
	$(CXX) -c -o $@ $(CXXFLAGS) $(INC) $<

# Rebuilt whenever BACKENDS changes (backends.config records the last set).
backends.config: FORCE
	@echo '$(BACKEND_DEFS)' | cmp -s - $@ || echo '$(BACKEND_DEFS)' > $@
backend_registry.o: backend_registry.cpp backends.hpp gpu_backend.hpp backends.config
	$(CXX) -c -o $@ $(CXXFLAGS) $(BACKEND_DEFS) $<

gpg_helper.o: gpg_helper.cpp gpg_helper.hpp ecc_keys.hpp key_secret_stream.hpp
benchmark.o: benchmark.cpp benchmark.hpp gpg_helper.hpp gpu_backend.hpp
ecc_keys.o: ecc_keys.cpp ecc_keys.hpp key_secret_stream.hpp
key_secret_stream.o: key_secret_stream.cpp key_secret_stream.hpp
cuda_kernel_source.o: cuda_kernel_source.cpp cuda_kernel_source.hpp cuda_search_kernel.inc hash_schedule.hpp gpu_backend.hpp
gpu_backend_cpu.o: gpu_backend_cpu.cpp cpu_search.hpp backends.hpp cuda_kernel_source.hpp
gpu_kernel_source.o: gpu_kernel_source.cpp gpu_kernel_source.hpp gpu_search_core.inc cuda_kernel_source.hpp

# Kernel sources compiled by the drivers at run time, as string literals.
%.inc: %.cl
	{ printf 'R"FPR_SRC('; cat $<; printf ')FPR_SRC"\n'; } > $@
%.inc: %.metal
	{ printf 'R"FPR_SRC('; cat $<; printf ')FPR_SRC"\n'; } > $@
gpu_search_core.inc: gpu_search_core.h
	{ printf 'R"FPR_SRC('; cat $<; printf ')FPR_SRC"\n'; } > $@

# CPU search, one object per instruction set. Only the AVX objects get AVX
# flags; the right one is chosen at run time.
CPU_SEARCH_DEPS = cpu_search_impl.hpp cpu_search.hpp
cpu_search_scalar.o: cpu_search_scalar.cpp $(CPU_SEARCH_DEPS)
	$(CXX) -c -o $@ $(CXXFLAGS) $<
cpu_search_simd.o: cpu_search_simd.cpp $(CPU_SEARCH_DEPS)
	$(CXX) -c -o $@ $(CXXFLAGS) -Wno-psabi $<
cpu_search_avx2.o: cpu_search_avx2.cpp $(CPU_SEARCH_DEPS)
	$(CXX) -c -o $@ $(CXXFLAGS) -mavx2 -Wno-psabi $<
cpu_search_avx512.o: cpu_search_avx512.cpp $(CPU_SEARCH_DEPS)
	$(CXX) -c -o $@ $(CXXFLAGS) -mavx512f -mavx512vl -Wno-psabi $<

# The CUDA kernel source, embedded into the program as a string literal.
cuda_search_kernel.inc: cuda_search_kernel.cuh
	{ printf 'R"FPR_CUDA_SRC('; cat $<; printf ')FPR_CUDA_SRC"\n'; } > $@

# ---- CUDA ----

gpu_backend_cuda.o: gpu_backend_cuda.cpp $(CUDA_HEADERS)
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $<
key_test_pattern.o: key_test_pattern.cpp $(CUDA_HEADERS)
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $<
key_test.o: key_test.cpp $(CUDA_HEADERS)
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $<
cuda_driver.o: cuda_driver.cpp cuda_driver.hpp
	$(NVCC) -c -o $@ $(NVCCFLAGS) $<

cuda-benchmark: cuda_benchmark.cpp $(OBJS)
	$(LINK) -o $@ $(INC) $^ $(LIBS)

# NVRTC resource usage of the search kernel per GPU architecture (no GPU).
cuda-kernel-report: tools/cuda_kernel_report.cpp cuda_kernel_source.o
	$(NVCC) -o $@ $(NVCCFLAGS) -I. $^ $(NVRTC_LIBS)

# Compiles a pattern-check style kernel with NVRTC. Needs no GPU or driver,
# so it checks the NVRTC linkage on build machines.
nvrtc-smoke-test: nvrtc_smoke_test.cpp
	$(NVCC) -o $@ $(NVCCFLAGS) $< $(NVRTC_LIBS)

# Runs the CUDA search kernel as plain C++ against a CPU reference (no GPU).
host-test: cuda_search_kernel.inc
	CXX="$(CXX)" INC="$(INC)" GCRYPT_LIBS="$(GCRYPT_LIBS)" tests/run_cuda_host_tests.sh build-host-tests

# ---- Metal ----

gpu_backend_metal.o: gpu_backend_metal.mm metal_search_kernel.inc gpu_kernel_source.hpp backends.hpp cuda_kernel_source.hpp
	$(CXX) -c -o $@ $(CXXFLAGS) -fobjc-arc $(INC) $<
metal-correctness-test: metal_correctness_test.cpp $(OBJS)
	$(LINK) -o $@ $(INC) metal_correctness_test.cpp $(OBJS) $(LIBS)
metal-benchmark: metal_benchmark.cpp $(OBJS)
	$(LINK) -o $@ $(INC) metal_benchmark.cpp $(OBJS) $(LIBS)

# ---- OpenCL ----

gpu_backend_opencl.o: gpu_backend_opencl.cpp opencl_search_kernel.inc gpu_kernel_source.hpp backends.hpp cuda_kernel_source.hpp
	$(CXX) -c -o $@ $(CXXFLAGS) $(INC) $<

# ---- Vulkan ----

gpu_backend_vulkan.o: gpu_backend_vulkan.cpp vulkan_search.spv.inc backends.hpp cuda_kernel_source.hpp
	$(CXX) -c -o $@ $(CXXFLAGS) $(INC) $<
vulkan_search.spv: vulkan_search.comp
	$(GLSLANG) -V --target-env vulkan1.1 -o $@ $<
vulkan_search.spv.inc: vulkan_search.spv
	od -An -v -tx4 $< | sed 's/\([0-9a-f]\{8\}\)/0x\1,/g' > $@

# ---- tests ----

# Any backend on its hardware vs. the CPU reference (libgcrypt + std::regex).
#   ./backend-correctness-test [backend] [device]
backend-correctness-test: tests/backend_correctness_test.cpp $(OBJS)
	$(LINK) -o $@ $(INC) -Itests -I. tests/backend_correctness_test.cpp $(OBJS) $(LIBS)

# The same test, defaulting to the CUDA backend (shipped in releases).
cuda-correctness-test: tests/backend_correctness_test.cpp $(OBJS)
	$(LINK) -o $@ $(INC) -Itests -I. -DDEFAULT_BACKEND='"cuda"' tests/backend_correctness_test.cpp $(OBJS) $(LIBS)

# ECC key pairs from KeySecretStream secrets vs. libgcrypt's own key
# generation (no GPU).
ecc-keys-test: tests/ecc_keys_test.cpp ecc_keys.o key_secret_stream.o
	$(CXX) -o $@ $(CXXFLAGS) $(INC) -I. $^ $(GCRYPT_LIBS)

keygen-test: ecc-keys-test
	./ecc-keys-test

# CPU backends vs. the reference; runs everywhere.
cpu-test: backend-correctness-test
	./backend-correctness-test cpu-scalar
	./backend-correctness-test cpu-simd

ifneq ($(call has,metal),)
test: all metal-correctness-test backend-correctness-test
	./metal-correctness-test
	./backend-correctness-test metal
benchmark: all metal-benchmark
	./metal-benchmark
else ifneq ($(call has,cuda),)
test: host-test cuda-correctness-test
	./cuda-correctness-test
benchmark: cuda-benchmark
	./cuda-benchmark
else
test: cpu-test
benchmark: all
	./gpg-fingerprint-filter-gpu --benchmark
endif

.PHONY: all benchmark clean test host-test keygen-test cpu-test FORCE

clean:
	$(RM) *.o backends.config gpg-fingerprint-filter-gpu metal-correctness-test metal-benchmark nvrtc-smoke-test
	$(RM) cuda_search_kernel.inc gpu_search_core.inc metal_search_kernel.inc
	$(RM) opencl_search_kernel.inc vulkan_search.spv vulkan_search.spv.inc
	$(RM) cuda-correctness-test backend-correctness-test cuda-benchmark cuda-kernel-report ecc-keys-test
	$(RM) -r build-host-tests
