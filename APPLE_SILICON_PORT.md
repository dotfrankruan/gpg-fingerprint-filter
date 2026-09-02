# Apple Silicon Metal Port

## Baseline

The upstream project is CUDA-only. On the initial Apple Silicon target:

- Hardware: Apple M5 with a 10-core integrated GPU
- Operating system: macOS 26.6.2 (arm64)
- Metal: supported; the Xcode Metal compiler is available
- libgcrypt: 1.12.2
- CUDA: `nvcc` is not installed, so the upstream `make` stops at the first
  CUDA compilation command

The existing implementation has three GPU responsibilities:

1. Copy a padded OpenPGP public-key packet to constant memory.
2. Hash a range of candidate creation timestamps with SHA-1.
3. Check the resulting 160-bit fingerprints against a compiled suffix pattern.

The port will preserve the OpenPGP key-generation code and the CUDA backend.
The smallest useful Metal path is a platform-selected backend with the same
`load_patterns`, `test_key`, and `get_result_time` operations, followed by a
Metal compute implementation of SHA-1 and pattern matching.

## Milestones

- [ ] Introduce a platform-neutral GPU backend interface.
- [ ] Add Metal device and command-queue initialization.
- [ ] Port SHA-1 and fingerprint matching to Metal compute kernels.
- [ ] Connect timestamp dispatch and result readback.
- [ ] Compare Metal results with a CPU SHA-1 reference.
- [ ] Benchmark and tune dispatch/threadgroup choices on Apple M5.
- [ ] Document Apple Silicon build and usage.
