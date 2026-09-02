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

- [x] Introduce a platform-neutral GPU backend interface.
- [x] Add Metal device and command-queue initialization.
- [x] Port SHA-1 and fingerprint matching to Metal compute kernels.
- [x] Connect timestamp dispatch and result readback.
- [x] Compare Metal results with a CPU SHA-1 reference.
- [x] Benchmark and tune dispatch/threadgroup choices on Apple M5.
- [x] Document Apple Silicon build and usage.

## Initial M5 Benchmark

The first unoptimized benchmark used 16,777,216 candidates per dispatch and
two measured iterations. The best observed rates were:

- 53-byte packet / 1 SHA-1 block: 462.8 million candidates/second
- 137-byte packet / 3 SHA-1 blocks: 158.8 million candidates/second
- 275-byte packet / 5 SHA-1 blocks: 95.4 million candidates/second

Threadgroup size had little effect on the one- and three-block cases. The
one-block result varied by less than 2% across 64, 128, 256, 512, and 1024
threads, so SHA-1 instruction throughput is the current optimization target.

Splitting the 80 SHA-1 rounds into their fixed logical phases removed dynamic
per-round branches without forcing a full unroll. A longer confirmation run
used 67,108,864 candidates per dispatch and three measured iterations:

| Packet | SHA-1 blocks | Best threadgroup | Candidates/second |
| --- | ---: | ---: | ---: |
| 53 bytes | 1 | 128 | 1.84 billion |
| 137 bytes | 3 | 1024 | 696 million |
| 275 bytes | 5 | 512 | 448 million |

The macOS default is 256 threads per threadgroup. It stays within 1% of the
best result for each packet size in the confirmation run. The CUDA default
remains 512 threads per block.

## Final Verification

- Apple M5: clean build and deterministic CPU/Metal SHA-1 comparison passed
  for a 137-byte, three-block packet at expected offset 173.
- Apple M5: an `x{2}` end-to-end search generated an Ed25519 secret key at
  timestamp 1699999969; GnuPG parsed it and reported key ID
  `D3F3B97475E46D99`, whose final two hexadecimal digits satisfy the pattern.
- NVIDIA Tesla T4: CUDA 12.8 built the preserved CUDA/NVRTC backend, selected
  `Tesla T4`, searched 1,024 candidates, generated an Ed25519 secret key, and
  produced a creation timestamp inside the requested candidate range. GnuPG
  parsed the generated packet successfully.
