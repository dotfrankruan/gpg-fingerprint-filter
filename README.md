## gpg-fingerprint-filter-gpu

Generate an OpenPGP key whose fingerprint matches a specific pattern.

It searches on NVIDIA GPUs (CUDA), Apple GPUs (Metal), any Vulkan or
OpenCL device (AMD, Intel, Arm Mali, Qualcomm Adreno, Raspberry Pi VideoCore
VI/VII, ...) or the CPU (scalar or SIMD). It runs on x86_64 and ARM64. See
[Backends](#backends).

### Quick Start

#### Apple Silicon / Metal

Building locally is the recommended option on macOS. It uses the toolchain and
Homebrew libraries installed on the target Mac and is the most reliable path
across macOS and Apple GPU generations:

```sh
brew install pkg-config libgcrypt
xcodebuild -downloadComponent MetalToolchain
make
./gpg-fingerprint-filter-gpu --device-info
```

Tagged releases also provide a prebuilt Apple Silicon archive. It contains both
the executable and the Metal shader library. Install the runtime dependency,
download and unpack the latest build, then create a local ad-hoc signature:

```sh
brew install libgcrypt
curl -fLO https://github.com/dotfrankruan/gpg-fingerprint-filter/releases/latest/download/gpg-fingerprint-filter-gpu-macos-arm64.tar.gz
tar -xzf gpg-fingerprint-filter-gpu-macos-arm64.tar.gz
codesign --force --sign - ./gpg-fingerprint-filter-gpu
./gpg-fingerprint-filter-gpu --device-info
```

The ad-hoc signature is created locally and does not provide Apple Developer ID
identity or notarization. Keep `fingerprint_metal.metallib` beside the
executable.

#### NVIDIA CUDA / Linux

The tagged Linux x86-64 build only needs an NVIDIA driver and glibc 2.38 or
newer (for example Ubuntu 24.04). A driver for CUDA 12.9 (575 or newer) is
the safe choice. On Turing to Blackwell GPUs the search kernel is compiled to
native code for the installed GPU, so older CUDA 12 drivers may also work,
but that has not been tested. libgcrypt 1.12 is built in, so the ML-KEM
key types work without installing libgcrypt.

Releases contain two Linux builds:

- `gpg-fingerprint-filter-gpu-linux-x86_64` has NVRTC built in, so it needs
  no CUDA installation. It is about 110 MB because NVRTC itself is that large.
- `gpg-fingerprint-filter-gpu-linux-x86_64-shared-nvrtc` is a few MB, but
  needs the CUDA 12 NVRTC library (`libnvrtc.so.12`) installed, for example
  from the `cuda-nvrtc-12-9` package.

```sh
curl -fLO https://github.com/dotfrankruan/gpg-fingerprint-filter/releases/latest/download/gpg-fingerprint-filter-gpu-linux-x86_64
chmod +x gpg-fingerprint-filter-gpu-linux-x86_64
./gpg-fingerprint-filter-gpu-linux-x86_64 --device-info
```

To check the GPU results against a CPU reference, and to benchmark, download
`gpg-fingerprint-filter-cuda-tests-linux-x86_64.tar.xz` from the same
release:

```sh
curl -fLO https://github.com/dotfrankruan/gpg-fingerprint-filter/releases/latest/download/gpg-fingerprint-filter-cuda-tests-linux-x86_64.tar.xz
tar -xJf gpg-fingerprint-filter-cuda-tests-linux-x86_64.tar.xz
./cuda-correctness-test
./cuda-benchmark
```

For a search, replace `--device-info` with a fingerprint pattern and output
directory, for example `deadbeef ./keys`.

### Apple Silicon / Metal

Requirements:

- An Apple Silicon Mac with Metal support
- Xcode command-line tools and the Metal Toolchain
- `pkg-config` and `libgcrypt`

Install the Homebrew dependencies and build:

```sh
brew install pkg-config libgcrypt
xcodebuild -downloadComponent MetalToolchain
make
```

Confirm which Metal device is selected and run the deterministic CPU/Metal
correctness test:

```sh
./gpg-fingerprint-filter-gpu --device-info
make test
```

Run a search. The output argument is a directory; it is created with private
permissions if it does not already exist:

```sh
./gpg-fingerprint-filter-gpu deadbeef ./keys
```

On macOS the default threadgroup size is 256. Override it with `-w` when
benchmarking a particular Apple GPU. The repeatable M5 benchmark is available
as:

```sh
make benchmark
# or choose candidates per dispatch and measured iterations
./metal-benchmark 67108864 3
```

The executable loads `fingerprint_metal.metallib` from its own directory, so
the program can be launched from a different working directory as long as the
two build outputs remain together.

If `metal` reports that the Metal Toolchain is missing even though Xcode is
installed, rerun `xcodebuild -downloadComponent MetalToolchain`.

### NVIDIA CUDA / Linux

The original CUDA/NVRTC backend remains the default on non-macOS systems. With
CUDA and `libgcrypt` development files installed, build with:

```sh
make
```

`make STATIC_NVRTC=1` links NVRTC statically, as the release build does.

The command-line interface is shared by both backends.

On an NVIDIA machine, `make test` checks GPU results against a CPU reference,
and `make benchmark` measures hashes per second for the ed25519, cv25519,
nistp256, mlkem768x25519 and mlkem768x25519-gnupg key types at several
thread block sizes. `tools/cuda-benchmark-compare.sh` runs the same
benchmark on the original backend for comparison. `make host-test` runs the
search kernel on the CPU and needs no GPU. See
[docs/cuda-backend.md](docs/cuda-backend.md) for how the backend works.

### Continuous Integration and Releases

GitHub Actions compiles the Metal backend on an Apple Silicon macOS runner and
performs a compile/link check for the CUDA backend in NVIDIA's CUDA development
container. GitHub-hosted runners do not provide an NVIDIA GPU, so CUDA kernels
are not executed on a GPU there. Instead, CI runs the CUDA search kernel as
plain C++ against a CPU reference (`make host-test`), and compiles it with
NVRTC for Turing to Blackwell, failing on register spills. GPU correctness
and benchmarks still require real NVIDIA hardware.

Every successful workflow run stores both builds as 14-day artifacts. Pushing
a tag whose name begins with `v`, such as `v1.0.0`, creates a GitHub Release and
attaches both packaged builds automatically.

### Usage

```
$ ./gpg-fingerprint-filter-gpu --help
  gpg-fingerprint-filter-gpu [OPTIONS] <pattern> <output>

  <pattern>                   Key pattern to match, for example 'X{8}|(AB){4}'
  <output>                    Save the secret key(s) to this folder
  -a, --algorithm <ALGO>      PGP key algorithm [default: rsa]
  -b, --base-time <N>         Base key timestamp in UNIX epoch [default: now]
  -t, --time-offset <N>       Max key timestamp offset in seconds [default: 15552000]
  -w, --thread-per-block <N>  GPU threads per block/threadgroup
  -j, --gpg-thread <N>        Number of threads to generate keys [default: # of CPUs]
  -m, --batch-mode <Y/N>      Continue after a match is found [default: N]
      --backend <NAME>        Search backend [default: auto]; see --list-backends
      --device <N>            Device index within the backend [default: 0]
      --list-backends         List the backends in this build and their devices
      --device-info           Initialize the backend and print the selected device
      --benchmark [SECONDS]   Measure key generation and GPU speed for every algorithm
  -h, --help
```

### Backends

| Backend | Hardware | Notes |
|---|---|---|
| `cuda` | NVIDIA GPUs (Turing and newer) | Linux x86_64 and aarch64 |
| `metal` | Apple GPUs | macOS |
| `vulkan` | Any Vulkan 1.1 GPU: AMD, Intel, NVIDIA, Arm Mali, Adreno, Raspberry Pi 4/5 (VideoCore VI/VII via Mesa v3dv) | loads `libvulkan.so.1` at run time |
| `opencl` | Any OpenCL 1.2 device | loads `libOpenCL.so.1` at run time |
| `cpu-simd` (or `cpu`) | All CPU cores, widest vector unit: AVX-512, AVX2 or SSE2 on x86_64, NEON on ARM64 | always included |
| `cpu-scalar` | All CPU cores, one candidate at a time | always included |

`--backend auto`, the default, uses the first backend in this order that
initializes: CUDA, Metal, Vulkan, OpenCL, then the CPU. In auto mode, Vulkan
and OpenCL skip devices that only emulate a GPU on the CPU (lavapipe, PoCL),
because `cpu-simd` is faster. Use `--backend vulkan` or `--backend opencl` to
use those devices anyway. `--list-backends` shows what is available and the
device numbers for `--device`.

`-w` is the workgroup size for GPU backends, reduced to the device limit
where needed (VideoCore allows at most 256). The CPU backends ignore it.

Releases contain three Linux builds per architecture (x86_64 and aarch64):

- `gpg-fingerprint-filter-gpu-linux-<arch>`: all backends, with NVRTC built
  in. It loads the NVIDIA driver only when the CUDA backend is used, so it
  also runs on machines without one.
- `...-shared-nvrtc`: the same, but it also needs `libnvrtc.so.12`.
- `...-portable`: Vulkan, OpenCL and CPU only. It needs no NVIDIA software,
  so use this on a Raspberry Pi, or on AMD, Intel or Arm machines.

To build with a different set of backends, pass `BACKENDS`:

```sh
make BACKENDS="vulkan opencl cpu"          # e.g. on a Raspberry Pi
make BACKENDS="cuda vulkan opencl cpu"     # what the Linux release uses
```

Vulkan needs the Vulkan headers and `glslangValidator` to build (Debian and
Ubuntu: `libvulkan-dev glslang-tools`). OpenCL needs nothing extra to build.
At run time, install a driver: `mesa-vulkan-drivers` (which includes v3dv
for the Raspberry Pi, RADV and ANV), or your vendor's OpenCL ICD.

`make cpu-test` checks the CPU backends against a CPU reference.
`./backend-correctness-test <backend> [device]` does the same for any backend.

### Benchmark

`--benchmark` measures every key algorithm, or only the one given with `-a`,
using the same GPU backend and `-t`, `-w` and `-j` settings as a search:

```sh
./gpg-fingerprint-filter-gpu --benchmark            # 3 s per phase
./gpg-fingerprint-filter-gpu --benchmark 10 -a mlkem768x25519-gnupg -w 256
```

For each algorithm it prints:

- **keygen keys/s:** keys generated per second on the CPU by `-j` threads.
- **GPU search keys/s and hashes/s:** how fast the GPU tests every candidate
  timestamp of a pre-generated key. This includes the upload and readback.
- **combined hashes/s:** the speed a real search reaches, which is whichever
  of the two is slower. The last column says which one limits it. For RSA it
  is usually key generation.

During the run, the pattern is the full fingerprint of one key at a known
timestamp. Every GPU result is checked against a CPU fingerprint, and a
wrong result is reported as `GPU RESULT MISMATCH` (exit code 1).

Use `./gpg-fingerprint-filter-gpu --help` to see platform-specific defaults.

### Pattern

- Only matches end part of a string.
- A hex digit means itself.
- Other Latin alphabets (`g` to `z`) are to match any hex digit.
- `{N}` to repeat previous digit or group for N times.
- `(PATTERN)` a group pattern.
- Use `|` to split multiple patterns.

Examples:

- `deadbeef` equals to regex `deadbeef$`
- `x{8}` equals to regex `([0-9a-f])\1{7}$`
- `(xy){4}` equals to regex `([0-9a-f][0-9a-f])\1{3}$`
- `xxxxa{4}` equals to regex `([0-9a-f])\1{3}aaaa$`

### ML-KEM (Post-Quantum) Keys

There are two ML-KEM-768+X25519 options. Both write the same kind of key
file, a v4 ML-KEM-768+X25519 key (algorithm 35 from
[RFC 9980](https://www.rfc-editor.org/rfc/rfc9980)). They differ in which
fingerprint the search matches:

- `-a mlkem768x25519-gnupg`: use this with GnuPG. The pattern is matched
  against the fingerprint the key gets after GnuPG adds it as a subkey (see
  Merge Key below). GnuPG stores it as its own v5 Kyber subkey, and v5
  fingerprints are 64 hex digits long, so patterns can be up to 64 digits.
- `-a mlkem768x25519`: the pattern is matched against the RFC 9980 v4
  fingerprint (40 hex digits). Use this with OpenPGP software that keeps RFC
  9980 keys as they are. GnuPG changes the fingerprint of these keys when it
  adds them as subkeys.

Notes:

- Building from source needs libgcrypt 1.12.0 or newer for these options.
  With an older libgcrypt the program still builds, but these options exit
  with an error. The prebuilt Linux and macOS binaries support them.
- Importing the key file needs GnuPG 2.5.24 or newer. The
  `mlkem768x25519-gnupg` workflow was tested with GnuPG 2.5.25.
- Right after import, GnuPG lists the key with its v4 fingerprint. The
  fingerprint you searched for appears on the subkey once it is merged.
- The key packet is about 1.2 KB, so each candidate hashes 20 blocks instead
  of the 5 SHA-1 blocks needed for RSA-2048. Expect a lower search speed.

### Key Generation Speed

Each key is tested at every timestamp in the `-t` range on the GPU, so a fast
GPU needs many new keys per second. libgcrypt's strongest random level
(`GCRY_VERY_STRONG_RANDOM`, the one it uses for long-term keys) collects new
entropy for every byte under a global lock. That delivers only about 350
secrets per second in total, however many `-j` threads ask.

For the ECC key types (ed25519, cv25519, nistp256/384/521) and both ML-KEM
types, each key thread therefore draws a 32-byte master secret at
`GCRY_VERY_STRONG_RANDOM` for every 1,024 keys. It derives each key's secret
from that master with the SP 800-108 counter-mode KDF using HMAC-SHA256
(`key_secret_stream.cpp`). Every derived secret has the same 256-bit
security as the master, the master is wiped when replaced, and libgcrypt
still computes every public key. `make keygen-test` checks that the
resulting key pairs are byte-identical to `gcry_pk_genkey` output.

On an 8-core machine this raises key generation from about 330 to
13,000–28,000 keys per second, depending on the curve. RSA keys still come
from `gcry_pk_genkey`, where the prime search is the main cost. For RSA,
a larger `-t` tests more timestamps per key.

### Import Key

Import the generated private key:

```
$ gpg --allow-non-selfsigned-uid --import private.pgp
```

The private key file doesn't have a self-signed UID on it. GPG will display `NONAME` as the default UID.
You need to add a valid UID and remove the default one to make the key usable:

```
$ gpg --edit-key <KEY_FINGERPRINT>
gpg> adduid
Real name: Your Name Here
Email address: your_email@example.com
......
gpg> uid 1
gpg> deluid
gpg> save
```

### Merge Key

Since cv25519 cannot be used as primary key, you need to merge the generated key with an existing key:

Reference: https://security.stackexchange.com/questions/32935/migrating-gpg-master-keys-as-subkeys-to-new-master-key

TLDR:

1. Primary key should be created earlier than subkey. 
2. To persevere the subkey fingerprint, you need perserve the subkey creation time.

```
gpg -k --with-colons
gpg --with-keygrip -k
gpg --expert --faked-system-time="[sub key timestamp]\!" --ignore-time-conflict --edit-key [master key id]
addkey
13 (existing key)
```

For `mlkem768x25519-gnupg` keys the steps are the same. The sub key timestamp
is the first part of the generated file name (it is also printed when the
match is found). GnuPG shows two keygrips for the imported ML-KEM key,
separated by a comma. Enter both, exactly as printed, when `addkey` asks for
the keygrip. Afterwards the new subkey has the fingerprint you searched for.
