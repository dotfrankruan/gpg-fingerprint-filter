## gpg-fingerprint-filter-gpu

Generate an OpenPGP key whose fingerprint matches a specific pattern.

The project supports NVIDIA CUDA on Linux and Metal compute on Apple Silicon.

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

With a compatible NVIDIA driver, CUDA 12 runtime including NVRTC, and
`libgcrypt` installed, the tagged Linux x86-64 build can be downloaded and run
directly:

```sh
curl -fLO https://github.com/dotfrankruan/gpg-fingerprint-filter/releases/latest/download/gpg-fingerprint-filter-gpu-linux-x86_64
chmod +x gpg-fingerprint-filter-gpu-linux-x86_64
./gpg-fingerprint-filter-gpu-linux-x86_64 --device-info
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

The command-line interface is shared by both backends.

### Continuous Integration and Releases

GitHub Actions compiles the Metal backend on an Apple Silicon macOS runner and
performs a compile/link check for the CUDA backend in NVIDIA's CUDA development
container. GitHub-hosted runners do not provide an NVIDIA GPU, so CUDA kernels
are not executed there. Runtime correctness and benchmarks still require real
Apple or NVIDIA GPU hardware.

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
      --device-info           Initialize the GPU backend and print the device
  -h, --help
```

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

`-a mlkem768x25519` generates a v4 ML-KEM-768+X25519 composite encryption key
(algorithm 35 from [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980)). The
secret key file stores the X25519 secret key and the 64-byte ML-KEM seed, as
the RFC requires.

- The build needs libgcrypt 1.12.0 or newer. With an older libgcrypt the
  program still builds, but `-a mlkem768x25519` exits with an error.
- The key packet is about 1.2 KB, so each candidate hashes 20 SHA-1 blocks
  instead of the 5 needed for RSA-2048. Expect a lower search speed.
- Like cv25519, this is an encryption-only key. It has to become a subkey of
  an existing primary key (see Merge Key below).
- GnuPG 2.5.24 and later can import the generated file and show the expected
  fingerprint. However, the GnuPG `addkey` "existing key" option re-encodes
  the key material as a GnuPG v5 Kyber subkey (algorithm 8). That changes the
  fingerprint. To keep the fingerprint you found, bind the key as a subkey
  with a tool that supports RFC 9980 v4 keys.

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
