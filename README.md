## gpg-fingerprint-filter-gpu

Generate an OpenPGP key whose fingerprint matches a specific pattern.

The project supports NVIDIA CUDA on Linux and Metal compute on Apple Silicon.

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
