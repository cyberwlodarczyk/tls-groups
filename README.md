# TLS Groups

## Introduction

This repository contains the implementation of selected TLS groups, also called key agreement mechanisms, along with their performance benchmarks. It is a relatively simple wrapper on top of the OpenSSL `EVP_PKEY_*` API and supports standard elliptic curve groups as well as the post-quantum ones. Because of ML-KEM, the required OpenSSL version is 3.5 or higher.

### Supported groups

- secp256r1, secp384r1, secp521r1 ([RFC 9846](https://www.rfc-editor.org/info/rfc9846/))
- x25519, x448 ([RFC 9846](https://www.rfc-editor.org/info/rfc9846/))
- MLKEM512, MLKEM768, MLKEM1024 ([draft-ietf-tls-mlkem-11](https://datatracker.ietf.org/doc/html/draft-ietf-tls-mlkem-11))
- SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024 ([RFC 10024](https://www.rfc-editor.org/info/rfc10024/))

## Compilation

To compile the source code and the binaries, `make` and OpenSSL are required. The targets are `build` (default), `test` and `perf` for compilation, testing and performance measurements, respectively. Three variables can be used to alter the compilation process:

- `CC` - specify a C compiler (default: `gcc`).
- `CFLAGS` - extend or override compilation flags defined in `Makefile`.
- `LDFLAGS` - specify linker flags.

### Examples

`make` - use system OpenSSL build (default).

`CFLAGS="-I/opt/openssl-3.5.9/include" LDFLAGS="-L/opt/openssl-3.5.9/lib64 -Wl,-rpath,/opt/openssl-3.5.9/lib64" make` - use custom OpenSSL build.

## Benchmarks

The recommended and probably simplest approach to obtain accurate benchmarks on Linux is to use the `cset` tool. After compiling the code with `make`:

1. Enable high performance mode on your machine (on Ubuntu: Settings - Power - Power Mode - Performance).
2. Shield CPU core with `sudo cset shield --cpu=[CPU]`.
3. Run benchmarks with `sudo cset shield --exec make perf`.
4. Reset shielding with `sudo cset shield --reset`.

### Results

The following table presents benchmarks in microseconds on a machine with an 11th Gen Intel Core i5 2.4GHz running Ubuntu 22.04, averaged over 10000 runs with 100 warm-up runs. Three functions that reflect the TLS key exchange were benchmarked:

- **`create_req`** - ML-KEM key generation and/or ECDHE key generation.
- **`process_req`** - ML-KEM encapsulation and/or ECDHE key generation with shared secret derivation.
- **`process_res`** - ML-KEM decapsulation and/or ECDHE shared secret derivation.

|                    | `create_req` | `process_req` | `process_res` |
| ------------------ | ------------ | ------------- | ------------- |
| secp256r1          | 17.03µs      | 69.32µs       | 52.18µs       |
| secp384r1          | 745.60µs     | 1478.58µs     | 736.03µs      |
| secp521r1          | 1764.20µs    | 3490.48µs     | 1735.39µs     |
| x25519             | 27.76µs      | 58.97µs       | 30.51µs       |
| x448               | 178.33µs     | 318.44µs      | 140.44µs      |
| MLKEM512           | 23.44µs      | 25.33µs       | 23.21µs       |
| MLKEM768           | 34.30µs      | 36.74µs       | 30.41µs       |
| MLKEM1024          | 51.44µs      | 52.88µs       | 39.81µs       |
| SecP256r1MLKEM768  | 52.88µs      | 109.41µs      | 83.22µs       |
| X25519MLKEM768     | 62.38µs      | 96.22µs       | 61.28µs       |
| SecP384r1MLKEM1024 | 807.28µs     | 1535.13µs     | 770.39µs      |
