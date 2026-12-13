# libfaest

A fast C implementation of [FAEST](https://faest.info) 3.0, the post-quantum signature scheme built on AES.

It supports all the parameter sets, picks the fastest code for the CPU at runtime, and has a small API in the style of [libaegis](https://github.com/aegis-aead/libaegis).

## Parameter sets

Sizes are in bytes.
The `s` variants have smaller signatures, the `f` variants sign and verify faster, and the `em` variants (Even-Mansour) are faster still, with smaller signatures.

| Variant | NIST level | Public key | Secret key | Signature |
| --- | --- | --- | --- | --- |
| `faest128s` | 1 | 32 | 32 | 4066 |
| `faest128f` | 1 | 32 | 32 | 5170 |
| `faest192s` | 3 | 48 | 40 | 9410 |
| `faest192f` | 3 | 48 | 40 | 11738 |
| `faest256s` | 5 | 48 | 48 | 16626 |
| `faest256f` | 5 | 48 | 48 | 20856 |
| `faestem128s` | 1 | 32 | 32 | 3466 |
| `faestem128f` | 1 | 32 | 32 | 4170 |
| `faestem192s` | 3 | 48 | 48 | 7874 |
| `faestem192f` | 3 | 48 | 48 | 9818 |
| `faestem256s` | 5 | 64 | 64 | 14554 |
| `faestem256f` | 5 | 64 | 64 | 18084 |

## Performance

![FAEST implementations](img/faest-implementations.svg)

![Post-quantum signatures](img/pq-signatures.svg)

Mean times over distinct messages, on one core of a Ryzen 7 7700 (Zen 4) at a fixed 3.8 GHz, for the fastest variant of each scheme.
The other FAEST implementations are [zig-faest](https://github.com/jedisct1/zig-faest), the FAEST team's [faest-arch-opt](https://github.com/faest-sign/faest-arch-opt), and the Rust crate [faest](https://crates.io/crates/faest), which implements version 2 of FAEST.
UOV-Is comes from [pqov](https://github.com/pqov/pqov) (its GFNI build), FN-DSA-512 from the Rust crate [fn-dsa](https://crates.io/crates/fn-dsa), and ML-DSA-44 from the Rust crate [ml-dsa](https://crates.io/crates/ml-dsa), which was faster here than OpenSSL 3.5.

## Building

With Zig:

```sh
zig build -Drelease
```

The library and the headers go to `zig-out`.
Add `-Dlinkage=dynamic` for a shared library.
`zig build test -Drelease` runs the tests.

With CMake:

```sh
mkdir build && cd build
cmake -DCMAKE_INSTALL_PREFIX=/install/prefix ..
make install
```

Add `-DBUILD_SHARED_LIBS=On` for a shared library.

You can also add the `.c` files of `src` to your own project, with `src/include` in the include path.

## Usage

Include `<faest.h>`.
The library picks its implementation when it is loaded; `faest_init()` does it explicitly, and `faest_implementation_name()` tells which one it uses.

```c
#include <faest.h>
#include <stdio.h>

int main(void) {
    uint8_t seed[faest128f_SEEDBYTES]; /* fill with a secure random generator */
    uint8_t pk[faest128f_PUBLICKEYBYTES], sk[faest128f_SECRETKEYBYTES];
    uint8_t sig[faest128f_SIGBYTES];
    const uint8_t msg[] = "hello";

    faest_init();
    printf("using %s\n", faest_implementation_name());

    faest128f_keypair(pk, sk, seed);
    if (faest128f_sign(sig, msg, sizeof msg, sk, NULL) != 0) {
        return 1;
    }
    if (faest128f_verify(sig, msg, sizeof msg, pk) != 0) {
        return 1; /* invalid signature */
    }
    return 0;
}
```

The last argument of `faest128f_sign()` is optional randomness (`faest128f_NOISEBYTES` bytes): with `NULL`, signatures are deterministic.

For a message that comes in pieces:

```c
faest128f_state st;

if (faest128f_sign_init(&st, sk) != 0) { /* the key is not valid */ }
faest128f_sign_update(&st, part1, part1_len);
faest128f_sign_update(&st, part2, part2_len);
if (faest128f_sign_final(&st, sig, NULL) != 0) { /* out of memory */ }

faest128f_verify_init(&st, pk);
faest128f_verify_update(&st, part1, part1_len);
faest128f_verify_update(&st, part2, part2_len);
if (faest128f_verify_final(&st, sig) != 0) { /* invalid signature */ }
```

Every parameter set has the same functions, with its own prefix and sizes: see `src/include/faest128f.h` for the documentation of each one.

A FAEST secret key is the input of the one-way function followed by an AES key whose two low bits must not both be set.
Keys from `faestXXX_keypair()` are always valid; for keys that come from elsewhere, `faestXXX_sk_to_pk()`, `faestXXX_sign()` and `faestXXX_sign_init()` return -1 when they are not.

## Supported CPUs

The library uses the AES and carry-less multiplication instructions of the CPU when it has them:

| Implementation | Needs | For example |
| --- | --- | --- |
| `avx512` | AVX-512 (F, BW, DQ, VL, VBMI, VBMI2), VAES, VPCLMULQDQ, GFNI | Zen 4 and later, Ice Lake and later |
| `vaes_avx2` | AVX2, VAES, VPCLMULQDQ | Zen 3, Alder Lake and later |
| `aesni_avx512` | AVX-512 (F, BW, DQ, VL), AES-NI, PCLMULQDQ | Skylake-SP, Cascade Lake |
| `aesni` | AVX2, AES-NI, PCLMULQDQ | Haswell to Comet Lake, Zen 1 and 2 |
| `neon_sha3` | ARMv8 AES, PMULL and SHA3 | Apple M1 and later, Graviton 3 and later |
| `neon_aes` | ARMv8 AES and PMULL | Graviton 2, Cortex-A72 to A78 |
| `soft` | nothing | everything else |

The fast implementations need GCC or Clang.

## Security

Key generation and signing run in constant time on every implementation: no branch or memory address depends on secret data.
AES runs on the CPU's instructions or on a bitsliced circuit, and secret bits select values through masks.
`zig build ctgrind` checks this with valgrind.

Verification only handles public data, so the portable implementation uses a faster table-based AES there.

The secret parts of the memory used for signing are wiped before the functions return.
Public data is not wiped.

Signing and verifying allocate a work area of 0.25 to 0.75 MB, and use up to about 100 KB of stack, so threads that sign need stacks of at least 256 KB.

## License

MIT.
The software AES of the portable implementation comes from libsodium (ISC license).
