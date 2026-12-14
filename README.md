# libfaest

A fast C implementation of [FAEST](https://faest.info) 3.0, the post-quantum signature scheme built on AES.

It supports all the parameter sets, picks the fastest code for the CPU at runtime, and has a small, simple API.

Like UOV, FAEST is a [third-round candidate](https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures) in NIST's search for additional post-quantum signatures.

Its public keys are just 32 to 64 bytes, and it can sign much faster than hash-based signature schemes.

It relies on well-studied primitives (AES and hash functions) rather than the multivariate or lattice assumptions behind UOV, FN-DSA and ML-DSA, making it a good hedge against future quantum or AI-assisted breakthroughs.

## Parameter sets

Sizes are in bytes.

The `s` variants have smaller signatures, the `f` variants sign and verify faster, and the `em` variants (Even-Mansour) are faster still, with smaller signatures.

| Variant       | NIST level | Public key | Secret key | Signature |
| ------------- | ---------- | ---------- | ---------- | --------- |
| `faest128s`   | 1          | 32         | 32         | 4066      |
| `faest128f`   | 1          | 32         | 32         | 5170      |
| `faest192s`   | 3          | 48         | 40         | 9410      |
| `faest192f`   | 3          | 48         | 40         | 11738     |
| `faest256s`   | 5          | 48         | 48         | 16626     |
| `faest256f`   | 5          | 48         | 48         | 20856     |
| `faestem128s` | 1          | 32         | 32         | 3466      |
| `faestem128f` | 1          | 32         | 32         | 4170      |
| `faestem192s` | 3          | 48         | 48         | 7874      |
| `faestem192f` | 3          | 48         | 48         | 9818      |
| `faestem256s` | 5          | 64         | 64         | 14554     |
| `faestem256f` | 5          | 64         | 64         | 18084     |

## Performance

![FAEST implementations](img/faest-implementations.svg)

![Post-quantum signatures](img/pq-signatures.svg)

Mean times over distinct messages, for the fastest variant of each scheme.

Benchmarked implementations (for UOV, FN-DSA and ML-DSA I chose the fastest implementation I could find): [zig-faest](https://github.com/jedisct1/zig-faest), [faest-arch-opt](https://github.com/faest-sign/faest-arch-opt), [faest](https://crates.io/crates/faest), [pqov](https://github.com/pqov/pqov), [fn-dsa](https://crates.io/crates/fn-dsa) and [ml-dsa](https://crates.io/crates/ml-dsa).

Choosing a PQ signature scheme is all about trade-offs. Here are the public key and signature sizes for these schemes:

| Scheme        | Public key (bytes)                   | Signature (bytes) |
| ------------- | ------------------------------------ | ----------------: |
| UOV-Is        | 66,576 compressed / 412,160 expanded |                96 |
| FN-DSA-512    | 897                                  |               666 |
| ML-DSA-44     | 1,312                                |             2,420 |
| FAEST-EM-128f | 32                                   |             4,170 |
| FAEST-EM-128s | 32                                   |             3,466 |

## Building

With Zig:

```sh
zig build -Drelease
```

The library and the headers go to `zig-out`.

Add `-Dlinkage=dynamic` for a shared library.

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

int main(void)
{
    uint8_t       seed[faest128f_SEEDBYTES]; /* fill with a secure random generator */
    uint8_t       pk[faest128f_PUBLICKEYBYTES], sk[faest128f_SECRETKEYBYTES];
    uint8_t       sig[faest128f_SIGBYTES];    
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

if (faest128f_sign_init(&st, sk) != 0) {
    /* the key is not valid */
}

faest128f_sign_update(&st, part1, part1_len);

faest128f_sign_update(&st, part2, part2_len);

if (faest128f_sign_final(&st, sig, NULL) != 0) {
    /* out of memory */
}

faest128f_verify_init(&st, pk);

faest128f_verify_update(&st, part1, part1_len);

faest128f_verify_update(&st, part2, part2_len);

if (faest128f_verify_final(&st, sig) != 0) {
    /* invalid signature */
}
```

Every parameter set has the same functions, with its own prefix and sizes: see `src/include/faest128f.h` for the documentation of each one.

For long messages, each parameter set also provides `*_sign_turboshake()`, `*_verify_turboshake()`, `*_sign_init_turboshake()` and `*_verify_init_turboshake()`.

They use RFC 9861 TurboSHAKE instead of SHAKE for the message digest, and reuse the regular `*_update()` and `*_final()` functions. Non-standard, but about 2x faster with the same practical security.

A FAEST secret key is the input of the one-way function followed by an AES key whose two low bits must not both be set.

Keys from `faestXXX_keypair()` are always valid; for keys that come from elsewhere, `faestXXX_sk_to_pk()`, `faestXXX_sign()`, `faestXXX_sign_init()` and their `_turboshake` variants return -1 when they are not.
