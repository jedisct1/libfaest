#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../faest/sign.h"
#include "../faest/soft_aes.h"
#include "faest.h"
#include "vectors.h"

static int failures = 0;

#define CHECK(COND, ...)                                \
    do {                                                \
        if (!(COND)) {                                  \
            printf("FAIL %s:%d: ", __FILE__, __LINE__); \
            printf(__VA_ARGS__);                        \
            printf("\n");                               \
            failures++;                                 \
        }                                               \
    } while (0)

static size_t
unhex(uint8_t *out, const char *hex)
{
    size_t n = strlen(hex) / 2, i;

    for (i = 0; i < n; i++) {
        unsigned v;

        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (uint8_t) v;
    }
    return n;
}

typedef struct sha256 {
    uint32_t h[8];
    uint8_t  buf[64];
    uint64_t len;
} sha256;

static uint32_t
ror32(uint32_t x, int n)
{
    return (x >> n) | (x << (32 - n));
}

static void
sha256_block(sha256 *s, const uint8_t *p)
{
    static const uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    };
    uint32_t w[64], a, b, c, d, e, f, g, h;
    int      i;

    for (i = 0; i < 16; i++) {
        w[i] = (uint32_t) p[4 * i] << 24 | (uint32_t) p[4 * i + 1] << 16 |
               (uint32_t) p[4 * i + 2] << 8 | p[4 * i + 3];
    }
    for (i = 16; i < 64; i++) {
        const uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);

        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4], f = s->h[5], g = s->h[6],
    h = s->h[7];
    for (i = 0; i < 64; i++) {
        const uint32_t t1 =
            h + (ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i];
        const uint32_t t2 =
            (ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));

        h = g, g = f, f = e, e = d + t1, d = c, c = b, b = a, a = t1 + t2;
    }
    s->h[0] += a, s->h[1] += b, s->h[2] += c, s->h[3] += d, s->h[4] += e, s->h[5] += f,
        s->h[6] += g, s->h[7] += h;
}

static void
sha256_init(sha256 *s)
{
    static const uint32_t iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };

    memcpy(s->h, iv, sizeof iv);
    s->len = 0;
}

static void
sha256_update(sha256 *s, const uint8_t *in, size_t n)
{
    while (n > 0) {
        s->buf[s->len % 64] = *in++;
        s->len++;
        n--;
        if (s->len % 64 == 0) {
            sha256_block(s, s->buf);
        }
    }
}

static void
sha256_final(sha256 *s, uint8_t out[32])
{
    const uint64_t bits = s->len * 8;
    uint8_t        pad  = 0x80, len[8];
    int            i;

    sha256_update(s, &pad, 1);
    pad = 0;
    while (s->len % 64 != 56) {
        sha256_update(s, &pad, 1);
    }
    for (i = 0; i < 8; i++) {
        len[i] = (uint8_t) (bits >> (56 - 8 * i));
    }
    sha256_update(s, len, 8);
    for (i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t) (s->h[i] >> 24), out[4 * i + 1] = (uint8_t) (s->h[i] >> 16);
        out[4 * i + 2] = (uint8_t) (s->h[i] >> 8), out[4 * i + 3] = (uint8_t) s->h[i];
    }
}

typedef struct drbg {
    uint8_t key[32];
    uint8_t v[16];
} drbg;

static void
drbg_keystream(drbg *d, uint8_t *out, size_t n)
{
    uint32_t w[60];

    soft_expand_key(w, d->key, 8, 4, 0);
    while (n > 0) {
        uint8_t blk[16];
        size_t  m = n < 16 ? n : 16;
        int     i;

        for (i = 15; i >= 0; i--) {
            if (++d->v[i] != 0) {
                break;
            }
        }
        memcpy(blk, d->v, 16);
        soft_rijndael_encrypt(w, 8, 4, blk);
        memcpy(out, blk, m);
        out += m;
        n -= m;
    }
}

static void
drbg_update(drbg *d, const uint8_t provided[48])
{
    uint8_t t[48];
    int     i;

    drbg_keystream(d, t, 48);
    for (i = 0; i < 48; i++) {
        t[i] ^= provided != NULL ? provided[i] : 0;
    }
    memcpy(d->key, t, 32);
    memcpy(d->v, t + 32, 16);
}

static void
drbg_init(drbg *d, const uint8_t seed[48])
{
    memset(d, 0, sizeof *d);
    drbg_update(d, seed);
}

static void
drbg_fill(drbg *d, uint8_t *out, size_t n)
{
    drbg_keystream(d, out, n);
    drbg_update(d, NULL);
}

static const faest_params *const all_params[] = {
    &faest_params_128s,    &faest_params_128f,    &faest_params_192s,    &faest_params_192f,
    &faest_params_256s,    &faest_params_256f,    &faest_params_em_128s, &faest_params_em_128f,
    &faest_params_em_192s, &faest_params_em_192f, &faest_params_em_256s, &faest_params_em_256f,
};

static uint8_t sig[21000];

static const faest_params *
params_by_name(const char *name)
{
    unsigned i;

    for (i = 0; i < sizeof all_params / sizeof all_params[0]; i++) {
        if (strcmp(all_params[i]->name, name) == 0) {
            return all_params[i];
        }
    }
    abort();
}

static void
sign_message(const faest_params *p, const uint8_t *sk, const uint8_t *pk, const uint8_t *m,
             size_t mlen, const uint8_t *rho, size_t rho_len)
{
    faest_hash_state h;

    faest_hash_init(&h, p->lambda);
    faest_hash_update(&h, pk, p->pk_length);
    faest_hash_update(&h, m, mlen);
    CHECK(faest_generic_sign(p, sig, &h, sk, pk, rho, rho_len) == 0, "%s: signing failed", p->name);
}

static int
verify_message(const faest_params *p, const uint8_t *pk, const uint8_t *m, size_t mlen)
{
    faest_hash_state h;

    faest_hash_init(&h, p->lambda);
    faest_hash_update(&h, pk, p->pk_length);
    faest_hash_update(&h, m, mlen);
    return faest_generic_verify(p, sig, &h, pk);
}

static void
test_signature_vectors(const int fast_only)
{
    uint8_t  msg[256], rho[16], sk[64], pk[64], want[64], got[32];
    size_t   mlen = unhex(msg, tv_message);
    unsigned i;

    unhex(rho, tv_rho);
    for (i = 0; i < sizeof test_vectors / sizeof test_vectors[0]; i++) {
        const faest_params *p = params_by_name(test_vectors[i].name);
        sha256              s;

        if (fast_only && p->name[strlen(p->name) - 1] == 's') {
            continue;
        }
        unhex(sk, test_vectors[i].sk);
        unhex(want, test_vectors[i].pk);
        memcpy(pk, sk, p->sk_length);
        CHECK(faest_generic_pk(p, pk, pk) == 0 && memcmp(pk, want, p->pk_length) == 0,
              "%s: public key", p->name);
        sign_message(p, sk, pk, msg, mlen, rho, sizeof rho);
        sha256_init(&s);
        sha256_update(&s, sig, p->sig_length);
        sha256_final(&s, got);
        unhex(want, test_vectors[i].signature_sha256);
        CHECK(memcmp(got, want, 32) == 0, "%s: signature vector", p->name);
        CHECK(verify_message(p, pk, msg, mlen) == 0, "%s: the signature vector does not verify",
              p->name);
        sig[p->sig_length / 2] ^= 1;
        CHECK(verify_message(p, pk, msg, mlen) != 0, "%s: a modified signature verifies", p->name);
    }
}

static void
test_known_answers(void)
{
    unsigned i, e;

    for (i = 0; i < sizeof test_vectors / sizeof test_vectors[0]; i++) {
        const faest_params *p = params_by_name(test_vectors[i].name);
        uint8_t             entropy[48], want[32], got[32];
        drbg                requests;
        sha256              s;
        unsigned            j;

        for (j = 0; j < 48; j++) {
            entropy[j] = (uint8_t) j;
        }
        drbg_init(&requests, entropy);
        sha256_init(&s);
        for (e = 0; e < 10; e++) {
            uint8_t seed[48], msg[330], sk[64], pk[64], rho[32];
            drbg    d;

            drbg_fill(&requests, seed, 48);
            drbg_fill(&requests, msg, 33 * (e + 1));
            drbg_init(&d, seed);
            do {
                drbg_fill(&d, sk + p->owf_input_length, p->lambda_bytes);
            } while ((sk[p->owf_input_length] & 3) == 3);
            drbg_fill(&d, sk, p->owf_input_length);
            drbg_fill(&d, rho, p->lambda_bytes);
            CHECK(faest_generic_pk(p, pk, sk) == 0, "%s: key", p->name);
            sign_message(p, sk, pk, msg, 33 * (e + 1), rho, p->lambda_bytes);
            sha256_update(&s, sig, p->sig_length);
        }
        sha256_final(&s, got);
        unhex(want, test_vectors[i].kat_sha256);
        CHECK(memcmp(got, want, 32) == 0, "%s: known answers", p->name);
    }
}

static void
test_turboshake_vectors(void)
{
    static const struct {
        unsigned    lambda;
        size_t      inlen;
        size_t      outlen;
        const char *tail_hex;
    } cases[] = {
        { 128, 0, 32, "1e415f1c5983aff2169217277d17bb538cd945a397ddec541f1ce41af2c1b74c" },
        { 128, 167, 32, "895e142c96269722e14958a4e74055b823472e3a10139241a1a76ec968a4d509" },
        { 128, 168, 32, "ed5bf22a6a67e3cfe1d1f974a9dee10da9da2fe264f55359ec56c16541ac5456" },
        { 128, 512, 200, "67b0149911c892a2c64a579a6e14be52f04319e9073c5b865d6280bc5ea1dd67" },
        { 256, 0, 64,
          "367a329dafea871c7802ec67f905ae13c57695dc2c6663c61035f59a18f8e7db"
          "11edc0e12e91ea60eb6b32df06dd7f002fbafabb6e13ec1cc20d995547600db0" },
        { 256, 135, 64,
          "5668caf6d93dccbdd324711e3696c5b16b0be1184e3a1c9e0cfe6d0229d7b242"
          "8ccc694d4407f1dafb514f50c26f6a6fe8d1a2c09449413f7eeb3579be011e71" },
        { 256, 136, 64,
          "af5803695cea12bf3775af89d2d178f8cc846140b4a029ecca85f3ece9f50f30"
          "753a6687d226f3db8bf0823cce510553c56832a87240a4b3bfab340a7a5df352" },
        { 256, 512, 200, "3c37646d0349e201f651b50bbc64d875b8ab00f559ec51017feafef9bbb9cff9" },
    };
    uint8_t  msg[512], out[200], want[64];
    unsigned i, pieces;

    for (i = 0; i < sizeof msg; i++) {
        msg[i] = (uint8_t) (i % 251);
    }
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        const size_t inlen = cases[i].inlen, outlen = cases[i].outlen;
        const size_t n = unhex(want, cases[i].tail_hex);

        for (pieces = 0; pieces < 2; pieces++) {
            faest_hash_state h;
            size_t           pos, len, step = pieces ? 1 : inlen;

            faest_hash_init_turboshake(&h, cases[i].lambda);
            for (pos = 0; pos < inlen; pos += len, step += 6) {
                len = inlen - pos < step ? inlen - pos : step;
                faest_hash_update(&h, msg + pos, len);
            }
            faest_hash_final_plain(&h);
            faest_hash_squeeze(&h, out, outlen);
            CHECK(memcmp(out + outlen - n, want, n) == 0, "turboshake vector %u%s", i,
                  pieces ? ", in pieces" : "");
        }
    }
}

static void
test_api(void)
{
    static uint8_t  sig1[faest128f_SIGBYTES], sig2[faest128f_SIGBYTES];
    uint8_t         seed[32] = { 1, 2, 3 }, noise[32] = { 9 };
    uint8_t         pk[64], sk[64], pk2[64], sk2[64];
    const uint8_t   msg[] = "a message, in several pieces";
    faest128f_state st;

    CHECK(faest128f_keypair(pk, sk, seed) == 0 && faest128f_keypair(pk2, sk2, seed) == 0 &&
              memcmp(pk, pk2, faest128f_PUBLICKEYBYTES) == 0 &&
              memcmp(sk, sk2, faest128f_SECRETKEYBYTES) == 0,
          "keypair");
    CHECK(faest128f_sk_to_pk(pk2, sk) == 0 && memcmp(pk, pk2, faest128f_PUBLICKEYBYTES) == 0,
          "sk_to_pk");
    CHECK(faest128f_sign(sig1, msg, sizeof msg, sk, NULL) == 0, "sign");
    CHECK(faest128f_verify(sig1, msg, sizeof msg, pk) == 0, "verify");
    CHECK(faest128f_verify(sig1, msg, sizeof msg - 1, pk) != 0,
          "a signature verifies for another message");
    CHECK(faest128f_sign(sig2, msg, sizeof msg, sk, NULL) == 0 &&
              memcmp(sig1, sig2, sizeof sig1) == 0,
          "signatures without noise are not deterministic");
    CHECK(faest128f_sign(sig2, msg, sizeof msg, sk, noise) == 0 &&
              memcmp(sig1, sig2, sizeof sig1) != 0,
          "the noise changes nothing");
    CHECK(faest128f_verify(sig2, msg, sizeof msg, pk) == 0, "hedged signature");

    CHECK(faest128f_sign_init(&st, sk) == 0, "sign_init");
    faest128f_sign_update(&st, msg, 5);
    faest128f_sign_update(&st, msg + 5, sizeof msg - 5);
    CHECK(faest128f_sign_final(&st, sig2, NULL) == 0 && memcmp(sig1, sig2, sizeof sig1) == 0,
          "streaming signature");
    faest128f_verify_init(&st, pk);
    faest128f_verify_update(&st, msg, 7);
    faest128f_verify_update(&st, msg + 7, sizeof msg - 7);
    CHECK(faest128f_verify_final(&st, sig1) == 0, "streaming verification");

    CHECK(faest128f_sign_turboshake(sig2, msg, sizeof msg, sk, NULL) == 0 &&
              faest128f_verify_turboshake(sig2, msg, sizeof msg, pk) == 0,
          "turboshake signature");
    CHECK(faest128f_verify(sig2, msg, sizeof msg, pk) != 0,
          "a turboshake signature verifies as a regular one");

    memcpy(sk2, sk, faest128f_SECRETKEYBYTES);
    sk2[16] |= 3;
    CHECK(faest128f_sk_to_pk(pk2, sk2) != 0 &&
              faest128f_sign(sig2, msg, sizeof msg, sk2, NULL) != 0,
          "an invalid key is accepted");
}

int
main(void)
{
    const faest_implementation *best = faest_current_implementation;
    unsigned                    i;

    printf("default implementation: %s\n", best->name);
    for (i = 0; faest_implementations[i] != NULL; i++) {
        const faest_implementation *impl = faest_implementations[i];

        if (!faest_implementation_usable(impl)) {
            continue;
        }
        faest_current_implementation = impl;
        printf("signature vectors, %s%s\n", impl->name,
               impl == &faest_soft_implementation ? " (fast sets)" : "");
        test_signature_vectors(impl == &faest_soft_implementation);
    }
    faest_current_implementation = best;
    printf("known answers, %s\n", best->name);
    test_known_answers();
    printf("turboshake vectors\n");
    test_turboshake_vectors();
    printf("public API\n");
    test_api();
    printf("%s\n", failures == 0 ? "all tests passed" : "FAILED");
    return failures != 0;
}
