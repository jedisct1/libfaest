#include "../common/common.h"
#include "../common/cpu.h"
#include "keccak.h"

const uint64_t faest_keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

#define ROL(X, N) rotl64((X), (N))

#define KECCAK_ROUND(a, e, rc)                                                     \
    do {                                                                           \
        uint64_t c0 = a##00 ^ a##05 ^ a##10 ^ a##15 ^ a##20;                       \
        uint64_t c1 = a##01 ^ a##06 ^ a##11 ^ a##16 ^ a##21;                       \
        uint64_t c2 = a##02 ^ a##07 ^ a##12 ^ a##17 ^ a##22;                       \
        uint64_t c3 = a##03 ^ a##08 ^ a##13 ^ a##18 ^ a##23;                       \
        uint64_t c4 = a##04 ^ a##09 ^ a##14 ^ a##19 ^ a##24;                       \
        uint64_t d0 = c4 ^ ROL(c1, 1), d1 = c0 ^ ROL(c2, 1), d2 = c1 ^ ROL(c3, 1); \
        uint64_t d3 = c2 ^ ROL(c4, 1), d4 = c3 ^ ROL(c0, 1);                       \
        uint64_t b0, b1, b2, b3, b4;                                               \
        b0    = a##00 ^ d0;                                                        \
        b1    = ROL(a##06 ^ d1, 44);                                               \
        b2    = ROL(a##12 ^ d2, 43);                                               \
        b3    = ROL(a##18 ^ d3, 21);                                               \
        b4    = ROL(a##24 ^ d4, 14);                                               \
        e##00 = b0 ^ (~b1 & b2) ^ (rc);                                            \
        e##01 = b1 ^ (~b2 & b3);                                                   \
        e##02 = b2 ^ (~b3 & b4);                                                   \
        e##03 = b3 ^ (~b4 & b0);                                                   \
        e##04 = b4 ^ (~b0 & b1);                                                   \
        b0    = ROL(a##03 ^ d3, 28);                                               \
        b1    = ROL(a##09 ^ d4, 20);                                               \
        b2    = ROL(a##10 ^ d0, 3);                                                \
        b3    = ROL(a##16 ^ d1, 45);                                               \
        b4    = ROL(a##22 ^ d2, 61);                                               \
        e##05 = b0 ^ (~b1 & b2);                                                   \
        e##06 = b1 ^ (~b2 & b3);                                                   \
        e##07 = b2 ^ (~b3 & b4);                                                   \
        e##08 = b3 ^ (~b4 & b0);                                                   \
        e##09 = b4 ^ (~b0 & b1);                                                   \
        b0    = ROL(a##01 ^ d1, 1);                                                \
        b1    = ROL(a##07 ^ d2, 6);                                                \
        b2    = ROL(a##13 ^ d3, 25);                                               \
        b3    = ROL(a##19 ^ d4, 8);                                                \
        b4    = ROL(a##20 ^ d0, 18);                                               \
        e##10 = b0 ^ (~b1 & b2);                                                   \
        e##11 = b1 ^ (~b2 & b3);                                                   \
        e##12 = b2 ^ (~b3 & b4);                                                   \
        e##13 = b3 ^ (~b4 & b0);                                                   \
        e##14 = b4 ^ (~b0 & b1);                                                   \
        b0    = ROL(a##04 ^ d4, 27);                                               \
        b1    = ROL(a##05 ^ d0, 36);                                               \
        b2    = ROL(a##11 ^ d1, 10);                                               \
        b3    = ROL(a##17 ^ d2, 15);                                               \
        b4    = ROL(a##23 ^ d3, 56);                                               \
        e##15 = b0 ^ (~b1 & b2);                                                   \
        e##16 = b1 ^ (~b2 & b3);                                                   \
        e##17 = b2 ^ (~b3 & b4);                                                   \
        e##18 = b3 ^ (~b4 & b0);                                                   \
        e##19 = b4 ^ (~b0 & b1);                                                   \
        b0    = ROL(a##02 ^ d2, 62);                                               \
        b1    = ROL(a##08 ^ d3, 55);                                               \
        b2    = ROL(a##14 ^ d4, 39);                                               \
        b3    = ROL(a##15 ^ d0, 41);                                               \
        b4    = ROL(a##21 ^ d1, 2);                                                \
        e##20 = b0 ^ (~b1 & b2);                                                   \
        e##21 = b1 ^ (~b2 & b3);                                                   \
        e##22 = b2 ^ (~b3 & b4);                                                   \
        e##23 = b3 ^ (~b4 & b0);                                                   \
        e##24 = b4 ^ (~b0 & b1);                                                   \
    } while (0)

#define LANES(P)                                                                                 \
    uint64_t P##00, P##01, P##02, P##03, P##04, P##05, P##06, P##07, P##08, P##09, P##10, P##11, \
        P##12, P##13, P##14, P##15, P##16, P##17, P##18, P##19, P##20, P##21, P##22, P##23, P##24

static FAEST_ALWAYS_INLINE void
keccakp_rounds(uint64_t st[25], const int first_round)
{
    LANES(a);
    LANES(e);
    int round;

    a00 = st[0], a01 = st[1], a02 = st[2], a03 = st[3], a04 = st[4];
    a05 = st[5], a06 = st[6], a07 = st[7], a08 = st[8], a09 = st[9];
    a10 = st[10], a11 = st[11], a12 = st[12], a13 = st[13], a14 = st[14];
    a15 = st[15], a16 = st[16], a17 = st[17], a18 = st[18], a19 = st[19];
    a20 = st[20], a21 = st[21], a22 = st[22], a23 = st[23], a24 = st[24];
    for (round = first_round; round < 24; round += 2) {
        KECCAK_ROUND(a, e, faest_keccak_rc[round]);
        KECCAK_ROUND(e, a, faest_keccak_rc[round + 1]);
    }
    st[0] = a00, st[1] = a01, st[2] = a02, st[3] = a03, st[4] = a04;
    st[5] = a05, st[6] = a06, st[7] = a07, st[8] = a08, st[9] = a09;
    st[10] = a10, st[11] = a11, st[12] = a12, st[13] = a13, st[14] = a14;
    st[15] = a15, st[16] = a16, st[17] = a17, st[18] = a18, st[19] = a19;
    st[20] = a20, st[21] = a21, st[22] = a22, st[23] = a23, st[24] = a24;
}

static void
keccakf_portable(uint64_t st[25])
{
    keccakp_rounds(st, 0);
}

static void
keccakp12_portable(uint64_t st[25])
{
    keccakp_rounds(st, 12);
}

#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_AMD64))
/* Same code built for BMI1 and BMI2: measured faster. */
__attribute__((target("bmi,bmi2"))) static void
keccakf_bmi2(uint64_t st[25])
{
    keccakp_rounds(st, 0);
}

__attribute__((target("bmi,bmi2"))) static void
keccakp12_bmi2(uint64_t st[25])
{
    keccakp_rounds(st, 12);
}
#endif

static void (*keccakf_impl)(uint64_t st[25])   = keccakf_portable;
static void (*keccakp12_impl)(uint64_t st[25]) = keccakp12_portable;

void
faest_keccakf_pick(void)
{
#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_AMD64))
    if (faest_runtime_has_bmi1() && faest_runtime_has_bmi2()) {
        keccakf_impl   = keccakf_bmi2;
        keccakp12_impl = keccakp12_bmi2;
        return;
    }
#endif
    keccakf_impl   = keccakf_portable;
    keccakp12_impl = keccakp12_portable;
}

static inline void
xor_byte(uint64_t st[25], unsigned pos, uint8_t b)
{
    st[pos / 8] ^= (uint64_t) b << (8 * (pos % 8));
}

static void
hash_init(faest_hash_state *h, unsigned lambda, void (*permute)(uint64_t st[25]))
{
    memset(h->st, 0, sizeof h->st);
    h->permute = permute;
    h->rate    = faest_rate(lambda);
    h->pos     = 0;
}

void
faest_hash_init(faest_hash_state *h, unsigned lambda)
{
    hash_init(h, lambda, keccakf_impl);
}

void
faest_hash_init_turboshake(faest_hash_state *h, unsigned lambda)
{
    hash_init(h, lambda, keccakp12_impl);
}

void
faest_hash_update(faest_hash_state *h, const uint8_t *in, size_t len)
{
    void (*const permute)(uint64_t st[25]) = h->permute;
    const unsigned rate                    = h->rate;
    unsigned       pos                     = h->pos;

    while (len > 0) {
        if (pos % 8 == 0 && len >= 8) {
            h->st[pos / 8] ^= load64_le(in);
            pos += 8;
            in += 8;
            len -= 8;
        } else {
            xor_byte(h->st, pos++, *in++);
            len--;
        }
        if (pos == rate) {
            permute(h->st);
            pos = 0;
        }
    }
    h->pos = pos;
}

void
faest_hash_final_plain(faest_hash_state *h)
{
    xor_byte(h->st, h->pos, 0x1f);
    xor_byte(h->st, h->rate - 1, 0x80);
    h->permute(h->st);
    h->pos = 0;
}

void
faest_hash_final(faest_hash_state *h, uint8_t domain)
{
    faest_hash_update(h, &domain, 1);
    faest_hash_final_plain(h);
}

void
faest_hash_squeeze(faest_hash_state *h, uint8_t *out, size_t len)
{
    void (*const permute)(uint64_t st[25]) = h->permute;
    const unsigned rate                    = h->rate;
    unsigned       pos                     = h->pos;

    while (len > 0) {
        if (pos == rate) {
            permute(h->st);
            pos = 0;
        }
        if (pos % 8 == 0 && len >= 8) {
            store64_le(out, h->st[pos / 8]);
            pos += 8;
            out += 8;
            len -= 8;
        } else {
            *out++ = (uint8_t) (h->st[pos / 8] >> (8 * (pos % 8)));
            pos++;
            len--;
        }
    }
    h->pos = pos;
}

void
faest_hash(unsigned lambda, uint8_t domain, uint8_t *out, size_t outlen, const uint8_t *a,
           size_t alen, const uint8_t *b, size_t blen, const uint8_t *c, size_t clen,
           const uint8_t *d, size_t dlen, const uint8_t *e, size_t elen)
{
    faest_hash_state h;

    faest_hash_init(&h, lambda);
    if (a != NULL) {
        faest_hash_update(&h, a, alen);
    }
    if (b != NULL) {
        faest_hash_update(&h, b, blen);
    }
    if (c != NULL) {
        faest_hash_update(&h, c, clen);
    }
    if (d != NULL) {
        faest_hash_update(&h, d, dlen);
    }
    if (e != NULL) {
        faest_hash_update(&h, e, elen);
    }
    faest_hash_final(&h, domain);
    faest_hash_squeeze(&h, out, outlen);
}
