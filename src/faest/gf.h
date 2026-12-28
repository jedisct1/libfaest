#ifndef faest_gf_H
#define faest_gf_H

#include <stdint.h>

#include "../common/common.h"
#include "bits.h"

typedef struct fe {
    uint64_t l[4];
} fe;

/* Variable-time multipliers here: use shifts and masks only. */
#if (defined(__riscv) && !defined(__riscv_mul)) ||                                      \
    (defined(__arm__) && (defined(__ARM_ARCH_PROFILE) && __ARM_ARCH_PROFILE == 'M')) || \
    (defined(__arm__) && defined(__ARM_ARCH) && __ARM_ARCH < 7) ||                      \
    (defined(__powerpc__) && !defined(__powerpc64__))
static inline uint64_t
gf_bmul32(uint32_t x, uint32_t y)
{
    uint64_t r = 0;
    unsigned i;

    for (i = 0; i < 32; i++) {
        r ^= ((uint64_t) x << i) & VALUE_BARRIER_U64((uint64_t) 0 - ((y >> i) & 1));
    }
    return r;
}
#else
static inline uint64_t
gf_bmul32(uint32_t x, uint32_t y)
{
    uint64_t x0 = x & 0x11111111u, x1 = x & 0x22222222u, x2 = x & 0x44444444u, x3 = x & 0x88888888u;
    uint64_t y0 = y & 0x11111111u, y1 = y & 0x22222222u, y2 = y & 0x44444444u, y3 = y & 0x88888888u;
    uint64_t z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
    uint64_t z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
    uint64_t z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
    uint64_t z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);

    return (z0 & 0x1111111111111111ULL) | (z1 & 0x2222222222222222ULL) |
           (z2 & 0x4444444444444444ULL) | (z3 & 0x8888888888888888ULL);
}
#endif

static inline void
gf_clmul64_soft(uint64_t x, uint64_t y, uint64_t *lo, uint64_t *hi)
{
    uint32_t x0 = (uint32_t) x, x1 = (uint32_t) (x >> 32);
    uint32_t y0 = (uint32_t) y, y1 = (uint32_t) (y >> 32);
    uint64_t a = gf_bmul32(x0, y0);
    uint64_t b = gf_bmul32(x1, y1);
    uint64_t c = gf_bmul32(x0 ^ x1, y0 ^ y1) ^ a ^ b;

    *lo = a ^ (c << 32);
    *hi = b ^ (c >> 32);
}

/* r = a * b, for up to 4 limbs. */
static inline void
gf_mul_poly(uint64_t *r, const uint64_t *a, const uint64_t *b, unsigned n)
{
    uint64_t lo[3], hi[3];
    unsigned i, j;

    if (n == 4) { /* 9 products instead of 10 */
        const uint64_t sa[2] = { a[0] ^ a[2], a[1] ^ a[3] };
        const uint64_t sb[2] = { b[0] ^ b[2], b[1] ^ b[3] };
        uint64_t       mid[4];

        gf_mul_poly(r, a, b, 2);
        gf_mul_poly(r + 4, a + 2, b + 2, 2);
        gf_mul_poly(mid, sa, sb, 2);
        for (i = 0; i < 4; i++) {
            mid[i] ^= r[i] ^ r[i + 4];
        }
        for (i = 0; i < 4; i++) {
            r[i + 2] ^= mid[i];
        }
        return;
    }
    for (i = 0; i < n; i++) {
        gf_clmul64_soft(a[i], b[i], &lo[i], &hi[i]);
        r[2 * i]     = lo[i];
        r[2 * i + 1] = hi[i];
    }
    for (i = 0; i < n; i++) {
        for (j = i + 1; j < n; j++) {
            uint64_t l, h;

            gf_clmul64_soft(a[i] ^ a[j], b[i] ^ b[j], &l, &h);
            r[i + j] ^= l ^ lo[i] ^ lo[j];
            r[i + j + 1] ^= h ^ hi[i] ^ hi[j];
        }
    }
}

/* The modulus is x^(64 * n) + x^a + x^b + x^c + 1. */
static FAEST_ALWAYS_INLINE void
gf_reduce_by(uint64_t *p, unsigned n, unsigned m, unsigned a, unsigned b, unsigned c)
{
    while (m-- > 0) {
        const uint64_t h = p[n + m];

        p[m] ^= h ^ (h << a) ^ (h << b) ^ (h << c);
        p[m + 1] ^= (h >> (64 - a)) ^ (h >> (64 - b)) ^ (h >> (64 - c));
    }
}

/* Needs m <= n. The result is in the first n limbs. */
static inline void
gf_reduce_limbs(uint64_t *p, unsigned n, unsigned m)
{
    switch (n) {
    case 2:
        gf_reduce_by(p, 2, m, 7, 2, 1);
        break;
    case 3:
        gf_reduce_by(p, 3, m, 7, 2, 1);
        break;
    case 4:
        gf_reduce_by(p, 4, m, 10, 5, 2);
        break;
    case 6:
        gf_reduce_by(p, 6, m, 12, 3, 2);
        break;
    case 9:
        gf_reduce_by(p, 9, m, 13, 4, 3);
        break;
    default:
        gf_reduce_by(p, 12, m, 19, 17, 4);
    }
}

static inline fe
fe_zero(void)
{
    fe r = { { 0, 0, 0, 0 } };
    return r;
}

static inline fe
fe_one(void)
{
    fe r = { { 1, 0, 0, 0 } };
    return r;
}

static inline fe
fe_add(fe a, fe b)
{
    fe r;

    r.l[0] = a.l[0] ^ b.l[0];
    r.l[1] = a.l[1] ^ b.l[1];
    r.l[2] = a.l[2] ^ b.l[2];
    r.l[3] = a.l[3] ^ b.l[3];
    return r;
}

static inline fe
fe_mul_bit(fe a, unsigned bit)
{
    uint64_t m = VALUE_BARRIER_U64((uint64_t) 0 - (uint64_t) (bit & 1));
    fe       r;

    r.l[0] = a.l[0] & m;
    r.l[1] = a.l[1] & m;
    r.l[2] = a.l[2] & m;
    r.l[3] = a.l[3] & m;
    return r;
}

static inline fe
fe_reduce(unsigned lambda, uint64_t *p, unsigned m)
{
    unsigned n = lambda / 64, i;
    fe       r = fe_zero();

    gf_reduce_limbs(p, n, m);
    for (i = 0; i < n; i++) {
        r.l[i] = p[i];
    }
    return r;
}

static inline fe
fe_mul(unsigned lambda, fe a, fe b)
{
    uint64_t p[8];

    gf_mul_poly(p, a.l, b.l, lambda / 64);
    return fe_reduce(lambda, p, lambda / 64);
}

static inline fe
fe_mul_u64(unsigned lambda, fe a, uint64_t b)
{
    uint64_t p[5] = { 0 };
    unsigned i;

    for (i = 0; i < lambda / 64; i++) {
        uint64_t lo;

        gf_clmul64_soft(a.l[i], b, &lo, &p[i + 1]);
        p[i] ^= lo;
    }
    return fe_reduce(lambda, p, 1);
}

static inline fe
fe_sq(unsigned lambda, fe a)
{
    uint64_t p[8];
    unsigned i;

    for (i = 0; i < lambda / 64; i++) {
        p[2 * i]     = spread_bits32((uint32_t) a.l[i]);
        p[2 * i + 1] = spread_bits32((uint32_t) (a.l[i] >> 32));
    }
    return fe_reduce(lambda, p, lambda / 64);
}

static inline fe
fe_load(unsigned lambda, const uint8_t *in)
{
    fe       r = fe_zero();
    unsigned i;

    for (i = 0; i < lambda / 64; i++) {
        r.l[i] = load64_le(in + 8 * i);
    }
    return r;
}

static inline void
fe_store(unsigned lambda, uint8_t *out, fe a)
{
    unsigned i;

    for (i = 0; i < lambda / 64; i++) {
        store64_le(out + 8 * i, a.l[i]);
    }
}

static inline fe
fe_from_u64(uint64_t x)
{
    fe r = fe_zero();

    r.l[0] = x;
    return r;
}

#endif
