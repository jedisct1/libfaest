#ifndef faest_gf_H
#define faest_gf_H

/* Portable binary field arithmetic, on little-endian 64-bit limbs whose unused limbs stay zero. */

#include <stdint.h>

#include "../common/common.h"

typedef struct fe {
    uint64_t l[4];
} fe;

/* Integer multiplication can take variable time on these targets, so the carry-less product uses shifts and masks only. */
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
/* Constant time: the integer products work on operands with holes, which absorb the carries. */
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

/* Low part of the reduction polynomial x^bits + gf_modulus(bits). */
static inline uint64_t
gf_modulus(unsigned bits)
{
    switch (bits) {
    case 128:
    case 192:
        return (1 << 7) | (1 << 2) | (1 << 1) | 1;
    case 256:
        return (1 << 10) | (1 << 5) | (1 << 2) | 1;
    case 384:
        return (1 << 12) | (1 << 3) | (1 << 2) | 1;
    case 576:
        return (1 << 13) | (1 << 4) | (1 << 3) | 1;
    default:
        return (1 << 19) | (1 << 17) | (1 << 4) | 1;
    }
}

/* r gets n + m limbs. */
static inline void
gf_mul_poly(uint64_t *r, const uint64_t *a, unsigned n, const uint64_t *b, unsigned m)
{
    unsigned i, j;

    for (i = 0; i < n + m; i++) {
        r[i] = 0;
    }
    for (i = 0; i < n; i++) {
        for (j = 0; j < m; j++) {
            uint64_t lo, hi;

            gf_clmul64_soft(a[i], b[j], &lo, &hi);
            r[i + j] ^= lo;
            r[i + j + 1] ^= hi;
        }
    }
}

/* Reduces n + m limbs, m <= n, modulo x^(64 n) + poly, into the low n limbs. */
static inline void
gf_reduce_limbs(uint64_t *p, unsigned n, unsigned m, uint64_t poly)
{
    unsigned i = n + m;

    while (i > n) {
        uint64_t lo, hi;

        i--;
        gf_clmul64_soft(p[i], poly, &lo, &hi);
        p[i - n] ^= lo;
        p[i - n + 1] ^= hi;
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

/* `a` if `bit` is 1, zero otherwise, in constant time. */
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
fe_mul(unsigned lambda, fe a, fe b)
{
    unsigned n = lambda / 64;
    uint64_t p[8];
    fe       r = fe_zero();
    unsigned i;

    gf_mul_poly(p, a.l, n, b.l, n);
    gf_reduce_limbs(p, n, n, gf_modulus(lambda));
    for (i = 0; i < n; i++) {
        r.l[i] = p[i];
    }
    return r;
}

static inline fe
fe_sq(unsigned lambda, fe a)
{
    return fe_mul(lambda, a, a);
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
