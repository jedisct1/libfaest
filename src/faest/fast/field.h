/* GF(2^lambda) arithmetic, one element per 128-bit lane, with limbs 0 and 1 in `lo` and limbs 2 and 3 in `hi`. */

typedef struct fv {
    V lo;
    V hi;
} fv;

/* Unreduced sums of products, so that they cost one reduction. */
typedef struct fw {
    V l0, m0, h0; /* lo * lo */
    V l1, m1, h1; /* (lo + hi) * (lo + hi) */
    V l2, m2, h2; /* hi * hi */
} fw;

/* A multiplicand with its Karatsuba folds precomputed. */
typedef struct fk {
    fv x;
    V  lo_f, hi_f, sum, sum_f;
} fk;

static FAEST_ALWAYS_INLINE fv
fv_zero(void)
{
    fv r;

    r.lo = r.hi = V_ZERO();
    return r;
}

static FAEST_ALWAYS_INLINE fv
fv_add(const fv a, const fv b)
{
    fv r;

    r.lo = V_XOR(a.lo, b.lo);
    r.hi = V_XOR(a.hi, b.hi);
    return r;
}

static FAEST_ALWAYS_INLINE fw
fw_zero(void)
{
    fw r;

    r.l0 = r.m0 = r.h0 = r.l1 = r.m1 = r.h1 = r.l2 = r.m2 = r.h2 = V_ZERO();
    return r;
}

static FAEST_ALWAYS_INLINE fk
fk_prepare(const unsigned lambda, const fv x)
{
    fk k;

    k.x    = x;
    k.lo_f = V_XOR(x.lo, V_SWAP64(x.lo));
    if (lambda > 128) {
        k.hi_f  = V_XOR(x.hi, V_SWAP64(x.hi));
        k.sum   = V_XOR(x.lo, x.hi);
        k.sum_f = V_XOR(k.sum, V_SWAP64(k.sum));
    } else {
        k.hi_f = k.sum = k.sum_f = V_ZERO();
    }
    return k;
}

static FAEST_ALWAYS_INLINE void
fw_mul_add(const unsigned lambda, fw *acc, const fv a, const fk *b)
{
    const V af = V_XOR(a.lo, V_SWAP64(a.lo));

    acc->l0 = V_XOR(acc->l0, V_CLMUL_LL(a.lo, b->x.lo));
    acc->h0 = V_XOR(acc->h0, V_CLMUL_HH(a.lo, b->x.lo));
    acc->m0 = V_XOR(acc->m0, V_CLMUL_LL(af, b->lo_f));
    if (lambda == 192) {
        const V s = V_XOR(a.lo, a.hi), sf = V_XOR(s, V_SWAP64(s));

        acc->l2 = V_XOR(acc->l2, V_CLMUL_LL(a.hi, b->x.hi));
        acc->l1 = V_XOR(acc->l1, V_CLMUL_LL(s, b->sum));
        acc->h1 = V_XOR(acc->h1, V_CLMUL_HH(s, b->sum));
        acc->m1 = V_XOR(acc->m1, V_CLMUL_LL(sf, b->sum_f));
    } else if (lambda == 256) {
        const V hf = V_XOR(a.hi, V_SWAP64(a.hi));
        const V s = V_XOR(a.lo, a.hi), sf = V_XOR(s, V_SWAP64(s));

        acc->l2 = V_XOR(acc->l2, V_CLMUL_LL(a.hi, b->x.hi));
        acc->h2 = V_XOR(acc->h2, V_CLMUL_HH(a.hi, b->x.hi));
        acc->m2 = V_XOR(acc->m2, V_CLMUL_LL(hf, b->hi_f));
        acc->l1 = V_XOR(acc->l1, V_CLMUL_LL(s, b->sum));
        acc->h1 = V_XOR(acc->h1, V_CLMUL_HH(s, b->sum));
        acc->m1 = V_XOR(acc->m1, V_CLMUL_LL(sf, b->sum_f));
    }
}

static FAEST_ALWAYS_INLINE void
karatsuba_combine(const V l, const V m, const V h, V *lo, V *hi)
{
    const V mid = V_XOR3(m, l, h);

    *lo = V_XOR(l, V_BSLL8(mid));
    *hi = V_XOR(h, V_BSRL8(mid));
}

static FAEST_ALWAYS_INLINE fv
fw_reduce(const unsigned lambda, const fw *acc)
{
    fv r;

    if (lambda == 128) {
        V lo, hi;

        karatsuba_combine(acc->l0, acc->m0, acc->h0, &lo, &hi);
#ifdef V_SHLD64
        /* Shifts keep the reduction off the carry-less multiplier; what spills past bit 127 is folded into hi first. */
        {
            const V top = V_BSRL8(hi);
            const V ov  = V_XOR3(V_SRL64(top, 63), V_SRL64(top, 62), V_SRL64(top, 57));
            const V h   = V_XOR(hi, ov);
            const V b   = V_BSLL8(h);

            r.lo = V_XOR3(V_XOR3(lo, h, V_SHLD64(h, b, 1)), V_SHLD64(h, b, 2), V_SHLD64(h, b, 7));
        }
#else
        {
            const V p  = V_SET2_64(0x87, 0);
            const V t0 = V_CLMUL_LL(hi, p);
            const V t1 = V_CLMUL_HL(hi, p);
            const V t2 = V_CLMUL_HL(t1, p);

            r.lo = V_XOR3(lo, t0, V_XOR(t2, V_BSLL8(t1)));
        }
#endif
        r.hi = V_ZERO();
    } else if (lambda == 192) {
        const V p = V_SET2_64(0x87, 0);
        V       p0lo, p0hi, p1lo, p1hi, r0, r1, r2, t;

        karatsuba_combine(acc->l0, acc->m0, acc->h0, &p0lo, &p0hi);
        karatsuba_combine(acc->l1, acc->m1, acc->h1, &p1lo, &p1hi);
        /* hi is a single limb, so p2 is just l2. */
        p1lo = V_XOR3(p1lo, p0lo, acc->l2);
        p1hi = V_XOR(p1hi, p0hi);
        r0   = p0lo;
        r1   = V_XOR(p0hi, p1lo);
        r2   = V_XOR(p1hi, acc->l2);
        /* Fold limbs 5, 4 and 3 with x^192 = x^7 + x^2 + x + 1. */
        t    = V_CLMUL_HL(r2, p);
        r1   = V_XOR(r1, t);
        t    = V_CLMUL_LL(r2, p);
        r0   = V_XOR(r0, V_BSLL8(t));
        r1   = V_XOR(r1, V_BSRL8(t));
        t    = V_CLMUL_HL(r1, p);
        r0   = V_XOR(r0, t);
        r.lo = r0;
        r.hi = V_KEEP_LO64(r1);
    } else {
        V p0lo, p0hi, p1lo, p1hi, p2lo, p2hi, r0, r1, r2, r3;

        karatsuba_combine(acc->l0, acc->m0, acc->h0, &p0lo, &p0hi);
        karatsuba_combine(acc->l1, acc->m1, acc->h1, &p1lo, &p1hi);
        karatsuba_combine(acc->l2, acc->m2, acc->h2, &p2lo, &p2hi);
        p1lo = V_XOR3(p1lo, p0lo, p2lo);
        p1hi = V_XOR3(p1hi, p0hi, p2hi);
        r0   = p0lo;
        r1   = V_XOR(p0hi, p1lo);
        r2   = V_XOR(p1hi, p2lo);
        r3   = p2hi;
#ifdef V_SHLD64
        /* Same as for lambda = 128, with x^256 = x^10 + x^5 + x^2 + 1. */
        {
            const V top = V_BSRL8(r3);
            const V ov  = V_XOR3(V_SRL64(top, 62), V_SRL64(top, 59), V_SRL64(top, 54));
            const V hl  = V_XOR(r2, ov);
            const V bl = V_BSLL8(hl), bh = V_ALIGNR8(r3, hl);

            r0 = V_XOR3(V_XOR3(r0, hl, V_SHLD64(hl, bl, 2)), V_SHLD64(hl, bl, 5),
                        V_SHLD64(hl, bl, 10));
            r1 = V_XOR3(V_XOR3(r1, r3, V_SHLD64(r3, bh, 2)), V_SHLD64(r3, bh, 5),
                        V_SHLD64(r3, bh, 10));
        }
#else
        {
            const V p = V_SET2_64(0x425, 0);
            V       t;

            t  = V_CLMUL_HL(r3, p);
            r2 = V_XOR(r2, V_BSRL8(t));
            r1 = V_XOR(r1, V_BSLL8(t));
            t  = V_CLMUL_LL(r3, p);
            r1 = V_XOR(r1, t);
            t  = V_CLMUL_HL(r2, p);
            r1 = V_XOR(r1, V_BSRL8(t));
            r0 = V_XOR(r0, V_BSLL8(t));
            t  = V_CLMUL_LL(r2, p);
            r0 = V_XOR(r0, t);
        }
#endif
        r.lo = r0;
        r.hi = r1;
    }
    return r;
}

static FAEST_ALWAYS_INLINE fv
fv_mul(const unsigned lambda, const fv a, const fk *b)
{
    fw acc = fw_zero();

    fw_mul_add(lambda, &acc, a, b);
    return fw_reduce(lambda, &acc);
}

/* Reads 32 bytes at every pointer for lambda > 128. */
static FAEST_ALWAYS_INLINE fv
fv_gather(const unsigned lambda, const uint8_t *const ptrs[LANES])
{
    fv r;

    r.lo = V_LOAD_LANES_PTR(ptrs);
    if (lambda == 128) {
        r.hi = V_ZERO();
    } else {
        const uint8_t *hp[LANES];
        unsigned       g;

        for (g = 0; g < LANES; g++) {
            hp[g] = ptrs[g] + 16;
        }
        r.hi = V_LOAD_LANES_PTR(hp);
        if (lambda == 192) {
            r.hi = V_KEEP_LO64(r.hi);
        }
    }
    return r;
}

/* Lanes n and up are zero. */
static FAEST_ALWAYS_INLINE fv
fv_load_lanes_n(const unsigned lambda, const uint8_t *p, const size_t stride, const unsigned n)
{
    const uint8_t       *ptrs[LANES];
    static const uint8_t zero[32];
    unsigned             g;

    for (g = 0; g < LANES; g++) {
        ptrs[g] = g < n ? p + g * stride : zero;
    }
    return fv_gather(lambda, ptrs);
}

/* Broadcast to every lane; reads 32 bytes for lambda > 128. */
static FAEST_ALWAYS_INLINE fv
fv_load(const unsigned lambda, const uint8_t *p)
{
    fv r;

    r.lo = V_BCAST128(p);
    r.hi = lambda == 128   ? V_ZERO()
           : lambda == 192 ? V_KEEP_LO64(V_BCAST128(p + 16))
                           : V_BCAST128(p + 16);
    return r;
}
