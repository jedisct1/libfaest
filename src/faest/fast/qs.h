/*
 * QuickSilver for the prover and the verifier.
 * ZKHash is linear, so the constraints are weighted and summed instead of hashed in order.
 * That lets MixColumns apply to the weights rather than to the degree-7 polynomials.
 */

typedef struct qs_byte {
    uint8_t t[8][32];
    uint8_t v;
} qs_byte;

typedef struct qs_lanes {
    fv t[8];
    /* Every byte of lane g holds the value of byte g. */
    V v;
} qs_lanes;

typedef struct qs_state {
    const faest_params *p;
    /* conj[0][1] is alpha, the embedding of 0x02. */
    fk conj[2][8];
    fk pair_c[8];
    /* Tower constants for qs_conj_all(), unrelated to the VOLE delta. */
    fk omega, delta_t, delta2_t, gamma_t[4];
    fv pair_bits[4][8];
    fv conj_fv[8][8];
    fv sbox63;
    /* Verifier only. */
    fv      delta;
    fk      delta_pow[8];
    uint8_t weight[400][32];
    /* acc[j] is coefficient j for the prover; the verifier adds acc[k] delta^k to acc[0] for k = 5, 6, 7 at the end. */
    fw      acc[8];
    uint8_t pw[2][408][32];
} qs_state;

static FAEST_ALWAYS_INLINE fv
fv_const(const unsigned lambda, const uint64_t limbs[4])
{
    uint8_t  b[32];
    unsigned i;

    for (i = 0; i < 4; i++) {
        store64_le(b + 8 * i, limbs[i]);
    }
    return fv_load(lambda, b);
}

static FAEST_ALWAYS_INLINE fk
fk_const(const unsigned lambda, const uint64_t limbs[4])
{
    return fk_prepare(lambda, fv_const(lambda, limbs));
}

static FAEST_ALWAYS_INLINE fv
fv_mul2(const unsigned lambda, const fv a, const fv b)
{
    const fk k = fk_prepare(lambda, b);

    return fv_mul(lambda, a, &k);
}

static FAEST_ALWAYS_INLINE fv
fv_select_bit(const fv x, const V bits, const unsigned b)
{
    const V m = V_BYTE_BIT_MASK(bits, b);
    fv      r;

    r.lo = V_AND(x.lo, m);
    r.hi = V_AND(x.hi, m);
    return r;
}

/* Sum of table[b] over the set bits of each lane's byte, with masks since the byte is secret. */
static FAEST_ALWAYS_INLINE fv
fv_select_sum(const V bits, const fv table[8])
{
    fv       r = fv_zero();
    unsigned b;

    FAEST_UNROLL
    for (b = 0; b < 8; b++) {
        r = fv_add(r, fv_select_bit(table[b], bits, b));
    }
    return r;
}

static FAEST_ALWAYS_INLINE fv
qs_conj(const unsigned lambda, const qs_state *qs, const fv t[8], const unsigned j)
{
    fw       acc = fw_zero();
    unsigned b;

    FAEST_UNROLL
    for (b = 1; b < 8; b++) {
        fw_mul_add(lambda, &acc, t[b], &qs->conj[j][b]);
    }
    return fv_add(fw_reduce(lambda, &acc), t[0]);
}

static FAEST_ALWAYS_INLINE void
qs_init_constants(qs_state *qs, const unsigned lambda)
{
    const unsigned f = lambda / 64 - 2;
    unsigned       i, j, b;

    for (j = 0; j < 8; j++) {
        for (b = 0; b < 8; b++) {
            qs->conj_fv[j][b] = fv_const(lambda, qs_conjugates[f][j][b]);
        }
    }
    for (j = 0; j < 2; j++) {
        for (b = 0; b < 8; b++) {
            qs->conj[j][b] = fk_prepare(lambda, qs->conj_fv[j][b]);
        }
    }
    for (i = 0; i < 8; i++) {
        qs->pair_c[i] = fk_const(lambda, qs_const[f][QS_SBOX0 + i]);
    }
    for (i = 0; i < 4; i++) {
        for (b = 0; b < 8; b++) {
            qs->pair_bits[i][b] = fv_const(lambda, qs_pair_bits[f][i][b]);
        }
    }
    qs->omega      = fk_const(lambda, qs_const[f][QS_OMEGA]);
    qs->delta_t    = fk_const(lambda, qs_const[f][QS_DELTA]);
    qs->delta2_t   = fk_const(lambda, qs_const[f][QS_DELTA2]);
    qs->gamma_t[0] = fk_const(lambda, qs_const[f][QS_GAMMA1]);
    qs->gamma_t[1] = fk_const(lambda, qs_const[f][QS_GAMMA2]);
    qs->gamma_t[2] = fk_const(lambda, qs_const[f][QS_GAMMA4]);
    qs->gamma_t[3] = fk_const(lambda, qs_const[f][QS_GAMMA8]);
    qs->sbox63     = fv_const(lambda, qs_const[f][QS_SBOX8]);
}

static FAEST_ALWAYS_INLINE void
qb_xor(const unsigned lb, qs_byte *r, const qs_byte *a, const qs_byte *b)
{
    unsigned k, i;

    for (k = 0; k < 8; k++) {
        for (i = 0; i < lb; i++) {
            r->t[k][i] = a->t[k][i] ^ b->t[k][i];
        }
    }
    r->v = a->v ^ b->v;
}

/* c is public. */
static FAEST_ALWAYS_INLINE void
qb_xor_const(const unsigned lambda, const int proving, qs_byte *r, const qs_byte *a,
             const uint8_t c, const uint8_t *delta)
{
    const unsigned lb = lambda / 8;
    unsigned       k, i;

    for (k = 0; k < 8; k++) {
        for (i = 0; i < lb; i++) {
            r->t[k][i] = a->t[k][i] ^ (uint8_t) (proving ? 0 : ((c >> k) & 1) ? delta[i] : 0);
        }
    }
    r->v = a->v ^ c;
}

static FAEST_ALWAYS_INLINE void
qb_const(const unsigned lambda, const int proving, qs_byte *r, const uint8_t c,
         const uint8_t *delta)
{
    memset(r->t, 0, sizeof r->t);
    r->v = 0;
    qb_xor_const(lambda, proving, r, r, c, delta);
}

static FAEST_ALWAYS_INLINE void
qb_load(const unsigned lb, qs_byte *r, const uint8_t *rows, const uint8_t *w, const unsigned i)
{
    unsigned k;

    for (k = 0; k < 8; k++) {
        memcpy(r->t[k], rows + (size_t) (8 * i + k) * lb, lb);
    }
    r->v = w != NULL ? w[i] : 0;
}

static FAEST_ALWAYS_INLINE void
qb_xtime(const unsigned lb, qs_byte *r, const qs_byte *a)
{
    unsigned i;

    for (i = 0; i < lb; i++) {
        const uint8_t t7 = a->t[7][i];

        r->t[7][i] = a->t[6][i];
        r->t[6][i] = a->t[5][i];
        r->t[5][i] = a->t[4][i];
        r->t[4][i] = a->t[3][i] ^ t7;
        r->t[3][i] = a->t[2][i] ^ t7;
        r->t[2][i] = a->t[1][i];
        r->t[1][i] = a->t[0][i] ^ t7;
        r->t[0][i] = t7;
    }
    r->v = aes_xtime(a->v);
}

static FAEST_ALWAYS_INLINE void
qs_gather(const unsigned lambda, qs_lanes *r, const qs_byte *const b[LANES])
{
    static const uint8_t zero[32];
    uint8_t              vals[16 * LANES];
    unsigned             k, g;

    for (k = 0; k < 8; k++) {
        const uint8_t *ptrs[LANES];

        for (g = 0; g < LANES; g++) {
            ptrs[g] = b[g] != NULL ? b[g]->t[k] : zero;
        }
        r->t[k] = fv_gather(lambda, ptrs);
    }
    for (g = 0; g < LANES; g++) {
        memset(vals + 16 * g, b[g] != NULL ? b[g]->v : 0, 16);
    }
    r->v = V_LOAD(vals);
}

static FAEST_ALWAYS_INLINE void
ql_inverse_affine(const int proving, const qs_state *qs, qs_lanes *r, const qs_lanes *x)
{
    unsigned i;

    for (i = 0; i < 8; i++) {
        r->t[i] = fv_add(fv_add(x->t[(i + 7) % 8], x->t[(i + 5) % 8]), x->t[(i + 2) % 8]);
    }
    if (!proving) {
        r->t[0] = fv_add(r->t[0], qs->delta);
        r->t[2] = fv_add(r->t[2], qs->delta);
    }
    r->v =
        V_XOR(V_XOR(V_ROTL8(x->v, 1), V_ROTL8(x->v, 3)), V_XOR(V_ROTL8(x->v, 6), V_SET1_8(0x05)));
}

/* Lowest coefficient first for the prover; the verifier only keeps the value at delta, in c[0]. */
typedef struct qpoly {
    fv c[8];
} qpoly;

static FAEST_ALWAYS_INLINE void
kara11(const unsigned lambda, const fv a0, const fv a1, const fv b0, const fv b1, fv *c0, fv *c1,
       fv *c2)
{
    const fv p0 = fv_mul2(lambda, a0, b0), p2 = fv_mul2(lambda, a1, b1);

    *c1 = fv_add(fv_add(fv_mul2(lambda, fv_add(a0, a1), fv_add(b0, b1)), p0), p2);
    *c0 = p0;
    *c2 = p2;
}

/* Degrees (1, 1), (1, 2), (2, 2) and (3, 4) only; products are reduced right away to keep few registers live. */
static FAEST_ALWAYS_INLINE void
qp_mul_kara(const unsigned lambda, const fv *a, const unsigned da, const fv *b, const unsigned db,
            const unsigned maxdeg, fv *c)
{
    unsigned k;

    for (k = 0; k < 8; k++) {
        c[k] = fv_zero();
    }
    if (da == 1 && db == 1) {
        kara11(lambda, a[0], a[1], b[0], b[1], &c[0], &c[1], &c[2]);
    } else if (da == 1 && db == 2) {
        kara11(lambda, a[0], a[1], b[0], b[1], &c[0], &c[1], &c[2]);
        c[2] = fv_add(c[2], fv_mul2(lambda, a[0], b[2]));
        if (maxdeg >= 3) {
            c[3] = fv_mul2(lambda, a[1], b[2]);
        }
    } else if (da == 2 && db == 2) {
        const fv p00 = fv_mul2(lambda, a[0], b[0]), p11 = fv_mul2(lambda, a[1], b[1]);
        const fv p22 = fv_mul2(lambda, a[2], b[2]);

        c[0] = p00;
        c[1] = fv_add(fv_add(fv_mul2(lambda, fv_add(a[0], a[1]), fv_add(b[0], b[1])), p00), p11);
        c[2] = fv_add(
            fv_add(fv_mul2(lambda, fv_add(a[0], a[2]), fv_add(b[0], b[2])), fv_add(p00, p22)), p11);
        c[3] = fv_add(fv_add(fv_mul2(lambda, fv_add(a[1], a[2]), fv_add(b[1], b[2])), p11), p22);
        c[4] = p22;
    } else {
        /* (3, 4): A = A0 + A1 X^2 and B = B0 + B1 X^2 + b4 X^4, with A0 B1 + A1 B0 = M + L + H. */
        fv l0, l1, l2, h0, h1, h2, m0, m1, m2;

        kara11(lambda, a[0], a[1], b[0], b[1], &l0, &l1, &l2);
        kara11(lambda, a[2], a[3], b[2], b[3], &h0, &h1, &h2);
        kara11(lambda, fv_add(a[0], a[2]), fv_add(a[1], a[3]), fv_add(b[0], b[2]),
               fv_add(b[1], b[3]), &m0, &m1, &m2);
        m0   = fv_add(fv_add(m0, l0), h0);
        m1   = fv_add(fv_add(m1, l1), h1);
        m2   = fv_add(fv_add(m2, l2), h2);
        c[0] = l0;
        c[1] = l1;
        c[2] = fv_add(l2, m0);
        c[3] = m1;
        c[4] = fv_add(fv_add(m2, h0), fv_mul2(lambda, a[0], b[4]));
        c[5] = fv_add(h1, fv_mul2(lambda, a[1], b[4]));
        c[6] = fv_add(h2, fv_mul2(lambda, a[2], b[4]));
    }
    for (k = maxdeg + 1; k < 8; k++) {
        c[k] = fv_zero();
    }
}

static FAEST_ALWAYS_INLINE qpoly
qp_mul(const unsigned lambda, const int proving, const qpoly *a, const unsigned da, const qpoly *b,
       const unsigned db, const unsigned maxdeg)
{
    qpoly    r;
    fk       kb[8];
    unsigned i, j, k;

    if (!proving) {
        r.c[0] = fv_mul2(lambda, a->c[0], b->c[0]);
        return r;
    }
    if ((da == 1 && db == 1) || (da == 1 && db == 2) || (da == 2 && db == 2) ||
        (da == 3 && db == 4 && maxdeg == 6)) {
        qp_mul_kara(lambda, a->c, da, b->c, db, maxdeg, r.c);
        return r;
    }
    if ((da == 2 && db == 1) || (da == 4 && db == 3 && maxdeg == 6)) {
        qp_mul_kara(lambda, b->c, db, a->c, da, maxdeg, r.c);
        return r;
    }
    for (j = 0; j <= db; j++) {
        kb[j] = fk_prepare(lambda, b->c[j]);
    }
    for (k = 0; k <= da + db && k <= maxdeg; k++) {
        fw acc = fw_zero();

        for (i = 0; i <= da && i <= k; i++) {
            if (k - i <= db) {
                fw_mul_add(lambda, &acc, a->c[i], &kb[k - i]);
            }
        }
        r.c[k] = fw_reduce(lambda, &acc);
    }
    for (; k < 8; k++) {
        r.c[k] = fv_zero();
    }
    return r;
}

static FAEST_ALWAYS_INLINE qpoly
qp_add(const int proving, const qpoly *a, const qpoly *b, const unsigned d)
{
    qpoly    r;
    unsigned k;

    for (k = 0; k < 8; k++) {
        r.c[k] = (k <= d && (proving || k == 0)) ? fv_add(a->c[k], b->c[k]) : fv_zero();
    }
    return r;
}

/* Going through the tower GF(2) < GF(4) < GF(16) < GF(256) takes 12 constant products instead of 56 for eight qs_conj(). */
static FAEST_ALWAYS_INLINE void
qs_conj_all(const unsigned lambda, const qs_state *qs, const fv t[8], fv x[8])
{
    fv       u[8], a[4], a1[4], b[2][4];
    unsigned k, i, h;

    for (k = 0; k < 8; k++) {
        u[k] = fv_zero();
        for (i = 0; i < 8; i++) {
            if ((qs_tower_rows[k] >> i) & 1) {
                u[k] = fv_add(u[k], t[i]);
            }
        }
    }
    for (i = 0; i < 4; i++) {
        a[i]  = fv_add(u[2 * i], fv_mul(lambda, u[2 * i + 1], &qs->omega));
        a1[i] = fv_add(a[i], u[2 * i + 1]);
    }
    for (h = 0; h < 2; h++) {
        b[h][0] = fv_add(a[2 * h], fv_mul(lambda, a[2 * h + 1], &qs->delta_t));
        b[h][1] = fv_add(a1[2 * h], fv_mul(lambda, a1[2 * h + 1], &qs->delta2_t));
        b[h][2] = fv_add(b[h][0], a[2 * h + 1]);
        b[h][3] = fv_add(b[h][1], a1[2 * h + 1]);
    }
    for (i = 0; i < 4; i++) {
        x[i]     = fv_add(b[0][i], fv_mul(lambda, b[1][i], &qs->gamma_t[i]));
        x[i + 4] = fv_add(x[i], b[1][i]);
    }
}

static FAEST_ALWAYS_INLINE void
ql_lift_all(const unsigned lambda, const int proving, const qs_state *qs, const qs_lanes *x,
            qpoly r[8])
{
    fv       c[8];
    unsigned j, k;

    qs_conj_all(lambda, qs, x->t, c);
    for (j = 0; j < 8; j++) {
        for (k = 0; k < 8; k++) {
            r[j].c[k] = fv_zero();
        }
        r[j].c[0] = c[j];
        if (proving) {
            r[j].c[1] = fv_select_sum(x->v, qs->conj_fv[j]);
        }
    }
}

static FAEST_ALWAYS_INLINE qpoly
ql_lift(const unsigned lambda, const int proving, const qs_state *qs, const qs_lanes *x,
        const unsigned j)
{
    qpoly    r;
    unsigned k;

    for (k = 0; k < 8; k++) {
        r.c[k] = fv_zero();
    }
    r.c[0] = qs_conj(lambda, qs, x->t, j);
    if (proving) {
        r.c[1] = fv_select_sum(x->v, qs->conj_fv[j]);
    }
    return r;
}

/* Coefficient 7 is the constraint's value, zero for a valid witness, so it is never computed. */
static FAEST_ALWAYS_INLINE void
qs_absorb7(const unsigned lambda, const int proving, qs_state *qs, const qpoly *c, const fk *w)
{
    unsigned j;

    if (!proving) {
        fw_mul_add(lambda, &qs->acc[0], c->c[0], w);
        return;
    }
    for (j = 0; j < FAEST_D_ZK; j++) {
        fw_mul_add(lambda, &qs->acc[j], c->c[j], w);
    }
}

/* Without the constant 0x63, which the caller adds for the verifier. */
static FAEST_ALWAYS_INLINE qpoly
ql_sbox(const unsigned lambda, const int proving, const qs_state *qs, const qs_lanes *x)
{
    qpoly    conj[8], prod1[4], sum1[4], prod2[2], sum2[2], t0, t1, r;
    unsigned i, k;

    ql_lift_all(lambda, proving, qs, x, conj);
    for (i = 0; i < 4; i++) {
        fw acc = fw_zero();

        prod1[i] = qp_mul(lambda, proving, &conj[2 * i], 1, &conj[2 * i + 1], 1, 2);
        fw_mul_add(lambda, &acc, conj[2 * i + 1].c[0], &qs->pair_c[2 * i]);
        fw_mul_add(lambda, &acc, conj[2 * i].c[0], &qs->pair_c[2 * i + 1]);
        for (k = 0; k < 8; k++) {
            sum1[i].c[k] = fv_zero();
        }
        sum1[i].c[0] = fw_reduce(lambda, &acc);
        if (proving) {
            sum1[i].c[1] = fv_select_sum(x->v, qs->pair_bits[i]);
        }
    }
    for (i = 0; i < 2; i++) {
        prod2[i] = qp_mul(lambda, proving, &prod1[2 * i], 2, &prod1[2 * i + 1], 2, 4);
        t0       = qp_mul(lambda, proving, &sum1[2 * i], 1, &prod1[2 * i + 1], 2, 3);
        t1       = qp_mul(lambda, proving, &sum1[2 * i + 1], 1, &prod1[2 * i], 2, 3);
        sum2[i]  = qp_add(proving, &t0, &t1, 3);
    }
    t0 = qp_mul(lambda, proving, &sum2[0], 3, &prod2[1], 4, 6);
    t1 = qp_mul(lambda, proving, &sum2[1], 3, &prod2[0], 4, 6);
    r  = qp_add(proving, &t0, &t1, 6);
    return r;
}

static FAEST_ALWAYS_INLINE qpoly
ql_inverse_sbox(const unsigned lambda, const int proving, const qs_state *qs, const qs_lanes *y)
{
    qs_lanes x;
    qpoly    conj[8], a, b, c, ab, cc;

    ql_inverse_affine(proving, qs, &x, y);
    ql_lift_all(lambda, proving, qs, &x, conj);
    a  = qp_mul(lambda, proving, &conj[1], 1, &conj[2], 1, 2);
    b  = qp_mul(lambda, proving, &conj[3], 1, &conj[4], 1, 2);
    c  = qp_mul(lambda, proving, &conj[5], 1, &conj[6], 1, 2);
    ab = qp_mul(lambda, proving, &a, 2, &b, 2, 4);
    cc = qp_mul(lambda, proving, &c, 2, &conj[7], 1, 3);
    return qp_mul(lambda, proving, &ab, 4, &cc, 3, 6);
}

static FAEST_ALWAYS_INLINE void
fe_mul_bytes(const unsigned lambda, uint8_t *r, const uint8_t *a, const uint8_t *b)
{
    fv_store_lane(lambda, r, fv_mul2(lambda, fv_load(lambda, a), fv_load(lambda, b)), 0);
}

static FAEST_ALWAYS_INLINE void
fe_add_bytes(const unsigned lambda, uint8_t *r, const uint8_t *a)
{
    unsigned i;

    for (i = 0; i < lambda / 8; i++) {
        r[i] ^= a[i];
    }
}

/* sqrt(x) = E(z) + sqrt(z) O(z), with E and O the even and odd bits of x. */
static FAEST_ALWAYS_INLINE void
fe_sqrt_bytes(const unsigned lambda, uint8_t *r, const uint8_t *x)
{
    const uint64_t *sz    = qs_const[lambda / 64 - 2][QS_SQRTZ];
    uint8_t         e[32] = { 0 }, o[32] = { 0 }, c[32] = { 0 };
    unsigned        k;

    for (k = 0; k < lambda / 64; k++) {
        const uint64_t w = load64_le(x + 8 * k);

        store32_le(e + 4 * k, even_bits64(w));
        store32_le(o + 4 * k, even_bits64(w >> 1));
        store64_le(c + 8 * k, sz[k]);
    }
    fe_mul_bytes(lambda, r, o, c);
    fe_add_bytes(lambda, r, e);
}

/* out[e] = a z^e for e < n. */
static FAEST_ALWAYS_INLINE void
fe_powers(const unsigned lambda, uint8_t (*out)[32], const uint8_t *a, const uint8_t *z,
          const unsigned n)
{
    uint8_t  zl[LANES][32], zs[32];
    unsigned e, g;
    fv       cur;
    fk       step;

    memset(zl, 0, sizeof zl);
    memcpy(zl[0], a, lambda / 8);
    for (g = 1; g < LANES; g++) {
        fe_mul_bytes(lambda, zl[g], zl[g - 1], z);
    }
    memcpy(zs, z, 32);
    for (g = 0; g < LOG_LANES; g++) {
        fe_mul_bytes(lambda, zs, zs, zs);
    }
    step = fk_prepare(lambda, fv_load(lambda, zs));
    cur  = fv_load_lanes_n(lambda, zl[0], 32, LANES);
    for (e = 0; e < n; e += LANES) {
        for (g = 0; g < LANES && e + g < n; g++) {
            fv_store_lane(lambda, out[e + g], cur, g);
        }
        cur = fv_mul(lambda, cur, &step);
    }
}

/* y[p] = sum_i rows[i] z_p^(n - 1 - i) */
static FAEST_ALWAYS_INLINE void
horner_rows4(const unsigned lambda, const uint8_t (*points)[FAEST_MAX_LAMBDA_BYTES],
             const uint8_t *rows, const unsigned n, uint8_t (*y)[FAEST_MAX_LAMBDA_BYTES])
{
    const unsigned lb = lambda / 8, nv = POINT_VECTORS(4), lead = (8 - n % 8) % 8;
    horner8        h;
    fv             acc[POINT_VECTORS(4)];
    unsigned       v, i, k;

    horner8_init(lambda, &h, points);
    for (v = 0; v < nv; v++) {
        acc[v] = fv_zero();
    }
    for (i = 0; i < lead + n; i += 8) {
        fv x[8];

        for (k = 0; k < 8; k++) {
            x[k] = i + k < lead ? fv_zero() : fv_load(lambda, rows + (size_t) (i + k - lead) * lb);
        }
        for (v = 0; v < nv; v++) {
            acc[v] = horner8_step(lambda, &h, v, acc[v], x);
        }
    }
    for (i = 0; i < 4; i++) {
        fv_store_lane(lambda, y[i], acc[i / LANES], i % LANES);
    }
}

/* With y the inverse affine image of the S-box output, the constraints are x^2 y = x and x y^2 = y. */
static FAEST_ALWAYS_INLINE void
qs_key_schedule(const unsigned lambda, const int proving, qs_state *qs, const qs_byte *keys,
                qs_byte *tmp, const uint8_t *delta)
{
    const faest_params *p  = qs->p;
    const unsigned      lb = lambda / 8, nk = FAEST_P_NK(lambda);
    const qs_byte      *in[64];
    unsigned            s    = 0, word, r, g;
    uint8_t             rcon = 1;

    for (word = nk; s < p->ske; word++) {
        const unsigned col = word % nk;

        if (!rijndael_ks_sub_word(col, nk)) {
            continue;
        }
        for (r = 0; r < 4; r++, s++) {
            qb_xor(lb, &tmp[s], &keys[4 * word + r], &keys[4 * (word - nk) + r]);
            if (r == 0 && col == 0) {
                qb_xor_const(lambda, proving, &tmp[s], &tmp[s], rcon, delta);
                rcon = aes_xtime(rcon);
            }
            in[s] = &keys[4 * (word - 1) + (col == 0 ? (r + 1) % 4 : r)];
        }
    }
    for (s = 0; s < p->ske; s += LANES) {
        const qs_byte *xb[LANES], *yb[LANES];
        qs_lanes       x, yo, y;
        qpoly          x1, x2, y1, y2, a, b;
        fv             wa, wb;
        fk             kwa, kwb;

        for (g = 0; g < LANES; g++) {
            xb[g] = s + g < p->ske ? in[s + g] : NULL;
            yb[g] = s + g < p->ske ? &tmp[s + g] : NULL;
        }
        qs_gather(lambda, &x, xb);
        qs_gather(lambda, &yo, yb);
        ql_inverse_affine(proving, qs, &y, &yo);
        x1 = ql_lift(lambda, proving, qs, &x, 0), x2 = ql_lift(lambda, proving, qs, &x, 1);
        y1 = ql_lift(lambda, proving, qs, &y, 0), y2 = ql_lift(lambda, proving, qs, &y, 1);
        /*
         * Constraints 1 + 2s and 2 + 2s are x2 y1 + x1 X and x1 y2 + y1 X, of degree 2.
         * Raised to degree 7, their coefficients 0 and 1 go to acc[5] and acc[6].
         */
        wa  = fv_load_lanes_n(lambda, qs->weight[1 + 2 * s], 64, p->ske - s);
        wb  = fv_load_lanes_n(lambda, qs->weight[2 + 2 * s], 64, p->ske - s);
        kwa = fk_prepare(lambda, wa);
        kwb = fk_prepare(lambda, wb);
        a   = qp_mul(lambda, proving, &x2, 1, &y1, 1, 1);
        b   = qp_mul(lambda, proving, &x1, 1, &y2, 1, 1);
        fw_mul_add(lambda, &qs->acc[5], a.c[0], &kwa);
        fw_mul_add(lambda, &qs->acc[6], proving ? fv_add(a.c[1], x1.c[0]) : x1.c[0], &kwa);
        fw_mul_add(lambda, &qs->acc[5], b.c[0], &kwb);
        fw_mul_add(lambda, &qs->acc[6], proving ? fv_add(b.c[1], y1.c[0]) : y1.c[0], &kwb);
    }
}

static const unsigned qs_shifts4[4] = { 0, 1, 2, 3 }, qs_shifts8[4] = { 0, 1, 3, 4 };

/* Round keys are committed in `rk`, or public in `rk_bytes` for FAEST-EM. */
static FAEST_ALWAYS_INLINE void
qs_encryption(const unsigned lambda, const int proving, qs_state *qs, const qs_byte *in,
              const qs_byte *out, const uint8_t *w, const uint8_t *rows, const unsigned first,
              const qs_byte *rk, const uint8_t *rk_bytes, const unsigned kbase, qs_byte *state,
              qs_byte *shifted, const uint8_t *delta)
{
    const faest_params *p  = qs->p;
    const unsigned      lb = lambda / 8, nst = p->nst, bl = 4 * nst;
    const unsigned      rounds = p->rounds;
    const unsigned     *shifts = nst == 8 ? qs_shifts8 : qs_shifts4;
    unsigned            r, i, c, row, g;

#define QS_ADD_RK(R, A, IDX)                                               \
    do {                                                                   \
        if (p->em) {                                                       \
            qb_xor_const(lambda, proving, (R), (A), rk_bytes[IDX], delta); \
        } else {                                                           \
            qb_xor(lb, (R), (A), &rk[IDX]);                                \
        }                                                                  \
    } while (0)

    for (i = 0; i < bl; i++) {
        QS_ADD_RK(&state[i], &in[i], i);
    }
    for (r = 0; r < rounds / 2; r++) {
        const unsigned k0 = kbase + r * bl;

        for (i = 0; i < bl; i += LANES) {
            const qs_byte *xb[LANES];
            const uint8_t *w[4][LANES];
            qs_lanes       x;
            qpoly          s;
            fv             w1;
            fk             kw;

            /*
             * The S-box output at j = 4c' + row' feeds column c = c' - shift[row'].
             * Its weight is 2 w(c, row') + 3 w(c, row' - 1) + w(c, row' - 2) + w(c, row' - 3), with rows taken mod 4.
             */
            for (g = 0; g < LANES; g++) {
                const unsigned j = i + g, rp = j % 4, cc = (j / 4 + nst - shifts[rp]) % nst;

                xb[g] = &state[j];
                for (c = 0; c < 4; c++) {
                    w[c][g] = qs->weight[k0 + 4 * cc + (rp + 4 - c) % 4];
                }
            }
            qs_gather(lambda, &x, xb);
            s  = ql_sbox(lambda, proving, qs, &x);
            w1 = fv_gather(lambda, w[1]);
            kw = fk_prepare(
                lambda,
                fv_add(fv_mul(lambda, fv_add(fv_gather(lambda, w[0]), w1), &qs->conj[0][1]),
                       fv_add(w1, fv_add(fv_gather(lambda, w[2]), fv_gather(lambda, w[3])))));
            if (!proving) {
                fw_mul_add(lambda, &qs->acc[7], qs->sbox63, &kw);
            }
            qs_absorb7(lambda, proving, qs, &s, &kw);
        }
        /* The round key of round 2r + 1 has degree 1, so raised to degree 7 it goes to acc[6]. */
        for (c = 0; c < nst; c++) {
            for (row = 0; row < 4; row += LANES) {
                const unsigned idx = (2 * r + 1) * bl + 4 * c + row;
                fk             kw  = fk_prepare(
                    lambda, fv_load_lanes_n(lambda, qs->weight[k0 + 4 * c + row], 32, 4 - row));
                fv t;

                if (p->em) {
                    if (!proving) {
                        /* A public byte c has key c delta, so it goes to acc[7], and only to coefficient 7 for the prover. */
                        uint8_t bytes[LANES][32];

                        memset(bytes, 0, sizeof bytes);
                        for (g = 0; g < LANES && row + g < 4; g++) {
                            unsigned b;

                            for (b = 0; b < 8; b++) {
                                if ((rk_bytes[idx + g] >> b) & 1) {
                                    uint8_t cb[32];

                                    fv_store_lane(lambda, cb, qs->conj_fv[0][b], 0);
                                    fe_add_bytes(lambda, bytes[g], cb);
                                }
                            }
                        }
                        t = fv_load_lanes_n(lambda, bytes[0], 32, 4 - row);
                        fw_mul_add(lambda, &qs->acc[7], t, &kw);
                    }
                } else {
                    const qs_byte *kb[LANES];
                    qs_lanes       k;

                    for (g = 0; g < LANES; g++) {
                        kb[g] = row + g < 4 ? &rk[idx + g] : NULL;
                    }
                    qs_gather(lambda, &k, kb);
                    t = qs_conj(lambda, qs, k.t, 0);
                    fw_mul_add(lambda, &qs->acc[6], t, &kw);
                }
            }
        }
        for (i = 0; i < bl; i++) {
            if (r == rounds / 2 - 1) {
                QS_ADD_RK(&shifted[i], &out[i], rounds * bl + i);
            } else {
                qb_load(lb, &shifted[i], rows, w, first + r * bl + i);
            }
        }
        /* Round 2r + 2 goes backward: byte j is the S-box output at (c, row) = (j / 4 + shift[row], j % 4). */
        for (i = 0; i < bl; i += LANES) {
            const qs_byte *yb[LANES];
            uint8_t        wl[LANES][32];
            qs_lanes       y;
            qpoly          s;
            fk             kw;

            memset(wl, 0, sizeof wl);
            for (g = 0; g < LANES; g++) {
                const unsigned j = i + g;

                yb[g] = j < bl ? &shifted[j] : NULL;
                if (j < bl) {
                    const unsigned rw = j % 4, cc = (j / 4 + shifts[rw]) % nst;

                    memcpy(wl[g], qs->weight[k0 + 4 * cc + rw], 32);
                }
            }
            qs_gather(lambda, &y, yb);
            s  = ql_inverse_sbox(lambda, proving, qs, &y);
            kw = fk_prepare(lambda, fv_load_lanes_n(lambda, wl[0], 32, LANES));
            qs_absorb7(lambda, proving, qs, &s, &kw);
        }
        if (r != rounds / 2 - 1) {
            for (c = 0; c < nst; c++) {
                const qs_byte *a = &shifted[4 * c];
                qs_byte        dbl[4], sum, t;

                for (row = 0; row < 4; row++) {
                    qb_xtime(lb, &dbl[row], &a[row]);
                }
                qb_xor(lb, &sum, &a[0], &a[1]);
                qb_xor(lb, &sum, &sum, &a[2]);
                qb_xor(lb, &sum, &sum, &a[3]);
                for (row = 0; row < 4; row++) {
                    qs_byte *next = &state[4 * c + row];

                    qb_xor(lb, &t, &a[row], &sum);
                    qb_xor(lb, &t, &t, &dbl[row]);
                    qb_xor(lb, next, &t, &dbl[(row + 1) % 4]);
                    QS_ADD_RK(next, next, (2 * r + 2) * bl + 4 * c + row);
                }
            }
        }
    }
#undef QS_ADD_RK
}

/*
 * weight[k] = r0 s^(M - 1 - k) + r1 t^(M - 1 - k) for the M constraints after the bit constraints.
 * r0 s^M and r1 t^M scale the hash of the bit constraints.
 */
static FAEST_ALWAYS_INLINE void
qs_weights(const unsigned lambda, qs_state *qs, const uint8_t *seed, const unsigned M,
           uint8_t *r0sM, uint8_t *r1tM)
{
    const unsigned lb = lambda / 8;
    uint8_t        z[2][32], r[2][32];
    uint8_t (*pw)[408][32] = qs->pw;
    unsigned k, h, b;

    memset(z, 0, sizeof z);
    memset(r, 0, sizeof r);
    memcpy(r[0], seed, lb);
    memcpy(r[1], seed + lb, lb);
    memcpy(z[0], seed + 2 * lb, lb);
    memcpy(z[1], seed + 3 * lb, 8);
    for (h = 0; h < 2; h++) {
        fe_powers(lambda, pw[h], r[h], z[h], M + 1);
    }
    memcpy(r0sM, pw[0][M], lb);
    memcpy(r1tM, pw[1][M], lb);
    for (k = 0; k < M; k++) {
        for (b = 0; b < 32; b += 8) {
            store64_le(qs->weight[k] + b,
                       b < lb ? load64_le(pw[0][M - 1 - k] + b) ^ load64_le(pw[1][M - 1 - k] + b)
                              : 0);
        }
    }
}

typedef struct qs_work {
    qs_state qs;
    qs_byte  keys[15 * 16];
    qs_byte  tmp[64];
    qs_byte  in[32], out[64], state[32], shifted[32];
} qs_work;

/*
 * The prover gets a_0 to a_6 without their masks, and the verifier the constraint part of a_0.
 * For the verifier, w is NULL and rows holds the keys with the masked witness already applied.
 */
static FAEST_ALWAYS_INLINE void
qs_run(const unsigned lambda, qs_work *wk, const faest_params *p, const int proving,
       const uint8_t *w, const uint8_t *rows, const uint8_t *owf_in, const uint8_t *owf_out,
       const uint8_t *chall_2, const uint8_t *delta, uint8_t a[FAEST_D_ZK][32])
{
    qs_state      *qs = &wk->qs;
    const unsigned lb = lambda / 8, bl = 4 * p->nst;
    const unsigned M = 1 + 2 * p->ske + p->beta * (p->rounds / 2) * bl;
    uint8_t        r0sM[32], r1tM[32], pts[4][FAEST_MAX_LAMBDA_BYTES], y[4][FAEST_MAX_LAMBDA_BYTES];
    unsigned       i, j, b;

    qs->p = p;
    qs_init_constants(qs, lambda);
    for (j = 0; j < 8; j++) {
        qs->acc[j] = fw_zero();
    }
    if (!proving) {
        uint8_t d[32] = { 0 }, pw[32];

        memcpy(d, delta, lb);
        qs->delta        = fv_load(lambda, d);
        qs->delta_pow[0] = fk_prepare(lambda, fv_load(lambda, (const uint8_t[32]) { 1 }));
        memcpy(pw, d, 32);
        for (i = 1; i < 8; i++) {
            qs->delta_pow[i] = fk_prepare(lambda, fv_load(lambda, pw));
            fe_mul_bytes(lambda, pw, pw, d);
        }
    }
    qs_weights(lambda, qs, chall_2, M, r0sM, r1tM);

    /* Bit constraints x^2 = x: squaring is linear, so the hash of the x_i^2 at z is the square of the hash of the x_i at sqrt(z). */
    memset(pts, 0, sizeof pts);
    memcpy(pts[0], chall_2 + 2 * lb, lb);
    memcpy(pts[1], chall_2 + 3 * lb, 8);
    fe_sqrt_bytes(lambda, pts[2], pts[0]);
    fe_sqrt_bytes(lambda, pts[3], pts[1]);
    horner_rows4(lambda, pts, rows, p->ell, y);
    fe_mul_bytes(lambda, y[2], y[2], y[2]);
    fe_mul_bytes(lambda, y[3], y[3], y[3]);
    {
        uint8_t plain[32] = { 0 }, squared[32] = { 0 }, t[32];

        fe_mul_bytes(lambda, plain, r0sM, y[0]);
        fe_mul_bytes(lambda, t, r1tM, y[1]);
        fe_add_bytes(lambda, plain, t);
        fe_mul_bytes(lambda, squared, r0sM, y[2]);
        fe_mul_bytes(lambda, t, r1tM, y[3]);
        fe_add_bytes(lambda, squared, t);
        memset(a, 0, FAEST_D_ZK * 32);
        if (proving) {
            memcpy(a[FAEST_D_ZK - 2], squared, 32);
            memcpy(a[FAEST_D_ZK - 1], plain, 32);
        } else {
            uint8_t d5[32], d6[32];

            fv_store_lane(lambda, d5, qs->delta_pow[5].x, 0);
            fv_store_lane(lambda, d6, qs->delta_pow[6].x, 0);
            fe_mul_bytes(lambda, a[0], squared, d5);
            fe_mul_bytes(lambda, t, plain, d6);
            fe_add_bytes(lambda, a[0], t);
        }
    }
    /* Constraint 0: the two low key bits aren't both set. */
    {
        uint8_t t0[32] = { 0 }, t1[32] = { 0 }, prod[32], c[32];

        memcpy(t0, rows, lb);
        memcpy(t1, rows + lb, lb);
        fe_mul_bytes(lambda, prod, t0, t1);
        if (proving) {
            /* Key bits are secret, so they select through masks. */
            const uint8_t m1 = (uint8_t) VALUE_BARRIER_U64((uint64_t) 0 - ((w[0] >> 1) & 1));
            const uint8_t m0 = (uint8_t) VALUE_BARRIER_U64((uint64_t) 0 - (w[0] & 1));
            uint8_t       lin[32];
            unsigned      j;

            for (j = 0; j < 32; j++) {
                lin[j] = (uint8_t) ((t0[j] & m1) ^ (t1[j] & m0));
            }
            fe_mul_bytes(lambda, c, prod, qs->weight[0]);
            fe_add_bytes(lambda, a[FAEST_D_ZK - 2], c);
            fe_mul_bytes(lambda, c, lin, qs->weight[0]);
            fe_add_bytes(lambda, a[FAEST_D_ZK - 1], c);
        } else {
            uint8_t d5[32];

            fv_store_lane(lambda, d5, qs->delta_pow[5].x, 0);
            fe_mul_bytes(lambda, prod, prod, d5);
            fe_mul_bytes(lambda, c, prod, qs->weight[0]);
            fe_add_bytes(lambda, a[0], c);
        }
    }

    if (p->em) {
        uint32_t ww[120];
        uint8_t  rk_bytes[15 * 32];

        rijndael_expand_key(ww, owf_in, p->nk, p->nk);
        for (i = 0; i < (p->rounds + 1) * p->nk; i++) {
            store32_le(rk_bytes + 4 * i, ww[i]);
        }
        for (i = 0; i < bl; i++) {
            qb_load(lb, &wk->in[i], rows, w, i);
            qb_xor_const(lambda, proving, &wk->out[i], &wk->in[i], owf_out[i], delta);
        }
        qs_encryption(lambda, proving, qs, wk->in, wk->out, w, rows, p->lke / 8, NULL, rk_bytes, 1,
                      wk->state, wk->shifted, delta);
    } else {
        const unsigned nk = FAEST_P_NK(lambda);
        unsigned       word, from = lb;

        for (i = 0; i < lb; i++) {
            qb_load(lb, &wk->keys[i], rows, w, i);
        }
        for (word = nk; word < 4 * (p->rounds + 1); word++) {
            if (rijndael_ks_sub_word(word % nk, nk)) {
                for (i = 0; i < 4; i++) {
                    qb_load(lb, &wk->keys[4 * word + i], rows, w, from + i);
                }
                from += 4;
            } else {
                for (i = 0; i < 4; i++) {
                    qb_xor(lb, &wk->keys[4 * word + i], &wk->keys[4 * (word - nk) + i],
                           &wk->keys[4 * (word - 1) + i]);
                }
            }
        }
        qs_key_schedule(lambda, proving, qs, wk->keys, wk->tmp, delta);
        for (b = 0; b < p->beta; b++) {
            for (i = 0; i < 16; i++) {
                qb_const(lambda, proving, &wk->in[i], (uint8_t) (owf_in[i] ^ (b == 1 && i == 0)),
                         delta);
                qb_const(lambda, proving, &wk->out[i], owf_out[16 * b + i], delta);
            }
            qs_encryption(lambda, proving, qs, wk->in, wk->out, w, rows, (p->lke + b * p->lenc) / 8,
                          wk->keys, NULL, 1 + 2 * p->ske + b * (p->rounds / 2) * bl, wk->state,
                          wk->shifted, delta);
        }
    }
    if (!proving) {
        for (j = 5; j < 8; j++) {
            fw_mul_add(lambda, &qs->acc[0], fw_reduce(lambda, &qs->acc[j]), &qs->delta_pow[j]);
        }
    }
    for (j = 0; j < (proving ? FAEST_D_ZK : 1u); j++) {
        uint8_t t[32];

        fv_hsum_store(lambda, t, fw_reduce(lambda, &qs->acc[j]));
        fe_add_bytes(lambda, a[j], t);
    }
}
