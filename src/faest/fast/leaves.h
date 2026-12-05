/* Commitments and VOLE columns, BATCH consecutive leaves of a vector at a time. */

#define BATCH     (4 * LANES)
#define LOG_BATCH (2 + LOG_LANES)

/* Store the first len bytes of b[] from every lane, lane g at p + g * len. */
static FAEST_ALWAYS_INLINE void
store_lanes(uint8_t *p, const V *b, const unsigned len)
{
#ifdef HAVE_STORE_LANES
    V_STORE_LANES(p, b, len);
#else
    unsigned g, k;

    FAEST_UNROLL
    for (g = 0; g < LANES; g++) {
        FAEST_UNROLL
        for (k = 0; k < (len + 15) / 16; k++) {
            V_STORE_LANE_PART(p + g * len + 16 * k, b[k], g,
                              k * 16 + 16 <= len ? 16 : len - k * 16);
        }
    }
#endif
}

static FAEST_ALWAYS_INLINE unsigned
vole_row_stride(const faest_params *p)
{
    return ((p->ell_hat_bytes + 15) / 16 + LANES - 1) / LANES * 16 * LANES;
}

/* nb, acc_stride and com_window are fields because computing them in the leaf loops made aesni slower with clang. */
typedef struct leaf_pass {
    const faest_params *p;
    V                   iv;
    unsigned            nb; /* 16-byte blocks per VOLE row */
    unsigned            stride;
    uint8_t            *columns;
    uint8_t            *pending; /* left subtree sums waiting for their right sibling */
    uint8_t            *u;
    uint8_t            *acc; /* fold_group() sums, acc_stride bytes per vector */
    unsigned            acc_stride;
    unsigned            batches[FAEST_MAX_TAU];
    uint8_t            *com; /* com_window bytes per vector */
    unsigned            com_window;
    unsigned            com_fill[FAEST_MAX_TAU];
    V                   uhash[6];
    V                   uhash_f[6];
} leaf_pass;

/* The leaf hash uhash * sd + x1 of LANES leaves: `e` has 4 lambda / 128 blocks, and `com` gets 3 lambda / 128, rounded up. */
static FAEST_ALWAYS_INLINE void
leaf_hash_lanes(const unsigned lambda, const V uhash[6], const V uhash_f[6], const V *e, V *com)
{
    const unsigned n  = lambda / 64; /* limbs of sd */
    const unsigned sp = (n + 1) / 2; /* pairs of sd */
    const unsigned kp = (3 * n + 1) / 2; /* pairs of the key */
    const unsigned np = sp + kp;
    V              lo[8], hi[8], mid[8], prod[9], s[2], sf[2];
    unsigned       i, k;

    s[0] = e[0];
    if (sp > 1) {
        s[1] = lambda == 192 ? V_KEEP_LO64(e[1]) : e[1];
    }
    FAEST_UNROLL
    for (i = 0; i < sp; i++) {
        sf[i] = V_XOR(s[i], V_SWAP64(s[i]));
    }
    FAEST_UNROLL
    for (k = 0; k < np; k++) {
        lo[k] = hi[k] = mid[k] = V_ZERO();
    }
    FAEST_UNROLL
    for (i = 0; i < sp; i++) {
        FAEST_UNROLL
        for (k = 0; k < kp; k++) {
            lo[i + k]  = V_XOR(lo[i + k], V_CLMUL_LL(s[i], uhash[k]));
            hi[i + k]  = V_XOR(hi[i + k], V_CLMUL_HH(s[i], uhash[k]));
            mid[i + k] = V_XOR(mid[i + k], V_CLMUL_LL(sf[i], uhash_f[k]));
        }
    }
    FAEST_UNROLL
    for (k = 0; k < np; k++) {
        mid[k] = V_XOR3(mid[k], lo[k], hi[k]);
    }
    FAEST_UNROLL
    for (k = 0; k <= np; k++) {
        V t = k < np ? V_XOR(lo[k], V_BSLL8(mid[k])) : V_ZERO();

        if (k > 0) {
            t = V_XOR3(t, hi[k - 1], V_BSRL8(mid[k - 1]));
        }
        prod[k] = t;
    }
    /* Reduce modulo x^(3 lambda) + poly. */
    {
        const V poly = V_SET2_64(lambda == 128   ? 0x100dULL
                                 : lambda == 192 ? 0x2019ULL
                                                 : 0xa0011ULL,
                                 0);

        FAEST_UNROLL
        for (i = 3 * n; i < 4 * n; i++) {
            const V        src = prod[i / 2];
            const V        t   = (i % 2) ? V_CLMUL_HL(src, poly) : V_CLMUL_LL(src, poly);
            const unsigned at  = i - 3 * n;

            if (at % 2 == 0) {
                prod[at / 2] = V_XOR(prod[at / 2], t);
            } else {
                prod[at / 2]     = V_XOR(prod[at / 2], V_BSLL8(t));
                prod[at / 2 + 1] = V_XOR(prod[at / 2 + 1], V_BSRL8(t));
            }
        }
    }
    /* x1 starts at byte lambda / 8 of the PRG output, halfway through a 16-byte block for lambda = 192. */
    FAEST_UNROLL
    for (k = 0; k < (3 * n + 1) / 2; k++) {
        V x1;

        if (lambda == 192) {
            x1 = V_ALIGNR8(k + 2 < 6 ? e[k + 2] : V_ZERO(), e[k + 1]);
        } else {
            x1 = e[k + sp];
        }
        com[k] = V_XOR(prod[k], x1);
    }
}

/* The levels of ConvertToVOLE from LOG_BATCH up, given the batch sums in `cur`. */
static FAEST_ALWAYS_INLINE void
fold_upper(leaf_pass *lp, const unsigned i, V *cur, const unsigned nv)
{
    const faest_params *p     = lp->p;
    const unsigned      base  = faest_column_offset(p, i);
    const unsigned      depth = faest_depth(p, i);
    unsigned            j = lp->batches[i]++, level = LOG_BATCH, k;

    while (j & 1) {
        uint8_t       *column = lp->columns + (size_t) (base + level) * lp->stride;
        const uint8_t *left   = lp->pending + (size_t) (base + level) * lp->stride;

        for (k = 0; k < nv; k++) {
            V_STORE(column + k * 16 * LANES, V_XOR(V_LOAD(column + k * 16 * LANES), cur[k]));
            cur[k] = V_XOR(cur[k], V_LOAD(left + k * 16 * LANES));
        }
        j >>= 1;
        level++;
    }
    if (level < depth) {
        uint8_t *dst = lp->pending + (size_t) (base + level) * lp->stride;

        for (k = 0; k < nv; k++) {
            V_STORE(dst + k * 16 * LANES, cur[k]);
        }
    } else {
        uint8_t *dst = lp->u + (size_t) i * lp->stride;

        for (k = 0; k < nv; k++) {
            V_STORE(dst + k * 16 * LANES, cur[k]);
        }
    }
}

typedef struct leaf_seeds {
    V lo[4];
    V hi[4];
} leaf_seeds;

/* Commit to a batch of leaves of vector i, leaf t at keys + t * key_stride, and return their VOLE seeds. */
static FAEST_ALWAYS_INLINE void
leaf_commit(const unsigned lambda, leaf_pass *lp, const unsigned i, const uint8_t *keys,
            const size_t key_stride, leaf_seeds *seeds)
{
    const faest_params *p       = lp->p;
    const unsigned      lb      = lambda / 8;
    uint8_t            *com_out = lp->com + (size_t) i * lp->com_window + lp->com_fill[i];
    V                   klo[4], khi[4], ctr[4];
    unsigned            q, k;

    FAEST_UNROLL
    for (q = 0; q < 4; q++) {
        klo[q] = V_LOAD_LANES(keys + q * LANES * key_stride, key_stride);
        khi[q] =
            lambda > 128 ? V_LOAD_LANES(keys + q * LANES * key_stride + 16, key_stride) : V_ZERO();
    }
    ctr[0] = ctr[1] = ctr[2] = ctr[3] = V_ADD32(lp->iv, V_SET4_32(0, 0, 0, faest_leaf_tweak(p, i)));

    if (p->em) {
        /* In EM mode, the commitment is the PRG output and the leaf itself seeds the VOLE. */
        V e[4][4];

        aes_ctr_otf(lambda, klo, khi, ctr, 0, 2 * lambda / 128, e);
        FAEST_UNROLL
        for (q = 0; q < 4; q++) {
            V blocks[4];

            FAEST_UNROLL
            for (k = 0; k < 2 * lambda / 128; k++) {
                blocks[k] = e[k][q];
            }
            store_lanes(com_out + (size_t) q * LANES * 2 * lb, blocks, 2 * lb);
            seeds->lo[q] = klo[q];
            seeds->hi[q] = khi[q];
        }
    } else {
        V e[8][4], com[6];

        /* Each call recomputes the key schedule: keeping the round keys instead made avx512 slower. */
        aes_ctr_otf(lambda, klo, khi, ctr, 0, 4, e);
        if (lambda > 128) {
            aes_ctr_otf(lambda, klo, khi, ctr, 4, 4 * lambda / 128 - 4, e + 4);
        }
        FAEST_UNROLL
        for (q = 0; q < 4; q++) {
            V col[8];

            FAEST_UNROLL
            for (k = 0; k < 8; k++) {
                col[k] = k < 4 * lambda / 128 ? e[k][q] : V_ZERO();
            }
            leaf_hash_lanes(lambda, lp->uhash, lp->uhash_f, col, com);
            store_lanes(com_out + (size_t) q * LANES * 3 * lb, com, 3 * lb);
            seeds->lo[q] = e[0][q];
            seeds->hi[q] = e[1][q];
        }
    }
    lp->com_fill[i] += BATCH * p->com_length;
}

static FAEST_ALWAYS_INLINE void
leaf_vole(const unsigned lambda, leaf_pass *lp, const unsigned i, V rk[][4])
{
    const unsigned nv = (lp->nb + LANES - 1) / LANES;
    V              ctr[4], total[MAX_ROW / (16 * LANES)];
    unsigned       c;

    ctr[0] = ctr[1] = ctr[2] = ctr[3] = V_ADD32(lp->iv, V_SET4_32(0, 0, 0, VOLE_TWEAK + i));
    for (c = 0; c < nv; c++) {
        V        x[LANES][4];
        unsigned n = LANES;

        if (c * LANES + LANES <= lp->nb) {
            aes_ctr_rk(lambda, (const V(*)[4]) rk, ctr, c * LANES, LANES, x);
        } else {
            unsigned b, q;

            n = lp->nb - c * LANES;
            FAEST_UNROLL
            for (b = 0; b < LANES; b++) {
                if (b < n) {
                    aes_ctr_rk(lambda, (const V(*)[4]) rk, ctr, c * LANES + b, 1, x + b);
                } else {
                    FAEST_UNROLL
                    for (q = 0; q < 4; q++) {
                        x[b][q] = V_ZERO();
                    }
                }
            }
        }
        fold_group(
            x, lp->acc + (size_t) i * lp->acc_stride + (size_t) c * 16 * LANES * FOLD_ACC * LANES,
            &total[c], n);
    }
    fold_upper(lp, i, total, nv);
}

/* The columns of the levels below LOG_BATCH, from the sums in acc. */
static FAEST_ALWAYS_INLINE void
leaf_finish(leaf_pass *lp, const unsigned i)
{
    const unsigned nv   = (lp->nb + LANES - 1) / LANES;
    const unsigned base = faest_column_offset(lp->p, i);
    unsigned       c, k;

    for (c = 0; c < nv; c++) {
        V out[LOG_BATCH];

        fold_finish(lp->acc + (size_t) i * lp->acc_stride +
                        (size_t) c * 16 * LANES * FOLD_ACC * LANES,
                    out);
        for (k = 0; k < LOG_BATCH; k++) {
            V_STORE(lp->columns + (size_t) (base + k) * lp->stride + c * 16 * LANES, out[k]);
        }
    }
}

static FAEST_ALWAYS_INLINE void
fast_prg_many_impl(const unsigned lambda, const uint8_t *const *keys, const uint32_t *tweaks,
                   const unsigned n, const uint8_t iv[16], uint8_t *out, const size_t out_stride,
                   const size_t len)
{
    const unsigned lb = lambda / 8, nblocks = (unsigned) ((len + 15) / 16);
    const V        ivv = V_BCAST128(iv);
    unsigned       first;

    for (first = 0; first < n; first += BATCH) {
        uint8_t  kbuf[BATCH][32];
        uint32_t tw[BATCH][4];
        V        klo[4], khi[4], ctr[4], e[4][4];
        unsigned i, q, g, k, done;

        memset(tw, 0, sizeof tw);
        for (i = 0; i < BATCH; i++) {
            memset(kbuf[i], 0, 32);
            if (first + i < n) {
                memcpy(kbuf[i], keys[first + i], lb);
                tw[i][3] = tweaks[first + i];
            }
        }
        for (q = 0; q < 4; q++) {
            klo[q] = V_LOAD_LANES(kbuf[LANES * q], 32);
            khi[q] = V_LOAD_LANES(kbuf[LANES * q] + 16, 32);
            ctr[q] = V_ADD32(ivv, V_LOAD(tw[LANES * q]));
        }
        for (done = 0; done < nblocks; done += 4) {
            const unsigned m = nblocks - done < 4 ? nblocks - done : 4;

            if (m == 4) {
                aes_ctr_otf(lambda, klo, khi, ctr, done, 4, e);
            } else if (m == 3) {
                aes_ctr_otf(lambda, klo, khi, ctr, done, 3, e);
            } else if (m == 2) {
                aes_ctr_otf(lambda, klo, khi, ctr, done, 2, e);
            } else {
                aes_ctr_otf(lambda, klo, khi, ctr, done, 1, e);
            }
            for (q = 0; q < 4; q++) {
                for (g = 0; g < LANES && first + LANES * q + g < n; g++) {
                    for (k = 0; k < m; k++) {
                        const size_t off = 16 * (done + k);
                        const size_t c   = len - off < 16 ? len - off : 16;

                        V_STORE_LANE_PART(out + (first + LANES * q + g) * out_stride + off, e[k][q],
                                          g, (unsigned) c);
                    }
                }
            }
        }
        faest_memzero(kbuf, sizeof kbuf);
    }
}
