/*
 * The linear algebra of VOLECommit without GFNI, with the Method of Four Russians.
 * The matrices are public, so using their bits as table indices doesn't leak anything.
 */

#define LIFT_W     ((FAEST_MAX_ELL + 8 * W_BYTES - 1) / (8 * W_BYTES))
#define M4R_GROUPS ((FAEST_MAX_DELTA_BITS + 3) / 4)

typedef struct linalg_work {
    W lifted[FAEST_MAX_DELTA_BITS][LIFT_W];
    W tables[M4R_GROUPS * 16];
} linalg_work;

/* Byte planes are only needed with GFNI. */
static FAEST_ALWAYS_INLINE void
fast_planes(const faest_params *p, vole_work *wk, const size_t stride)
{
    (void) p;
    (void) wk;
    (void) stride;
}

static FAEST_ALWAYS_INLINE unsigned
m4r_entry(const uint64_t *A, const unsigned dw, const unsigned o, const unsigned g)
{
    return 16 * g + (unsigned) ((A[o * dw + g / 16] >> (4 * (g % 16))) & 0xf);
}

/* Generated offsets are in bytes for 32-byte entries, so that x86 can use them as is. */
static FAEST_ALWAYS_INLINE W
m4r_load(const W *tables, const unsigned offset)
{
    return W_LOAD((const uint8_t *) tables + offset / (32 / W_BYTES));
}

/*
 * The bits of A beyond ncols must be zero.
 * `offsets`, if not NULL, holds 32 m4r_entry() at o ng + g, like w_crt_m4r.
 */
static void
m4r_product(const uint64_t *A, const unsigned dw, const unsigned nrows, const uint8_t *columns,
            const size_t stride, const unsigned ncols, const unsigned nchunks, W *out,
            const size_t out_stride, W *tables, const uint16_t *offsets)
{
    const unsigned ng = (ncols + 3) / 4;
    unsigned       o, g, i, k;

    for (k = 0; k < nchunks; k++) {
        for (g = 0; g < ng; g++) {
            W x[4];

            for (i = 0; i < 4; i++) {
                x[i] = 4 * g + i < ncols
                           ? W_LOAD(columns + (size_t) (4 * g + i) * stride + W_BYTES * k)
                           : W_ZERO();
            }
            tables[16 * g] = W_ZERO();
            for (i = 1; i < 16; i++) {
                const unsigned low = i & (unsigned) -(int) i;

                tables[16 * g + i] = W_XOR(tables[16 * g + (i & (i - 1))], x[low == 1   ? 0
                                                                             : low == 2 ? 1
                                                                             : low == 4 ? 2
                                                                                        : 3]);
            }
        }
        for (o = 0; o < nrows; o++) {
            W acc0 = W_ZERO(), acc1 = W_ZERO(), acc2 = W_ZERO(), acc3 = W_ZERO();

            if (offsets != NULL) {
                const uint16_t *off = offsets + o * ng;

                for (g = 0; g + 4 <= ng; g += 4) {
                    acc0 = W_XOR(acc0, m4r_load(tables, off[g]));
                    acc1 = W_XOR(acc1, m4r_load(tables, off[g + 1]));
                    acc2 = W_XOR(acc2, m4r_load(tables, off[g + 2]));
                    acc3 = W_XOR(acc3, m4r_load(tables, off[g + 3]));
                }
                for (; g < ng; g++) {
                    acc0 = W_XOR(acc0, m4r_load(tables, off[g]));
                }
            } else {
                for (g = 0; g < ng; g++) {
                    acc0 = W_XOR(acc0, W_LOAD(tables + m4r_entry(A, dw, o, g)));
                }
            }
            out[o * out_stride + k] = W_XOR(W_XOR(acc0, acc1), W_XOR(acc2, acc3));
        }
    }
}

static void
m4r_lift(const unsigned lambda, const faest_params *p, const uint8_t *columns, const size_t stride,
         uint8_t *rows, linalg_work *lw)
{
    const unsigned nw = (p->ell + 63) / 64, lb = lambda / 8;
    unsigned       i, r, c;

    m4r_product(p->tables->w_crt, WORDS(p->delta_bits), p->delta_bits, columns, stride,
                p->delta_bits, (p->ell + 8 * W_BYTES - 1) / (8 * W_BYTES), &lw->lifted[0][0],
                LIFT_W, lw->tables, p->tables->w_crt_m4r);
    for (r = 0; r < nw; r++) {
        const unsigned nrows = p->ell - 64 * r < 64 ? p->ell - 64 * r : 64;

        for (c = 0; c < lambda / 64; c++) {
            uint64_t block[64] CRYPTO_ALIGN(32);

            for (i = 0; i < 64; i++) {
                block[i] = 64 * c + i < p->delta_bits
                               ? load64_le((const uint8_t *) lw->lifted[64 * c + i] + 8 * r)
                               : 0;
            }
#ifdef HAVE_TRANSPOSE64_X4
            {
                __m256i x[16];

                for (i = 0; i < 16; i++) {
                    x[i] = _mm256_load_si256((const __m256i *) (const void *) (block + 4 * i));
                }
                transpose64_x4(x);
                for (i = 0; i < 16; i++) {
                    _mm256_store_si256((__m256i *) (void *) (block + 4 * i), x[i]);
                }
            }
#else
            transpose64(block);
#endif
            for (i = 0; i < nrows; i++) {
                store64_le(rows + (size_t) (64 * r + i) * lb + 8 * c, block[i]);
            }
        }
    }
}

/* Without GFNI, the space for the byte planes holds the Four Russians tables. */
#define PLANES_BYTES(p) sizeof(linalg_work)

static FAEST_ALWAYS_INLINE void
fast_lift(const unsigned lambda, const faest_params *p, vole_work *wk, const size_t stride,
          uint8_t *rows)
{
    m4r_lift(lambda, p, wk->columns, stride, rows, (linalg_work *) (void *) wk->planes);
}

static FAEST_ALWAYS_INLINE void
fast_gate_labels(const unsigned lambda, const faest_params *p, vole_work *wk, const size_t stride,
                 uint8_t (*labels)[32])
{
    /* Labels have lambda bits, so only the first chunks of the columns count. */
    m4r_product(p->tables->g, WORDS(p->delta_bits), p->n_mult, wk->columns, stride, p->delta_bits,
                (lambda / 8 + W_BYTES - 1) / W_BYTES, (W *) (void *) &labels[0][0],
                sizeof labels[0] / W_BYTES, ((linalg_work *) (void *) wk->planes)->tables, NULL);
}

static FAEST_ALWAYS_INLINE void
fast_gate_inputs(const unsigned lambda, const faest_params *p,
                 const uint8_t u_bar[FAEST_N_MASK][FAEST_MAX_LAMBDA_BYTES],
                 uint64_t      gate_bits[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT)])
{
    faest_gate_inputs(lambda, p, u_bar, gate_bits);
}

static FAEST_ALWAYS_INLINE void
fast_masks_tags(const unsigned lambda, const faest_params *p,
                const uint64_t residues[FAEST_N_MASK][4],
                const uint64_t gates[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT)],
                uint8_t        out[FAEST_N_MASK][FAEST_MAX_LAMBDA_BYTES])
{
    (void) lambda;
    faest_masks_tags(p, residues, gates, out);
}
