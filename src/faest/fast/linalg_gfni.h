/*
 * The linear algebra of VOLECommit with GFNI and AVX-512.
 * Byte r of plane g holds bit r of columns 8g to 8g + 7, so a matrix product is one gf2p8affineqb per 8x8 block.
 */

/* 8x8 byte transposition within each qword, with the rows reversed. */
static const uint8_t gfni_transpose_bytes[64] CRYPTO_ALIGN(64) = {
    56, 48, 40, 32, 24, 16, 8,  0,  57, 49, 41, 33, 25, 17, 9,  1,  58, 50, 42, 34, 26, 18,
    10, 2,  59, 51, 43, 35, 27, 19, 11, 3,  60, 52, 44, 36, 28, 20, 12, 4,  61, 53, 45, 37,
    29, 21, 13, 5,  62, 54, 46, 38, 30, 22, 14, 6,  63, 55, 47, 39, 31, 23, 15, 7,
};

static FAEST_ALWAYS_INLINE V
gfni_transpose_index(void)
{
    return _mm512_load_si512((const void *) gfni_transpose_bytes);
}

/* gf2p8affineqb of these bytes by a matrix gives back its columns. */
static FAEST_ALWAYS_INLINE V
gfni_unit_bytes(void)
{
    return _mm512_set1_epi64((long long) 0x8040201008040201ULL);
}

/* Covers rows 0 to 512 * chunks - 1. */
static void
gfni_planes(const uint8_t *columns, const size_t stride, const unsigned ncols,
            const unsigned chunks, uint8_t *planes, const size_t plane_stride)
{
    const V  idx = gfni_transpose_index(), units = gfni_unit_bytes();
    unsigned g, c, j, k;

    for (g = 0; g < (ncols + 7) / 8; g++) {
        for (c = 0; c < chunks; c++) {
            V r[8];

            for (j = 0; j < 8; j++) {
                r[j] =
                    8 * g + j < ncols ? V_LOAD(columns + (8 * g + j) * stride + 64 * c) : V_ZERO();
            }
            transpose8x64(r);
            for (k = 0; k < 8; k++) {
                const V t = _mm512_permutexvar_epi8(idx, r[k]);

                V_STORE(planes + g * plane_stride + 64 * (8 * c + k),
                        _mm512_gf2p8affine_epi64_epi8(units, t, 0));
            }
        }
    }
}

/* Writes only the first `row_bytes` bytes (8 or 16) of the first `nrows` rows. */
static FAEST_ALWAYS_INLINE void
planes16_to_rows(V q[16], uint8_t *out, const size_t row_stride, const unsigned nrows,
                 const unsigned row_bytes)
{
    V        t[16];
    unsigned st, i, k, a, j;

    for (st = 0; st < 4; st++) {
        const unsigned step = 1u << st;

        for (i = 0, k = 0; i < 16; i++) {
            if (i & step) {
                continue;
            }
            switch (st) {
            case 0:
                t[k]     = _mm512_unpacklo_epi8(q[i], q[i + step]);
                t[k + 1] = _mm512_unpackhi_epi8(q[i], q[i + step]);
                break;
            case 1:
                t[k]     = _mm512_unpacklo_epi16(q[i], q[i + step]);
                t[k + 1] = _mm512_unpackhi_epi16(q[i], q[i + step]);
                break;
            case 2:
                t[k]     = _mm512_unpacklo_epi32(q[i], q[i + step]);
                t[k + 1] = _mm512_unpackhi_epi32(q[i], q[i + step]);
                break;
            default:
                t[k]     = _mm512_unpacklo_epi64(q[i], q[i + step]);
                t[k + 1] = _mm512_unpackhi_epi64(q[i], q[i + step]);
                break;
            }
            k += 2;
        }
        for (i = 0; i < 16; i++) {
            q[i] = t[i];
        }
    }
    /* Lane s of q[k] now holds row 16 s + k. */
    for (a = 0; a < 4; a++) {
        transpose_lanes(&q[4 * a], &q[4 * a + 1], &q[4 * a + 2], &q[4 * a + 3]);
        for (j = 0; j < 4; j++) {
            const unsigned r0 = 16 * j + 4 * a;
            unsigned       l;

            for (l = 0; l < 4; l++) {
                if (r0 + l < nrows) {
                    const __m128i x = _mm512_castsi512_si128(q[4 * a + j]);

                    if (row_bytes == 16) {
                        _mm_storeu_si128((__m128i *) (void *) (out + (r0 + l) * row_stride), x);
                    } else {
                        _mm_storel_epi64((__m128i *) (void *) (out + (r0 + l) * row_stride), x);
                    }
                }
                q[4 * a + j] = _mm512_alignr_epi64(q[4 * a + j], q[4 * a + j], 2);
            }
        }
    }
}

static void
gfni_lift(const unsigned lambda, const faest_params *p, const uint8_t *planes,
          const size_t plane_stride, uint8_t *rows)
{
    const unsigned  lb = lambda / 8, ng = (p->delta_bits + 7) / 8, nq = lb;
    const uint64_t *A = p->tables->w_crt_gfni;
    unsigned        c, o, g, h;

    for (c = 0; c < (p->ell + 63) / 64; c++) {
        V P[32], Q[32];

        for (g = 0; g < ng; g++) {
            P[g] = V_LOAD(planes + g * plane_stride + 64 * c);
        }
        for (o = 0; o < nq; o++) {
            V acc = V_ZERO();

            for (g = 0; g < ng; g++) {
                acc = V_XOR(acc, _mm512_gf2p8affine_epi64_epi8(
                                     P[g], _mm512_set1_epi64((long long) A[o * ng + g]), 0));
            }
            Q[o] = acc;
        }
        for (; o < 32; o++) {
            Q[o] = V_ZERO();
        }
        for (h = 0; h < (nq + 15) / 16; h++) {
            const unsigned nrows = p->ell - 64 * c < 64 ? p->ell - 64 * c : 64;

            planes16_to_rows(Q + 16 * h, rows + (size_t) 64 * c * lb + 16 * h, lb, nrows,
                             lb - 16 * h < 16 ? lb - 16 * h : 16);
        }
    }
}

#define PLANE_BYTES     (512 * ((FAEST_MAX_ELL + 511) / 512))
#define PLANES_BYTES(p) ((size_t) PLANE_BYTES * (((p)->delta_bits + 7) / 8))

static FAEST_ALWAYS_INLINE void
fast_planes(const faest_params *p, vole_work *wk, const size_t stride)
{
    gfni_planes(wk->columns, stride, p->delta_bits, (p->ell + 511) / 512, wk->planes, PLANE_BYTES);
}

static FAEST_ALWAYS_INLINE void
fast_lift(const unsigned lambda, const faest_params *p, vole_work *wk, const size_t stride,
          uint8_t *rows)
{
    (void) stride;
    gfni_lift(lambda, p, wk->planes, PLANE_BYTES, rows);
}

static const uint8_t gfni_reverse_rows[64] CRYPTO_ALIGN(64) = {
    7,  6,  5,  4,  3,  2,  1,  0,  15, 14, 13, 12, 11, 10, 9,  8,  23, 22, 21, 20, 19, 18,
    17, 16, 31, 30, 29, 28, 27, 26, 25, 24, 39, 38, 37, 36, 35, 34, 33, 32, 47, 46, 45, 44,
    43, 42, 41, 40, 55, 54, 53, 52, 51, 50, 49, 48, 63, 62, 61, 60, 59, 58, 57, 56,
};

static const uint8_t gfni_gather_bytes[64] CRYPTO_ALIGN(64) = {
    0,  8,  16, 24, 32, 40, 48, 56, 1,  9,  17, 25, 33, 41, 49, 57, 2,  10, 18, 26, 34, 42,
    50, 58, 3,  11, 19, 27, 35, 43, 51, 59, 4,  12, 20, 28, 36, 44, 52, 60, 5,  13, 21, 29,
    37, 45, 53, 61, 6,  14, 22, 30, 38, 46, 54, 62, 7,  15, 23, 31, 39, 47, 55, 63,
};

/* Byte r of the product holds bit r of the labels of 8 gates, so an 8x8 bit transposition per qword gives the labels. */
static void
gfni_gate_labels(const unsigned lambda, const faest_params *p, const uint8_t *planes,
                 const size_t plane_stride, uint8_t (*labels)[32])
{
    const unsigned  ng = (p->delta_bits + 7) / 8, lb = lambda / 8;
    const uint64_t *G      = p->tables->g_gfni;
    const V         rev    = _mm512_load_si512((const void *) gfni_reverse_rows);
    const V         gather = _mm512_load_si512((const void *) gfni_gather_bytes);
    const V         units  = gfni_unit_bytes();
    unsigned        o, c, g, b;

    for (o = 0; o < (p->n_mult + 7) / 8; o++) {
        for (c = 0; c < lb / 8; c++) {
            uint8_t t[64];
            V       acc = V_ZERO();

            for (g = 0; g < ng; g++) {
                acc = V_XOR(acc, _mm512_gf2p8affine_epi64_epi8(
                                     V_LOAD(planes + g * plane_stride + 64 * c),
                                     _mm512_set1_epi64((long long) G[o * ng + g]), 0));
            }
            acc = _mm512_permutexvar_epi8(rev, acc);
            acc = _mm512_gf2p8affine_epi64_epi8(units, acc, 0);
            acc = _mm512_permutexvar_epi8(gather, acc);
            _mm512_storeu_si512((void *) t, acc);
            for (b = 0; b < 8 && 8 * o + b < p->n_mult; b++) {
                memcpy(labels[8 * o + b] + 8 * c, t + 8 * b, 8);
            }
        }
    }
}

static FAEST_ALWAYS_INLINE void
fast_gate_labels(const unsigned lambda, const faest_params *p, vole_work *wk, const size_t stride,
                 uint8_t (*labels)[32])
{
    (void) stride;
    gfni_gate_labels(lambda, p, wk->planes, PLANE_BYTES, labels);
}

/*
 * y[m] = A x[m] for the ten masks at once, with A in the GFNI block layout of tables.h.
 * Inlined because a call made the verifier's leaf loops 1% slower on em_128s.
 */
static FAEST_ALWAYS_INLINE void
gfni_matvec10(const uint64_t *A, const unsigned no, const unsigned ng, const uint8_t *x,
              const size_t x_stride, uint8_t *y, const size_t y_stride)
{
    const V  gather_t = _mm512_load_si512((const void *) gfni_gather_bytes);
    uint64_t xl[FAEST_MAX_N_MULT / 8], xh[FAEST_MAX_N_MULT / 8];
    unsigned g, o8, m, j;

    for (g = 0; g < ng; g++) {
        uint8_t b[16] = { 0 };

        for (m = 0; m < FAEST_N_MASK; m++) {
            b[m] = x[m * x_stride + g];
        }
        xl[g] = load64_le(b);
        xh[g] = load64_le(b + 8);
    }
    for (o8 = 0; o8 < (no + 7) / 8; o8++) {
        V       lo = V_ZERO(), hi = V_ZERO();
        uint8_t out[2][64];

        for (g = 0; g < ng; g++) {
            const V mat = V_LOAD(A + 8 * ((size_t) o8 * ng + g));

            lo = V_XOR(lo,
                       _mm512_gf2p8affine_epi64_epi8(_mm512_set1_epi64((long long) xl[g]), mat, 0));
            hi = V_XOR(hi,
                       _mm512_gf2p8affine_epi64_epi8(_mm512_set1_epi64((long long) xh[g]), mat, 0));
        }
        _mm512_storeu_si512((void *) out[0], _mm512_permutexvar_epi8(gather_t, lo));
        _mm512_storeu_si512((void *) out[1], _mm512_permutexvar_epi8(gather_t, hi));
        for (m = 0; m < FAEST_N_MASK; m++) {
            for (j = 0; j < 8 && 8 * o8 + j < no; j++) {
                y[m * y_stride + 8 * o8 + j] = out[m / 8][8 * (m % 8) + j];
            }
        }
    }
}

static FAEST_ALWAYS_INLINE void
fast_gate_inputs(const unsigned lambda, const faest_params *p,
                 const uint8_t u_bar[FAEST_N_MASK][FAEST_MAX_LAMBDA_BYTES],
                 uint64_t      gate_bits[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT)])
{
    unsigned m, j;

    gfni_matvec10(p->tables->f_gfni, p->n_mult_bytes, lambda / 8, &u_bar[0][0],
                  FAEST_MAX_LAMBDA_BYTES, (uint8_t *) gate_bits, sizeof gate_bits[0]);
    for (m = 0; m < FAEST_N_MASK; m++) {
        for (j = 0; j < WORDS(FAEST_MAX_N_MULT); j++) {
            gate_bits[m][j] = load64_le((const uint8_t *) &gate_bits[m][j]);
        }
        if (p->n_mult % 64) {
            gate_bits[m][p->n_mult / 64] &= ((uint64_t) 1 << (p->n_mult % 64)) - 1;
        }
        for (j = WORDS(p->n_mult); j < WORDS(FAEST_MAX_N_MULT); j++) {
            gate_bits[m][j] = 0;
        }
    }
}

static FAEST_ALWAYS_INLINE void
fast_masks_tags(const unsigned lambda, const faest_params *p,
                const uint64_t residues[FAEST_N_MASK][4],
                const uint64_t gates[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT)],
                uint8_t        out[FAEST_N_MASK][FAEST_MAX_LAMBDA_BYTES])
{
    uint8_t  r[FAEST_N_MASK][32], g[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT) * 8];
    uint8_t  t[FAEST_N_MASK][FAEST_MAX_LAMBDA_BYTES];
    unsigned m, j;

    for (m = 0; m < FAEST_N_MASK; m++) {
        for (j = 0; j < 4; j++) {
            store64_le(r[m] + 8 * j, residues[m][j]);
        }
        for (j = 0; j < WORDS(FAEST_MAX_N_MULT); j++) {
            store64_le(g[m] + 8 * j, gates[m][j]);
        }
    }
    gfni_matvec10(p->tables->w_tree_gfni, lambda / 8, (p->delta_bits + 7) / 8, &r[0][0], 32,
                  &out[0][0], FAEST_MAX_LAMBDA_BYTES);
    gfni_matvec10(p->tables->w_gate_gfni, lambda / 8, p->n_mult_bytes, &g[0][0], sizeof g[0],
                  &t[0][0], FAEST_MAX_LAMBDA_BYTES);
    for (m = 0; m < FAEST_N_MASK; m++) {
        for (j = 0; j < lambda / 8; j++) {
            out[m][j] ^= t[m][j];
        }
    }
}
