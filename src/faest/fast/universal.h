/* The universal hashes of FAEST, with one evaluation point per lane. */

#define POINT_VECTORS(N) (((N) + LANES - 1) / LANES)

static FAEST_ALWAYS_INLINE void
fv_store_lane(const unsigned lambda, uint8_t *out, const fv x, const unsigned g)
{
    V_STORE_LANE_PART(out, x.lo, g, 16);
    if (lambda > 128) {
        V_STORE_LANE_PART(out + 16, x.hi, g, lambda / 8 - 16);
    }
}

static FAEST_ALWAYS_INLINE void
fv_hsum_store(const unsigned lambda, uint8_t *out, const fv x)
{
    uint8_t  t[32];
    unsigned g, i;

    memset(out, 0, lambda / 8);
    for (g = 0; g < LANES; g++) {
        fv_store_lane(lambda, t, x, g);
        for (i = 0; i < lambda / 8; i++) {
            out[i] ^= t[i];
        }
    }
}

typedef struct horner8 {
    fv pow[POINT_VECTORS(4)][9];
    fk key[POINT_VECTORS(4)][9];
} horner8;

static FAEST_ALWAYS_INLINE void
horner8_init(const unsigned lambda, horner8 *h, const uint8_t (*points)[FAEST_MAX_LAMBDA_BYTES])
{
    unsigned v, k;

    for (v = 0; v < POINT_VECTORS(4); v++) {
        fk z = fk_prepare(lambda, fv_load_lanes_n(lambda, points[v * LANES], FAEST_MAX_LAMBDA_BYTES,
                                                  4 - v * LANES));

        h->pow[v][0]    = fv_zero();
        h->pow[v][0].lo = V_SET2_64(1, 0);
        h->pow[v][1]    = z.x;
        for (k = 2; k <= 8; k++) {
            h->pow[v][k] = fv_mul(lambda, h->pow[v][k - 1], &z);
        }
        for (k = 0; k <= 8; k++) {
            h->key[v][k] = fk_prepare(lambda, h->pow[v][k]);
        }
    }
}

/* acc z^8 + x_0 z^7 + ... + x_7, with a single reduction. */
static FAEST_ALWAYS_INLINE fv
horner8_step(const unsigned lambda, const horner8 *h, const unsigned v, const fv acc, const fv x[8])
{
    fw       w = fw_zero();
    unsigned k;

    fw_mul_add(lambda, &w, acc, &h->key[v][8]);
    for (k = 0; k < 7; k++) {
        fw_mul_add(lambda, &w, x[k], &h->key[v][7 - k]);
    }
    return fv_add(fw_reduce(lambda, &w), x[7]);
}

/*
 * VOLEHash of `bits` or `rows`, then the masks; from_bits is a constant so that each case gets its own code.
 * Point 4 is split across the lanes: lane g takes elements R g to R g + R - 1 of each group of eight.
 */
static FAEST_ALWAYS_INLINE void
vole_hash_impl(const unsigned lambda, const int from_bits, const faest_params *p,
               const uint8_t *chall_1, const uint8_t *bits, const uint8_t *rows,
               const uint8_t masks[FAEST_N_MASK][FAEST_MAX_LAMBDA_BYTES], uint8_t *out)
{
    static const uint8_t zero[32], one[32] = { 1 };
    const unsigned       lb = lambda / 8, nv = POINT_VECTORS(4), R = 8 / LANES;
    uint8_t              pts[5][FAEST_MAX_LAMBDA_BYTES] = { { 0 } };
    uint8_t              y[5][FAEST_MAX_LAMBDA_BYTES];
    uint8_t              pw4[9][32] = { { 0 } };
    horner8              h;
    fv                   acc[POINT_VECTORS(4)], acc4, pow4;
    fk                   z4, key8, wkey[8 / LANES];
    fv                   wpow[8 / LANES];
    unsigned             v, i, k, g, r;
    const unsigned       n = p->ell + FAEST_D_ZK - 1, lead = (8 - n % 8) % 8;
    /* Secret bits never pick an address: they mask `one`, or get copied to a fixed address. */
    uint8_t bit_inputs[8][32] = { { 0 } };
    fv      one_v;
    V       lane_sel[LANES];

    for (i = 0; i < 4; i++) {
        memcpy(pts[i], chall_1 + (4 + i) * lb, lb);
    }
    memcpy(pts[4], chall_1 + 8 * lb, 8);
    horner8_init(lambda, &h, pts);
    /* Lane g of wpow[r] is the power of z4 for element R g + r of a group. */
    z4      = fk_prepare(lambda, fv_load(lambda, pts[4]));
    pow4    = fv_zero();
    pow4.lo = V_SET2_64(1, 0);
    for (k = 0; k <= 8; k++) {
        fv_store_lane(lambda, pw4[k], pow4, 0);
        pow4 = fv_mul(lambda, pow4, &z4);
    }
    key8 = fk_prepare(lambda, fv_load(lambda, pw4[8]));
    for (r = 0; r < R; r++) {
        const uint8_t *wp[LANES];

        for (g = 0; g < LANES; g++) {
            wp[g] = pw4[7 - R * g - r];
        }
        wpow[r] = fv_gather(lambda, wp);
        wkey[r] = fk_prepare(lambda, wpow[r]);
    }
    for (v = 0; v < nv; v++) {
        acc[v] = fv_zero();
    }
    acc4  = fv_zero();
    one_v = fv_load(lambda, one);
    for (g = 0; g < LANES; g++) {
        uint8_t sel[16 * LANES] = { 0 };

        memset(sel + 16 * g, 0xff, 16);
        lane_sel[g] = V_LOAD(sel);
    }
    /* `lead` zeros in front make the ell inputs and FAEST_D_ZK - 1 masks fill whole groups of eight. */
    for (i = 0; i < lead + n; i += 8) {
        const int      all_bits = from_bits && i >= lead && i + 8 <= lead + p->ell;
        const uint8_t *ep[8];
        fv             x[8];
        V              bit_mask[8];
        fw             w;

        if (all_bits) {
            const unsigned group = extract_bits(bits, i - lead, 8);

            for (k = 0; k < 8; k++) {
                bit_mask[k] = V_SET1_32(-(int32_t) ((group >> k) & 1));
            }
            x[7].lo = V_AND(one_v.lo, bit_mask[7]);
            x[7].hi = V_AND(one_v.hi, bit_mask[7]);
        } else {
            for (k = 0; k < 8; k++) {
                const unsigned e = i + k;

                if (e < lead) {
                    ep[k] = zero;
                } else if (e - lead < p->ell) {
                    if (from_bits) {
                        const unsigned bit = get_bit(bits, e - lead);
                        const V        m   = V_SET1_32(-(int32_t) bit);

                        bit_inputs[k][0] = (uint8_t) bit;
                        ep[k]            = bit_inputs[k];
                        x[k].lo          = V_AND(one_v.lo, m);
                        x[k].hi          = V_AND(one_v.hi, m);
                        continue;
                    }
                    ep[k] = rows + (size_t) (e - lead) * lb;
                } else {
                    ep[k] = masks[e - lead - p->ell];
                }
                x[k] = fv_load(lambda, ep[k]);
            }
        }
        for (v = 0; v < nv; v++) {
            if (all_bits) {
                /* Every term is a power of the point or zero, so no product is needed. */
                fv s = x[7];

                for (k = 0; k < 7; k++) {
                    s.lo = V_XOR(s.lo, V_AND(h.pow[v][7 - k].lo, bit_mask[k]));
                    s.hi = V_XOR(s.hi, V_AND(h.pow[v][7 - k].hi, bit_mask[k]));
                }
                acc[v] = fv_add(fv_mul(lambda, acc[v], &h.key[v][8]), s);
            } else {
                acc[v] = horner8_step(lambda, &h, v, acc[v], x);
            }
        }
        w = fw_zero();
        fw_mul_add(lambda, &w, acc4, &key8);
        if (all_bits) {
            fv s = fv_zero();

            for (r = 0; r < R; r++) {
                V m = V_AND(bit_mask[r], lane_sel[0]);

                for (g = 1; g < LANES; g++) {
                    m = V_XOR(m, V_AND(bit_mask[R * g + r], lane_sel[g]));
                }
                s.lo = V_XOR(s.lo, V_AND(wpow[r].lo, m));
                s.hi = V_XOR(s.hi, V_AND(wpow[r].hi, m));
            }
            acc4 = fv_add(fw_reduce(lambda, &w), s);
        } else {
            for (r = 0; r < R; r++) {
                const uint8_t *xp[LANES];

                for (g = 0; g < LANES; g++) {
                    xp[g] = ep[R * g + r];
                }
                fw_mul_add(lambda, &w, fv_gather(lambda, xp), &wkey[r]);
            }
            acc4 = fw_reduce(lambda, &w);
        }
    }
    for (i = 0; i < 4; i++) {
        fv_store_lane(lambda, y[i], acc[i / LANES], i % LANES);
    }
    fv_hsum_store(lambda, y[4], acc4);

    {
        uint8_t r_pts[4][FAEST_MAX_LAMBDA_BYTES] = { { 0 } }, tmp[4][FAEST_MAX_LAMBDA_BYTES];
        fv      ys;

        for (i = 0; i < 4; i++) {
            memcpy(r_pts[i], chall_1 + i * lb, lb);
        }
        ys = fv_load(lambda, y[0]);
        for (v = 0; v < POINT_VECTORS(4); v++) {
            const fk r = fk_prepare(lambda, fv_load_lanes_n(lambda, r_pts[v * LANES],
                                                            FAEST_MAX_LAMBDA_BYTES, 4 - v * LANES));
            const fv t = fv_mul(lambda, ys, &r);

            for (k = 0; k < LANES && v * LANES + k < 4; k++) {
                fv_store_lane(lambda, tmp[v * LANES + k], t, k);
            }
        }
        for (i = 0; i < 4; i++) {
            for (k = 0; k < lb; k++) {
                out[i * lb + k] = tmp[i][k] ^ y[i + 1][k] ^ masks[FAEST_D_ZK - 1 + i][k];
            }
        }
    }
}
