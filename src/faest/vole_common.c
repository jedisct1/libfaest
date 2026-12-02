#include "../common/common.h"
#include "vole_common.h"

static unsigned
reduce_poly(uint32_t v, unsigned modulus, unsigned deg)
{
    unsigned bit;

    for (bit = 2 * deg; bit > deg; bit--) {
        uint32_t mask = (uint32_t) VALUE_BARRIER_U64((uint64_t) 0 - ((v >> (bit - 1)) & 1));

        v ^= ((uint32_t) modulus << (bit - deg - 1)) & mask;
    }
    return v;
}

void
faest_tree_residues(const faest_params *p, const uint8_t *columns, size_t stride,
                    uint64_t residues[FAEST_N_MASK][4])
{
    /* The mask rows start on a byte boundary and take at most 120 bits, so two words hold them. */
    const unsigned nbytes = (FAEST_N_MASK * p->max_depth + 7) / 8;
    unsigned       m, t, e;

    memset(residues, 0, sizeof(uint64_t) * FAEST_N_MASK * 4);
    for (t = 0; t < p->tau; t++) {
        const unsigned deg = faest_depth(p, t), base = faest_column_offset(p, t);
        uint32_t       acc[FAEST_N_MASK] = { 0 };

        for (e = 0; e < deg; e++) {
            uint8_t  buf[16] = { 0 };
            uint64_t lo, hi;

            memcpy(buf, columns + (base + e) * stride + p->ell / 8, nbytes);
            lo = load64_le(buf);
            hi = load64_le(buf + 8);

            for (m = 0; m < FAEST_N_MASK; m++) {
                const unsigned off  = m * p->max_depth;
                const uint64_t bits = off == 0   ? lo
                                      : off < 64 ? (lo >> off) | (hi << (64 - off))
                                                 : hi >> (off - 64);

                acc[m] ^= ((uint32_t) bits & ((1u << deg) - 1)) << e;
            }
        }
        for (m = 0; m < FAEST_N_MASK; m++) {
            insert_word_bits(residues[m], 4, base,
                             reduce_poly(acc[m], p->tables->tree_moduli[t], deg), deg);
        }
    }
}

void
faest_masks_tags(const faest_params *p, const uint64_t residues[FAEST_N_MASK][4],
                 const uint64_t gates[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT)],
                 uint8_t        out[FAEST_N_MASK][FAEST_MAX_LAMBDA_BYTES])
{
    unsigned m, i;

    for (m = 0; m < FAEST_N_MASK; m++) {
        uint64_t from_tree[4], from_gates[4];

        mul_vec(from_tree, p->lambda, p->delta_bits, p->tables->w_tree, residues[m]);
        mul_vec(from_gates, p->lambda, p->n_mult, p->tables->w_gate, gates[m]);
        for (i = 0; i < p->lambda / 64; i++) {
            store64_le(out[m] + 8 * i, from_tree[i] ^ from_gates[i]);
        }
    }
}
