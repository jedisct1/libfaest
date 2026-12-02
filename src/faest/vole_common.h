#ifndef faest_vole_common_H
#define faest_vole_common_H

/*
 * The steps of VOLECommit and VOLEReconstruct after the tree, shared by all implementations.
 * Each VOLE column is a string of bits, `stride` bytes after the previous one.
 */

#include <stddef.h>
#include <stdint.h>

#include "../common/common.h"
#include "bits.h"
#include "params.h"

#define MAX_ROW 320

#define VOLE_TWEAK 0x80000000u

#define faest_tree_residues libfaest_tree_residues
#define faest_masks_tags    libfaest_masks_tags

void faest_tree_residues(const faest_params *p, const uint8_t *columns, size_t stride,
                         uint64_t residues[FAEST_N_MASK][4]);

void faest_masks_tags(const faest_params *p, const uint64_t residues[FAEST_N_MASK][4],
                      const uint64_t gates[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT)],
                      uint8_t        out[FAEST_N_MASK][FAEST_MAX_LAMBDA_BYTES]);

/* The rows of vector t start at u + t * stride. */
static FAEST_ALWAYS_INLINE void
faest_masks_u_bar(const unsigned lambda, const faest_params *p, const uint8_t *u,
                  const size_t stride, const uint8_t *u_hi_all,
                  uint8_t u_bar[FAEST_N_MASK][FAEST_MAX_LAMBDA_BYTES])
{
    unsigned m, t, b, j;

    for (m = 0; m < FAEST_N_MASK; m++) {
        uint64_t u_low[4] = { 0 }, bar[4];
        unsigned u_hi;

        for (t = 0; t < p->tau; t++) {
            const unsigned deg = faest_depth(p, t);

            insert_word_bits(u_low, 4, faest_column_offset(p, t),
                             extract_bits(u + (size_t) t * stride, p->ell + m * p->max_depth, deg),
                             deg);
        }
        mul_vec(bar, lambda, p->delta_bits, p->tables->w_crt, u_low);
        u_hi = extract_bits(u_hi_all, m * p->w_grind, p->w_grind);
        for (b = 0; b < p->w_grind; b++) {
            const uint64_t mask  = VALUE_BARRIER_U64((uint64_t) 0 - ((u_hi >> b) & 1));
            uint64_t       carry = 0;

            for (j = 0; j < lambda / 64; j++) {
                const uint64_t word = j < WORDS(p->delta_bits + 1) ? p->tables->m_tree[j] : 0;

                bar[j] ^= ((word << b) | carry) & mask;
                carry = b == 0 ? 0 : word >> (64 - b);
            }
        }
        for (j = 0; j < lambda / 64; j++) {
            store64_le(u_bar[m] + 8 * j, bar[j]);
        }
    }
}

static FAEST_ALWAYS_INLINE void
faest_gate_inputs(const unsigned lambda, const faest_params *p,
                  const uint8_t u_bar[FAEST_N_MASK][FAEST_MAX_LAMBDA_BYTES],
                  uint64_t      gate_bits[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT)])
{
    unsigned m, j;

    for (m = 0; m < FAEST_N_MASK; m++) {
        uint64_t ub[4];

        for (j = 0; j < lambda / 64; j++) {
            ub[j] = load64_le(u_bar[m] + 8 * j);
        }
        mul_vec(gate_bits[m], p->n_mult, lambda, p->tables->f, ub);
    }
}

static FAEST_ALWAYS_INLINE void
faest_gate_tags(const faest_params *p, const uint16_t *h0, const uint16_t *h1,
                uint64_t gate_bits[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT)],
                uint64_t gate_tags[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT)], uint8_t *c_mult)
{
    unsigned e, m, b;

    memset(gate_tags, 0, FAEST_N_MASK * sizeof gate_tags[0]);
    for (e = 0; e < p->n_mult; e++) {
        for (m = 0; m < FAEST_N_MASK; m++) {
            gate_tags[m][e / 64] |= (uint64_t) ((h0[e] >> m) & 1) << (e % 64);
            gate_bits[m][e / 64] ^= (uint64_t) (((h0[e] ^ h1[e]) >> m) & 1) << (e % 64);
        }
    }
    for (m = 0; m < FAEST_N_MASK; m++) {
        for (b = 0; b < p->n_mult_bytes; b++) {
            c_mult[m * p->n_mult_bytes + b] = (uint8_t) (gate_bits[m][b / 8] >> (8 * (b % 8)));
        }
    }
}

static FAEST_ALWAYS_INLINE void
faest_gate_keys(const faest_params *p, const uint16_t *h, const uint64_t delta_prime[4],
                const uint8_t *c_mult, uint64_t gate_keys[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT)])
{
    const unsigned dw = WORDS(p->delta_bits);
    unsigned       e, m, j;

    memset(gate_keys, 0, FAEST_N_MASK * sizeof gate_keys[0]);
    for (e = 0; e < p->n_mult; e++) {
        const uint64_t *g     = p->tables->g + e * dw;
        uint64_t        gamma = 0;
        unsigned        he    = h[e];

        for (j = 0; j < dw; j++) {
            gamma ^= g[j] & delta_prime[j];
        }
        if (parity64(gamma)) {
            for (m = 0; m < FAEST_N_MASK; m++) {
                he ^= get_bit(c_mult + m * p->n_mult_bytes, e) << m;
            }
        }
        for (m = 0; m < FAEST_N_MASK; m++) {
            gate_keys[m][e / 64] |= (uint64_t) ((he >> m) & 1) << (e % 64);
        }
    }
}

/* delta_prime gets the first delta_bits bits of the challenge, and delta their CRT lift. */
static FAEST_ALWAYS_INLINE void
faest_delta(const unsigned lambda, const faest_params *p, const uint8_t *chall_3,
            uint64_t delta_prime[4], uint8_t *delta)
{
    uint64_t d[4];
    unsigned j;

    memset(delta_prime, 0, 4 * sizeof delta_prime[0]);
    bytes_to_words(delta_prime, p->delta_bits, chall_3);
    mul_vec(d, lambda, p->delta_bits, p->tables->w_crt, delta_prime);
    for (j = 0; j < lambda / 64; j++) {
        store64_le(delta + 8 * j, d[j]);
    }
}

#endif
