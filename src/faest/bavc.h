#ifndef faest_bavc_H
#define faest_bavc_H

/* The BAVC of FAEST (spec section 5): one GGM tree whose leaves are dealt round-robin to tau vectors. */

#include <stddef.h>
#include <stdint.h>

#include "params.h"

#define FAEST_MAX_MARKED (FAEST_MAX_TAU * 18)

#define faest_decode_challenge     libfaest_decode_challenge
#define faest_grinding_bits_zero   libfaest_grinding_bits_zero
#define faest_opening_fits         libfaest_opening_fits
#define faest_paths_init           libfaest_paths_init
#define faest_opening_is_canonical libfaest_opening_is_canonical

/* Tree node of leaf `j` of vector `i`. */
static inline uint32_t
faest_pos_in_tree(const faest_params *p, unsigned i, unsigned j)
{
    unsigned half = 1u << (p->k - 1);

    if (j < half) {
        return p->first_leaf + p->tau * j + i;
    }
    return p->first_leaf + p->tau * half + p->tau1 * (j - half) + i;
}

/* `pos` is a tree node minus first_leaf. */
static inline unsigned
faest_vector_of(const faest_params *p, unsigned pos)
{
    unsigned half = 1u << (p->k - 1);

    if (pos < p->tau * half) {
        return pos % p->tau;
    }
    return (pos - p->tau * half) % p->tau1;
}

static inline uint32_t
faest_leaf_tweak(const faest_params *p, unsigned i)
{
    return i + p->leaves - 1;
}

void faest_decode_challenge(const faest_params *p, const uint8_t *chall, uint16_t *hidden);

int faest_grinding_bits_zero(const faest_params *p, const uint8_t *chall);

/* The same test on the last 64-bit word of the challenge, which holds all the grinding bits. */
static inline int
faest_grinding_word_zero(const faest_params *p, const uint64_t last)
{
    return (last >> (p->delta_bits % 64)) == 0;
}

int faest_opening_fits(const faest_params *p, const uint8_t *chall);

typedef struct faest_paths {
    /* Nodes on a hidden path, in increasing order. */
    uint32_t marked[FAEST_MAX_MARKED];
    unsigned marked_count;
    /* Marked nodes with one marked child, in decreasing order, which is the order of their other children in the opening. */
    uint32_t parents[FAEST_MAX_MARKED];
    unsigned parents_count;
} faest_paths;

void faest_paths_init(const faest_params *p, const uint16_t *hidden, faest_paths *paths);

/* Checks that the opening fits, and that it is zero past the revealed nodes. */
int faest_opening_is_canonical(const faest_params *p, const uint16_t *hidden,
                               const uint8_t *opening);

#endif
