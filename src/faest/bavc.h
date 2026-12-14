#ifndef faest_bavc_H
#define faest_bavc_H

#include <stddef.h>
#include <stdint.h>

#include "params.h"

#define FAEST_MAX_MARKED (FAEST_MAX_TAU * 18)

#define faest_decode_challenge     libfaest_decode_challenge
#define faest_grinding_bits_zero   libfaest_grinding_bits_zero
#define faest_opening_fits         libfaest_opening_fits
#define faest_paths_init           libfaest_paths_init
#define faest_opening_is_canonical libfaest_opening_is_canonical

static inline uint32_t
faest_pos_in_tree(const faest_params *p, unsigned i, unsigned j)
{
    unsigned half = 1u << (p->k - 1);

    if (j < half) {
        return p->first_leaf + p->tau * j + i;
    }
    return p->first_leaf + p->tau * half + p->tau1 * (j - half) + i;
}

/* `pos` is relative to first_leaf. */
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

/* `last` is the last 64-bit word of the challenge. */
static inline int
faest_grinding_word_zero(const faest_params *p, const uint64_t last)
{
    return (last >> (p->delta_bits % 64)) == 0;
}

int faest_opening_fits(const faest_params *p, const uint8_t *chall);

typedef struct faest_paths {
    uint32_t marked[FAEST_MAX_MARKED];
    unsigned marked_count;
    uint32_t parents[FAEST_MAX_MARKED];
    unsigned parents_count;
} faest_paths;

void faest_paths_init(const faest_params *p, const uint16_t *hidden, faest_paths *paths);

int faest_opening_is_canonical(const faest_params *p, const uint16_t *hidden,
                               const uint8_t *opening);

#endif
