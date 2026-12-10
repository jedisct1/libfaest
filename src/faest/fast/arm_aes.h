/* Like x86_aes.h, but AESE adds its key before SubBytes, so it gets a zero key and the round key is added at the end of the round. */

/* SubWord with AESE: the word is in all four columns, so ShiftRows has no effect. */
static FAEST_ALWAYS_INLINE uint32_t
neon_sub_word(const uint32_t w)
{
    return vgetq_lane_u32(
        vreinterpretq_u32_u8(vaeseq_u8(vreinterpretq_u8_u32(vdupq_n_u32(w)), vdupq_n_u8(0))), 0);
}

#define SUB_WORD(W) neon_sub_word(W)

#include "rijndael_layout.h"

typedef struct rij_state {
    uint8x16_t lo, hi;
} rij_state;

static FAEST_ALWAYS_INLINE rij_state
rij_load(const uint8_t *p, const unsigned nb)
{
    rij_state s;

    if (nb == 4) {
        s.lo = vld1q_u8(p);
        s.hi = vdupq_n_u8(0);
    } else if (nb == 6) {
        s.lo = vcombine_u8(vld1_u8(p), vdup_n_u8(0));
        s.hi = vld1q_u8(p + 8);
    } else {
        s.lo = vld1q_u8(p);
        s.hi = vld1q_u8(p + 16);
    }
    return s;
}

static FAEST_ALWAYS_INLINE void
rij_store(uint8_t *p, const rij_state s, const unsigned nb)
{
    if (nb == 4) {
        vst1q_u8(p, s.lo);
    } else if (nb == 6) {
        vst1_u8(p, vget_low_u8(s.lo));
        vst1q_u8(p + 8, s.hi);
    } else {
        vst1q_u8(p, s.lo);
        vst1q_u8(p + 16, s.hi);
    }
}

/* If witness isn't NULL, also write to it the state after ShiftRows of rounds 2, 4, ..., rounds - 2. */
static FAEST_ALWAYS_INLINE void
rijndael_encrypt_witness(const uint32_t *w, const unsigned nk, const unsigned nb, const uint8_t *in,
                         uint8_t *out, uint8_t *witness)
{
    const unsigned   rounds = rijndael_rounds(nk, nb);
    const uint8_t   *perm   = nb == 8 ? rijndael8_pre_round : rijndael6_pre_round;
    const uint8x16_t zero = vdupq_n_u8(0), plo = vld1q_u8(perm), phi = vld1q_u8(perm + 16);
    rij_state        st = rij_load(in, nb), k = rij_load((const uint8_t *) w, nb);
    unsigned         r;

    st.lo = veorq_u8(st.lo, k.lo);
    if (nb != 4) {
        st.hi = veorq_u8(st.hi, k.hi);
    }
    for (r = 1; r <= rounds; r++) {
        rij_state u;

        k = rij_load((const uint8_t *) (w + nb * r), nb);
        if (nb != 4) {
            const uint8x16x2_t t = { { st.lo, st.hi } };

            st.lo = vqtbl2q_u8(t, plo);
            st.hi = vqtbl2q_u8(t, phi);
        }
        u.lo = vaeseq_u8(st.lo, zero);
        u.hi = nb != 4 ? vaeseq_u8(st.hi, zero) : zero;
        if (witness != NULL && r % 2 == 0 && r <= rounds - 2) {
            rij_store(witness, u, nb);
            witness += 4 * nb;
        }
        if (r < rounds) {
            u.lo = vaesmcq_u8(u.lo);
            u.hi = nb != 4 ? vaesmcq_u8(u.hi) : zero;
        }
        st.lo = veorq_u8(u.lo, k.lo);
        st.hi = nb != 4 ? veorq_u8(u.hi, k.hi) : zero;
    }
    rij_store(out, st, nb);
}
