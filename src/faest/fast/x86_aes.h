/* Single-key Rijndael with AES-NI, using the RIJ_PERMUTE, RIJ_AESENC and RIJ_AESENCLAST that the includer defines. */

/* SubWord with AES-NI: the word is in all four columns, so ShiftRows has no effect. */
#define SUB_WORD(W)                \
    ((uint32_t) _mm_cvtsi128_si32( \
        _mm_aesenclast_si128(_mm_set1_epi32((int) (W)), _mm_setzero_si128())))

#include "rijndael_layout.h"

static FAEST_ALWAYS_INLINE __m256i
rijndael_load(const uint8_t *p, const unsigned nb)
{
    if (nb == 4) {
        return _mm256_castsi128_si256(_mm_loadu_si128((const __m128i *) (const void *) p));
    }
    if (nb == 6) {
        return _mm256_inserti128_si256(
            _mm256_castsi128_si256(_mm_loadl_epi64((const __m128i *) (const void *) p)),
            _mm_loadu_si128((const __m128i *) (const void *) (p + 8)), 1);
    }
    return _mm256_loadu_si256((const __m256i *) (const void *) p);
}

static FAEST_ALWAYS_INLINE void
rijndael_store(uint8_t *p, const __m256i x, const unsigned nb)
{
    if (nb == 4) {
        _mm_storeu_si128((__m128i *) (void *) p, _mm256_castsi256_si128(x));
    } else if (nb == 6) {
        _mm_storel_epi64((__m128i *) (void *) p, _mm256_castsi256_si128(x));
        _mm_storeu_si128((__m128i *) (void *) (p + 8), _mm256_extracti128_si256(x, 1));
    } else {
        _mm256_storeu_si256((__m256i *) (void *) p, x);
    }
}

/* If witness isn't NULL, also write to it the state after ShiftRows of rounds 2, 4, ..., rounds - 2. */
static FAEST_ALWAYS_INLINE void
rijndael_encrypt_witness(const uint32_t *w, const unsigned nk, const unsigned nb, const uint8_t *in,
                         uint8_t *out, uint8_t *witness)
{
    const unsigned rounds = rijndael_rounds(nk, nb);
    const __m256i  perm   = _mm256_load_si256(
        (const __m256i *) (const void *) (nb == 8 ? rijndael8_pre_round : rijndael6_pre_round));
    __m256i  st = _mm256_xor_si256(rijndael_load(in, nb), rijndael_load((const uint8_t *) w, nb));
    unsigned r;

    for (r = 1; r <= rounds; r++) {
        const __m256i k = rijndael_load((const uint8_t *) (w + nb * r), nb);

        if (nb != 4) {
            st = RIJ_PERMUTE(st, perm);
        }
        if (witness != NULL && r % 2 == 0 && r <= rounds - 2) {
            rijndael_store(witness, RIJ_AESENCLAST(st, _mm256_setzero_si256()), nb);
            witness += 4 * nb;
        }
        st = r < rounds ? RIJ_AESENC(st, k) : RIJ_AESENCLAST(st, k);
    }
    rijndael_store(out, st, nb);
}
