/* Shared by aesni.c and vaes_avx2.c. */

/* 256-bit words for the Four Russians linear algebra. */
typedef __m256i W;

#define W_BYTES     32
#define W_ZERO()    _mm256_setzero_si256()
#define W_LOAD(P)   _mm256_loadu_si256((const __m256i *) (const void *) (P))
#define W_XOR(A, B) _mm256_xor_si256((A), (B))

/* Transpose a 64x64 bit matrix, r[i] holding rows 4i to 4i + 3. */
#define HAVE_TRANSPOSE64_X4 1

static FAEST_ALWAYS_INLINE void
transpose64_x4(__m256i r[16])
{
    static const uint64_t masks[4] = { 0x00000000ffffffffULL, 0x0000ffff0000ffffULL,
                                       0x00ff00ff00ff00ffULL, 0x0f0f0f0f0f0f0f0fULL };
    unsigned              stage, i;

    FAEST_UNROLL
    for (stage = 0; stage < 4; stage++) {
        const unsigned j = 32 >> stage, d = j / 4;
        const __m256i  m = _mm256_set1_epi64x((long long) masks[stage]);

        FAEST_UNROLL
        for (i = 0; i < 16; i++) {
            if ((i & d) == 0) {
                const __m256i t = _mm256_and_si256(
                    _mm256_xor_si256(_mm256_srli_epi64(r[i], (int) j), r[i + d]), m);

                r[i]     = _mm256_xor_si256(r[i], _mm256_slli_epi64(t, (int) j));
                r[i + d] = _mm256_xor_si256(r[i + d], t);
            }
        }
    }
    {
        const __m256i m = _mm256_setr_epi64x(0x3333333333333333LL, 0x3333333333333333LL, 0, 0);

        FAEST_UNROLL
        for (i = 0; i < 16; i++) {
            const __m256i s = _mm256_permute4x64_epi64(r[i], 0x4e);
            const __m256i t = _mm256_and_si256(_mm256_xor_si256(_mm256_srli_epi64(r[i], 2), s), m);

            r[i] = _mm256_xor_si256(
                r[i], _mm256_xor_si256(_mm256_slli_epi64(t, 2), _mm256_permute4x64_epi64(t, 0x4e)));
        }
    }
    {
        const __m256i m = _mm256_setr_epi64x(0x5555555555555555LL, 0, 0x5555555555555555LL, 0);

        FAEST_UNROLL
        for (i = 0; i < 16; i++) {
            const __m256i s = _mm256_shuffle_epi32(r[i], 0x4e);
            const __m256i t = _mm256_and_si256(_mm256_xor_si256(_mm256_srli_epi64(r[i], 1), s), m);

            r[i] = _mm256_xor_si256(
                r[i], _mm256_xor_si256(_mm256_slli_epi64(t, 1), _mm256_shuffle_epi32(t, 0x4e)));
        }
    }
}

/* Byte permutation of a ymm register without VBMI: one pshufb per source half. */
static FAEST_ALWAYS_INLINE __m256i
rij_permute(const __m256i st, const __m256i perm)
{
    const __m256i lo    = _mm256_permute2x128_si256(st, st, 0x00);
    const __m256i hi    = _mm256_permute2x128_si256(st, st, 0x11);
    const __m256i in_hi = _mm256_cmpgt_epi8(perm, _mm256_set1_epi8(15));
    const __m256i m_lo =
        _mm256_or_si256(perm, _mm256_and_si256(in_hi, _mm256_set1_epi8((char) 0x80)));
    const __m256i m_hi = _mm256_or_si256(_mm256_sub_epi8(perm, _mm256_set1_epi8(16)),
                                         _mm256_andnot_si256(in_hi, _mm256_set1_epi8((char) 0x80)));

    return _mm256_or_si256(_mm256_shuffle_epi8(lo, m_lo), _mm256_shuffle_epi8(hi, m_hi));
}

/* An AES round on both halves, for CPUs without VAES. */
static FAEST_ALWAYS_INLINE __m256i
rij_aes(const __m256i st, const __m256i k, const int last)
{
    const __m128i lo = _mm256_castsi256_si128(st), hi = _mm256_extracti128_si256(st, 1);
    const __m128i klo = _mm256_castsi256_si128(k), khi = _mm256_extracti128_si256(k, 1);

    return last ? _mm256_set_m128i(_mm_aesenclast_si128(hi, khi), _mm_aesenclast_si128(lo, klo))
                : _mm256_set_m128i(_mm_aesenc_si128(hi, khi), _mm_aesenc_si128(lo, klo));
}
