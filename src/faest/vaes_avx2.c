/* For CPUs with VAES, VPCLMULQDQ and AVX2 but no AVX-512, two blocks per register. */

#include "implementations.h"

#ifdef FAEST_X86_IMPLEMENTATIONS

#    include "fast/prelude.h"

#    ifdef __clang__
#        pragma clang attribute push(                                               \
            __attribute__((target("avx2,vaes,vpclmulqdq,aes,pclmul,bmi2,popcnt"))), \
            apply_to = function)
#    elif defined(__GNUC__)
#        pragma GCC push_options
#        pragma GCC target("avx2,vaes,vpclmulqdq,aes,pclmul,bmi2,popcnt")
#    endif

#    include <immintrin.h>

typedef __m256i V;

#    define LANES     2
#    define LOG_LANES 1

#    define V_ZERO()      _mm256_setzero_si256()
#    define V_LOAD(P)     _mm256_loadu_si256((const __m256i *) (const void *) (P))
#    define V_STORE(P, X) _mm256_storeu_si256((__m256i *) (void *) (P), (X))
#    define V_BCAST128(P) \
        _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *) (const void *) (P)))
#    define V_XOR(A, B)     _mm256_xor_si256((A), (B))
#    define V_XOR3(A, B, C) _mm256_xor_si256(_mm256_xor_si256((A), (B)), (C))
#    define V_AND(A, B)     _mm256_and_si256((A), (B))
#    define V_ADD32(A, B)   _mm256_add_epi32((A), (B))
#    define V_SET1_32(X)    _mm256_set1_epi32((int) (X))
#    define V_SET4_32(A, B, C, D)                                                           \
        _mm256_setr_epi32((int) (A), (int) (B), (int) (C), (int) (D), (int) (A), (int) (B), \
                          (int) (C), (int) (D))
#    define V_SET2_64(A, B) \
        _mm256_set_epi64x((long long) (B), (long long) (A), (long long) (B), (long long) (A))
#    define V_SET_BYTES(...)   _mm256_broadcastsi128_si256(_mm_setr_epi8(__VA_ARGS__))
#    define V_LANE_INDEX_W3()  _mm256_setr_epi32(0, 0, 0, 0, 0, 0, 0, 1)
#    define V_SHUFB(A, M)      _mm256_shuffle_epi8((A), (M))
#    define V_UNPACKLO32(A, B) _mm256_unpacklo_epi32((A), (B))
#    define V_UNPACKHI32(A, B) _mm256_unpackhi_epi32((A), (B))
#    define V_UNPACKLO64(A, B) _mm256_unpacklo_epi64((A), (B))
#    define V_UNPACKHI64(A, B) _mm256_unpackhi_epi64((A), (B))
#    define V_BSLL8(A)         _mm256_bslli_epi128((A), 8)
#    define V_BSRL8(A)         _mm256_bsrli_epi128((A), 8)
#    define V_SRL64(A, N)      _mm256_srli_epi64((A), (N))
#    define V_ALIGNR8(HI, LO)  _mm256_alignr_epi8((HI), (LO), 8)
#    define V_SWAP64(A)        _mm256_shuffle_epi32((A), 0x4e)
#    define V_KEEP_LO64(A)     _mm256_blend_epi32(_mm256_setzero_si256(), (A), 0x33)
#    define V_CLMUL_LL(A, B)   _mm256_clmulepi64_epi128((A), (B), 0x00)
#    define V_CLMUL_HH(A, B)   _mm256_clmulepi64_epi128((A), (B), 0x11)
#    define V_CLMUL_HL(A, B)   _mm256_clmulepi64_epi128((A), (B), 0x01)
#    define V_AESENCLAST(A, K) _mm256_aesenclast_epi128((A), (K))
#    define V_SET1_8(X)        _mm256_set1_epi8((char) (X))
#    define V_BYTE_BIT_MASK(A, B)                                                     \
        _mm256_cmpeq_epi8(_mm256_and_si256((A), _mm256_set1_epi8((char) (1 << (B)))), \
                          _mm256_set1_epi8((char) (1 << (B))))
#    define V_ROTL8(A, N)                                                                  \
        _mm256_or_si256(_mm256_and_si256(_mm256_slli_epi16((A), (N)),                      \
                                         _mm256_set1_epi8((char) ((0xff << (N)) & 0xff))), \
                        _mm256_and_si256(_mm256_srli_epi16((A), 8 - (N)),                  \
                                         _mm256_set1_epi8((char) (0xff >> (8 - (N))))))

/* KPREV is only used on ARM, where AESE adds the key first. */
#    define AES_START(X, K)        _mm256_xor_si256((X), (K))
#    define AES_ROUND(X, KPREV, K) _mm256_aesenc_epi128((X), (K))
#    define AES_LAST(X, KPREV, K)  _mm256_aesenclast_epi128((X), (K))

static FAEST_ALWAYS_INLINE V
V_LOAD_LANES(const uint8_t *p, size_t stride)
{
    return _mm256_inserti128_si256(
        _mm256_castsi128_si256(_mm_loadu_si128((const __m128i *) (const void *) p)),
        _mm_loadu_si128((const __m128i *) (const void *) (p + stride)), 1);
}

static FAEST_ALWAYS_INLINE V
V_LOAD_LANES_PTR(const uint8_t *const p[2])
{
    return _mm256_inserti128_si256(
        _mm256_castsi128_si256(_mm_loadu_si128((const __m128i *) (const void *) p[0])),
        _mm_loadu_si128((const __m128i *) (const void *) p[1]), 1);
}

static FAEST_ALWAYS_INLINE void
V_STORE_LANE_PART(uint8_t *p, V v, unsigned g, unsigned n)
{
    const __m128i x = g == 0 ? _mm256_castsi256_si128(v) : _mm256_extracti128_si256(v, 1);

    if (n == 16) {
        _mm_storeu_si128((__m128i *) (void *) p, x);
    } else {
        uint8_t t[16];

        _mm_storeu_si128((__m128i *) (void *) t, x);
        memcpy(p, t, n);
    }
}

/* Lane g of x[b][q] holds block b of leaf 2q + g, and the sums stay per lane in `acc` until fold_finish(). */
#    define FOLD_ACC 3

static FAEST_ALWAYS_INLINE void
fold_group(V x[2][4], uint8_t *acc, V *total, const unsigned n)
{
    V        s[2];
    unsigned b;

    /* Skipping the zero padding block, as avx512 does, made this implementation slower. */
    (void) n;
    for (b = 0; b < 2; b++) {
        const V  x23 = V_XOR(x[b][2], x[b][3]);
        uint8_t *a   = acc + 32 * FOLD_ACC * b;

        s[b] = V_XOR3(x[b][0], x[b][1], x23);
        V_STORE(a, V_XOR(V_LOAD(a), s[b]));
        V_STORE(a + 32, V_XOR3(V_LOAD(a + 32), x[b][1], x[b][3]));
        V_STORE(a + 64, V_XOR(V_LOAD(a + 64), x23));
    }
    *total = V_XOR(_mm256_permute2x128_si256(s[0], s[1], 0x20),
                   _mm256_permute2x128_si256(s[0], s[1], 0x31));
}

static FAEST_ALWAYS_INLINE void
fold_finish(const uint8_t *acc, V out[3])
{
    V        s[2], a1[2], a2[2];
    unsigned b;

    for (b = 0; b < 2; b++) {
        s[b]  = V_LOAD(acc + 32 * FOLD_ACC * b);
        a1[b] = V_LOAD(acc + 32 * FOLD_ACC * b + 32);
        a2[b] = V_LOAD(acc + 32 * FOLD_ACC * b + 64);
    }
    /* Bit 0 is lane 1 of the full sum, and bits 1 and 2 add both lanes. */
    out[0] = _mm256_permute2x128_si256(s[0], s[1], 0x31);
    out[1] = V_XOR(_mm256_permute2x128_si256(a1[0], a1[1], 0x20),
                   _mm256_permute2x128_si256(a1[0], a1[1], 0x31));
    out[2] = V_XOR(_mm256_permute2x128_si256(a2[0], a2[1], 0x20),
                   _mm256_permute2x128_si256(a2[0], a2[1], 0x31));
}

#    include "fast/x86_keccak_avx2.h"
#    include "fast/x86_avx2.h"

#    define RIJ_PERMUTE(ST, PERM) rij_permute((ST), (PERM))
#    define RIJ_AESENC(ST, K)     _mm256_aesenc_epi128((ST), (K))
#    define RIJ_AESENCLAST(ST, K) _mm256_aesenclast_epi128((ST), (K))

#    include "fast/x86_aes.h"
#    include "fast/all.h"

FAST_IMPLEMENTATION(faest_vaes_avx2_implementation, "vaes_avx2");

#    ifdef __clang__
#        pragma clang attribute pop
#    elif defined(__GNUC__)
#        pragma GCC pop_options
#    endif

#endif
