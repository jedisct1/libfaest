/* For CPUs with AVX-512, VAES, VPCLMULQDQ and GFNI, four blocks per register. */

#include "implementations.h"

#ifdef FAEST_X86_IMPLEMENTATIONS

#    include "fast/prelude.h"

#    ifdef __clang__
#        pragma clang attribute push(                                                        \
            __attribute__((target(                                                           \
                "avx512f,avx512bw,avx512dq,avx512vl,avx512vbmi,avx512vbmi2,vaes,vpclmulqdq," \
                "gfni,aes,pclmul,bmi2,popcnt"))),                                            \
            apply_to = function)
#    elif defined(__GNUC__)
#        pragma GCC push_options
#        pragma GCC target(                                                                       \
            "avx512f,avx512bw,avx512dq,avx512vl,avx512vbmi,avx512vbmi2,vaes,vpclmulqdq,gfni,aes," \
            "pclmul,bmi2,popcnt")
#    endif

#    include <immintrin.h>

typedef __m512i V;

#    define LANES     4
#    define LOG_LANES 2

#    define V_ZERO()      _mm512_setzero_si512()
#    define V_LOAD(P)     _mm512_loadu_si512((const void *) (P))
#    define V_STORE(P, X) _mm512_storeu_si512((void *) (P), (X))
#    define V_BCAST128(P) \
        _mm512_broadcast_i32x4(_mm_loadu_si128((const __m128i *) (const void *) (P)))
#    define V_XOR(A, B)     _mm512_xor_si512((A), (B))
#    define V_XOR3(A, B, C) _mm512_ternarylogic_epi64((A), (B), (C), 0x96)
#    define V_AND(A, B)     _mm512_and_si512((A), (B))
#    define V_ADD32(A, B)   _mm512_add_epi32((A), (B))
#    define V_SET1_32(X)    _mm512_set1_epi32((int) (X))
#    define V_SET4_32(A, B, C, D) \
        _mm512_broadcast_i32x4(_mm_setr_epi32((int) (A), (int) (B), (int) (C), (int) (D)))
#    define V_SET2_64(A, B) _mm512_broadcast_i32x4(_mm_set_epi64x((long long) (B), (long long) (A)))
#    define V_SET_BYTES(...)   _mm512_broadcast_i32x4(_mm_setr_epi8(__VA_ARGS__))
#    define V_LANE_INDEX_W3()  _mm512_setr_epi32(0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3)
#    define V_SHUFB(A, M)      _mm512_shuffle_epi8((A), (M))
#    define V_UNPACKLO32(A, B) _mm512_unpacklo_epi32((A), (B))
#    define V_UNPACKHI32(A, B) _mm512_unpackhi_epi32((A), (B))
#    define V_UNPACKLO64(A, B) _mm512_unpacklo_epi64((A), (B))
#    define V_UNPACKHI64(A, B) _mm512_unpackhi_epi64((A), (B))
#    define V_BSLL8(A)         _mm512_bslli_epi128((A), 8)
#    define V_SRL64(A, N)      _mm512_srli_epi64((A), (N))
#    define V_SHLD64(A, B, N)  _mm512_shldi_epi64((A), (B), (N))
#    define V_BSRL8(A)         _mm512_bsrli_epi128((A), 8)
#    define V_ALIGNR8(HI, LO)  _mm512_alignr_epi8((HI), (LO), 8)
#    define V_SWAP64(A)        _mm512_shuffle_epi32((A), _MM_PERM_BADC)
#    define V_KEEP_LO64(A)     _mm512_maskz_mov_epi64(0x55, (A))
#    define V_CLMUL_LL(A, B)   _mm512_clmulepi64_epi128((A), (B), 0x00)
#    define V_CLMUL_HH(A, B)   _mm512_clmulepi64_epi128((A), (B), 0x11)
#    define V_CLMUL_HL(A, B)   _mm512_clmulepi64_epi128((A), (B), 0x01)
#    define V_AESENCLAST(A, K) _mm512_aesenclast_epi128((A), (K))
#    define V_SET1_8(X)        _mm512_set1_epi8((char) (X))
#    define V_BYTE_BIT_MASK(A, B) \
        _mm512_movm_epi8(_mm512_test_epi8_mask((A), _mm512_set1_epi8((char) (1 << (B)))))
#    define V_ROTL8(A, N)                                                                  \
        _mm512_or_si512(_mm512_and_si512(_mm512_slli_epi16((A), (N)),                      \
                                         _mm512_set1_epi8((char) ((0xff << (N)) & 0xff))), \
                        _mm512_and_si512(_mm512_srli_epi16((A), 8 - (N)),                  \
                                         _mm512_set1_epi8((char) (0xff >> (8 - (N))))))

/* KPREV is only used on ARM, where AESE adds the key first. */
#    define AES_START(X, K)        _mm512_xor_si512((X), (K))
#    define AES_ROUND(X, KPREV, K) _mm512_aesenc_epi128((X), (K))
#    define AES_LAST(X, KPREV, K)  _mm512_aesenclast_epi128((X), (K))

static FAEST_ALWAYS_INLINE V
V_LOAD_LANES(const uint8_t *p, size_t stride)
{
    V v = _mm512_castsi128_si512(_mm_loadu_si128((const __m128i *) (const void *) p));

    v = _mm512_inserti32x4(v, _mm_loadu_si128((const __m128i *) (const void *) (p + stride)), 1);
    v = _mm512_inserti32x4(v, _mm_loadu_si128((const __m128i *) (const void *) (p + 2 * stride)),
                           2);
    v = _mm512_inserti32x4(v, _mm_loadu_si128((const __m128i *) (const void *) (p + 3 * stride)),
                           3);
    return v;
}

static FAEST_ALWAYS_INLINE V
V_LOAD_LANES_PTR(const uint8_t *const p[4])
{
    V v = _mm512_castsi128_si512(_mm_loadu_si128((const __m128i *) (const void *) p[0]));

    v = _mm512_inserti32x4(v, _mm_loadu_si128((const __m128i *) (const void *) p[1]), 1);
    v = _mm512_inserti32x4(v, _mm_loadu_si128((const __m128i *) (const void *) p[2]), 2);
    v = _mm512_inserti32x4(v, _mm_loadu_si128((const __m128i *) (const void *) p[3]), 3);
    return v;
}

static FAEST_ALWAYS_INLINE void
transpose_lanes(V *a, V *b, V *c, V *d)
{
    const V t0 = _mm512_shuffle_i64x2(*a, *b, 0x44), t1 = _mm512_shuffle_i64x2(*a, *b, 0xee);
    const V t2 = _mm512_shuffle_i64x2(*c, *d, 0x44), t3 = _mm512_shuffle_i64x2(*c, *d, 0xee);

    *a = _mm512_shuffle_i64x2(t0, t2, 0x88);
    *b = _mm512_shuffle_i64x2(t0, t2, 0xdd);
    *c = _mm512_shuffle_i64x2(t1, t3, 0x88);
    *d = _mm512_shuffle_i64x2(t1, t3, 0xdd);
}

static FAEST_ALWAYS_INLINE void
V_STORE_LANE_PART(uint8_t *p, V v, unsigned g, unsigned n)
{
    switch (g) {
    case 0:
        _mm_mask_storeu_epi8(p, (__mmask16) ((1u << n) - 1), _mm512_extracti32x4_epi32(v, 0));
        break;
    case 1:
        _mm_mask_storeu_epi8(p, (__mmask16) ((1u << n) - 1), _mm512_extracti32x4_epi32(v, 1));
        break;
    case 2:
        _mm_mask_storeu_epi8(p, (__mmask16) ((1u << n) - 1), _mm512_extracti32x4_epi32(v, 2));
        break;
    default:
        _mm_mask_storeu_epi8(p, (__mmask16) ((1u << n) - 1), _mm512_extracti32x4_epi32(v, 3));
        break;
    }
}

/* Lane g of b0 and b1 goes to p + g * stride. */
static FAEST_ALWAYS_INLINE void
store_lanes_2(uint8_t *p, const size_t stride, const V b0, const V b1)
{
    const V y0 = _mm512_permutex2var_epi64(b0, _mm512_setr_epi64(0, 1, 8, 9, 2, 3, 10, 11), b1);
    const V y1 = _mm512_permutex2var_epi64(b0, _mm512_setr_epi64(4, 5, 12, 13, 6, 7, 14, 15), b1);

    if (stride == 32) {
        V_STORE(p, y0);
        V_STORE(p + 64, y1);
    } else {
        _mm256_storeu_si256((__m256i *) (void *) p, _mm512_castsi512_si256(y0));
        _mm256_storeu_si256((__m256i *) (void *) (p + stride), _mm512_extracti64x4_epi64(y0, 1));
        _mm256_storeu_si256((__m256i *) (void *) (p + 2 * stride), _mm512_castsi512_si256(y1));
        _mm256_storeu_si256((__m256i *) (void *) (p + 3 * stride),
                            _mm512_extracti64x4_epi64(y1, 1));
    }
}

static FAEST_ALWAYS_INLINE void
store_lanes_4(uint8_t *p, const size_t stride, const V *b)
{
    V x0 = b[0], x1 = b[1], x2 = b[2], x3 = b[3];

    transpose_lanes(&x0, &x1, &x2, &x3);
    V_STORE(p, x0);
    V_STORE(p + stride, x1);
    V_STORE(p + 2 * stride, x2);
    V_STORE(p + 3 * stride, x3);
}

/* Lane g of b[0], b[1], ... goes to p + g * len, len bytes per lane. */
#    define HAVE_STORE_LANES 1

static FAEST_ALWAYS_INLINE void
V_STORE_LANES(uint8_t *p, const V *b, const unsigned len)
{
    unsigned g;

    if (len == 32) {
        store_lanes_2(p, 32, b[0], b[1]);
    } else if (len == 48) {
        const V t01a =
            _mm512_permutex2var_epi64(b[0], _mm512_setr_epi64(0, 1, 8, 9, 2, 3, 10, 11), b[1]);
        const V t01b =
            _mm512_permutex2var_epi64(b[0], _mm512_setr_epi64(4, 5, 12, 13, 6, 7, 14, 15), b[1]);
        V_STORE(p,
                _mm512_permutex2var_epi64(t01a, _mm512_setr_epi64(0, 1, 2, 3, 8, 9, 4, 5), b[2]));
        V_STORE(p + 64,
                _mm512_permutex2var_epi64(t01a, _mm512_setr_epi64(6, 7, 10, 11, 0, 0, 0, 0), b[2]));
        /* The second store leaves junk in its upper half, which this one overwrites. */
        _mm256_storeu_si256((__m256i *) (void *) (p + 96), _mm512_castsi512_si256(t01b));
        V_STORE(p + 128, _mm512_permutex2var_epi64(
                             t01b, _mm512_setr_epi64(12, 13, 4, 5, 6, 7, 14, 15), b[2]));
    } else if (len == 64) {
        store_lanes_4(p, 64, b);
    } else if (len == 72) {
        store_lanes_4(p, 72, b);
        FAEST_UNROLL
        for (g = 0; g < 4; g++) {
            V_STORE_LANE_PART(p + 72 * g + 64, b[4], g, 8);
        }
    } else {
        store_lanes_4(p, 96, b);
        store_lanes_2(p + 64, 96, b[4], b[5]);
    }
}

/*
 * Lane g of x[b][q] holds block b of leaf 4q + g.
 * The sums stay per lane in `acc` until fold_finish().
 * Blocks from n on are zero padding, so `acc` skips them.
 */
#    define FOLD_ACC 3

static FAEST_ALWAYS_INLINE void
fold_group(V x[4][4], uint8_t *acc, V *total, const unsigned n)
{
    V        s[4];
    unsigned b;

    for (b = 0; b < 4; b++) {
        const V  x23 = V_XOR(x[b][2], x[b][3]);
        uint8_t *a   = acc + 64 * FOLD_ACC * b;

        s[b] = V_XOR3(x[b][0], x[b][1], x23);
        if (b >= n) {
            continue;
        }
        V_STORE(a, V_XOR(V_LOAD(a), s[b]));
        V_STORE(a + 64, V_XOR3(V_LOAD(a + 64), x[b][1], x[b][3]));
        V_STORE(a + 128, V_XOR(V_LOAD(a + 128), x23));
    }
    transpose_lanes(&s[0], &s[1], &s[2], &s[3]);
    *total = V_XOR3(s[0], s[1], V_XOR(s[2], s[3]));
}

static FAEST_ALWAYS_INLINE void
fold_finish(const uint8_t *acc, V out[4])
{
    V        s[4], a2[4], a3[4];
    unsigned b;

    for (b = 0; b < 4; b++) {
        s[b]  = V_LOAD(acc + 64 * FOLD_ACC * b);
        a2[b] = V_LOAD(acc + 64 * FOLD_ACC * b + 64);
        a3[b] = V_LOAD(acc + 64 * FOLD_ACC * b + 128);
    }
    /* After the transpositions, register g holds lane g of the four blocks. */
    transpose_lanes(&s[0], &s[1], &s[2], &s[3]);
    transpose_lanes(&a2[0], &a2[1], &a2[2], &a2[3]);
    transpose_lanes(&a3[0], &a3[1], &a3[2], &a3[3]);
    out[0] = V_XOR(s[1], s[3]);
    out[1] = V_XOR(s[2], s[3]);
    out[2] = V_XOR3(a2[0], a2[1], V_XOR(a2[2], a2[3]));
    out[3] = V_XOR3(a3[0], a3[1], V_XOR(a3[2], a3[3]));
}

#    define FAEST_KECCAK_AVX512_ASM
#    include "fast/x86_keccak_avx512.h"

#    define RIJ_PERMUTE(ST, PERM) _mm256_permutexvar_epi8((PERM), (ST))
#    define RIJ_AESENC(ST, K)     _mm256_aesenc_epi128((ST), (K))
#    define RIJ_AESENCLAST(ST, K) _mm256_aesenclast_epi128((ST), (K))

#    include "fast/x86_aes.h"

#    define HAVE_GFNI 1
#    include "fast/all.h"

FAST_IMPLEMENTATION(faest_avx512_implementation, "avx512");

#    ifdef __clang__
#        pragma clang attribute pop
#    elif defined(__GNUC__)
#        pragma GCC pop_options
#    endif

#endif
