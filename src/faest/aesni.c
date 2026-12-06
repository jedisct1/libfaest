/*
 * For CPUs with AES-NI, PCLMULQDQ and AVX2 but no VAES, one block per register.
 * aesni_avx512.c builds this file again with FAEST_AESNI_AVX512, for the AVX-512 Keccak.
 */

#include "implementations.h"

#ifdef FAEST_X86_IMPLEMENTATIONS

#    include "fast/prelude.h"

#    ifdef FAEST_AESNI_AVX512
#        ifdef __clang__
#            pragma clang attribute push(                                                       \
                __attribute__((                                                                 \
                    target("avx512f,avx512bw,avx512dq,avx512vl,avx2,aes,pclmul,bmi2,popcnt"))), \
                apply_to = function)
#        elif defined(__GNUC__)
#            pragma GCC push_options
#            pragma GCC target("avx512f,avx512bw,avx512dq,avx512vl,avx2,aes,pclmul,bmi2,popcnt")
#        endif
#    else
#        ifdef __clang__
#            pragma clang attribute push(__attribute__((target("avx2,aes,pclmul,bmi2,popcnt"))), \
                                         apply_to = function)
#        elif defined(__GNUC__)
#            pragma GCC push_options
#            pragma GCC target("avx2,aes,pclmul,bmi2,popcnt")
#        endif
#    endif

#    include <immintrin.h>

typedef __m128i V;

#    define LANES     1
#    define LOG_LANES 0

#    define V_ZERO()              _mm_setzero_si128()
#    define V_LOAD(P)             _mm_loadu_si128((const __m128i *) (const void *) (P))
#    define V_STORE(P, X)         _mm_storeu_si128((__m128i *) (void *) (P), (X))
#    define V_BCAST128(P)         _mm_loadu_si128((const __m128i *) (const void *) (P))
#    define V_XOR(A, B)           _mm_xor_si128((A), (B))
#    define V_XOR3(A, B, C)       _mm_xor_si128(_mm_xor_si128((A), (B)), (C))
#    define V_AND(A, B)           _mm_and_si128((A), (B))
#    define V_ADD32(A, B)         _mm_add_epi32((A), (B))
#    define V_SET1_32(X)          _mm_set1_epi32((int) (X))
#    define V_SET4_32(A, B, C, D) _mm_setr_epi32((int) (A), (int) (B), (int) (C), (int) (D))
#    define V_SET2_64(A, B)       _mm_set_epi64x((long long) (B), (long long) (A))
#    define V_SET_BYTES(...)      _mm_setr_epi8(__VA_ARGS__)
#    define V_LANE_INDEX_W3()     _mm_setzero_si128()
#    define V_SHUFB(A, M)         _mm_shuffle_epi8((A), (M))
#    define V_UNPACKLO32(A, B)    _mm_unpacklo_epi32((A), (B))
#    define V_UNPACKHI32(A, B)    _mm_unpackhi_epi32((A), (B))
#    define V_UNPACKLO64(A, B)    _mm_unpacklo_epi64((A), (B))
#    define V_UNPACKHI64(A, B)    _mm_unpackhi_epi64((A), (B))
#    define V_BSLL8(A)            _mm_slli_si128((A), 8)
#    define V_BSRL8(A)            _mm_srli_si128((A), 8)
#    define V_SRL64(A, N)         _mm_srli_epi64((A), (N))
#    define V_ALIGNR8(HI, LO)     _mm_alignr_epi8((HI), (LO), 8)
#    define V_SWAP64(A)           _mm_shuffle_epi32((A), 0x4e)
#    define V_KEEP_LO64(A)        _mm_move_epi64(A)
#    define V_CLMUL_LL(A, B)      _mm_clmulepi64_si128((A), (B), 0x00)
#    define V_CLMUL_HH(A, B)      _mm_clmulepi64_si128((A), (B), 0x11)
#    define V_CLMUL_HL(A, B)      _mm_clmulepi64_si128((A), (B), 0x01)
#    define V_AESENCLAST(A, K)    _mm_aesenclast_si128((A), (K))
#    define V_SET1_8(X)           _mm_set1_epi8((char) (X))
#    define V_BYTE_BIT_MASK(A, B)                                            \
        _mm_cmpeq_epi8(_mm_and_si128((A), _mm_set1_epi8((char) (1 << (B)))), \
                       _mm_set1_epi8((char) (1 << (B))))
#    define V_ROTL8(A, N)                                                                          \
        _mm_or_si128(                                                                              \
            _mm_and_si128(_mm_slli_epi16((A), (N)), _mm_set1_epi8((char) ((0xff << (N)) & 0xff))), \
            _mm_and_si128(_mm_srli_epi16((A), 8 - (N)),                                            \
                          _mm_set1_epi8((char) (0xff >> (8 - (N))))))

/* KPREV is only used on ARM, where AESE adds the key first. */
#    define AES_START(X, K)        _mm_xor_si128((X), (K))
#    define AES_ROUND(X, KPREV, K) _mm_aesenc_si128((X), (K))
#    define AES_LAST(X, KPREV, K)  _mm_aesenclast_si128((X), (K))

#    include "fast/one_lane.h"

#    ifdef FAEST_AESNI_AVX512
#        include "fast/x86_keccak_avx512.h"
#    else
#        include "fast/x86_keccak_avx2.h"
#    endif
#    include "fast/x86_avx2.h"

#    define RIJ_PERMUTE(ST, PERM) rij_permute((ST), (PERM))
#    define RIJ_AESENC(ST, K)     rij_aes((ST), (K), 0)
#    define RIJ_AESENCLAST(ST, K) rij_aes((ST), (K), 1)

#    include "fast/x86_aes.h"
#    include "fast/all.h"

#    ifdef FAEST_AESNI_AVX512
FAST_IMPLEMENTATION(faest_aesni_avx512_implementation, "aesni_avx512");
#    else
FAST_IMPLEMENTATION(faest_aesni_implementation, "aesni");
#    endif

#    ifdef __clang__
#        pragma clang attribute pop
#    elif defined(__GNUC__)
#        pragma GCC pop_options
#    endif

#endif
