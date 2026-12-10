/* The ARMv8 implementations, included by neon_aes.c and by neon_sha3.c, which defines FAEST_NEON_SHA3. */

#include <arm_neon.h>

typedef uint8x16_t V;

#define LANES     1
#define LOG_LANES 0

static FAEST_ALWAYS_INLINE V
v_zero(void)
{
    return vdupq_n_u8(0);
}

static FAEST_ALWAYS_INLINE V
v_from32(const uint32x4_t x)
{
    return vreinterpretq_u8_u32(x);
}

static FAEST_ALWAYS_INLINE V
v_from64(const uint64x2_t x)
{
    return vreinterpretq_u8_u64(x);
}

static FAEST_ALWAYS_INLINE uint64x2_t
v_u64(const V x)
{
    return vreinterpretq_u64_u8(x);
}

static FAEST_ALWAYS_INLINE V
v_add32(const V a, const V b)
{
    return v_from32(vaddq_u32(vreinterpretq_u32_u8(a), vreinterpretq_u32_u8(b)));
}

static FAEST_ALWAYS_INLINE V
v_set4_32(const uint32_t a, const uint32_t b, const uint32_t c, const uint32_t d)
{
    const uint32_t w[4] = { a, b, c, d };

    return v_from32(vld1q_u32(w));
}

static FAEST_ALWAYS_INLINE V
v_set2_64(const uint64_t a, const uint64_t b)
{
    const uint64_t w[2] = { a, b };

    return v_from64(vld1q_u64(w));
}

static FAEST_ALWAYS_INLINE V
v_clmul(const V a, const unsigned ia, const V b, const unsigned ib)
{
    const poly64x2_t pa = vreinterpretq_p64_u8(a), pb = vreinterpretq_p64_u8(b);
    const poly64_t   x = ia ? vgetq_lane_p64(pa, 1) : vgetq_lane_p64(pa, 0);
    const poly64_t   y = ib ? vgetq_lane_p64(pb, 1) : vgetq_lane_p64(pb, 0);

    return vreinterpretq_u8_p128(vmull_p64(x, y));
}

#define V_ZERO()      v_zero()
#define V_LOAD(P)     vld1q_u8((const uint8_t *) (const void *) (P))
#define V_STORE(P, X) vst1q_u8((uint8_t *) (void *) (P), (X))
#define V_BCAST128(P) vld1q_u8((const uint8_t *) (const void *) (P))
#define V_XOR(A, B)   veorq_u8((A), (B))
#ifdef FAEST_NEON_SHA3
#    define V_XOR3(A, B, C) veor3q_u8((A), (B), (C))
#else
#    define V_XOR3(A, B, C) veorq_u8(veorq_u8((A), (B)), (C))
#endif
#define V_AND(A, B)   vandq_u8((A), (B))
#define V_ADD32(A, B) v_add32((A), (B))
#define V_SET1_32(X)  v_from32(vdupq_n_u32((uint32_t) (X)))
#define V_SET4_32(A, B, C, D) \
    v_set4_32((uint32_t) (A), (uint32_t) (B), (uint32_t) (C), (uint32_t) (D))
#define V_SET2_64(A, B)   v_set2_64((uint64_t) (A), (uint64_t) (B))
#define V_SET_BYTES(...)  ((uint8x16_t) { __VA_ARGS__ })
#define V_LANE_INDEX_W3() v_zero()
/* TBL and PSHUFB only agree on indices below 16 or with the top bit set, the only ones the templates use. */
#define V_SHUFB(A, M)      vqtbl1q_u8((A), (M))
#define V_UNPACKLO32(A, B) v_from32(vzip1q_u32(vreinterpretq_u32_u8(A), vreinterpretq_u32_u8(B)))
#define V_UNPACKHI32(A, B) v_from32(vzip2q_u32(vreinterpretq_u32_u8(A), vreinterpretq_u32_u8(B)))
#define V_UNPACKLO64(A, B) v_from64(vzip1q_u64(v_u64(A), v_u64(B)))
#define V_UNPACKHI64(A, B) v_from64(vzip2q_u64(v_u64(A), v_u64(B)))
#define V_BSLL8(A)         vextq_u8(v_zero(), (A), 8)
#define V_BSRL8(A)         vextq_u8((A), v_zero(), 8)
#define V_SRL64(A, N)      v_from64(vshrq_n_u64(v_u64(A), (N)))
#define V_ALIGNR8(HI, LO)  vextq_u8((LO), (HI), 8)
#define V_SWAP64(A)        vextq_u8((A), (A), 8)
#define V_KEEP_LO64(A)     v_from64(vsetq_lane_u64(0, v_u64(A), 1))
#define V_CLMUL_LL(A, B)   v_clmul((A), 0, (B), 0)
#define V_CLMUL_HH(A, B)   v_clmul((A), 1, (B), 1)
#define V_CLMUL_HL(A, B)   v_clmul((A), 1, (B), 0)
#define V_AESENCLAST(A, K) veorq_u8(vaeseq_u8((A), v_zero()), (K))
#define V_SET1_8(X)        vdupq_n_u8((uint8_t) (X))
/* All ones in the bytes of A that have bit B set. */
#define V_BYTE_BIT_MASK(A, B) vtstq_u8((A), vdupq_n_u8((uint8_t) (1u << (B))))
#define V_ROTL8(A, N)         vsliq_n_u8(vshrq_n_u8((A), 8 - (N)), (A), (N))

/* AESE adds its key before SubBytes, so a round is AESE with the previous round key, then AESMC, a pair that cores fuse. */
#define AES_START(X, K)        (X)
#define AES_ROUND(X, KPREV, K) vaesmcq_u8(vaeseq_u8((X), (KPREV)))
#define AES_LAST(X, KPREV, K)  veorq_u8(vaeseq_u8((X), (KPREV)), (K))

#include "one_lane.h"

/* 128-bit words for the Four Russians linear algebra. */
typedef uint8x16_t W;

#define W_BYTES     16
#define W_ZERO()    vdupq_n_u8(0)
#define W_LOAD(P)   vld1q_u8((const uint8_t *) (const void *) (P))
#define W_XOR(A, B) veorq_u8((A), (B))

/* Keccak-f[1600] on two states, one per 64-bit lane. */
#define KECCAK_LANES 2

#ifdef FAEST_NEON_SHA3
#    define K_X5(A, B, C, D, E) veor3q_u64(veor3q_u64((A), (B), (C)), (D), (E))
#    define K_XROL(A, D, N)     vxarq_u64((A), (D), 64 - (N))
#    define K_THETA(C0, C2)     vrax1q_u64((C0), (C2))
#    define K_CHI(A, B, C)      vbcaxq_u64((A), (C), (B))
#else
#    define K_X5(A, B, C, D, E) veorq_u64(veorq_u64(veorq_u64((A), (B)), veorq_u64((C), (D))), (E))
#    define K_ROL(A, N) \
        ((N) == 0 ? (A) : vsriq_n_u64(vshlq_n_u64((A), (N) & 63), (A), (64 - (N)) & 63))
#    define K_XROL(A, D, N) K_ROL(veorq_u64((A), (D)), (N))
#    define K_THETA(C0, C2) veorq_u64((C0), K_ROL((C2), 1))
#    define K_CHI(A, B, C)  veorq_u64((A), vbicq_u64((C), (B)))
#endif

#define KROUND2(a, b, rc)                                                                  \
    do {                                                                                   \
        const uint64x2_t c0 = K_X5(a[0], a[5], a[10], a[15], a[20]);                       \
        const uint64x2_t c1 = K_X5(a[1], a[6], a[11], a[16], a[21]);                       \
        const uint64x2_t c2 = K_X5(a[2], a[7], a[12], a[17], a[22]);                       \
        const uint64x2_t c3 = K_X5(a[3], a[8], a[13], a[18], a[23]);                       \
        const uint64x2_t c4 = K_X5(a[4], a[9], a[14], a[19], a[24]);                       \
        const uint64x2_t d0 = K_THETA(c4, c1), d1 = K_THETA(c0, c2), d2 = K_THETA(c1, c3); \
        const uint64x2_t d3 = K_THETA(c2, c4), d4 = K_THETA(c3, c0);                       \
        uint64x2_t       b0, b1, b2, b3, b4;                                               \
        b0 = veorq_u64(a[0], d0);                                                          \
        b1 = K_XROL(a[6], d1, 44), b2 = K_XROL(a[12], d2, 43);                             \
        b3 = K_XROL(a[18], d3, 21), b4 = K_XROL(a[24], d4, 14);                            \
        b[0] = veorq_u64(K_CHI(b0, b1, b2), vdupq_n_u64(rc));                              \
        b[1] = K_CHI(b1, b2, b3), b[2] = K_CHI(b2, b3, b4), b[3] = K_CHI(b3, b4, b0);      \
        b[4] = K_CHI(b4, b0, b1);                                                          \
        b0 = K_XROL(a[3], d3, 28), b1 = K_XROL(a[9], d4, 20), b2 = K_XROL(a[10], d0, 3);   \
        b3 = K_XROL(a[16], d1, 45), b4 = K_XROL(a[22], d2, 61);                            \
        b[5] = K_CHI(b0, b1, b2), b[6] = K_CHI(b1, b2, b3), b[7] = K_CHI(b2, b3, b4);      \
        b[8] = K_CHI(b3, b4, b0), b[9] = K_CHI(b4, b0, b1);                                \
        b0 = K_XROL(a[1], d1, 1), b1 = K_XROL(a[7], d2, 6), b2 = K_XROL(a[13], d3, 25);    \
        b3 = K_XROL(a[19], d4, 8), b4 = K_XROL(a[20], d0, 18);                             \
        b[10] = K_CHI(b0, b1, b2), b[11] = K_CHI(b1, b2, b3), b[12] = K_CHI(b2, b3, b4);   \
        b[13] = K_CHI(b3, b4, b0), b[14] = K_CHI(b4, b0, b1);                              \
        b0 = K_XROL(a[4], d4, 27), b1 = K_XROL(a[5], d0, 36), b2 = K_XROL(a[11], d1, 10);  \
        b3 = K_XROL(a[17], d2, 15), b4 = K_XROL(a[23], d3, 56);                            \
        b[15] = K_CHI(b0, b1, b2), b[16] = K_CHI(b1, b2, b3), b[17] = K_CHI(b2, b3, b4);   \
        b[18] = K_CHI(b3, b4, b0), b[19] = K_CHI(b4, b0, b1);                              \
        b0 = K_XROL(a[2], d2, 62), b1 = K_XROL(a[8], d3, 55), b2 = K_XROL(a[14], d4, 39);  \
        b3 = K_XROL(a[15], d0, 41), b4 = K_XROL(a[21], d1, 2);                             \
        b[20] = K_CHI(b0, b1, b2), b[21] = K_CHI(b1, b2, b3), b[22] = K_CHI(b2, b3, b4);   \
        b[23] = K_CHI(b3, b4, b0), b[24] = K_CHI(b4, b0, b1);                              \
    } while (0)

static FAEST_NOINLINE void
keccak_permute_lanes(uint64_t s[25][KECCAK_LANES])
{
    uint64x2_t a[25], b[25];
    unsigned   i;

    for (i = 0; i < 25; i++) {
        a[i] = vld1q_u64(s[i]);
    }
    for (i = 0; i < 24; i += 2) {
        KROUND2(a, b, faest_keccak_rc[i]);
        KROUND2(b, a, faest_keccak_rc[i + 1]);
    }
    for (i = 0; i < 25; i++) {
        vst1q_u64(s[i], a[i]);
    }
}

#include "arm_aes.h"
#include "all.h"
