/* Keccak on eight states with AVX-512, one per 64-bit lane. */

#include "../../common/cpu.h"

typedef struct keccak_avx512_ctx {
    const uint64_t *vblk;
    uint64_t        n;
    uint64_t (*v)[8];
    const uint64_t *s0;
    uint64_t        out_v[4][8];
} keccak_avx512_ctx;

typedef void (*keccak_avx512_impl)(keccak_avx512_ctx *ctx);

#include "keccak_x8_avx512.h"
/* Generated assembly for AMD cores, scheduled for Zen 4, where it is about 25% faster than the intrinsics. */
#ifdef FAEST_KECCAK_AVX512_ASM
#    include "keccak_x8_avx512_asm.h"
#endif

#define KECCAK_LANES             8
#define HAVE_KECCAK_LANES_ABSORB 1
#define HAVE_KECCAK_LANES_ONCE   1

/* The impl absorbs ctx->n blocks of 8 * rate_words words from ctx->vblk into ctx->v. */
static keccak_avx512_impl
keccak_avx512_absorb_impl(const unsigned rate_words)
{
#ifdef FAEST_KECCAK_AVX512_ASM
    if (faest_runtime_is_amd()) {
        return rate_words == 21 ? keccak_x8_asm_absorb_21 : keccak_x8_asm_absorb_17;
    }
#endif
    return rate_words == 21 ? keccak_x8_absorb_21 : keccak_x8_absorb_17;
}

/* The impl permutes ctx->s0 plus the block of each lane from ctx->vblk, and writes words 0 to 3 to ctx->out_v. */
static keccak_avx512_impl
keccak_avx512_once_impl(const unsigned rate_words)
{
#ifdef FAEST_KECCAK_AVX512_ASM
    if (faest_runtime_is_amd()) {
        return rate_words == 21 ? keccak_x8_asm_once_21 : keccak_x8_asm_once_17;
    }
#endif
    return rate_words == 21 ? keccak_x8_once_21 : keccak_x8_once_17;
}

/* The interface of the generic keccak_lanes_once() in hash.h. */
typedef struct keccak_lanes_once_state {
    keccak_avx512_ctx  ctx;
    keccak_avx512_impl impl;
} keccak_lanes_once_state;

static FAEST_ALWAYS_INLINE void
keccak_lanes_once_init(keccak_lanes_once_state *ks, const uint64_t         s0[25],
                       const uint64_t (*blk)[KECCAK_LANES], const unsigned rate_words)
{
    ks->ctx.s0   = s0;
    ks->ctx.vblk = &blk[0][0];
    ks->impl     = keccak_avx512_once_impl(rate_words);
}

static FAEST_ALWAYS_INLINE void
keccak_lanes_once(keccak_lanes_once_state *ks)
{
    ks->impl(&ks->ctx);
}

#define keccak_lanes_once_out(KS, I, L) ((KS)->ctx.out_v[(I)][(L)])

static FAEST_ALWAYS_INLINE void
transpose8x64(__m512i r[8])
{
    const __m512i t0 = _mm512_unpacklo_epi64(r[0], r[1]), t1 = _mm512_unpackhi_epi64(r[0], r[1]);
    const __m512i t2 = _mm512_unpacklo_epi64(r[2], r[3]), t3 = _mm512_unpackhi_epi64(r[2], r[3]);
    const __m512i t4 = _mm512_unpacklo_epi64(r[4], r[5]), t5 = _mm512_unpackhi_epi64(r[4], r[5]);
    const __m512i t6 = _mm512_unpacklo_epi64(r[6], r[7]), t7 = _mm512_unpackhi_epi64(r[6], r[7]);
    const __m512i u0 = _mm512_shuffle_i64x2(t0, t2, 0x88), u1 = _mm512_shuffle_i64x2(t1, t3, 0x88);
    const __m512i u2 = _mm512_shuffle_i64x2(t0, t2, 0xdd), u3 = _mm512_shuffle_i64x2(t1, t3, 0xdd);
    const __m512i u4 = _mm512_shuffle_i64x2(t4, t6, 0x88), u5 = _mm512_shuffle_i64x2(t5, t7, 0x88);
    const __m512i u6 = _mm512_shuffle_i64x2(t4, t6, 0xdd), u7 = _mm512_shuffle_i64x2(t5, t7, 0xdd);

    r[0] = _mm512_shuffle_i64x2(u0, u4, 0x88);
    r[1] = _mm512_shuffle_i64x2(u1, u5, 0x88);
    r[2] = _mm512_shuffle_i64x2(u2, u6, 0x88);
    r[3] = _mm512_shuffle_i64x2(u3, u7, 0x88);
    r[4] = _mm512_shuffle_i64x2(u0, u4, 0xdd);
    r[5] = _mm512_shuffle_i64x2(u1, u5, 0xdd);
    r[6] = _mm512_shuffle_i64x2(u2, u6, 0xdd);
    r[7] = _mm512_shuffle_i64x2(u3, u7, 0xdd);
}

/* out[w][l] gets word w of src[l], and out must be 64-byte aligned. */
static FAEST_ALWAYS_INLINE void
gather_lanes(uint64_t (*out)[8], const uint8_t *const src[KECCAK_LANES], const unsigned nwords)
{
    unsigned w, l;

    for (w = 0; w < nwords; w += 8) {
        const unsigned cnt  = nwords - w < 8 ? nwords - w : 8;
        const __mmask8 mask = (__mmask8) ((1u << cnt) - 1);
        __m512i        r[8];

        for (l = 0; l < KECCAK_LANES; l++) {
            r[l] = _mm512_maskz_loadu_epi64(mask, src[l] + 8 * w);
        }
        transpose8x64(r);
        for (l = 0; l < cnt; l++) {
            _mm512_store_si512((void *) out[w + l], r[l]);
        }
    }
}

#define KECCAK_CHUNK 16

static FAEST_ALWAYS_INLINE void
keccak_lanes_absorb_rate(uint64_t s[25][KECCAK_LANES], const uint8_t *data[KECCAK_LANES],
                         const unsigned nblocks, const unsigned rate)
{
    const unsigned           rw     = rate / 8;
    const keccak_avx512_impl absorb = keccak_avx512_absorb_impl(rw);
    static const uint8_t     zeros[168];
    uint64_t                 vb[KECCAK_CHUNK * 21][8] CRYPTO_ALIGN(64);
    const uint8_t           *src[KECCAK_LANES];
    keccak_avx512_ctx        ctx;
    unsigned                 l, b, k, n;

    ctx.v    = s;
    ctx.vblk = &vb[0][0];
    for (b = 0; b < nblocks; b += n) {
        n = nblocks - b < KECCAK_CHUNK ? nblocks - b : KECCAK_CHUNK;
        for (k = 0; k < n; k++) {
            for (l = 0; l < KECCAK_LANES; l++) {
                src[l] = data[l] != NULL ? data[l] + (size_t) (b + k) * rate : zeros;
            }
            gather_lanes(vb + (size_t) k * rw, src, rw);
        }
        ctx.n = n;
        absorb(&ctx);
    }
}

/* Like the generic version in hash.h, but s must be 64-byte aligned. */
static void
keccak_lanes_absorb(uint64_t s[25][KECCAK_LANES], const uint8_t *data[KECCAK_LANES],
                    const unsigned nblocks, const unsigned rate)
{
    if (rate == 168) {
        keccak_lanes_absorb_rate(s, data, nblocks, 168);
    } else {
        keccak_lanes_absorb_rate(s, data, nblocks, 136);
    }
}
