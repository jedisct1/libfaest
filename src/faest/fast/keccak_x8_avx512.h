/* The Keccak impls of x86_keccak_avx512.h, with intrinsics. */

#define KX8_X3(A, B, C)  _mm512_ternarylogic_epi64((A), (B), (C), 0x96)
#define KX8_CHI(A, B, C) _mm512_ternarylogic_epi64((A), (B), (C), 0xd2)
#define KX8_ROL(A, N)    _mm512_rol_epi64((A), (N))

#define KX8_ROUND(a, b, rc)                                                                 \
    do {                                                                                    \
        const __m512i c0 = KX8_X3(KX8_X3(a[0], a[5], a[10]), a[15], a[20]);                 \
        const __m512i c1 = KX8_X3(KX8_X3(a[1], a[6], a[11]), a[16], a[21]);                 \
        const __m512i c2 = KX8_X3(KX8_X3(a[2], a[7], a[12]), a[17], a[22]);                 \
        const __m512i c3 = KX8_X3(KX8_X3(a[3], a[8], a[13]), a[18], a[23]);                 \
        const __m512i c4 = KX8_X3(KX8_X3(a[4], a[9], a[14]), a[19], a[24]);                 \
        const __m512i r0 = KX8_ROL(c0, 1), r1 = KX8_ROL(c1, 1), r2 = KX8_ROL(c2, 1);        \
        const __m512i r3 = KX8_ROL(c3, 1), r4 = KX8_ROL(c4, 1);                             \
        __m512i       b0, b1, b2, b3, b4;                                                   \
        b0    = KX8_X3(a[0], c4, r1);                                                       \
        b1    = KX8_ROL(KX8_X3(a[6], c0, r2), 44);                                          \
        b2    = KX8_ROL(KX8_X3(a[12], c1, r3), 43);                                         \
        b3    = KX8_ROL(KX8_X3(a[18], c2, r4), 21);                                         \
        b4    = KX8_ROL(KX8_X3(a[24], c3, r0), 14);                                         \
        b[0]  = _mm512_xor_si512(KX8_CHI(b0, b1, b2), _mm512_set1_epi64((long long) (rc))); \
        b[1]  = KX8_CHI(b1, b2, b3);                                                        \
        b[2]  = KX8_CHI(b2, b3, b4);                                                        \
        b[3]  = KX8_CHI(b3, b4, b0);                                                        \
        b[4]  = KX8_CHI(b4, b0, b1);                                                        \
        b0    = KX8_ROL(KX8_X3(a[3], c2, r4), 28);                                          \
        b1    = KX8_ROL(KX8_X3(a[9], c3, r0), 20);                                          \
        b2    = KX8_ROL(KX8_X3(a[10], c4, r1), 3);                                          \
        b3    = KX8_ROL(KX8_X3(a[16], c0, r2), 45);                                         \
        b4    = KX8_ROL(KX8_X3(a[22], c1, r3), 61);                                         \
        b[5]  = KX8_CHI(b0, b1, b2);                                                        \
        b[6]  = KX8_CHI(b1, b2, b3);                                                        \
        b[7]  = KX8_CHI(b2, b3, b4);                                                        \
        b[8]  = KX8_CHI(b3, b4, b0);                                                        \
        b[9]  = KX8_CHI(b4, b0, b1);                                                        \
        b0    = KX8_ROL(KX8_X3(a[1], c0, r2), 1);                                           \
        b1    = KX8_ROL(KX8_X3(a[7], c1, r3), 6);                                           \
        b2    = KX8_ROL(KX8_X3(a[13], c2, r4), 25);                                         \
        b3    = KX8_ROL(KX8_X3(a[19], c3, r0), 8);                                          \
        b4    = KX8_ROL(KX8_X3(a[20], c4, r1), 18);                                         \
        b[10] = KX8_CHI(b0, b1, b2);                                                        \
        b[11] = KX8_CHI(b1, b2, b3);                                                        \
        b[12] = KX8_CHI(b2, b3, b4);                                                        \
        b[13] = KX8_CHI(b3, b4, b0);                                                        \
        b[14] = KX8_CHI(b4, b0, b1);                                                        \
        b0    = KX8_ROL(KX8_X3(a[4], c3, r0), 27);                                          \
        b1    = KX8_ROL(KX8_X3(a[5], c4, r1), 36);                                          \
        b2    = KX8_ROL(KX8_X3(a[11], c0, r2), 10);                                         \
        b3    = KX8_ROL(KX8_X3(a[17], c1, r3), 15);                                         \
        b4    = KX8_ROL(KX8_X3(a[23], c2, r4), 56);                                         \
        b[15] = KX8_CHI(b0, b1, b2);                                                        \
        b[16] = KX8_CHI(b1, b2, b3);                                                        \
        b[17] = KX8_CHI(b2, b3, b4);                                                        \
        b[18] = KX8_CHI(b3, b4, b0);                                                        \
        b[19] = KX8_CHI(b4, b0, b1);                                                        \
        b0    = KX8_ROL(KX8_X3(a[2], c1, r3), 62);                                          \
        b1    = KX8_ROL(KX8_X3(a[8], c2, r4), 55);                                          \
        b2    = KX8_ROL(KX8_X3(a[14], c3, r0), 39);                                         \
        b3    = KX8_ROL(KX8_X3(a[15], c4, r1), 41);                                         \
        b4    = KX8_ROL(KX8_X3(a[21], c0, r2), 2);                                          \
        b[20] = KX8_CHI(b0, b1, b2);                                                        \
        b[21] = KX8_CHI(b1, b2, b3);                                                        \
        b[22] = KX8_CHI(b2, b3, b4);                                                        \
        b[23] = KX8_CHI(b3, b4, b0);                                                        \
        b[24] = KX8_CHI(b4, b0, b1);                                                        \
    } while (0)

static FAEST_ALWAYS_INLINE void
keccak_x8_permute(__m512i a[25])
{
    __m512i  b[25];
    unsigned r;

    for (r = 0; r < 24; r += 2) {
        KX8_ROUND(a, b, faest_keccak_rc[r]);
        KX8_ROUND(b, a, faest_keccak_rc[r + 1]);
    }
}

static FAEST_ALWAYS_INLINE void
keccak_x8_absorb(keccak_avx512_ctx *ctx, const unsigned rate_words)
{
    const uint64_t *blk = ctx->vblk;
    __m512i         a[25];
    uint64_t        n;
    unsigned        i;

    for (i = 0; i < 25; i++) {
        a[i] = _mm512_load_si512((const void *) ctx->v[i]);
    }
    for (n = ctx->n; n > 0; n--) {
        FAEST_UNROLL
        for (i = 0; i < rate_words; i++) {
            a[i] = _mm512_xor_si512(a[i], _mm512_load_si512((const void *) (blk + 8 * i)));
        }
        blk += 8 * rate_words;
        keccak_x8_permute(a);
    }
    for (i = 0; i < 25; i++) {
        _mm512_store_si512((void *) ctx->v[i], a[i]);
    }
}

static FAEST_ALWAYS_INLINE void
keccak_x8_once(keccak_avx512_ctx *ctx, const unsigned rate_words)
{
    __m512i  a[25];
    unsigned i;

    for (i = 0; i < 25; i++) {
        a[i] = _mm512_set1_epi64((long long) ctx->s0[i]);
        if (i < rate_words) {
            a[i] = _mm512_xor_si512(a[i], _mm512_load_si512((const void *) (ctx->vblk + 8 * i)));
        }
    }
    keccak_x8_permute(a);
    for (i = 0; i < 4; i++) {
        _mm512_storeu_si512((void *) ctx->out_v[i], a[i]);
    }
}

static FAEST_NOINLINE void
keccak_x8_absorb_17(keccak_avx512_ctx *ctx)
{
    keccak_x8_absorb(ctx, 17);
}

static FAEST_NOINLINE void
keccak_x8_absorb_21(keccak_avx512_ctx *ctx)
{
    keccak_x8_absorb(ctx, 21);
}

static FAEST_NOINLINE void
keccak_x8_once_17(keccak_avx512_ctx *ctx)
{
    keccak_x8_once(ctx, 17);
}

static FAEST_NOINLINE void
keccak_x8_once_21(keccak_avx512_ctx *ctx)
{
    keccak_x8_once(ctx, 21);
}
