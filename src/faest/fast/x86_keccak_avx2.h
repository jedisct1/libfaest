/* Keccak-f[1600] on four states, one per 64-bit lane, for the x86 implementations without AVX-512. */

#define KECCAK_LANES 4

#define YX3(A, B, C)  _mm256_xor_si256(_mm256_xor_si256((A), (B)), (C))
#define YCHI(A, B, C) _mm256_xor_si256((A), _mm256_andnot_si256((B), (C)))
#define YROL(A, N)                                 \
    ((N) == 8    ? _mm256_shuffle_epi8((A), rot8)  \
     : (N) == 56 ? _mm256_shuffle_epi8((A), rot56) \
                 : _mm256_or_si256(_mm256_slli_epi64((A), (N)), _mm256_srli_epi64((A), 64 - (N))))

#define KROUND4(a, b, rc)                                                                \
    do {                                                                                 \
        const __m256i c0 = YX3(YX3(a[0], a[5], a[10]), a[15], a[20]);                    \
        const __m256i c1 = YX3(YX3(a[1], a[6], a[11]), a[16], a[21]);                    \
        const __m256i c2 = YX3(YX3(a[2], a[7], a[12]), a[17], a[22]);                    \
        const __m256i c3 = YX3(YX3(a[3], a[8], a[13]), a[18], a[23]);                    \
        const __m256i c4 = YX3(YX3(a[4], a[9], a[14]), a[19], a[24]);                    \
        const __m256i d0 = _mm256_xor_si256(c4, YROL(c1, 1));                            \
        const __m256i d1 = _mm256_xor_si256(c0, YROL(c2, 1));                            \
        const __m256i d2 = _mm256_xor_si256(c1, YROL(c3, 1));                            \
        const __m256i d3 = _mm256_xor_si256(c2, YROL(c4, 1));                            \
        const __m256i d4 = _mm256_xor_si256(c3, YROL(c0, 1));                            \
        __m256i       b0, b1, b2, b3, b4;                                                \
        b0   = _mm256_xor_si256(a[0], d0);                                               \
        b1   = YROL(_mm256_xor_si256(a[6], d1), 44);                                     \
        b2   = YROL(_mm256_xor_si256(a[12], d2), 43);                                    \
        b3   = YROL(_mm256_xor_si256(a[18], d3), 21);                                    \
        b4   = YROL(_mm256_xor_si256(a[24], d4), 14);                                    \
        b[0] = _mm256_xor_si256(YCHI(b0, b1, b2), _mm256_set1_epi64x((long long) (rc))); \
        b[1] = YCHI(b1, b2, b3), b[2] = YCHI(b2, b3, b4), b[3] = YCHI(b3, b4, b0);       \
        b[4] = YCHI(b4, b0, b1);                                                         \
        b0   = YROL(_mm256_xor_si256(a[3], d3), 28);                                     \
        b1   = YROL(_mm256_xor_si256(a[9], d4), 20);                                     \
        b2   = YROL(_mm256_xor_si256(a[10], d0), 3);                                     \
        b3   = YROL(_mm256_xor_si256(a[16], d1), 45);                                    \
        b4   = YROL(_mm256_xor_si256(a[22], d2), 61);                                    \
        b[5] = YCHI(b0, b1, b2), b[6] = YCHI(b1, b2, b3), b[7] = YCHI(b2, b3, b4);       \
        b[8] = YCHI(b3, b4, b0), b[9] = YCHI(b4, b0, b1);                                \
        b0    = YROL(_mm256_xor_si256(a[1], d1), 1);                                     \
        b1    = YROL(_mm256_xor_si256(a[7], d2), 6);                                     \
        b2    = YROL(_mm256_xor_si256(a[13], d3), 25);                                   \
        b3    = YROL(_mm256_xor_si256(a[19], d4), 8);                                    \
        b4    = YROL(_mm256_xor_si256(a[20], d0), 18);                                   \
        b[10] = YCHI(b0, b1, b2), b[11] = YCHI(b1, b2, b3), b[12] = YCHI(b2, b3, b4);    \
        b[13] = YCHI(b3, b4, b0), b[14] = YCHI(b4, b0, b1);                              \
        b0    = YROL(_mm256_xor_si256(a[4], d4), 27);                                    \
        b1    = YROL(_mm256_xor_si256(a[5], d0), 36);                                    \
        b2    = YROL(_mm256_xor_si256(a[11], d1), 10);                                   \
        b3    = YROL(_mm256_xor_si256(a[17], d2), 15);                                   \
        b4    = YROL(_mm256_xor_si256(a[23], d3), 56);                                   \
        b[15] = YCHI(b0, b1, b2), b[16] = YCHI(b1, b2, b3), b[17] = YCHI(b2, b3, b4);    \
        b[18] = YCHI(b3, b4, b0), b[19] = YCHI(b4, b0, b1);                              \
        b0    = YROL(_mm256_xor_si256(a[2], d2), 62);                                    \
        b1    = YROL(_mm256_xor_si256(a[8], d3), 55);                                    \
        b2    = YROL(_mm256_xor_si256(a[14], d4), 39);                                   \
        b3    = YROL(_mm256_xor_si256(a[15], d0), 41);                                   \
        b4    = YROL(_mm256_xor_si256(a[21], d1), 2);                                    \
        b[20] = YCHI(b0, b1, b2), b[21] = YCHI(b1, b2, b3), b[22] = YCHI(b2, b3, b4);    \
        b[23] = YCHI(b3, b4, b0), b[24] = YCHI(b4, b0, b1);                              \
    } while (0)

/*
 * The empty asm keeps the constants in this frame.
 * Loaded from .rodata, they could alias the stack spills modulo 4 KiB, which made the permutation up to 25% slower.
 */
static FAEST_NOINLINE void
keccak_permute_lanes(uint64_t s[25][KECCAK_LANES])
{
    struct {
        __m256i  rot8, rot56;
        uint64_t rc[24];
    } k;
    __m256i  a[25], b[25], rot8, rot56;
    unsigned i;

    k.rot8  = _mm256_setr_epi8(7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14, 7, 0, 1, 2, 3,
                               4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14);
    k.rot56 = _mm256_setr_epi8(1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8, 1, 2, 3, 4, 5,
                               6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8);
    memcpy(k.rc, faest_keccak_rc, sizeof k.rc);
    __asm__ __volatile__("" : : "r"(&k) : "memory");
    rot8  = k.rot8;
    rot56 = k.rot56;
    for (i = 0; i < 25; i++) {
        a[i] = _mm256_loadu_si256((const __m256i *) (const void *) s[i]);
    }
    for (i = 0; i < 24; i += 2) {
        KROUND4(a, b, k.rc[i]);
        KROUND4(b, a, k.rc[i + 1]);
    }
    for (i = 0; i < 25; i++) {
        _mm256_storeu_si256((__m256i *) (void *) s[i], a[i]);
    }
}

#define HAVE_KECCAK_XOR_BLOCK 1

static FAEST_ALWAYS_INLINE void
keccak_xor_block(uint64_t s[25][KECCAK_LANES], const uint8_t *const d[KECCAK_LANES],
                 const unsigned rate)
{
    unsigned w;

    for (w = 0; w + 4 <= rate / 8; w += 4) {
        const __m256i a  = _mm256_loadu_si256((const __m256i *) (const void *) (d[0] + 8 * w));
        const __m256i b  = _mm256_loadu_si256((const __m256i *) (const void *) (d[1] + 8 * w));
        const __m256i c  = _mm256_loadu_si256((const __m256i *) (const void *) (d[2] + 8 * w));
        const __m256i e  = _mm256_loadu_si256((const __m256i *) (const void *) (d[3] + 8 * w));
        const __m256i t0 = _mm256_unpacklo_epi64(a, b), t1 = _mm256_unpackhi_epi64(a, b);
        const __m256i t2 = _mm256_unpacklo_epi64(c, e), t3 = _mm256_unpackhi_epi64(c, e);
        const __m256i x[4] = { _mm256_permute2x128_si256(t0, t2, 0x20),
                               _mm256_permute2x128_si256(t1, t3, 0x20),
                               _mm256_permute2x128_si256(t0, t2, 0x31),
                               _mm256_permute2x128_si256(t1, t3, 0x31) };
        unsigned      j;

        for (j = 0; j < 4; j++) {
            __m256i *sw = (__m256i *) (void *) s[w + j];

            _mm256_store_si256(sw, _mm256_xor_si256(_mm256_load_si256(sw), x[j]));
        }
    }
    for (; w < rate / 8; w++) {
        s[w][0] ^= load64_le(d[0] + 8 * w), s[w][1] ^= load64_le(d[1] + 8 * w);
        s[w][2] ^= load64_le(d[2] + 8 * w), s[w][3] ^= load64_le(d[3] + 8 * w);
    }
}
