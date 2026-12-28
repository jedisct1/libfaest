#ifndef faest_bits_H
#define faest_bits_H

#include <stddef.h>
#include <stdint.h>

#include "../common/common.h"

#define WORDS(BITS) (((BITS) + 63) / 64)

static inline unsigned
parity64(uint64_t x)
{
#if defined(__GNUC__) || defined(__clang__)
    return (unsigned) __builtin_parityll(x);
#else
    x ^= x >> 32;
    x ^= x >> 16;
    x ^= x >> 8;
    x ^= x >> 4;
    x ^= x >> 2;
    x ^= x >> 1;
    return (unsigned) (x & 1);
#endif
}

static inline unsigned
get_bit(const uint8_t *bytes, size_t index)
{
    return (bytes[index / 8] >> (index % 8)) & 1;
}

static inline unsigned
log2_u32(uint32_t x)
{
#if defined(__GNUC__) || defined(__clang__)
    return x == 0 ? 0 : 31 - (unsigned) __builtin_clz(x);
#else
    unsigned r = 0;

    while (x >>= 1) {
        r++;
    }
    return r;
#endif
}

/* count <= 16. */
static inline unsigned
extract_bits(const uint8_t *bytes, size_t offset, unsigned count)
{
    size_t   first = offset / 8, last = (offset + count - 1) / 8, i;
    uint32_t value = 0;

    for (i = first; i <= last; i++) {
        value |= (uint32_t) bytes[i] << (8 * (i - first));
    }
    return (value >> (offset % 8)) & ((1u << count) - 1);
}

/* XORs the bits in, doesn't set them. */
static inline void
insert_word_bits(uint64_t *limbs, size_t nwords, size_t offset, unsigned value, unsigned count)
{
    uint64_t v     = (uint64_t) (value & ((1u << count) - 1));
    unsigned shift = offset % 64;

    limbs[offset / 64] ^= v << shift;
    if (shift != 0 && offset / 64 + 1 < nwords) {
        limbs[offset / 64 + 1] ^= v >> (64 - shift);
    }
}

static inline void
mul_vec(uint64_t *out, unsigned out_bits, unsigned in_bits, const uint64_t *table,
        const uint64_t *x)
{
    unsigned n = WORDS(in_bits), i, j;

    for (i = 0; i < WORDS(out_bits); i++) {
        out[i] = 0;
    }
    for (i = 0; i < out_bits; i++) {
        uint64_t acc = 0;

        for (j = 0; j < n; j++) {
            acc ^= table[i * n + j] & x[j];
        }
        out[i / 64] |= (uint64_t) parity64(acc) << (i % 64);
    }
}

static inline void
bytes_to_words(uint64_t *out, unsigned bits, const uint8_t *bytes)
{
    uint8_t  padded[8 * 8] = { 0 };
    unsigned i;

    memcpy(padded, bytes, (bits + 7) / 8);
    for (i = 0; i < WORDS(bits); i++) {
        out[i] = load64_le(padded + 8 * i);
    }
    if (bits % 64 != 0) {
        out[WORDS(bits) - 1] &= ((uint64_t) 1 << (bits % 64)) - 1;
    }
}

static inline uint32_t
even_bits64(uint64_t x)
{
    x &= 0x5555555555555555ULL;
    x = (x | (x >> 1)) & 0x3333333333333333ULL;
    x = (x | (x >> 2)) & 0x0f0f0f0f0f0f0f0fULL;
    x = (x | (x >> 4)) & 0x00ff00ff00ff00ffULL;
    x = (x | (x >> 8)) & 0x0000ffff0000ffffULL;
    x = (x | (x >> 16)) & 0x00000000ffffffffULL;
    return (uint32_t) x;
}

/* Inserts a zero after each bit. */
static inline uint64_t
spread_bits32(uint32_t v)
{
    uint64_t x = v;

    x = (x | (x << 16)) & 0x0000ffff0000ffffULL;
    x = (x | (x << 8)) & 0x00ff00ff00ff00ffULL;
    x = (x | (x << 4)) & 0x0f0f0f0f0f0f0f0fULL;
    x = (x | (x << 2)) & 0x3333333333333333ULL;
    x = (x | (x << 1)) & 0x5555555555555555ULL;
    return x;
}

static inline void
transpose64(uint64_t a[64])
{
    unsigned j = 32, k;
    uint64_t m = 0x00000000ffffffffULL;

    while (j != 0) {
        for (k = 0; k < 64; k = (k + j + 1) & ~j) {
            uint64_t t = ((a[k] >> j) ^ a[k + j]) & m;

            a[k] ^= t << j;
            a[k + j] ^= t;
        }
        j >>= 1;
        m ^= m << j;
    }
}

#endif
