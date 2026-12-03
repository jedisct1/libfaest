#ifndef faest_soft_aes_H
#define faest_soft_aes_H

/* Byte-oriented Rijndael, wide blocks included, on top of the constant-time software AES round. */

#include <stdint.h>

#include "../common/softaes.h"

static const uint8_t faest_rcon[14] = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
                                        0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d };

static inline unsigned
rijndael_rounds(const unsigned nk, const unsigned nb)
{
    return (nk > nb ? nk : nb) + 6;
}

/* Whether key schedule word i >= nk, with col = i % nk, goes through SubWord. */
static inline int
rijndael_ks_sub_word(const unsigned col, const unsigned nk)
{
    return col == 0 || (nk > 6 && col == 4);
}

static inline uint8_t
aes_xtime(uint8_t a)
{
    return (uint8_t) ((a << 1) ^ (0x1b & VALUE_BARRIER_U64((uint64_t) 0 - (a >> 7))));
}

static inline uint32_t
soft_sub_word(uint32_t w, const int vartime)
{
    SoftAesBlock b = { w, w, w, w }, z = { 0, 0, 0, 0 };

    if (vartime) {
        return softaes_sub_word_vartime(w);
    }
    /* The four columns are equal, so ShiftRows changes nothing. */
    return softaes_block_encryptlast(b, z).w0;
}

/* Writes (rounds + 1) * nb words; `vartime` is for public keys only. */
static FAEST_ALWAYS_INLINE void
soft_expand_key(uint32_t *w, const uint8_t *key, unsigned nk, unsigned nb, const int vartime)
{
    unsigned rounds = rijndael_rounds(nk, nb), i, col = 0, rcon = 0;

    for (i = 0; i < nk; i++) {
        w[i] = load32_le(key + 4 * i);
    }
    for (i = nk; i < nb * (rounds + 1); i++) {
        uint32_t t = w[i - 1];

        if (col == 0) {
            t = soft_sub_word((t >> 8) | (t << 24), vartime) ^ faest_rcon[rcon++];
        } else if (rijndael_ks_sub_word(col, nk)) {
            t = soft_sub_word(t, vartime);
        }
        w[i] = w[i - nk] ^ t;
        if (++col == nk) {
            col = 0;
        }
    }
}

static inline void
soft_add_round_key(uint8_t *state, const uint32_t *w, unsigned nb, unsigned round)
{
    unsigned i;

    for (i = 0; i < nb; i++) {
        store32_le(state + 4 * i, load32_le(state + 4 * i) ^ w[nb * round + i]);
    }
}

static inline void
soft_sub_bytes(uint8_t *state, unsigned len)
{
    unsigned off;

    for (off = 0; off < len; off += 16) {
        uint8_t      padded[16] = { 0 }, t[16];
        SoftAesBlock z          = { 0, 0, 0, 0 };
        unsigned     n          = len - off < 16 ? len - off : 16, c, r;

        memcpy(padded, state + off, n);
        softaes_block_store(t, softaes_block_encryptlast(softaes_block_load(padded), z));
        /* Undo the ShiftRows of the AES round. */
        for (c = 0; c < 4; c++) {
            for (r = 0; r < 4; r++) {
                padded[4 * c + r] = t[4 * ((c + 4 - r) % 4) + r];
            }
        }
        memcpy(state + off, padded, n);
    }
}

static inline void
soft_shift_rows(uint8_t *state, unsigned nb)
{
    static const unsigned shifts6[4] = { 0, 1, 2, 3 }, shifts8[4] = { 0, 1, 3, 4 };
    const unsigned       *shifts = nb == 8 ? shifts8 : shifts6;
    uint8_t               in[32];
    unsigned              c, r;

    memcpy(in, state, 4 * nb);
    for (c = 0; c < nb; c++) {
        for (r = 0; r < 4; r++) {
            state[4 * c + r] = in[4 * ((c + shifts[r]) % nb) + r];
        }
    }
}

static inline void
soft_mix_columns(uint8_t *state, unsigned nb)
{
    unsigned i, r;

    for (i = 0; i < nb; i++) {
        uint8_t *col = state + 4 * i;
        uint8_t  in[4];
        uint8_t  sum;

        memcpy(in, col, 4);
        sum = in[0] ^ in[1] ^ in[2] ^ in[3];
        for (r = 0; r < 4; r++) {
            col[r] = in[r] ^ sum ^ aes_xtime(in[r] ^ in[(r + 1) % 4]);
        }
    }
}

static inline void
soft_rijndael_encrypt(const uint32_t *w, unsigned nk, unsigned nb, uint8_t *state)
{
    unsigned rounds = rijndael_rounds(nk, nb), round;

    soft_add_round_key(state, w, nb, 0);
    for (round = 1; round < rounds; round++) {
        soft_sub_bytes(state, 4 * nb);
        soft_shift_rows(state, nb);
        soft_mix_columns(state, nb);
        soft_add_round_key(state, w, nb, round);
    }
    soft_sub_bytes(state, 4 * nb);
    soft_shift_rows(state, nb);
    soft_add_round_key(state, w, nb, rounds);
}

#endif
