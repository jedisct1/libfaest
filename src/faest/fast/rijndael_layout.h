/*
 * The state of wide Rijndael (nb = 6 or 8) is two 128-bit halves, the last four columns in the high one and the others at the start of the low one.
 * Before each round, a byte permutation from tools/gen_rijndael_layouts.zig makes the ShiftRows of AES on each half act as the ShiftRows of Rijndael.
 */

#include "../soft_aes.h"

static const uint8_t rijndael6_pre_round[32] CRYPTO_ALIGN(32) = {
    0,  0, 0, 27, 4,  5,  0, 0, 0,  17, 18, 0,  0,  0,  22, 23,
    16, 1, 2, 3,  20, 21, 6, 7, 24, 25, 26, 19, 28, 29, 30, 31,
};
static const uint8_t rijndael8_pre_round[32] CRYPTO_ALIGN(32) = {
    0,  17, 22, 23, 4,  5,  26, 27, 8,  9,  14, 31, 12, 13, 18, 19,
    16, 1,  6,  7,  20, 21, 10, 11, 24, 25, 30, 15, 28, 29, 2,  3,
};

/* w gets (rounds + 1) * nb words, and the includer's SUB_WORD(w) must be constant time. */
static void
rijndael_expand_key(uint32_t *w, const uint8_t *key, const unsigned nk, const unsigned nb)
{
    const unsigned n = nb * (rijndael_rounds(nk, nb) + 1);
    unsigned       i, col = 0, rcon = 0;

    for (i = 0; i < nk; i++) {
        w[i] = load32_le(key + 4 * i);
    }
    for (; i < n; i++) {
        uint32_t t = w[i - 1];

        if (col == 0) {
            t = SUB_WORD((t >> 8) | (t << 24)) ^ faest_rcon[rcon++];
        } else if (rijndael_ks_sub_word(col, nk)) {
            t = SUB_WORD(t);
        }
        w[i] = w[i - nk] ^ t;
        if (++col == nk) {
            col = 0;
        }
    }
}
