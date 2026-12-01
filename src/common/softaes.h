#ifndef softaes_H
#    define softaes_H 1

#    include <stdint.h>

#    include "common.h"

/* Avoids clashing with libsodium's softaes. */
#    define softaes_block_encrypt     libfaest_softaes_block_encrypt
#    define softaes_block_encryptlast libfaest_softaes_block_encryptlast
#    define softaes_encrypt_vartime   libfaest_softaes_encrypt_vartime
#    define softaes_sub_word_vartime  libfaest_softaes_sub_word_vartime

typedef struct SoftAesBlock {
    uint32_t w0;
    uint32_t w1;
    uint32_t w2;
    uint32_t w3;
} SoftAesBlock;

SoftAesBlock softaes_block_encrypt(const SoftAesBlock block, const SoftAesBlock rk);
SoftAesBlock softaes_block_encryptlast(const SoftAesBlock block, const SoftAesBlock rk);

/* Table-based and not constant-time: only for public blocks and keys. */
SoftAesBlock softaes_encrypt_vartime(SoftAesBlock block, const SoftAesBlock *rk,
                                     unsigned int rounds);
uint32_t     softaes_sub_word_vartime(uint32_t w);

static inline SoftAesBlock
softaes_block_load(const uint8_t in[16])
{
    const SoftAesBlock out = { load32_le(in + 0), load32_le(in + 4), load32_le(in + 8),
                               load32_le(in + 12) };
    return out;
}

static inline void
softaes_block_store(uint8_t out[16], const SoftAesBlock in)
{
    store32_le(out + 0, in.w0);
    store32_le(out + 4, in.w1);
    store32_le(out + 8, in.w2);
    store32_le(out + 12, in.w3);
}

static inline SoftAesBlock
softaes_block_xor(const SoftAesBlock a, const SoftAesBlock b)
{
    const SoftAesBlock out = { a.w0 ^ b.w0, a.w1 ^ b.w1, a.w2 ^ b.w2, a.w3 ^ b.w3 };
    return out;
}

#endif
