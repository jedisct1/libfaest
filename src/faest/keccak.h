#ifndef faest_keccak_H
#define faest_keccak_H

#include <stddef.h>
#include <stdint.h>

#define faest_keccakf_pick         libfaest_keccakf_pick
#define faest_hash_init            libfaest_hash_init
#define faest_hash_init_turboshake libfaest_hash_init_turboshake
#define faest_hash_update          libfaest_hash_update
#define faest_hash_final           libfaest_hash_final
#define faest_hash_squeeze         libfaest_hash_squeeze
#define faest_hash_final_plain     libfaest_hash_final_plain
#define faest_hash                 libfaest_hash

extern const uint64_t faest_keccak_rc[24];

void faest_keccakf_pick(void);

typedef struct faest_hash_state {
    uint64_t st[25];
    void (*permute)(uint64_t st[25]);
    unsigned rate;
    unsigned pos;
} faest_hash_state;

void faest_hash_init(faest_hash_state *h, unsigned lambda);

void faest_hash_init_turboshake(faest_hash_state *h, unsigned lambda);

void faest_hash_update(faest_hash_state *h, const uint8_t *in, size_t len);

void faest_hash_final(faest_hash_state *h, uint8_t domain);

void faest_hash_final_plain(faest_hash_state *h);

void faest_hash_squeeze(faest_hash_state *h, uint8_t *out, size_t len);

/* NULL parts are skipped. */
void faest_hash(unsigned lambda, uint8_t domain, uint8_t *out, size_t outlen, const uint8_t *a,
                size_t alen, const uint8_t *b, size_t blen, const uint8_t *c, size_t clen,
                const uint8_t *d, size_t dlen, const uint8_t *e, size_t elen);

static inline unsigned
faest_rate(unsigned lambda)
{
    return lambda == 128 ? 168 : 136;
}

#endif
