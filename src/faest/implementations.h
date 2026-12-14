#ifndef faest_implementations_H
#define faest_implementations_H

#include <stddef.h>
#include <stdint.h>

#include "../common/common.h"
#include "bavc.h"
#include "params.h"

#define FAEST_ROWS_BYTES(p) ((size_t) (p)->ell * (p)->lambda_bytes + 1024)

typedef struct faest_commitment {
    uint8_t hcom[2 * FAEST_MAX_LAMBDA_BYTES];
    uint8_t u[FAEST_MAX_ELL_BYTES];
    uint8_t u_bar[FAEST_N_MASK][FAEST_MAX_LAMBDA_BYTES];
    uint8_t v_bar[FAEST_N_MASK][FAEST_MAX_LAMBDA_BYTES];
    /* 64-byte aligned. */
    uint8_t *v;
    uint8_t  leaf_hash_key[3 * FAEST_MAX_LAMBDA_BYTES];
} faest_commitment;

typedef struct faest_reconstruction {
    uint8_t hcom[2 * FAEST_MAX_LAMBDA_BYTES];
    uint8_t delta[FAEST_MAX_LAMBDA_BYTES];
    uint8_t q_bar[FAEST_N_MASK][FAEST_MAX_LAMBDA_BYTES];
    /* 64-byte aligned. */
    uint8_t *q;
} faest_reconstruction;

typedef struct faest_implementation {
    const char *name;

    /* The work area is 64-byte aligned. */
    size_t (*work_bytes)(const faest_params *p);

    /* Secrets only go in this prefix of the work area, which the signer wipes. */
    size_t (*secret_work_bytes)(const faest_params *p);

    /* len <= 128. */
    void (*prg_many)(unsigned lambda, const uint8_t *const *keys, const uint32_t *tweaks,
                     unsigned n, const uint8_t iv[16], uint8_t *out, size_t out_stride, size_t len);

    void (*leaf_hash)(unsigned lambda, const uint8_t *uhash, const uint8_t *x, uint8_t *out);

    void (*owf)(const faest_params *p, const uint8_t *key, const uint8_t *input, uint8_t *output);

    void (*extend_witness)(const faest_params *p, const uint8_t *key, const uint8_t *input,
                           uint8_t *w);

    void (*field_mul)(unsigned lambda, uint8_t *r, const uint8_t *a, const uint8_t *b);

    void (*commit)(const faest_params *p, const uint8_t *root, const uint8_t iv[16], uint8_t *c,
                   uint8_t *c_mult, faest_commitment *out, void *work);

    /* `chall_3` and `opening` are already checked to be canonical. */
    void (*reconstruct)(const faest_params *p, const uint8_t iv[16], const uint8_t *chall_3,
                        const uint8_t *opening, const uint8_t *c, const uint8_t *c_mult,
                        faest_reconstruction *out, void *work);

    /* Hashes `rows` when `bits` is NULL. */
    void (*vole_hash)(const faest_params *p, const uint8_t *chall_1, const uint8_t *bits,
                      const uint8_t *rows,
                      const uint8_t masks[FAEST_N_MASK][FAEST_MAX_LAMBDA_BYTES], uint8_t *out);

    void (*prove)(const faest_params *p, const uint8_t *witness, const faest_commitment *com,
                  const uint8_t *owf_in, const uint8_t *owf_out, const uint8_t *chall_2,
                  uint8_t a[FAEST_D_ZK][FAEST_MAX_LAMBDA_BYTES], void *work);

    /* Also applies `d` to rec->q in place. */
    void (*verify)(const faest_params *p, const uint8_t *d, faest_reconstruction *rec,
                   const uint8_t *owf_in, const uint8_t *owf_out, const uint8_t *chall_2,
                   const uint8_t *a_tilde, uint8_t *a0, void *work);

    /* Returns the first counter that passes grinding, and writes its challenge. */
    uint32_t (*grind)(const faest_params *p, const uint8_t *prefix, size_t prefix_len,
                      uint8_t *chall_3);
} faest_implementation;

#define faest_soft_implementation libfaest_soft_implementation

extern const faest_implementation faest_soft_implementation;

#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_AMD64))
#    define FAEST_X86_IMPLEMENTATIONS 1
#endif
#if (defined(__GNUC__) || defined(__clang__)) && (defined(__aarch64__) || defined(_M_ARM64)) && \
    !defined(__AARCH64EB__)
#    define FAEST_ARM_IMPLEMENTATIONS 1
#endif

#define faest_avx512_implementation       libfaest_avx512_implementation
#define faest_aesni_implementation        libfaest_aesni_implementation
#define faest_aesni_avx512_implementation libfaest_aesni_avx512_implementation
#define faest_vaes_avx2_implementation    libfaest_vaes_avx2_implementation
#define faest_neon_aes_implementation     libfaest_neon_aes_implementation
#define faest_neon_sha3_implementation    libfaest_neon_sha3_implementation

extern const faest_implementation faest_avx512_implementation;
extern const faest_implementation faest_aesni_implementation;
extern const faest_implementation faest_aesni_avx512_implementation;
extern const faest_implementation faest_vaes_avx2_implementation;
extern const faest_implementation faest_neon_aes_implementation;
extern const faest_implementation faest_neon_sha3_implementation;

#endif
