#ifndef faestem128s_H
#define faestem128s_H

#include <stddef.h>
#include <stdint.h>

#ifndef CRYPTO_ALIGN_STATE
#    if defined(__INTEL_COMPILER) || defined(_MSC_VER)
#        define CRYPTO_ALIGN_STATE __declspec(align(16))
#    else
#        define CRYPTO_ALIGN_STATE __attribute__((aligned(16)))
#    endif
#endif

#ifndef FAEST_WARN_UNUSED_RESULT
#    if defined(__GNUC__) || defined(__clang__)
#        define FAEST_WARN_UNUSED_RESULT __attribute__((warn_unused_result))
#    else
#        define FAEST_WARN_UNUSED_RESULT
#    endif
#endif

/* FAEST-EM-128s: NIST category 1, small signatures. */

#define faestem128s_SECRETKEYBYTES 32
#define faestem128s_PUBLICKEYBYTES 32
#define faestem128s_SIGBYTES 3466
#define faestem128s_SEEDBYTES 32
#define faestem128s_NOISEBYTES 16

typedef struct faestem128s_state {
    CRYPTO_ALIGN_STATE uint8_t opaque[512];
} faestem128s_state;

#ifdef __cplusplus
extern "C" {
#endif

size_t faestem128s_secretkeybytes(void);

size_t faestem128s_publickeybytes(void);

size_t faestem128s_sigbytes(void);

/* seed must be secret and uniformly random. */
int faestem128s_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed);

FAEST_WARN_UNUSED_RESULT
int faestem128s_sk_to_pk(uint8_t *pk, const uint8_t *sk);

/* noise is random, or NULL for a deterministic signature. */
FAEST_WARN_UNUSED_RESULT
int faestem128s_sign(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Returns 0 if the signature is valid. */
FAEST_WARN_UNUSED_RESULT
int faestem128s_verify(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* st keeps a copy of sk until faestem128s_sign_final() erases it. */
FAEST_WARN_UNUSED_RESULT
int faestem128s_sign_init(faestem128s_state *st, const uint8_t *sk);

void faestem128s_sign_update(faestem128s_state *st, const uint8_t *m, size_t mlen);

/* Erases st, even on failure. noise is as in faestem128s_sign(). */
FAEST_WARN_UNUSED_RESULT
int faestem128s_sign_final(faestem128s_state *st, uint8_t *sig, const uint8_t *noise);

void faestem128s_verify_init(faestem128s_state *st, const uint8_t *pk);

void faestem128s_verify_update(faestem128s_state *st, const uint8_t *m, size_t mlen);

/* Returns 0 if the signature is valid. */
FAEST_WARN_UNUSED_RESULT
int faestem128s_verify_final(faestem128s_state *st, const uint8_t *sig);

/* Like faestem128s_sign(), but hashes the message with TurboSHAKE, which is faster for long messages. */
FAEST_WARN_UNUSED_RESULT
int faestem128s_sign_turboshake(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Like faestem128s_verify(), for signatures made with faestem128s_sign_turboshake(). */
FAEST_WARN_UNUSED_RESULT
int faestem128s_verify_turboshake(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* Streaming version of faestem128s_sign_turboshake(): continue with the usual faestem128s_sign_update() and faestem128s_sign_final(). */
FAEST_WARN_UNUSED_RESULT
int faestem128s_sign_init_turboshake(faestem128s_state *st, const uint8_t *sk);

/* Streaming version of faestem128s_verify_turboshake(): continue with the usual faestem128s_verify_update() and faestem128s_verify_final(). */
void faestem128s_verify_init_turboshake(faestem128s_state *st, const uint8_t *pk);

#ifdef __cplusplus
}
#endif

#endif
