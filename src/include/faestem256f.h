#ifndef faestem256f_H
#define faestem256f_H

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

/* FAEST-EM-256f: NIST category 5, fast. */

#define faestem256f_SECRETKEYBYTES 64
#define faestem256f_PUBLICKEYBYTES 64
#define faestem256f_SIGBYTES 18084
#define faestem256f_SEEDBYTES 32
#define faestem256f_NOISEBYTES 32

typedef struct faestem256f_state {
    CRYPTO_ALIGN_STATE uint8_t opaque[512];
} faestem256f_state;

#ifdef __cplusplus
extern "C" {
#endif

size_t faestem256f_secretkeybytes(void);

size_t faestem256f_publickeybytes(void);

size_t faestem256f_sigbytes(void);

/* seed must be secret and uniformly random. */
int faestem256f_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed);

FAEST_WARN_UNUSED_RESULT
int faestem256f_sk_to_pk(uint8_t *pk, const uint8_t *sk);

/* noise is random, or NULL for a deterministic signature. */
FAEST_WARN_UNUSED_RESULT
int faestem256f_sign(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Returns 0 if the signature is valid. */
FAEST_WARN_UNUSED_RESULT
int faestem256f_verify(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* st keeps a copy of sk until faestem256f_sign_final() erases it. */
FAEST_WARN_UNUSED_RESULT
int faestem256f_sign_init(faestem256f_state *st, const uint8_t *sk);

void faestem256f_sign_update(faestem256f_state *st, const uint8_t *m, size_t mlen);

/* Erases st, even on failure. noise is as in faestem256f_sign(). */
FAEST_WARN_UNUSED_RESULT
int faestem256f_sign_final(faestem256f_state *st, uint8_t *sig, const uint8_t *noise);

void faestem256f_verify_init(faestem256f_state *st, const uint8_t *pk);

void faestem256f_verify_update(faestem256f_state *st, const uint8_t *m, size_t mlen);

/* Returns 0 if the signature is valid. */
FAEST_WARN_UNUSED_RESULT
int faestem256f_verify_final(faestem256f_state *st, const uint8_t *sig);

/* Like faestem256f_sign(), but hashes the message with TurboSHAKE, which is faster for long messages. */
FAEST_WARN_UNUSED_RESULT
int faestem256f_sign_turboshake(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Like faestem256f_verify(), for signatures made with faestem256f_sign_turboshake(). */
FAEST_WARN_UNUSED_RESULT
int faestem256f_verify_turboshake(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* Streaming version of faestem256f_sign_turboshake(): continue with the usual faestem256f_sign_update() and faestem256f_sign_final(). */
FAEST_WARN_UNUSED_RESULT
int faestem256f_sign_init_turboshake(faestem256f_state *st, const uint8_t *sk);

/* Streaming version of faestem256f_verify_turboshake(): continue with the usual faestem256f_verify_update() and faestem256f_verify_final(). */
void faestem256f_verify_init_turboshake(faestem256f_state *st, const uint8_t *pk);

#ifdef __cplusplus
}
#endif

#endif
