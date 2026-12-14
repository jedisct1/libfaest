#ifndef faest256f_H
#define faest256f_H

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

/* FAEST-256f: NIST category 5, fast. */

#define faest256f_SECRETKEYBYTES 48
#define faest256f_PUBLICKEYBYTES 48
#define faest256f_SIGBYTES 20856
#define faest256f_SEEDBYTES 32
#define faest256f_NOISEBYTES 32

typedef struct faest256f_state {
    CRYPTO_ALIGN_STATE uint8_t opaque[512];
} faest256f_state;

#ifdef __cplusplus
extern "C" {
#endif

size_t faest256f_secretkeybytes(void);

size_t faest256f_publickeybytes(void);

size_t faest256f_sigbytes(void);

/* seed must be secret and uniformly random. */
int faest256f_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed);

FAEST_WARN_UNUSED_RESULT
int faest256f_sk_to_pk(uint8_t *pk, const uint8_t *sk);

/* noise is random, or NULL for a deterministic signature. */
FAEST_WARN_UNUSED_RESULT
int faest256f_sign(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Returns 0 if the signature is valid. */
FAEST_WARN_UNUSED_RESULT
int faest256f_verify(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* st keeps a copy of sk until faest256f_sign_final() erases it. */
FAEST_WARN_UNUSED_RESULT
int faest256f_sign_init(faest256f_state *st, const uint8_t *sk);

void faest256f_sign_update(faest256f_state *st, const uint8_t *m, size_t mlen);

/* Erases st, even on failure. noise is as in faest256f_sign(). */
FAEST_WARN_UNUSED_RESULT
int faest256f_sign_final(faest256f_state *st, uint8_t *sig, const uint8_t *noise);

void faest256f_verify_init(faest256f_state *st, const uint8_t *pk);

void faest256f_verify_update(faest256f_state *st, const uint8_t *m, size_t mlen);

/* Returns 0 if the signature is valid. */
FAEST_WARN_UNUSED_RESULT
int faest256f_verify_final(faest256f_state *st, const uint8_t *sig);

/* Like faest256f_sign(), but hashes the message with TurboSHAKE, which is faster for long messages. */
FAEST_WARN_UNUSED_RESULT
int faest256f_sign_turboshake(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Like faest256f_verify(), for signatures made with faest256f_sign_turboshake(). */
FAEST_WARN_UNUSED_RESULT
int faest256f_verify_turboshake(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* Streaming version of faest256f_sign_turboshake(): continue with the usual faest256f_sign_update() and faest256f_sign_final(). */
FAEST_WARN_UNUSED_RESULT
int faest256f_sign_init_turboshake(faest256f_state *st, const uint8_t *sk);

/* Streaming version of faest256f_verify_turboshake(): continue with the usual faest256f_verify_update() and faest256f_verify_final(). */
void faest256f_verify_init_turboshake(faest256f_state *st, const uint8_t *pk);

#ifdef __cplusplus
}
#endif

#endif
