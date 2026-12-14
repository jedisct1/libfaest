#ifndef faest192s_H
#define faest192s_H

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

/* FAEST-192s: NIST category 3, small signatures. */

#define faest192s_SECRETKEYBYTES 40
#define faest192s_PUBLICKEYBYTES 48
#define faest192s_SIGBYTES 9410
#define faest192s_SEEDBYTES 32
#define faest192s_NOISEBYTES 24

typedef struct faest192s_state {
    CRYPTO_ALIGN_STATE uint8_t opaque[512];
} faest192s_state;

#ifdef __cplusplus
extern "C" {
#endif

size_t faest192s_secretkeybytes(void);

size_t faest192s_publickeybytes(void);

size_t faest192s_sigbytes(void);

/* seed must be secret and uniformly random. */
int faest192s_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed);

FAEST_WARN_UNUSED_RESULT
int faest192s_sk_to_pk(uint8_t *pk, const uint8_t *sk);

/* noise is random, or NULL for a deterministic signature. */
FAEST_WARN_UNUSED_RESULT
int faest192s_sign(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Returns 0 if the signature is valid. */
FAEST_WARN_UNUSED_RESULT
int faest192s_verify(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* st keeps a copy of sk until faest192s_sign_final() erases it. */
FAEST_WARN_UNUSED_RESULT
int faest192s_sign_init(faest192s_state *st, const uint8_t *sk);

void faest192s_sign_update(faest192s_state *st, const uint8_t *m, size_t mlen);

/* Erases st, even on failure. noise is as in faest192s_sign(). */
FAEST_WARN_UNUSED_RESULT
int faest192s_sign_final(faest192s_state *st, uint8_t *sig, const uint8_t *noise);

void faest192s_verify_init(faest192s_state *st, const uint8_t *pk);

void faest192s_verify_update(faest192s_state *st, const uint8_t *m, size_t mlen);

/* Returns 0 if the signature is valid. */
FAEST_WARN_UNUSED_RESULT
int faest192s_verify_final(faest192s_state *st, const uint8_t *sig);

/* Like faest192s_sign(), but hashes the message with TurboSHAKE, which is faster for long messages. */
FAEST_WARN_UNUSED_RESULT
int faest192s_sign_turboshake(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Like faest192s_verify(), for signatures made with faest192s_sign_turboshake(). */
FAEST_WARN_UNUSED_RESULT
int faest192s_verify_turboshake(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* Streaming version of faest192s_sign_turboshake(): continue with the usual faest192s_sign_update() and faest192s_sign_final(). */
FAEST_WARN_UNUSED_RESULT
int faest192s_sign_init_turboshake(faest192s_state *st, const uint8_t *sk);

/* Streaming version of faest192s_verify_turboshake(): continue with the usual faest192s_verify_update() and faest192s_verify_final(). */
void faest192s_verify_init_turboshake(faest192s_state *st, const uint8_t *pk);

#ifdef __cplusplus
}
#endif

#endif
