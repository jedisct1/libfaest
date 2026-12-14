#ifndef faestem192s_H
#define faestem192s_H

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

/* FAEST-EM-192s: NIST category 3, small signatures. */

#define faestem192s_SECRETKEYBYTES 48
#define faestem192s_PUBLICKEYBYTES 48
#define faestem192s_SIGBYTES 7874
#define faestem192s_SEEDBYTES 32
#define faestem192s_NOISEBYTES 24

typedef struct faestem192s_state {
    CRYPTO_ALIGN_STATE uint8_t opaque[512];
} faestem192s_state;

#ifdef __cplusplus
extern "C" {
#endif

size_t faestem192s_secretkeybytes(void);

size_t faestem192s_publickeybytes(void);

size_t faestem192s_sigbytes(void);

/* seed must be secret and uniformly random. */
int faestem192s_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed);

FAEST_WARN_UNUSED_RESULT
int faestem192s_sk_to_pk(uint8_t *pk, const uint8_t *sk);

/* noise is random, or NULL for a deterministic signature. */
FAEST_WARN_UNUSED_RESULT
int faestem192s_sign(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Returns 0 if the signature is valid. */
FAEST_WARN_UNUSED_RESULT
int faestem192s_verify(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* st keeps a copy of sk until faestem192s_sign_final() erases it. */
FAEST_WARN_UNUSED_RESULT
int faestem192s_sign_init(faestem192s_state *st, const uint8_t *sk);

void faestem192s_sign_update(faestem192s_state *st, const uint8_t *m, size_t mlen);

/* Erases st, even on failure. noise is as in faestem192s_sign(). */
FAEST_WARN_UNUSED_RESULT
int faestem192s_sign_final(faestem192s_state *st, uint8_t *sig, const uint8_t *noise);

void faestem192s_verify_init(faestem192s_state *st, const uint8_t *pk);

void faestem192s_verify_update(faestem192s_state *st, const uint8_t *m, size_t mlen);

/* Returns 0 if the signature is valid. */
FAEST_WARN_UNUSED_RESULT
int faestem192s_verify_final(faestem192s_state *st, const uint8_t *sig);

/* Like faestem192s_sign(), but hashes the message with TurboSHAKE, which is faster for long messages. */
FAEST_WARN_UNUSED_RESULT
int faestem192s_sign_turboshake(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Like faestem192s_verify(), for signatures made with faestem192s_sign_turboshake(). */
FAEST_WARN_UNUSED_RESULT
int faestem192s_verify_turboshake(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* Streaming version of faestem192s_sign_turboshake(): continue with the usual faestem192s_sign_update() and faestem192s_sign_final(). */
FAEST_WARN_UNUSED_RESULT
int faestem192s_sign_init_turboshake(faestem192s_state *st, const uint8_t *sk);

/* Streaming version of faestem192s_verify_turboshake(): continue with the usual faestem192s_verify_update() and faestem192s_verify_final(). */
void faestem192s_verify_init_turboshake(faestem192s_state *st, const uint8_t *pk);

#ifdef __cplusplus
}
#endif

#endif
