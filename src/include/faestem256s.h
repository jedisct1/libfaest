#ifndef faestem256s_H
#define faestem256s_H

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

/* FAEST-EM-256s: NIST category 5, small signatures. */

#define faestem256s_SECRETKEYBYTES 64
#define faestem256s_PUBLICKEYBYTES 64
#define faestem256s_SIGBYTES 14554
#define faestem256s_SEEDBYTES 32
#define faestem256s_NOISEBYTES 32

typedef struct faestem256s_state {
    CRYPTO_ALIGN_STATE uint8_t opaque[512];
} faestem256s_state;

#ifdef __cplusplus
extern "C" {
#endif

size_t faestem256s_secretkeybytes(void);

size_t faestem256s_publickeybytes(void);

size_t faestem256s_sigbytes(void);

/* seed must be secret and uniformly random. */
int faestem256s_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed);

FAEST_WARN_UNUSED_RESULT
int faestem256s_sk_to_pk(uint8_t *pk, const uint8_t *sk);

/* noise is random, or NULL for a deterministic signature. */
FAEST_WARN_UNUSED_RESULT
int faestem256s_sign(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Returns 0 if the signature is valid. */
FAEST_WARN_UNUSED_RESULT
int faestem256s_verify(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* st keeps a copy of sk until faestem256s_sign_final() erases it. */
FAEST_WARN_UNUSED_RESULT
int faestem256s_sign_init(faestem256s_state *st, const uint8_t *sk);

void faestem256s_sign_update(faestem256s_state *st, const uint8_t *m, size_t mlen);

/* Erases st, even on failure. noise is as in faestem256s_sign(). */
FAEST_WARN_UNUSED_RESULT
int faestem256s_sign_final(faestem256s_state *st, uint8_t *sig, const uint8_t *noise);

void faestem256s_verify_init(faestem256s_state *st, const uint8_t *pk);

void faestem256s_verify_update(faestem256s_state *st, const uint8_t *m, size_t mlen);

/* Returns 0 if the signature is valid. */
FAEST_WARN_UNUSED_RESULT
int faestem256s_verify_final(faestem256s_state *st, const uint8_t *sig);

/* Like faestem256s_sign(), but hashes the message with TurboSHAKE, which is faster for long messages. */
FAEST_WARN_UNUSED_RESULT
int faestem256s_sign_turboshake(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Like faestem256s_verify(), for signatures made with faestem256s_sign_turboshake(). */
FAEST_WARN_UNUSED_RESULT
int faestem256s_verify_turboshake(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* Streaming version of faestem256s_sign_turboshake(): continue with the usual faestem256s_sign_update() and faestem256s_sign_final(). */
FAEST_WARN_UNUSED_RESULT
int faestem256s_sign_init_turboshake(faestem256s_state *st, const uint8_t *sk);

/* Streaming version of faestem256s_verify_turboshake(): continue with the usual faestem256s_verify_update() and faestem256s_verify_final(). */
void faestem256s_verify_init_turboshake(faestem256s_state *st, const uint8_t *pk);

#ifdef __cplusplus
}
#endif

#endif
