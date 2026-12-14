#ifndef faestem192f_H
#define faestem192f_H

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

/* FAEST-EM-192f: NIST category 3, fast. */

#define faestem192f_SECRETKEYBYTES 48
#define faestem192f_PUBLICKEYBYTES 48
#define faestem192f_SIGBYTES 9818
#define faestem192f_SEEDBYTES 32
#define faestem192f_NOISEBYTES 24

typedef struct faestem192f_state {
    CRYPTO_ALIGN_STATE uint8_t opaque[512];
} faestem192f_state;

#ifdef __cplusplus
extern "C" {
#endif

size_t faestem192f_secretkeybytes(void);

size_t faestem192f_publickeybytes(void);

size_t faestem192f_sigbytes(void);

/* seed must be secret and uniformly random. */
int faestem192f_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed);

FAEST_WARN_UNUSED_RESULT
int faestem192f_sk_to_pk(uint8_t *pk, const uint8_t *sk);

/* noise is random, or NULL for a deterministic signature. */
FAEST_WARN_UNUSED_RESULT
int faestem192f_sign(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Returns 0 if the signature is valid. */
FAEST_WARN_UNUSED_RESULT
int faestem192f_verify(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* st keeps a copy of sk until faestem192f_sign_final() erases it. */
FAEST_WARN_UNUSED_RESULT
int faestem192f_sign_init(faestem192f_state *st, const uint8_t *sk);

void faestem192f_sign_update(faestem192f_state *st, const uint8_t *m, size_t mlen);

/* Erases st, even on failure. noise is as in faestem192f_sign(). */
FAEST_WARN_UNUSED_RESULT
int faestem192f_sign_final(faestem192f_state *st, uint8_t *sig, const uint8_t *noise);

void faestem192f_verify_init(faestem192f_state *st, const uint8_t *pk);

void faestem192f_verify_update(faestem192f_state *st, const uint8_t *m, size_t mlen);

/* Returns 0 if the signature is valid. */
FAEST_WARN_UNUSED_RESULT
int faestem192f_verify_final(faestem192f_state *st, const uint8_t *sig);

/* Like faestem192f_sign(), but hashes the message with TurboSHAKE, which is faster for long messages. */
FAEST_WARN_UNUSED_RESULT
int faestem192f_sign_turboshake(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Like faestem192f_verify(), for signatures made with faestem192f_sign_turboshake(). */
FAEST_WARN_UNUSED_RESULT
int faestem192f_verify_turboshake(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* Streaming version of faestem192f_sign_turboshake(): continue with the usual faestem192f_sign_update() and faestem192f_sign_final(). */
FAEST_WARN_UNUSED_RESULT
int faestem192f_sign_init_turboshake(faestem192f_state *st, const uint8_t *sk);

/* Streaming version of faestem192f_verify_turboshake(): continue with the usual faestem192f_verify_update() and faestem192f_verify_final(). */
void faestem192f_verify_init_turboshake(faestem192f_state *st, const uint8_t *pk);

#ifdef __cplusplus
}
#endif

#endif
