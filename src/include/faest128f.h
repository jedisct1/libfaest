#ifndef faest128f_H
#define faest128f_H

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

/* FAEST-128f: NIST category 1, fast. */

#define faest128f_SECRETKEYBYTES 32
#define faest128f_PUBLICKEYBYTES 32
#define faest128f_SIGBYTES 5170
#define faest128f_SEEDBYTES 32
#define faest128f_NOISEBYTES 16

typedef struct faest128f_state {
    CRYPTO_ALIGN_STATE uint8_t opaque[512];
} faest128f_state;

#ifdef __cplusplus
extern "C" {
#endif

size_t faest128f_secretkeybytes(void);

size_t faest128f_publickeybytes(void);

size_t faest128f_sigbytes(void);

/* seed must be secret and uniformly random. */
int faest128f_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed);

FAEST_WARN_UNUSED_RESULT
int faest128f_sk_to_pk(uint8_t *pk, const uint8_t *sk);

/* noise is random, or NULL for a deterministic signature. */
FAEST_WARN_UNUSED_RESULT
int faest128f_sign(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Returns 0 if the signature is valid. */
FAEST_WARN_UNUSED_RESULT
int faest128f_verify(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* st keeps a copy of sk until faest128f_sign_final() erases it. */
FAEST_WARN_UNUSED_RESULT
int faest128f_sign_init(faest128f_state *st, const uint8_t *sk);

void faest128f_sign_update(faest128f_state *st, const uint8_t *m, size_t mlen);

/* Erases st, even on failure. noise is as in faest128f_sign(). */
FAEST_WARN_UNUSED_RESULT
int faest128f_sign_final(faest128f_state *st, uint8_t *sig, const uint8_t *noise);

void faest128f_verify_init(faest128f_state *st, const uint8_t *pk);

void faest128f_verify_update(faest128f_state *st, const uint8_t *m, size_t mlen);

/* Returns 0 if the signature is valid. */
FAEST_WARN_UNUSED_RESULT
int faest128f_verify_final(faest128f_state *st, const uint8_t *sig);

/* Like faest128f_sign(), but hashes the message with TurboSHAKE, which is faster for long messages. */
FAEST_WARN_UNUSED_RESULT
int faest128f_sign_turboshake(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Like faest128f_verify(), for signatures made with faest128f_sign_turboshake(). */
FAEST_WARN_UNUSED_RESULT
int faest128f_verify_turboshake(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/* Streaming version of faest128f_sign_turboshake(): continue with the usual faest128f_sign_update() and faest128f_sign_final(). */
FAEST_WARN_UNUSED_RESULT
int faest128f_sign_init_turboshake(faest128f_state *st, const uint8_t *sk);

/* Streaming version of faest128f_verify_turboshake(): continue with the usual faest128f_verify_update() and faest128f_verify_final(). */
void faest128f_verify_init_turboshake(faest128f_state *st, const uint8_t *pk);

#ifdef __cplusplus
}
#endif

#endif
