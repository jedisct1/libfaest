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

/* FAEST-192s: NIST security category 3, small signatures. */

#define faest192s_SECRETKEYBYTES 40
#define faest192s_PUBLICKEYBYTES 48
#define faest192s_SIGBYTES 9410
#define faest192s_SEEDBYTES 32
#define faest192s_NOISEBYTES 24

/* State for signing or verifying a message given in pieces. */
typedef struct faest192s_state {
    CRYPTO_ALIGN_STATE uint8_t opaque[512];
} faest192s_state;

#ifdef __cplusplus
extern "C" {
#endif

size_t faest192s_secretkeybytes(void);

size_t faest192s_publickeybytes(void);

size_t faest192s_sigbytes(void);

/*
 * Derive a key pair from faest192s_SEEDBYTES of secure randomness.
 * The same seed gives the same key pair as generateDeterministic() in zig-faest.
 * Returns 0 on success.
 */
int faest192s_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed);

/* Returns 0 on success, -1 if the secret key is invalid, which never happens with keys from faest192s_keypair(). */
FAEST_WARN_UNUSED_RESULT
int faest192s_sk_to_pk(uint8_t *pk, const uint8_t *sk);

/*
 * noise is faest192s_NOISEBYTES random bytes for a hedged signature, or NULL for a deterministic one.
 * Returns 0 on success, -1 if the secret key is invalid or memory allocation fails.
 */
FAEST_WARN_UNUSED_RESULT
int faest192s_sign(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Returns 0 if the signature is valid, -1 if not or if memory allocation fails. */
FAEST_WARN_UNUSED_RESULT
int faest192s_verify(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/*
 * Start signing a message given in pieces.
 * The state holds a copy of the secret key until faest192s_sign_final() erases it.
 * Returns 0 on success, -1 if the secret key is invalid.
 */
FAEST_WARN_UNUSED_RESULT
int faest192s_sign_init(faest192s_state *st, const uint8_t *sk);

void faest192s_sign_update(faest192s_state *st, const uint8_t *m, size_t mlen);

/*
 * Sign the whole message and erase the state, even on failure.
 * noise is as in faest192s_sign().
 * Returns 0 on success, -1 if memory allocation fails.
 */
FAEST_WARN_UNUSED_RESULT
int faest192s_sign_final(faest192s_state *st, uint8_t *sig, const uint8_t *noise);

void faest192s_verify_init(faest192s_state *st, const uint8_t *pk);

void faest192s_verify_update(faest192s_state *st, const uint8_t *m, size_t mlen);

/* Returns 0 if the signature of the whole message is valid, -1 if not or if memory allocation fails. */
FAEST_WARN_UNUSED_RESULT
int faest192s_verify_final(faest192s_state *st, const uint8_t *sig);

#ifdef __cplusplus
}
#endif

#endif
