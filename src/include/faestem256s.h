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

/* FAEST-EM-256s: NIST security category 5, Even-Mansour, small signatures. */

#define faestem256s_SECRETKEYBYTES 64
#define faestem256s_PUBLICKEYBYTES 64
#define faestem256s_SIGBYTES 14554
#define faestem256s_SEEDBYTES 32
#define faestem256s_NOISEBYTES 32

/* State for signing or verifying a message given in pieces. */
typedef struct faestem256s_state {
    CRYPTO_ALIGN_STATE uint8_t opaque[512];
} faestem256s_state;

#ifdef __cplusplus
extern "C" {
#endif

size_t faestem256s_secretkeybytes(void);

size_t faestem256s_publickeybytes(void);

size_t faestem256s_sigbytes(void);

/*
 * Derive a key pair from faestem256s_SEEDBYTES of secure randomness.
 * The same seed gives the same key pair as generateDeterministic() in zig-faest.
 * Returns 0 on success.
 */
int faestem256s_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed);

/* Returns 0 on success, -1 if the secret key is invalid, which never happens with keys from faestem256s_keypair(). */
FAEST_WARN_UNUSED_RESULT
int faestem256s_sk_to_pk(uint8_t *pk, const uint8_t *sk);

/*
 * noise is faestem256s_NOISEBYTES random bytes for a hedged signature, or NULL for a deterministic one.
 * Returns 0 on success, -1 if the secret key is invalid or memory allocation fails.
 */
FAEST_WARN_UNUSED_RESULT
int faestem256s_sign(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);

/* Returns 0 if the signature is valid, -1 if not or if memory allocation fails. */
FAEST_WARN_UNUSED_RESULT
int faestem256s_verify(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);

/*
 * Start signing a message given in pieces.
 * The state holds a copy of the secret key until faestem256s_sign_final() erases it.
 * Returns 0 on success, -1 if the secret key is invalid.
 */
FAEST_WARN_UNUSED_RESULT
int faestem256s_sign_init(faestem256s_state *st, const uint8_t *sk);

void faestem256s_sign_update(faestem256s_state *st, const uint8_t *m, size_t mlen);

/*
 * Sign the whole message and erase the state, even on failure.
 * noise is as in faestem256s_sign().
 * Returns 0 on success, -1 if memory allocation fails.
 */
FAEST_WARN_UNUSED_RESULT
int faestem256s_sign_final(faestem256s_state *st, uint8_t *sig, const uint8_t *noise);

void faestem256s_verify_init(faestem256s_state *st, const uint8_t *pk);

void faestem256s_verify_update(faestem256s_state *st, const uint8_t *m, size_t mlen);

/* Returns 0 if the signature of the whole message is valid, -1 if not or if memory allocation fails. */
FAEST_WARN_UNUSED_RESULT
int faestem256s_verify_final(faestem256s_state *st, const uint8_t *sig);

#ifdef __cplusplus
}
#endif

#endif
