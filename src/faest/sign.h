#ifndef faest_sign_H
#define faest_sign_H

#include <stddef.h>
#include <stdint.h>

#include "implementations.h"
#include "keccak.h"
#include "params.h"

#define faest_current_implementation   libfaest_current_implementation
#define faest_implementations          libfaest_implementations
#define faest_generic_keypair          libfaest_generic_keypair
#define faest_generic_pk               libfaest_generic_pk
#define faest_generic_sign             libfaest_generic_sign
#define faest_generic_verify           libfaest_generic_verify
#define faest_pick_best_implementation libfaest_pick_best_implementation
#define faest_implementation_usable    libfaest_implementation_usable

extern const faest_implementation *faest_current_implementation;

/* Fastest first, then the portable one and NULL. */
extern const faest_implementation *const faest_implementations[];

int faest_pick_best_implementation(void);

int faest_implementation_usable(const faest_implementation *impl);

int faest_generic_keypair(const faest_params *p, uint8_t *pk, uint8_t *sk, const uint8_t seed[32]);

int faest_generic_pk(const faest_params *p, uint8_t *pk, const uint8_t *sk);

/* Sign the message that `h` has absorbed, after the public key. */
int faest_generic_sign(const faest_params *p, uint8_t *sig, faest_hash_state *h, const uint8_t *sk,
                       const uint8_t *pk, const uint8_t *rho, size_t rho_len);

int faest_generic_verify(const faest_params *p, const uint8_t *sig, faest_hash_state *h,
                         const uint8_t *pk);

#endif
