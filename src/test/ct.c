/*
 * Constant-time test, run under valgrind by `zig build ctgrind`.
 * Secrets are marked uninitialized, so memcheck reports any branch or address that depends on them.
 */
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "../faest/sign.h"
#include "faest.h"

#define SET(N, P) { #N, &P, N##_keypair, N##_sign, N##_verify }

typedef struct set {
    const char         *name;
    const faest_params *p;
    int (*keypair)(uint8_t *, uint8_t *, const uint8_t *);
    int (*sign)(uint8_t *, const uint8_t *, size_t, const uint8_t *, const uint8_t *);
    int (*verify)(const uint8_t *, const uint8_t *, size_t, const uint8_t *);
} set;

static const set sets[] = {
    SET(faest128s, faest_params_128s),      SET(faest128f, faest_params_128f),
    SET(faest192s, faest_params_192s),      SET(faest192f, faest_params_192f),
    SET(faest256s, faest_params_256s),      SET(faest256f, faest_params_256f),
    SET(faestem128s, faest_params_em_128s), SET(faestem128f, faest_params_em_128f),
    SET(faestem192s, faest_params_em_192s), SET(faestem192f, faest_params_em_192f),
    SET(faestem256s, faest_params_em_256s), SET(faestem256f, faest_params_em_256f),
};

int
main(void)
{
    static uint8_t sig[21000];
    uint8_t        pk[64], sk[64], seed[32], noise[32], msg[32] = { 'm' };
    unsigned       i, j;
    int            failures = 0;

    for (i = 0; faest_implementations[i] != NULL; i++) {
        if (!faest_implementation_usable(faest_implementations[i])) {
            continue;
        }
        faest_current_implementation = faest_implementations[i];
        printf("%s\n", faest_current_implementation->name);
        fflush(stdout);
        for (j = 0; j < sizeof sets / sizeof sets[0]; j++) {
            const set          *s = &sets[j];
            const faest_params *p = s->p;

            memset(seed, 42, sizeof seed);
            memset(noise, 0x5a, sizeof noise);
            VALGRIND_MAKE_MEM_UNDEFINED(seed, sizeof seed);
            VALGRIND_MAKE_MEM_UNDEFINED(noise, sizeof noise);
            if (s->keypair(pk, sk, seed) != 0) {
                printf("%s: key generation failed\n", s->name);
                failures++;
                continue;
            }
            /* The public key, and the input block it shares with the secret key, are public. */
            VALGRIND_MAKE_MEM_DEFINED(pk, p->pk_length);
            VALGRIND_MAKE_MEM_DEFINED(sk, p->owf_input_length);
            if (s->sign(sig, msg, sizeof msg, sk, noise) != 0) {
                printf("%s: signing failed\n", s->name);
                failures++;
                continue;
            }
            VALGRIND_CHECK_MEM_IS_DEFINED(sig, p->sig_length);
            if (s->verify(sig, msg, sizeof msg, pk) != 0) {
                printf("%s: the signature doesn't verify\n", s->name);
                failures++;
            }
        }
    }
    return failures != 0;
}
