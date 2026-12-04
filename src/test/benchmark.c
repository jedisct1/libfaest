/*
 * Usage: faest-benchmark [set or "all"] [samples]
 * Signing takes a variable number of tries, so every signing sample uses a message of its own.
 */

#define _POSIX_C_SOURCE 199309L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "faest.h"

#define KEYS 16

typedef struct scheme {
    const char *name;
    int (*keypair)(uint8_t *, uint8_t *, const uint8_t *);
    int (*sk_to_pk)(uint8_t *, const uint8_t *);
    int (*sign)(uint8_t *, const uint8_t *, size_t, const uint8_t *, const uint8_t *);
    int (*verify)(const uint8_t *, const uint8_t *, size_t, const uint8_t *);
} scheme;

#define SCHEME(N) { #N, N##_keypair, N##_sk_to_pk, N##_sign, N##_verify }

static const scheme schemes[] = {
    SCHEME(faest128s),   SCHEME(faest128f),   SCHEME(faest192s),   SCHEME(faest192f),
    SCHEME(faest256s),   SCHEME(faest256f),   SCHEME(faestem128s), SCHEME(faestem128f),
    SCHEME(faestem192s), SCHEME(faestem192f), SCHEME(faestem256s), SCHEME(faestem256f),
};

static double
now_ns(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double) t.tv_sec * 1e9 + (double) t.tv_nsec;
}

static int
cmp_double(const void *a, const void *b)
{
    const double x = *(const double *) a, y = *(const double *) b;

    return x < y ? -1 : x > y;
}

static void
report(const char *name, const char *op, double *t, int n, const double scale, const char *unit)
{
    double sum = 0;
    int    i;

    for (i = 0; i < n; i++) {
        sum += t[i];
    }
    qsort(t, (size_t) n, sizeof *t, cmp_double);
    printf("%-12s %-7s median %10.2f %s   mean %10.2f %s   min %10.2f %s\n", name, op,
           (n % 2 ? t[n / 2] : (t[n / 2 - 1] + t[n / 2]) / 2) / scale, unit, sum / n / scale, unit,
           t[0] / scale, unit);
    fflush(stdout);
}

int
main(int argc, char **argv)
{
    static uint8_t sk[KEYS][64], pk[KEYS][64], msg[KEYS][64], sig[KEYS][21000], tmp[21000];
    const char    *selected = argc > 1 ? argv[1] : "all";
    const int      samples  = argc > 2 ? atoi(argv[2]) : 100;
    double        *t        = malloc(sizeof(double) * (size_t) (samples > 0 ? samples : 1));
    size_t         s;
    int            k;

    if (t == NULL || samples <= 0 || faest_init() != 0) {
        return 1;
    }
    printf("implementation: %s\n", faest_implementation_name());
    for (s = 0; s < sizeof schemes / sizeof schemes[0]; s++) {
        const scheme *S = &schemes[s];

        if (strcmp(selected, "all") != 0 && strcmp(selected, S->name) != 0) {
            continue;
        }
        for (k = 0; k < KEYS; k++) {
            uint8_t seed[32];

            memset(seed, k + 1, sizeof seed);
            memset(msg[k], k, sizeof msg[k]);
            if (S->keypair(pk[k], sk[k], seed) != 0 ||
                S->sign(sig[k], msg[k], sizeof msg[k], sk[k], NULL) != 0 ||
                S->verify(sig[k], msg[k], sizeof msg[k], pk[k]) != 0) {
                printf("%s: self-test failed\n", S->name);
                return 1;
            }
        }
        for (k = 0; k < samples; k++) {
            const double start = now_ns();
            int          i;

            for (i = 0; i < 100; i++) {
                if (S->sk_to_pk(tmp, sk[i % KEYS]) != 0) {
                    return 1;
                }
            }
            t[k] = (now_ns() - start) / 100.0;
        }
        report(S->name, "pubkey", t, samples, 1.0, "ns");
        for (k = 0; k < samples; k++) {
            uint8_t m[64];
            double  start;

            memset(m, 0, sizeof m);
            memcpy(m, &k, sizeof k);
            start = now_ns();
            if (S->sign(tmp, m, sizeof m, sk[k % KEYS], NULL) != 0) {
                return 1;
            }
            t[k] = now_ns() - start;
        }
        report(S->name, "sign", t, samples, 1000.0, "us");
        for (k = 0; k < samples; k++) {
            const double start = now_ns();

            if (S->verify(sig[k % KEYS], msg[k % KEYS], sizeof msg[k % KEYS], pk[k % KEYS]) != 0) {
                return 1;
            }
            t[k] = now_ns() - start;
        }
        report(S->name, "verify", t, samples, 1000.0, "us");
    }
    free(t);
    return 0;
}
