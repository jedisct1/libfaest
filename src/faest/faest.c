#include "../common/common.h"
#include "../common/cpu.h"
#include "../include/faest.h"
#include "sign.h"

const faest_implementation *faest_current_implementation = &faest_soft_implementation;

const faest_implementation *const faest_implementations[] = {
#ifdef FAEST_X86_IMPLEMENTATIONS
    &faest_avx512_implementation,       &faest_vaes_avx2_implementation,
    &faest_aesni_avx512_implementation, &faest_aesni_implementation,
#endif
#ifdef FAEST_ARM_IMPLEMENTATIONS
    &faest_neon_sha3_implementation,    &faest_neon_aes_implementation,
#endif
    &faest_soft_implementation,         NULL,
};

int
faest_implementation_usable(const faest_implementation *impl)
{
#ifdef FAEST_X86_IMPLEMENTATIONS
    /* cpu.c only reports AVX-512 when AVX2 is there too. */
    const int x86    = faest_runtime_has_aesni() && faest_runtime_has_pclmul() &&
                       faest_runtime_has_bmi2() && faest_runtime_has_popcnt();
    const int avx512 = faest_runtime_has_avx512f() && faest_runtime_has_avx512bw() &&
                       faest_runtime_has_avx512dq() && faest_runtime_has_avx512vl();

    if (impl == &faest_avx512_implementation) {
        return x86 && avx512 && faest_runtime_has_avx512vbmi() && faest_runtime_has_avx512vbmi2() &&
               faest_runtime_has_vaes() && faest_runtime_has_vpclmulqdq() &&
               faest_runtime_has_gfni();
    }
    if (impl == &faest_vaes_avx2_implementation) {
        return x86 && faest_runtime_has_avx2() && faest_runtime_has_vaes() &&
               faest_runtime_has_vpclmulqdq();
    }
    if (impl == &faest_aesni_avx512_implementation) {
        return x86 && avx512;
    }
    if (impl == &faest_aesni_implementation) {
        return x86 && faest_runtime_has_avx2();
    }
#endif
#ifdef FAEST_ARM_IMPLEMENTATIONS
    if (impl == &faest_neon_sha3_implementation) {
        return faest_runtime_has_neon_aes() && faest_runtime_has_neon_pmull() &&
               faest_runtime_has_neon_sha3();
    }
    if (impl == &faest_neon_aes_implementation) {
        return faest_runtime_has_neon_aes() && faest_runtime_has_neon_pmull();
    }
#endif
    return impl == &faest_soft_implementation;
}

int
faest_pick_best_implementation(void)
{
    const char *forced = getenv("FAEST_IMPLEMENTATION");
    size_t      i;

    faest_keccakf_pick();
    faest_current_implementation = &faest_soft_implementation;
    for (i = 0; faest_implementations[i] != NULL; i++) {
        if (faest_implementation_usable(faest_implementations[i])) {
            faest_current_implementation = faest_implementations[i];
            break;
        }
    }
    if (forced != NULL) {
        for (i = 0; faest_implementations[i] != NULL; i++) {
            if (strcmp(forced, faest_implementations[i]->name) == 0 &&
                faest_implementation_usable(faest_implementations[i])) {
                faest_current_implementation = faest_implementations[i];
            }
        }
    }
    return 0;
}

const char *
faest_implementation_name(void)
{
    return faest_current_implementation->name;
}

int
faest_init(void)
{
    static int initialized = 0;

    if (initialized) {
        return 0;
    }
    if (faest_runtime_get_cpu_features() != 0) {
        return 0;
    }
    if (faest_pick_best_implementation() != 0) {
        return -1;
    }
    initialized = 1;

    return 0;
}

#if defined(_MSC_VER)
#    pragma section(".CRT$XCU", read)
static void __cdecl _do_faest_init(void);
__declspec(allocate(".CRT$XCU")) void (*faest_init_constructor)(void) = _do_faest_init;
#else
static void _do_faest_init(void) __attribute__((constructor));
#endif

static void
_do_faest_init(void)
{
    (void) faest_init();
}

typedef struct stream_state {
    faest_hash_state h;
    uint8_t          sk[64];
    uint8_t          pk[64];
} stream_state;

typedef void (*hash_init_fn)(faest_hash_state *h, unsigned lambda);

static int
stream_sign_init(stream_state *st, const faest_params *p, const uint8_t *sk, hash_init_fn hash_init)
{
    if (faest_generic_pk(p, st->pk, sk) != 0) {
        return -1;
    }
    memcpy(st->sk, sk, p->sk_length);
    hash_init(&st->h, p->lambda);
    faest_hash_update(&st->h, st->pk, p->pk_length);
    return 0;
}

static void
stream_verify_init(stream_state *st, const faest_params *p, const uint8_t *pk,
                   hash_init_fn hash_init)
{
    memcpy(st->pk, pk, p->pk_length);
    hash_init(&st->h, p->lambda);
    faest_hash_update(&st->h, pk, p->pk_length);
}

#define FAEST_API(N, P)                                                                       \
    size_t N##_secretkeybytes(void)                                                           \
    {                                                                                         \
        return N##_SECRETKEYBYTES;                                                            \
    }                                                                                         \
    size_t N##_publickeybytes(void)                                                           \
    {                                                                                         \
        return N##_PUBLICKEYBYTES;                                                            \
    }                                                                                         \
    size_t N##_sigbytes(void)                                                                 \
    {                                                                                         \
        return N##_SIGBYTES;                                                                  \
    }                                                                                         \
    int N##_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed)                            \
    {                                                                                         \
        return faest_generic_keypair(&(P), pk, sk, seed);                                     \
    }                                                                                         \
    int N##_sk_to_pk(uint8_t *pk, const uint8_t *sk)                                          \
    {                                                                                         \
        return faest_generic_pk(&(P), pk, sk);                                                \
    }                                                                                         \
    int N##_sign_init(N##_state *st_, const uint8_t *sk)                                      \
    {                                                                                         \
        stream_state *st = (stream_state *) (void *) st_->opaque;                             \
                                                                                              \
        COMPILER_ASSERT(sizeof(stream_state) <= sizeof st_->opaque);                          \
        return stream_sign_init(st, &(P), sk, faest_hash_init);                               \
    }                                                                                         \
    int N##_sign_init_turboshake(N##_state *st_, const uint8_t *sk)                           \
    {                                                                                         \
        stream_state *st = (stream_state *) (void *) st_->opaque;                             \
                                                                                              \
        return stream_sign_init(st, &(P), sk, faest_hash_init_turboshake);                    \
    }                                                                                         \
    void N##_sign_update(N##_state *st_, const uint8_t *m, size_t mlen)                       \
    {                                                                                         \
        stream_state *st = (stream_state *) (void *) st_->opaque;                             \
                                                                                              \
        faest_hash_update(&st->h, m, mlen);                                                   \
    }                                                                                         \
    int N##_sign_final(N##_state *st_, uint8_t *sig, const uint8_t *noise)                    \
    {                                                                                         \
        static const uint8_t zero[N##_NOISEBYTES];                                            \
        stream_state        *st = (stream_state *) (void *) st_->opaque;                      \
        int                  ret;                                                             \
                                                                                              \
        ret = faest_generic_sign(                                                             \
            &(P), sig, &st->h, st->sk, st->pk, noise != NULL ? noise : zero, N##_NOISEBYTES); \
        faest_memzero(st_, sizeof *st_);                                                      \
        return ret;                                                                           \
    }                                                                                         \
    int N##_sign(                                                                             \
        uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise) \
    {                                                                                         \
        N##_state st;                                                                         \
                                                                                              \
        if (N##_sign_init(&st, sk) != 0) {                                                    \
            return -1;                                                                        \
        }                                                                                     \
        N##_sign_update(&st, m, mlen);                                                        \
        return N##_sign_final(&st, sig, noise);                                               \
    }                                                                                         \
    int N##_sign_turboshake(                                                                  \
        uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise) \
    {                                                                                         \
        N##_state st;                                                                         \
                                                                                              \
        if (N##_sign_init_turboshake(&st, sk) != 0) {                                         \
            return -1;                                                                        \
        }                                                                                     \
        N##_sign_update(&st, m, mlen);                                                        \
        return N##_sign_final(&st, sig, noise);                                               \
    }                                                                                         \
    void N##_verify_init(N##_state *st_, const uint8_t *pk)                                   \
    {                                                                                         \
        stream_state *st = (stream_state *) (void *) st_->opaque;                             \
                                                                                              \
        stream_verify_init(st, &(P), pk, faest_hash_init);                                    \
    }                                                                                         \
    void N##_verify_init_turboshake(N##_state *st_, const uint8_t *pk)                        \
    {                                                                                         \
        stream_state *st = (stream_state *) (void *) st_->opaque;                             \
                                                                                              \
        stream_verify_init(st, &(P), pk, faest_hash_init_turboshake);                         \
    }                                                                                         \
    void N##_verify_update(N##_state *st_, const uint8_t *m, size_t mlen)                     \
    {                                                                                         \
        stream_state *st = (stream_state *) (void *) st_->opaque;                             \
                                                                                              \
        faest_hash_update(&st->h, m, mlen);                                                   \
    }                                                                                         \
    int N##_verify_final(N##_state *st_, const uint8_t *sig)                                  \
    {                                                                                         \
        stream_state *st = (stream_state *) (void *) st_->opaque;                             \
                                                                                              \
        return faest_generic_verify(&(P), sig, &st->h, st->pk);                               \
    }                                                                                         \
    int N##_verify(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk)      \
    {                                                                                         \
        N##_state st;                                                                         \
                                                                                              \
        N##_verify_init(&st, pk);                                                             \
        N##_verify_update(&st, m, mlen);                                                      \
        return N##_verify_final(&st, sig);                                                    \
    }                                                                                         \
    int N##_verify_turboshake(                                                                \
        const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk)                 \
    {                                                                                         \
        N##_state st;                                                                         \
                                                                                              \
        N##_verify_init_turboshake(&st, pk);                                                  \
        N##_verify_update(&st, m, mlen);                                                      \
        return N##_verify_final(&st, sig);                                                    \
    }

FAEST_API(faest128s, faest_params_128s)
FAEST_API(faest128f, faest_params_128f)
FAEST_API(faest192s, faest_params_192s)
FAEST_API(faest192f, faest_params_192f)
FAEST_API(faest256s, faest_params_256s)
FAEST_API(faest256f, faest_params_256f)
FAEST_API(faestem128s, faest_params_em_128s)
FAEST_API(faestem128f, faest_params_em_128f)
FAEST_API(faestem192s, faest_params_em_192s)
FAEST_API(faestem192f, faest_params_em_192f)
FAEST_API(faestem256s, faest_params_em_256s)
FAEST_API(faestem256f, faest_params_em_256f)
