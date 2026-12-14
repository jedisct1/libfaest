#include <stdlib.h>

#include "../common/common.h"
#include "bavc.h"
#include "bits.h"
#include "sign.h"

static int
key_is_valid(const uint8_t *key)
{
    /* The constraints rule out keys whose first byte has its two low bits set. */
    int valid = (key[0] & 3) != 3;

    /* The outcome is public: a valid key always passes. */
    FAEST_CT_DECLASSIFY(&valid, sizeof valid);
    return valid;
}

int
faest_generic_pk(const faest_params *p, uint8_t *pk, const uint8_t *sk)
{
    /* pk may overlap sk. */
    uint8_t key[FAEST_MAX_LAMBDA_BYTES];

    if (!key_is_valid(sk + p->owf_input_length)) {
        return -1;
    }
    memcpy(key, sk + p->owf_input_length, p->lambda_bytes);
    memmove(pk, sk, p->owf_input_length);
    faest_current_implementation->owf(p, key, pk, pk + p->owf_input_length);
    faest_memzero(key, sizeof key);
    FAEST_CT_DECLASSIFY(pk + p->owf_input_length, p->owf_output_length);
    return 0;
}

int
faest_generic_keypair(const faest_params *p, uint8_t *pk, uint8_t *sk, const uint8_t seed[32])
{
    /* FAEST only specifies randomized key generation, so this derivation is our own, and matches zig-faest. */
    static const char label[] = "FAEST key generation";
    faest_hash_state  h;
    uint8_t          *key = sk + p->owf_input_length;
    int               ret;

    faest_hash_init(&h, 256);
    faest_hash_update(&h, (const uint8_t *) label, sizeof label - 1);
    faest_hash_update(&h, (const uint8_t *) p->name, strlen(p->name));
    faest_hash_update(&h, seed, 32);
    faest_hash_final_plain(&h);
    do {
        faest_hash_squeeze(&h, key, p->lambda_bytes);
    } while (!key_is_valid(key));
    faest_hash_squeeze(&h, sk, p->owf_input_length);
    faest_memzero(&h, sizeof h);
    ret = faest_generic_pk(p, pk, sk);
    return ret;
}

static void
faest_generic_open(const faest_params *p, const faest_implementation *impl, const uint8_t *root,
                   const uint8_t iv[16], const uint8_t *leaf_hash_key, const uint16_t *hidden,
                   uint8_t *out)
{
    faest_paths paths;
    uint8_t     keys[FAEST_MAX_MARKED][32];
    /* One level has at most one node per hidden leaf. */
    uint8_t        children[FAEST_MAX_TAU][128];
    const uint8_t *kp[FAEST_MAX_MARKED];
    uint32_t       tw[FAEST_MAX_MARKED];
    uint8_t       *revealed = out + p->tau * p->com_length;
    unsigned       lb = p->lambda_bytes, idx, i, side, level, first = 0, child = 1, reveal_at;

    faest_paths_init(p, hidden, &paths);
    memset(out, 0, p->opening_length);
    memcpy(keys[0], root, lb);
    /*
     * `marked` is sorted, so each level is a run that is expanded at once, and `child` only moves forward.
     * `parents` is in decreasing order, so the revealed nodes fill the opening from the end.
     */
    reveal_at = paths.parents_count;
    for (level = 0; first < paths.marked_count; level++) {
        const uint32_t end_node = (2u << level) - 1;
        unsigned       last = first, n = 0;

        while (last < paths.marked_count && paths.marked[last] < end_node) {
            if (paths.marked[last] < p->first_leaf) {
                kp[n] = keys[last];
                tw[n] = paths.marked[last];
                n++;
            }
            last++;
        }
        impl->prg_many(p->lambda, kp, tw, n, iv, &children[0][0], 128, 2 * lb);
        for (idx = first, n = 0; idx < last; idx++) {
            const uint32_t node = paths.marked[idx];

            if (node >= p->first_leaf) {
                continue;
            }
            for (side = 0; side < 2; side++) {
                if (child < paths.marked_count && paths.marked[child] == 2 * node + 1 + side) {
                    memcpy(keys[child++], children[n] + side * lb, lb);
                } else {
                    memcpy(revealed + (size_t) --reveal_at * lb, children[n] + side * lb, lb);
                }
            }
            n++;
        }
        first = last;
    }
    /* The hidden leaves are the last tau entries of `marked`. */
    for (idx = paths.marked_count - p->tau; idx < paths.marked_count; idx++) {
        i     = faest_vector_of(p, paths.marked[idx] - p->first_leaf);
        kp[i] = keys[idx];
        tw[i] = faest_leaf_tweak(p, i);
    }
    impl->prg_many(p->lambda, kp, tw, p->tau, iv, &children[0][0], 128,
                   p->em ? p->com_length : 4 * lb);
    for (i = 0; i < p->tau; i++) {
        uint8_t *com = out + i * p->com_length;

        if (p->em) {
            memcpy(com, children[i], p->com_length);
        } else {
            impl->leaf_hash(p->lambda, leaf_hash_key, children[i], com);
        }
    }
    faest_memzero(keys, paths.marked_count * sizeof keys[0]);
    faest_memzero(children, sizeof children);
}

static void
message_digest(const faest_params *p, faest_hash_state *h, uint8_t *mu)
{
    faest_hash_final(h, FAEST_H2_0);
    faest_hash_squeeze(h, mu, 2 * p->lambda_bytes);
}

static void
hash_iv(const faest_params *p, uint8_t iv[16], const uint8_t *mu, const uint8_t *sig)
{
    faest_hash(p->lambda, FAEST_H4, iv, 16, sig + p->off_iv_pre, FAEST_IV_LENGTH, mu,
               2 * p->lambda_bytes, NULL, 0, NULL, 0, NULL, 0);
}

static void
hash_chall_1(const faest_params *p, uint8_t *chall_1, const uint8_t *mu, const uint8_t *hcom,
             const uint8_t *sig)
{
    const unsigned lb = p->lambda_bytes;

    faest_hash(p->lambda, FAEST_H2_1, chall_1, 8 * lb + 8, mu, 2 * lb, hcom, 2 * lb, sig + p->off_c,
               (size_t) (p->tau - 1) * p->ell_bytes, sig + p->off_c_mult,
               (size_t) FAEST_N_MASK * p->n_mult_bytes, sig + p->off_iv_pre, FAEST_IV_LENGTH);
}

static void
hash_chall_2(const faest_params *p, uint8_t *chall_2, const uint8_t *chall_1,
             const uint8_t *v_tilde, const uint8_t *sig)
{
    const unsigned lb = p->lambda_bytes;

    faest_hash(p->lambda, FAEST_H2_2, chall_2, 3 * lb + 8, chall_1, 8 * lb + 8,
               sig + p->off_u_tilde, 4 * lb, v_tilde, 4 * lb, sig + p->off_d, p->ell_bytes, NULL,
               0);
}

typedef struct sign_work {
    faest_commitment com;
    uint8_t          witness[FAEST_MAX_ELL_BYTES];
} sign_work;

/* `own` bytes, then the work area of the implementation, both 64-byte aligned; free *base afterwards. */
static uint8_t *
work_alloc(const faest_implementation *impl, const faest_params *p, size_t own, void **base)
{
    uint8_t *b = malloc(ROUND64(own) + impl->work_bytes(p) + 63);

    *base = b;
    if (b == NULL) {
        return NULL;
    }
#ifdef FAEST_POISON_WORK
    memset(b, 0xa5, ROUND64(own) + impl->work_bytes(p) + 63);
#endif
    return b + ((64 - ((uintptr_t) b & 63)) & 63);
}

int
faest_generic_sign(const faest_params *p, uint8_t *sig, faest_hash_state *h, const uint8_t *sk,
                   const uint8_t *pk, const uint8_t *rho, size_t rho_len)
{
    const faest_implementation *impl    = faest_current_implementation;
    const size_t                own     = ROUND64(sizeof(sign_work)) + FAEST_ROWS_BYTES(p);
    const size_t                mem_len = ROUND64(own) + impl->secret_work_bytes(p);
    sign_work                  *wk;
    uint8_t                    *mem, *bwork;
    void                       *base;
    const uint8_t              *key   = sk + p->owf_input_length;
    const uint8_t              *input = pk, *output = pk + p->owf_input_length;
    unsigned                    lb = p->lambda_bytes, i;
    uint8_t                     mu[64], root[32], iv[16], chall_1[8 * 32 + 8], chall_2[3 * 32 + 8];
    uint8_t                     v_tilde[4 * 32], a[FAEST_D_ZK][FAEST_MAX_LAMBDA_BYTES];
    uint8_t                     prefix[3 * 32 + 8 + FAEST_D_ZK * 32], chall_3[32];
    uint8_t                    *iv_pre = sig + p->off_iv_pre, *c = sig + p->off_c;
    uint8_t                    *c_mult = sig + p->off_c_mult, *u_tilde = sig + p->off_u_tilde;
    uint8_t                    *d = sig + p->off_d;
    uint16_t                    hidden[FAEST_MAX_TAU];
    faest_hash_state            hr;
    uint32_t                    ctr;

    if (!key_is_valid(key)) {
        return -1;
    }
    if ((mem = work_alloc(impl, p, own, &base)) == NULL) {
        return -1;
    }
    wk        = (sign_work *) (void *) mem;
    wk->com.v = mem + ROUND64(sizeof(sign_work));
    bwork     = mem + ROUND64(own);
    message_digest(p, h, mu);

    faest_hash_init(&hr, p->lambda);
    faest_hash_update(&hr, key, lb);
    faest_hash_update(&hr, mu, 2 * lb);
    faest_hash_update(&hr, rho, rho_len);
    faest_hash_final(&hr, FAEST_H3);
    faest_hash_squeeze(&hr, root, lb);
    faest_hash_squeeze(&hr, iv_pre, FAEST_IV_LENGTH);
    FAEST_CT_DECLASSIFY(iv_pre, FAEST_IV_LENGTH);
    faest_memzero(&hr, sizeof hr);
    hash_iv(p, iv, mu, sig);

    impl->commit(p, root, iv, c, c_mult, &wk->com, bwork);
    FAEST_CT_DECLASSIFY(c, (size_t) (p->tau - 1) * p->ell_bytes);
    FAEST_CT_DECLASSIFY(c_mult, (size_t) FAEST_N_MASK * p->n_mult_bytes);
    FAEST_CT_DECLASSIFY(wk->com.hcom, 2 * lb);

    hash_chall_1(p, chall_1, mu, wk->com.hcom, sig);

    impl->vole_hash(p, chall_1, wk->com.u, NULL, wk->com.u_bar, u_tilde);
    impl->vole_hash(p, chall_1, NULL, wk->com.v, wk->com.v_bar, v_tilde);
    FAEST_CT_DECLASSIFY(u_tilde, 4 * lb);
    FAEST_CT_DECLASSIFY(v_tilde, 4 * lb);

    impl->extend_witness(p, key, sk, wk->witness);
    for (i = 0; i < p->ell_bytes; i++) {
        d[i] = wk->witness[i] ^ wk->com.u[i];
    }
    FAEST_CT_DECLASSIFY(d, p->ell_bytes);
    hash_chall_2(p, chall_2, chall_1, v_tilde, sig);

    impl->prove(p, wk->witness, &wk->com, input, output, chall_2, a, bwork);
    FAEST_CT_DECLASSIFY(a, sizeof a);
    memcpy(prefix, chall_2, 3 * lb + 8);
    for (i = 0; i < FAEST_D_ZK; i++) {
        memcpy(prefix + 3 * lb + 8 + i * lb, a[i], lb);
    }
    for (i = 1; i < FAEST_D_ZK; i++) {
        memcpy(sig + p->off_a_tilde + (i - 1) * lb, a[i], lb);
    }

    ctr = impl->grind(p, prefix, 3 * lb + 8 + FAEST_D_ZK * lb, chall_3);
    memcpy(sig + p->off_chall_3, chall_3, lb);
    faest_decode_challenge(p, chall_3, hidden);
    faest_generic_open(p, impl, root, iv, wk->com.leaf_hash_key, hidden, sig + p->off_decom);
    FAEST_CT_DECLASSIFY(sig + p->off_decom, p->opening_length);
    store32_le(sig + p->off_ctr, ctr);

    faest_memzero(root, sizeof root);
    faest_memzero(mem, mem_len);
    free(base);
    return 0;
}

int
faest_generic_verify(const faest_params *p, const uint8_t *sig, faest_hash_state *h,
                     const uint8_t *pk)
{
    const faest_implementation *impl = faest_current_implementation;
    const size_t                own  = ROUND64(sizeof(faest_reconstruction)) + FAEST_ROWS_BYTES(p);
    faest_reconstruction       *rec;
    uint8_t                    *mem;
    void                       *base;
    int                         ret;
    unsigned                    lb = p->lambda_bytes, i;
    uint8_t                     mu[64], iv[16], chall_1[8 * 32 + 8], chall_2[3 * 32 + 8];
    uint8_t                     q_tilde[4 * 32], d_tilde[4 * 32], a0[32], expected[32];
    const uint8_t              *chall_3 = sig + p->off_chall_3;
    const uint8_t              *c = sig + p->off_c, *c_mult = sig + p->off_c_mult;
    const uint8_t              *u_tilde = sig + p->off_u_tilde, *d = sig + p->off_d;
    const uint8_t              *a_tilde = sig + p->off_a_tilde;
    uint16_t                    hidden[FAEST_MAX_TAU];

    message_digest(p, h, mu);
    /* Reject encodings that no honest signer would produce. */
    if (!faest_grinding_bits_zero(p, chall_3)) {
        return -1;
    }
    faest_decode_challenge(p, chall_3, hidden);
    if (!faest_opening_is_canonical(p, hidden, sig + p->off_decom)) {
        return -1;
    }
    if ((mem = work_alloc(impl, p, own, &base)) == NULL) {
        return -1;
    }
    rec    = (faest_reconstruction *) (void *) mem;
    rec->q = mem + ROUND64(sizeof *rec);
    hash_iv(p, iv, mu, sig);
    impl->reconstruct(p, iv, chall_3, sig + p->off_decom, c, c_mult, rec, mem + ROUND64(own));
    hash_chall_1(p, chall_1, mu, rec->hcom, sig);
    impl->vole_hash(p, chall_1, NULL, rec->q, rec->q_bar, q_tilde);
    for (i = 0; i < 4; i++) {
        uint8_t  t[32];
        unsigned j;

        impl->field_mul(p->lambda, t, u_tilde + i * lb, rec->delta);
        for (j = 0; j < lb; j++) {
            d_tilde[i * lb + j] = q_tilde[i * lb + j] ^ t[j];
        }
    }
    hash_chall_2(p, chall_2, chall_1, d_tilde, sig);
    impl->verify(p, d, rec, pk, pk + p->owf_input_length, chall_2, a_tilde, a0, mem + ROUND64(own));
    faest_hash(p->lambda, FAEST_H2_3, expected, lb, chall_2, 3 * lb + 8, a0, lb, a_tilde,
               (size_t) (FAEST_D_ZK - 1) * lb, sig + p->off_ctr, 4, NULL, 0);
    ret = faest_verify_n(expected, chall_3, lb);
    free(base);
    return ret;
}
