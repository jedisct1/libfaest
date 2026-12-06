/* The QuickSilver prover and verifier, on top of qs_run(). */

static FAEST_ALWAYS_INLINE void
fast_prove_impl(const unsigned lambda, const faest_params *p, const uint8_t *witness,
                const faest_commitment *com, const uint8_t *owf_in, const uint8_t *owf_out,
                const uint8_t *chall_2, uint8_t a_out[FAEST_D_ZK][FAEST_MAX_LAMBDA_BYTES],
                qs_work *wk)
{
    const unsigned lb = lambda / 8;
    uint8_t        a[FAEST_D_ZK][32];
    unsigned       j, i;

    qs_run(lambda, wk, p, 1, witness, com->v, owf_in, owf_out, chall_2, NULL, a);
    for (j = 0; j < FAEST_D_ZK; j++) {
        for (i = 0; i < lb; i++) {
            uint8_t m;

            if (j == 0) {
                m = com->v_bar[0][i];
            } else if (j < FAEST_D_ZK - 1) {
                m = com->u_bar[j - 1][i] ^ com->v_bar[j][i];
            } else {
                m = com->u_bar[FAEST_D_ZK - 2][i];
            }
            a_out[j][i] = a[j][i] ^ m;
        }
    }
    /* The caller wipes wk, which also holds witness data. */
    faest_memzero(a, sizeof a);
}

static FAEST_ALWAYS_INLINE void
fast_verify_impl(const unsigned lambda, const faest_params *p, const uint8_t *d,
                 faest_reconstruction *rec, const uint8_t *owf_in, const uint8_t *owf_out,
                 const uint8_t *chall_2, const uint8_t *a_tilde, uint8_t *a0_out, qs_work *wk)
{
    const unsigned lb = lambda / 8;
    uint8_t        a[FAEST_D_ZK][32], pw[32], t[32], acc[32];
    uint64_t       delta_w[4];
    unsigned       i, j;

    /* q_i += d_i delta, with a mask because a branch on the random bits of d would mispredict half the time. */
    for (j = 0; j < lb / 8; j++) {
        delta_w[j] = load64_le(rec->delta + 8 * j);
    }
    for (i = 0; i < p->ell; i++) {
        const uint64_t mask = (uint64_t) 0 - get_bit(d, i);
        uint8_t       *k    = rec->q + (size_t) i * lb;

        for (j = 0; j < lb / 8; j++) {
            store64_le(k + 8 * j, load64_le(k + 8 * j) ^ (delta_w[j] & mask));
        }
    }
    qs_run(lambda, wk, p, 0, NULL, rec->q, owf_in, owf_out, chall_2, rec->delta, a);
    /* a_0 = a[0] + sum_j q_bar[j] delta^j + sum_j a_tilde[j] delta^(j + 1), for j < FAEST_D_ZK - 1. */
    memset(acc, 0, sizeof acc);
    memcpy(acc, a[0], lb);
    fe_add_bytes(lambda, acc, rec->q_bar[0]);
    memset(pw, 0, sizeof pw);
    memcpy(pw, rec->delta, lb);
    for (j = 0; j < FAEST_D_ZK - 1; j++) {
        if (j + 1 < FAEST_D_ZK - 1) {
            fe_mul_bytes(lambda, t, rec->q_bar[j + 1], pw);
            fe_add_bytes(lambda, acc, t);
        }
        fe_mul_bytes(lambda, t, a_tilde + j * lb, pw);
        fe_add_bytes(lambda, acc, t);
        fe_mul_bytes(lambda, pw, pw, rec->delta);
    }
    memcpy(a0_out, acc, lb);
}
