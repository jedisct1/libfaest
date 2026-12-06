static void
fast_gate_hashes(const unsigned lambda, const faest_params *p, const uint8_t iv[16], vole_work *wk,
                 const size_t stride, const uint8_t *shift, uint16_t *h0, uint16_t *h1)
{
    uint8_t labels[FAEST_MAX_N_MULT][32] CRYPTO_ALIGN(32);

    fast_gate_labels(lambda, p, wk, stride, labels);
    lanes_gate_hashes(lambda, p, iv, (const uint8_t (*)[32]) labels, shift, h0, h1);
    /* Only the signer's labels are secret, and only the first n_mult are written. */
    if (shift != NULL) {
        faest_memzero(labels, p->n_mult * sizeof labels[0]);
    }
}

static FAEST_ALWAYS_INLINE void
fast_commit_impl(const unsigned lambda, const faest_params *p, const uint8_t *root,
                 const uint8_t iv[16], uint8_t *c, uint8_t *c_mult, faest_commitment *out,
                 vole_work *wk)
{
    const unsigned stride    = vole_row_stride(p);
    const unsigned ell_bytes = p->ell_bytes;
    unsigned       i, b;
    uint8_t        u_hi_all[16];
    uint64_t       residues[FAEST_N_MASK][4];
    uint64_t       gate_bits[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT)];
    uint64_t       gate_tags[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT)];
    uint16_t       h0[FAEST_MAX_N_MULT], h1[FAEST_MAX_N_MULT];
    const uint32_t mask_tweak = VOLE_TWEAK - 1;

    vole_pass(lambda, wk, p, iv, root, NULL, NULL, out->hcom);

    memcpy(out->leaf_hash_key, wk->leaf_hash_key, sizeof out->leaf_hash_key);
    memcpy(out->u, wk->u, ell_bytes);
    /* Locals, because stores through c could alias wk->u and p->ell_bytes as far as the compiler knows. */
    for (i = 1; i < p->tau; i++) {
        const uint8_t *u0 = wk->u, *ui = wk->u + (size_t) i * stride;
        uint8_t       *ci = c + (size_t) (i - 1) * ell_bytes;

        for (b = 0; b < ell_bytes; b++) {
            ci[b] = u0[b] ^ ui[b];
        }
    }
    /* The top bits of the masks do not come from the tree. */
    fast_prg_many_impl(lambda, &root, &mask_tweak, 1, iv, u_hi_all, sizeof u_hi_all,
                       (FAEST_N_MASK * p->w_grind + 7) / 8);
    faest_masks_u_bar(lambda, p, wk->u, stride, u_hi_all, out->u_bar);
    faest_tree_residues(p, wk->columns, stride, residues);
    fast_gate_inputs(lambda, p, out->u_bar, gate_bits);
    fast_planes(p, wk, stride);
    fast_gate_hashes(lambda, p, iv, wk, stride, wk->u, h0, h1);
    faest_gate_tags(p, h0, h1, gate_bits, gate_tags, c_mult);
    fast_masks_tags(lambda, p, residues, gate_tags, out->v_bar);
    fast_lift(lambda, p, wk, stride, out->v);
}

static FAEST_ALWAYS_INLINE void
fast_reconstruct_impl(const unsigned lambda, const faest_params *p, const uint8_t iv[16],
                      const uint8_t *chall_3, const uint8_t *opening, const uint8_t *c,
                      const uint8_t *c_mult, faest_reconstruction *out, vole_work *wk)
{
    const unsigned stride    = vole_row_stride(p);
    const unsigned ell_bytes = p->ell_bytes;
    unsigned       i, d, b;
    uint16_t       hidden[FAEST_MAX_TAU];
    uint64_t       delta_prime[4];
    uint64_t       residues[FAEST_N_MASK][4];
    uint64_t       gate_keys[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT)];
    uint16_t       h[FAEST_MAX_N_MULT];

    faest_decode_challenge(p, chall_3, hidden);
    faest_paths_init(p, hidden, &wk->paths);
    revealed_init(p, &wk->paths, opening, &wk->rv);
    faest_delta(lambda, p, chall_3, delta_prime, out->delta);

    vole_pass(lambda, wk, p, iv, NULL, hidden, opening, out->hcom);

    /* q_l = v_l + h_l (u_i + c_i) cancels the hidden leaf, and gives every vector the u of the first one. */
    for (i = 0; i < p->tau; i++) {
        const unsigned base  = faest_column_offset(p, i);
        const unsigned depth = faest_depth(p, i);
        uint8_t       *u     = wk->u + (size_t) i * stride;

        if (i > 0) {
            const uint8_t *ci = c + (size_t) (i - 1) * ell_bytes;

            for (b = 0; b < ell_bytes; b++) {
                u[b] ^= ci[b];
            }
        }
        for (d = 0; d < depth; d++) {
            uint8_t *col = wk->columns + (size_t) (base + d) * stride;

            if (!((hidden[i] >> d) & 1)) {
                continue;
            }
            for (b = 0; b < stride; b += 16 * LANES) {
                V_STORE(col + b, V_XOR(V_LOAD(col + b), V_LOAD(u + b)));
            }
        }
    }
    faest_tree_residues(p, wk->columns, stride, residues);
    fast_planes(p, wk, stride);
    fast_gate_hashes(lambda, p, iv, wk, stride, NULL, h, NULL);
    faest_gate_keys(p, h, delta_prime, c_mult, gate_keys);
    fast_masks_tags(lambda, p, residues, gate_keys, out->q_bar);
    fast_lift(lambda, p, wk, stride, out->q);
}
