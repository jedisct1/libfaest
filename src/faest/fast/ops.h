/* The faest_implementation entry points, most of them calling the copy of a template compiled for the lambda of the parameter set. */

#define FAST_BY_LAMBDA(L, F, ...) \
    do {                          \
        switch (L) {              \
        case 128:                 \
            F(128, __VA_ARGS__);  \
            break;                \
        case 192:                 \
            F(192, __VA_ARGS__);  \
            break;                \
        default:                  \
            F(256, __VA_ARGS__);  \
            break;                \
        }                         \
    } while (0)

static void
fast_prg_many(unsigned lambda, const uint8_t *const *keys, const uint32_t *tweaks, unsigned n,
              const uint8_t iv[16], uint8_t *out, size_t out_stride, size_t len)
{
    FAST_BY_LAMBDA(lambda, fast_prg_many_impl, keys, tweaks, n, iv, out, out_stride, len);
}

static FAEST_ALWAYS_INLINE void
fast_leaf_hash_one(const unsigned lambda, const uint8_t *uhash, const uint8_t *x, uint8_t *out)
{
    V        key[6], key_f[6], e[8], com[6];
    uint8_t  t[6 * 16 * LANES];
    unsigned i;

    for (i = 0; i < (3 * lambda / 8 + 15) / 16; i++) {
        uint8_t blk[16] = { 0 };

        memcpy(blk, uhash + 16 * i, 3 * lambda / 8 - 16 * i < 16 ? 3 * lambda / 8 - 16 * i : 16);
        key[i]   = V_BCAST128(blk);
        key_f[i] = V_XOR(key[i], V_SWAP64(key[i]));
    }
    for (i = 0; i < 8; i++) {
        e[i] = i < 4 * lambda / 128 ? V_BCAST128(x + 16 * i) : V_ZERO();
    }
    leaf_hash_lanes(lambda, key, key_f, e, com);
    for (i = 0; i < (3 * lambda / 8 + 15) / 16; i++) {
        V_STORE(t + 16 * LANES * i, com[i]);
        memcpy(out + 16 * i, t + 16 * LANES * i,
               3 * lambda / 8 - 16 * i < 16 ? 3 * lambda / 8 - 16 * i : 16);
    }
}

static void
fast_leaf_hash(unsigned lambda, const uint8_t *uhash, const uint8_t *x, uint8_t *out)
{
    FAST_BY_LAMBDA(lambda, fast_leaf_hash_one, uhash, x, out);
}

/* rijndael_encrypt_witness() with nb as a compile-time constant. */
static FAEST_ALWAYS_INLINE void
rijndael_encrypt_nb(const uint32_t *w, const unsigned nk, const unsigned nb, const uint8_t *in,
                    uint8_t *out, uint8_t *witness)
{
    if (nb == 4) {
        rijndael_encrypt_witness(w, nk, 4, in, out, witness);
    } else if (nb == 6) {
        rijndael_encrypt_witness(w, nk, 6, in, out, witness);
    } else {
        rijndael_encrypt_witness(w, nk, 8, in, out, witness);
    }
}

/* In EM mode, the public input is the cipher key and the secret key is the plaintext. */
static void
fast_owf(const faest_params *p, const uint8_t *key, const uint8_t *input, uint8_t *output)
{
    uint32_t w[120];
    unsigned i;

    if (p->em) {
        rijndael_expand_key(w, input, p->nk, p->nk);
        rijndael_encrypt_nb(w, p->nk, p->nk, key, output, NULL);
        for (i = 0; i < p->lambda_bytes; i++) {
            output[i] ^= key[i];
        }
        return;
    }
    rijndael_expand_key(w, key, p->nk, 4);
    for (i = 0; i < p->beta; i++) {
        uint8_t blk[16];

        memcpy(blk, input, 16);
        blk[0] ^= (uint8_t) i;
        rijndael_encrypt_nb(w, p->nk, 4, blk, output + 16 * i, NULL);
    }
    faest_memzero(w, sizeof w);
}

/* The key, the key schedule words computed with SubWord (none in EM mode), then the state after ShiftRows of the even rounds but the last. */
static void
fast_extend_witness(const faest_params *p, const uint8_t *key, const uint8_t *input, uint8_t *wit)
{
    const unsigned block_length = 4 * p->nst;
    uint32_t       w[120];
    uint8_t        out[32];
    unsigned       off, b;

    rijndael_expand_key(w, p->em ? input : key, p->nk, p->nst);
    memcpy(wit, key, p->lambda_bytes);
    off = p->lambda_bytes;
    if (!p->em) {
        unsigned word;

        for (word = p->nk; off < p->lke / 8; word++) {
            if (rijndael_ks_sub_word(word % p->nk, p->nk)) {
                store32_le(wit + off, w[word]);
                off += 4;
            }
        }
    }
    for (b = 0; b < p->beta; b++) {
        uint8_t blk[32];

        memcpy(blk, p->em ? key : input, block_length);
        blk[0] ^= (uint8_t) b;
        rijndael_encrypt_nb(w, p->nk, p->nst, blk, out, wit + off);
        off += (p->rounds / 2 - 1) * block_length;
    }
    /* In EM mode, w only depends on the public input. */
    if (!p->em) {
        faest_memzero(w, sizeof w);
    }
}

/* The work area holds a vole_work and its buffers, then the proof reuses it as a qs_work. */
#define VOLE_BUFFERS 8

/* In the order of the pointers in vole_layout(). */
static void
vole_sizes(const faest_params *p, size_t sizes[VOLE_BUFFERS])
{
    const size_t stride    = vole_row_stride(p);
    const size_t lb        = p->lambda_bytes;
    const size_t mid_nodes = ((size_t) 1 << (p->deep_level - 1 - CHUNK_LEVELS)) + 2 * BATCH;

    sizes[0] = p->delta_bits * stride;
    sizes[1] = p->delta_bits * stride;
    sizes[2] = p->tau * stride;
    sizes[3] = p->tau * stride * FOLD_ACC * LANES;
    sizes[4] = mid_nodes * lb;
    sizes[5] = STREAM_NODES * lb;
    sizes[6] = PLANES_BYTES(p);
    sizes[7] = p->tau * COM_WINDOW;
}

/* The total size of the first n buffers, each rounded up to 64 bytes. */
static size_t
vole_buffers_bytes(const faest_params *p, const unsigned n)
{
    size_t   sizes[VOLE_BUFFERS], off = 0;
    unsigned i;

    vole_sizes(p, sizes);
    for (i = 0; i < n; i++) {
        off += ROUND64(sizes[i]);
    }
    return off;
}

static void
vole_layout(const faest_params *p, vole_work *wk, uint8_t *area)
{
    uint8_t **const ptrs[VOLE_BUFFERS] = { &wk->columns, &wk->pending, &wk->u,      &wk->acc,
                                           &wk->mid,     &wk->stream,  &wk->planes, &wk->com };
    size_t          sizes[VOLE_BUFFERS], off = 0;
    unsigned        i;

    vole_sizes(p, sizes);
    for (i = 0; i < VOLE_BUFFERS; i++) {
        *ptrs[i] = area + off;
        off += ROUND64(sizes[i]);
    }
}

static size_t
work_bytes(const faest_params *p, const unsigned buffers)
{
    const size_t vole = ROUND64(sizeof(vole_work)) + vole_buffers_bytes(p, buffers);

    return vole > sizeof(qs_work) ? vole : sizeof(qs_work);
}

static size_t
fast_work_bytes(const faest_params *p)
{
    return work_bytes(p, VOLE_BUFFERS);
}

/* The commitments, last in the layout, are all revealed or recomputed by the verifier, so they don't need wiping. */
static size_t
fast_secret_work_bytes(const faest_params *p)
{
    return work_bytes(p, VOLE_BUFFERS - 1);
}

static vole_work *
vole_work_at(const faest_params *p, void *work)
{
    vole_work *wk = work;

    vole_layout(p, wk, (uint8_t *) work + ROUND64(sizeof(vole_work)));
    return wk;
}

static FAEST_NOINLINE void
fast_commit(const faest_params *p, const uint8_t *root, const uint8_t iv[16], uint8_t *c,
            uint8_t *c_mult, faest_commitment *out, void *work)
{
    vole_work *wk = vole_work_at(p, work);

    FAST_BY_LAMBDA(p->lambda, fast_commit_impl, p, root, iv, c, c_mult, out, wk);
}

static FAEST_NOINLINE void
fast_reconstruct(const faest_params *p, const uint8_t iv[16], const uint8_t *chall_3,
                 const uint8_t *opening, const uint8_t *c, const uint8_t *c_mult,
                 faest_reconstruction *out, void *work)
{
    vole_work *wk = vole_work_at(p, work);

    FAST_BY_LAMBDA(p->lambda, fast_reconstruct_impl, p, iv, chall_3, opening, c, c_mult, out, wk);
}

static FAEST_NOINLINE void
fast_vole_hash(const faest_params *p, const uint8_t *chall_1, const uint8_t *bits,
               const uint8_t *rows, const uint8_t masks[FAEST_N_MASK][FAEST_MAX_LAMBDA_BYTES],
               uint8_t *out)
{
    if (bits != NULL) {
        FAST_BY_LAMBDA(p->lambda, vole_hash_impl, 1, p, chall_1, bits, rows, masks, out);
    } else {
        FAST_BY_LAMBDA(p->lambda, vole_hash_impl, 0, p, chall_1, bits, rows, masks, out);
    }
}

static FAEST_NOINLINE void
fast_prove(const faest_params *p, const uint8_t *witness, const faest_commitment *com,
           const uint8_t *owf_in, const uint8_t *owf_out, const uint8_t *chall_2,
           uint8_t a[FAEST_D_ZK][FAEST_MAX_LAMBDA_BYTES], void *work)
{
    qs_work *wk = work;

    FAST_BY_LAMBDA(p->lambda, fast_prove_impl, p, witness, com, owf_in, owf_out, chall_2, a, wk);
}

static FAEST_NOINLINE void
fast_verify(const faest_params *p, const uint8_t *d, faest_reconstruction *rec,
            const uint8_t *owf_in, const uint8_t *owf_out, const uint8_t *chall_2,
            const uint8_t *a_tilde, uint8_t *a0, void *work)
{
    qs_work *wk = work;

    FAST_BY_LAMBDA(p->lambda, fast_verify_impl, p, d, rec, owf_in, owf_out, chall_2, a_tilde, a0,
                   wk);
}

static void
fast_field_mul(unsigned lambda, uint8_t *r, const uint8_t *a, const uint8_t *b)
{
    uint8_t ta[32] = { 0 }, tb[32] = { 0 };

    memcpy(ta, a, lambda / 8);
    memcpy(tb, b, lambda / 8);
    FAST_BY_LAMBDA(lambda, fe_mul_bytes, r, ta, tb);
}

#define FAST_IMPLEMENTATION(SYM, NAME)               \
    const faest_implementation SYM = {               \
        .name              = NAME,                   \
        .work_bytes        = fast_work_bytes,        \
        .secret_work_bytes = fast_secret_work_bytes, \
        .prg_many          = fast_prg_many,          \
        .leaf_hash         = fast_leaf_hash,         \
        .owf               = fast_owf,               \
        .extend_witness    = fast_extend_witness,    \
        .field_mul         = fast_field_mul,         \
        .commit            = fast_commit,            \
        .reconstruct       = fast_reconstruct,       \
        .vole_hash         = fast_vole_hash,         \
        .prove             = fast_prove,             \
        .verify            = fast_verify,            \
        .grind             = fast_grind,             \
    }
