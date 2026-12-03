/* The portable implementation, written for clarity: the fast implementations are tested against it. */

#include "../common/common.h"
#include "implementations.h"
#include "bits.h"
#include "gf.h"
#include "keccak.h"
#include "soft_aes.h"
#include "vole_common.h"

static FAEST_ALWAYS_INLINE void
prg_impl(unsigned lambda, const uint8_t *key, const uint8_t iv[16], uint32_t tweak, uint8_t *out,
         size_t len, const int vartime)
{
    uint32_t     w[60];
    SoftAesBlock rk[15];
    unsigned     nk = lambda / 32, rounds = nk + 6, r;
    uint32_t     counter;

    soft_expand_key(w, key, nk, 4, vartime);
    for (r = 0; r <= rounds; r++) {
        rk[r].w0 = w[4 * r], rk[r].w1 = w[4 * r + 1], rk[r].w2 = w[4 * r + 2],
        rk[r].w3 = w[4 * r + 3];
    }
    for (counter = 0; len > 0; counter++) {
        uint8_t      block[16];
        SoftAesBlock b;
        size_t       n = len < 16 ? len : 16;

        memcpy(block, iv, 16);
        store32_le(block, load32_le(iv) + counter);
        store32_le(block + 12, load32_le(iv + 12) + tweak);
        b = softaes_block_load(block);
        if (vartime) {
            b = softaes_encrypt_vartime(b, rk, rounds);
        } else {
            b = softaes_block_xor(b, rk[0]);
            for (r = 1; r < rounds; r++) {
                b = softaes_block_encrypt(b, rk[r]);
            }
            b = softaes_block_encryptlast(b, rk[rounds]);
        }
        softaes_block_store(block, b);
        memcpy(out, block, n);
        out += n;
        len -= n;
    }
}

/* Each branch gets its own inlined copy, so the constant-time AES doesn't pay for the choice. */
static void
prg(unsigned lambda, const uint8_t *key, const uint8_t iv[16], uint32_t tweak, uint8_t *out,
    size_t len, const int vartime)
{
    if (vartime) {
        prg_impl(lambda, key, iv, tweak, out, len, 1);
    } else {
        prg_impl(lambda, key, iv, tweak, out, len, 0);
    }
}

static void
soft_owf(const faest_params *p, const uint8_t *key, const uint8_t *input, uint8_t *output)
{
    uint32_t w[120];
    unsigned i;

    if (p->em) {
        soft_expand_key(w, input, p->nk, p->nk, 0);
        memcpy(output, key, p->lambda_bytes);
        soft_rijndael_encrypt(w, p->nk, p->nk, output);
        for (i = 0; i < p->lambda_bytes; i++) {
            output[i] ^= key[i];
        }
        return;
    }
    soft_expand_key(w, key, p->nk, 4, 0);
    for (i = 0; i < p->beta; i++) {
        memcpy(output + 16 * i, input, 16);
        output[16 * i] ^= (uint8_t) i;
        soft_rijndael_encrypt(w, p->nk, 4, output + 16 * i);
    }
    faest_memzero(w, sizeof w);
}

static void
soft_extend_witness(const faest_params *p, const uint8_t *key, const uint8_t *input, uint8_t *wit)
{
    uint32_t w[120];
    unsigned off = 0, block_length = 4 * p->nst, b;

    soft_expand_key(w, p->em ? input : key, p->nk, p->nst, 0);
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
        uint8_t  state[32];
        unsigned round;

        memcpy(state, p->em ? key : input, block_length);
        if (b == 1) {
            state[0] ^= 1;
        }
        soft_add_round_key(state, w, p->nst, 0);
        for (round = 1; round < p->rounds - 1; round++) {
            soft_sub_bytes(state, block_length);
            soft_shift_rows(state, p->nst);
            if (round % 2 == 0) {
                memcpy(wit + off, state, block_length);
                off += block_length;
            }
            if (round == p->rounds - 2) {
                break;
            }
            soft_mix_columns(state, p->nst);
            soft_add_round_key(state, w, p->nst, round);
        }
    }
    /* In FAEST-EM, w only holds the schedule of the public input. */
    if (!p->em) {
        faest_memzero(w, sizeof w);
    }
}

static void
soft_field_mul(unsigned lambda, uint8_t *r, const uint8_t *a, const uint8_t *b)
{
    fe_store(lambda, r, fe_mul(lambda, fe_load(lambda, a), fe_load(lambda, b)));
}

static void
leaf_hash(unsigned lambda, const uint64_t *uhash, const uint8_t *x, uint8_t *out)
{
    unsigned n = lambda / 64, i;
    uint64_t sd[4], p[16];

    for (i = 0; i < n; i++) {
        sd[i] = load64_le(x + 8 * i);
    }
    gf_mul_poly(p, sd, n, uhash, 3 * n);
    gf_reduce_limbs(p, 3 * n, n, gf_modulus(3 * lambda));
    for (i = 0; i < 3 * n; i++) {
        store64_le(out + 8 * i, p[i] ^ load64_le(x + lambda / 8 + 8 * i));
    }
}

static void
soft_prg_many(unsigned lambda, const uint8_t *const *keys, const uint32_t *tweaks, unsigned n,
              const uint8_t iv[16], uint8_t *out, size_t out_stride, size_t len)
{
    unsigned i;

    for (i = 0; i < n; i++) {
        prg(lambda, keys[i], iv, tweaks[i], out + i * out_stride, len, 0);
    }
}

static void
soft_leaf_hash(unsigned lambda, const uint8_t *uhash, const uint8_t *x, uint8_t *out)
{
    uint64_t w[12];
    unsigned i;

    for (i = 0; i < 3 * lambda / 64; i++) {
        w[i] = load64_le(uhash + 8 * i);
    }
    leaf_hash(lambda, w, x, out);
}

/* Walks the seed tree in leaf order, caching one expansion per level. */
typedef struct tree_walk {
    const faest_params *p;
    const uint8_t      *iv;
    const uint8_t      *root;
    /* Receiver only. */
    const faest_paths *paths;
    const uint8_t     *opening;
    /* Set for the receiver only: its seeds all come from the public opening. */
    int      vartime;
    uint32_t cached_parent[20];
    uint8_t  children[20][64];
} tree_walk;

static int
paths_marked_index(const faest_paths *paths, uint32_t node)
{
    unsigned lo = 0, hi = paths->marked_count;

    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;

        if (paths->marked[mid] < node) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo < paths->marked_count && paths->marked[lo] == node ? (int) lo : -1;
}

static int
paths_revealed_index(const faest_paths *paths, uint32_t parent)
{
    unsigned lo = 0, hi = paths->parents_count;

    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;

        if (paths->parents[mid] > parent) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo < paths->parents_count && paths->parents[lo] == parent ? (int) lo : -1;
}

static void
tree_node(tree_walk *t, uint32_t node, uint8_t *out)
{
    const faest_params *p = t->p;
    unsigned            level;
    uint32_t            parent;

    if (node == 0) {
        if (t->root != NULL) {
            memcpy(out, t->root, p->lambda_bytes);
        } else {
            memset(out, 0, p->lambda_bytes);
        }
        return;
    }
    parent = (node - 1) / 2;
    if (t->paths != NULL && paths_marked_index(t->paths, node) < 0 &&
        paths_marked_index(t->paths, parent) >= 0) {
        int at = paths_revealed_index(t->paths, parent);

        memcpy(out, t->opening + p->tau * p->com_length + (size_t) at * p->lambda_bytes,
               p->lambda_bytes);
        return;
    }
    level = log2_u32(node + 1);
    if (t->cached_parent[level] != parent) {
        uint8_t key[32];

        tree_node(t, parent, key);
        prg(p->lambda, key, t->iv, parent, t->children[level], 2 * p->lambda_bytes, t->vartime);
        t->cached_parent[level] = parent;
    }
    memcpy(out, t->children[level] + ((node - 1) % 2) * p->lambda_bytes, p->lambda_bytes);
}

typedef struct vole_pass {
    const faest_params *p;
    uint8_t (*columns)[MAX_ROW];
    /* Per level of each vector, the sum of a left subtree waiting for its right sibling. */
    uint8_t (*pending)[MAX_ROW];
    /* Sender only. */
    uint8_t (*u)[MAX_ROW];
    /* Receiver only. */
    const uint16_t  *hidden;
    uint8_t          leaf_hash_key[3 * FAEST_MAX_LAMBDA_BYTES];
    unsigned         counts[FAEST_MAX_TAU];
    faest_hash_state sponges[FAEST_MAX_TAU];
} vole_pass;

/* ConvertToVOLE, one leaf at a time. */
static void
fold(vole_pass *v, unsigned i, const uint8_t *r)
{
    const faest_params *p     = v->p;
    unsigned            base  = faest_column_offset(p, i);
    unsigned            depth = faest_depth(p, i);
    uint8_t             cur[MAX_ROW];
    unsigned            j = v->counts[i], level = 0, b;

    memcpy(cur, r, MAX_ROW);
    while (j & 1) {
        const uint8_t *left   = v->pending[base + level];
        uint8_t       *column = v->columns[base + level];
        /* Where its hidden index has this bit set, the receiver takes the left half, which leaves out the hidden leaf. */
        int take_left = v->hidden != NULL && ((v->hidden[i] >> level) & 1);

        for (b = 0; b < MAX_ROW; b++) {
            column[b] ^= take_left ? left[b] : cur[b];
            cur[b] ^= left[b];
        }
        j >>= 1;
        level++;
    }
    if (level < depth) {
        memcpy(v->pending[base + level], cur, MAX_ROW);
    } else if (v->u != NULL) {
        memcpy(v->u[i], cur, MAX_ROW);
    }
    v->counts[i]++;
}

static void
vole_run(vole_pass *v, tree_walk *t, const uint8_t *iv)
{
    const faest_params *p = v->p;
    uint64_t            uhash[12];
    unsigned            pos, i;

    if (!p->em) {
        faest_hash(p->lambda, FAEST_H0, v->leaf_hash_key, 3 * p->lambda_bytes, iv, 16, NULL, 0,
                   NULL, 0, NULL, 0, NULL, 0);
        for (i = 0; i < 3 * p->lambda / 64; i++) {
            uhash[i] = load64_le(v->leaf_hash_key + 8 * i);
        }
    }
    for (i = 0; i < p->tau; i++) {
        faest_hash_init(&v->sponges[i], p->lambda);
        v->counts[i] = 0;
    }
    for (i = 0; i < 20; i++) {
        t->cached_parent[i] = 0xffffffff;
    }
    for (pos = 0; pos < p->leaves; pos++) {
        uint32_t node = p->first_leaf + pos;
        uint8_t  key[32], buf[128], com[96], sd[32];
        uint8_t  row[MAX_ROW] = { 0 };

        i = faest_vector_of(p, pos);
        tree_node(t, node, key);
        if (p->em) {
            prg(p->lambda, key, iv, faest_leaf_tweak(p, i), com, p->com_length, t->vartime);
            memcpy(sd, key, p->lambda_bytes);
        } else {
            prg(p->lambda, key, iv, faest_leaf_tweak(p, i), buf, 4 * p->lambda_bytes, t->vartime);
            leaf_hash(p->lambda, uhash, buf, com);
            memcpy(sd, buf, p->lambda_bytes);
        }
        prg(p->lambda, sd, iv, VOLE_TWEAK + i, row, (p->ell_hat_bytes + 15) & ~15u, t->vartime);
        if (v->hidden != NULL && node == faest_pos_in_tree(p, i, v->hidden[i])) {
            static const uint8_t zero[MAX_ROW];

            faest_hash_update(&v->sponges[i], t->opening + i * p->com_length, p->com_length);
            fold(v, i, zero);
        } else {
            faest_hash_update(&v->sponges[i], com, p->com_length);
            fold(v, i, row);
        }
    }
}

static void
vole_finish(vole_pass *v, uint8_t *hcom)
{
    const faest_params *p = v->p;
    uint8_t             h[FAEST_MAX_TAU * 64];
    unsigned            i;

    for (i = 0; i < p->tau; i++) {
        faest_hash_final(&v->sponges[i], FAEST_H1);
        faest_hash_squeeze(&v->sponges[i], h + i * 2 * p->lambda_bytes, 2 * p->lambda_bytes);
    }
    faest_hash(p->lambda, FAEST_H1, hcom, 2 * p->lambda_bytes, h, p->tau * 2 * p->lambda_bytes,
               NULL, 0, NULL, 0, NULL, 0, NULL, 0);
}

typedef struct soft_vole_work {
    uint8_t     columns[FAEST_MAX_DELTA_BITS][MAX_ROW];
    uint8_t     pending[FAEST_MAX_DELTA_BITS][MAX_ROW];
    uint8_t     lifted[FAEST_MAX_DELTA_BITS][MAX_ROW];
    uint8_t     u[FAEST_MAX_TAU][MAX_ROW];
    tree_walk   tree;
    vole_pass   pass;
    faest_paths paths;
} soft_vole_work;

static void
gate_hashes(const faest_params *p, const uint8_t iv[16], const uint8_t *columns, size_t stride,
            const uint8_t *shift, uint16_t *h0, uint16_t *h1)
{
    unsigned dw = WORDS(p->delta_bits), e, c, b;

    for (e = 0; e < p->n_mult; e++) {
        const uint64_t *g = p->tables->g + e * dw;
        uint8_t         msg[20 + 32], out[8];

        memcpy(msg, iv, 16);
        store32_le(msg + 16, e);
        memset(msg + 20, 0, p->lambda_bytes);
        for (c = 0; c < p->delta_bits; c++) {
            if ((g[c / 64] >> (c % 64)) & 1) {
                for (b = 0; b < p->lambda_bytes; b++) {
                    msg[20 + b] ^= columns[c * stride + b];
                }
            }
        }
        faest_hash(p->lambda, FAEST_H5, out, 8, msg, 20 + p->lambda_bytes, NULL, 0, NULL, 0, NULL,
                   0, NULL, 0);
        h0[e] = (uint16_t) (load64_le(out) & ((1u << FAEST_N_MASK) - 1));
        if (shift != NULL) {
            for (b = 0; b < p->lambda_bytes; b++) {
                msg[20 + b] ^= shift[b];
            }
            faest_hash(p->lambda, FAEST_H5, out, 8, msg, 20 + p->lambda_bytes, NULL, 0, NULL, 0,
                       NULL, 0, NULL, 0);
            h1[e] = (uint16_t) (load64_le(out) & ((1u << FAEST_N_MASK) - 1));
        }
    }
}

static void
lift_rows(const faest_params *p, const uint8_t *columns, size_t stride, uint8_t *rows,
          uint8_t lifted[FAEST_MAX_DELTA_BITS][MAX_ROW])
{
    unsigned dw = WORDS(p->delta_bits), r, c, bit, b;

    memset(lifted, 0, FAEST_MAX_DELTA_BITS * MAX_ROW);
    for (bit = 0; bit < p->delta_bits; bit++) {
        for (c = 0; c < p->delta_bits; c++) {
            if ((p->tables->w_crt[bit * dw + c / 64] >> (c % 64)) & 1) {
                for (b = 0; b < (p->ell + 7) / 8; b++) {
                    lifted[bit][b] ^= columns[c * stride + b];
                }
            }
        }
    }
    for (r = 0; r < p->ell; r++) {
        uint8_t *out = rows + (size_t) r * p->lambda_bytes;

        memset(out, 0, p->lambda_bytes);
        for (bit = 0; bit < p->delta_bits; bit++) {
            out[bit / 8] |= (uint8_t) (get_bit(lifted[bit], r) << (bit % 8));
        }
    }
}

static void
soft_commit(const faest_params *p, const uint8_t *root, const uint8_t iv[16], uint8_t *c,
            uint8_t *c_mult, faest_commitment *out, void *work)
{
    soft_vole_work *wk = work;
    unsigned        i, b;
    uint8_t         u_hi_all[16];
    uint64_t        residues[FAEST_N_MASK][4];
    uint64_t        gate_bits[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT)];
    uint64_t        gate_tags[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT)];
    uint16_t        h0[FAEST_MAX_N_MULT], h1[FAEST_MAX_N_MULT];

    memset(wk, 0, sizeof *wk);
    wk->tree.p       = p;
    wk->tree.iv      = iv;
    wk->tree.root    = root;
    wk->pass.p       = p;
    wk->pass.columns = wk->columns;
    wk->pass.pending = wk->pending;
    wk->pass.u       = wk->u;
    vole_run(&wk->pass, &wk->tree, iv);
    vole_finish(&wk->pass, out->hcom);

    memcpy(out->leaf_hash_key, wk->pass.leaf_hash_key, sizeof out->leaf_hash_key);
    memcpy(out->u, wk->u[0], p->ell_bytes);
    for (i = 1; i < p->tau; i++) {
        for (b = 0; b < p->ell_bytes; b++) {
            c[(i - 1) * p->ell_bytes + b] = wk->u[0][b] ^ wk->u[i][b];
        }
    }

    /* The top bits of the masks come from their own PRG stream, not from the tree. */
    prg(p->lambda, root, iv, VOLE_TWEAK - 1, u_hi_all, (FAEST_N_MASK * p->w_grind + 7) / 8, 0);
    faest_masks_u_bar(p->lambda, p, wk->u[0], MAX_ROW, u_hi_all, out->u_bar);

    faest_tree_residues(p, &wk->columns[0][0], MAX_ROW, residues);
    faest_gate_inputs(p->lambda, p, out->u_bar, gate_bits);
    gate_hashes(p, iv, &wk->columns[0][0], MAX_ROW, wk->u[0], h0, h1);
    faest_gate_tags(p, h0, h1, gate_bits, gate_tags, c_mult);
    faest_masks_tags(p, residues, gate_tags, out->v_bar);
    lift_rows(p, &wk->columns[0][0], MAX_ROW, out->v, wk->lifted);
}

static void
soft_reconstruct(const faest_params *p, const uint8_t iv[16], const uint8_t *chall_3,
                 const uint8_t *opening, const uint8_t *c, const uint8_t *c_mult,
                 faest_reconstruction *out, void *work)
{
    soft_vole_work *wk = work;
    unsigned        i, d, b;
    uint16_t        hidden[FAEST_MAX_TAU];
    uint64_t        delta_prime[4];
    uint64_t        residues[FAEST_N_MASK][4];
    uint64_t        gate_keys[FAEST_N_MASK][WORDS(FAEST_MAX_N_MULT)];
    uint16_t        h[FAEST_MAX_N_MULT];

    memset(wk, 0, sizeof *wk);
    faest_decode_challenge(p, chall_3, hidden);
    faest_paths_init(p, hidden, &wk->paths);
    faest_delta(p->lambda, p, chall_3, delta_prime, out->delta);

    wk->tree.p       = p;
    wk->tree.iv      = iv;
    wk->tree.paths   = &wk->paths;
    wk->tree.opening = opening;
    wk->tree.vartime = 1;
    wk->pass.p       = p;
    wk->pass.columns = wk->columns;
    wk->pass.pending = wk->pending;
    wk->pass.hidden  = hidden;
    vole_run(&wk->pass, &wk->tree, iv);
    vole_finish(&wk->pass, out->hcom);

    for (i = 1; i < p->tau; i++) {
        unsigned base = faest_column_offset(p, i);

        for (d = 0; d < faest_depth(p, i); d++) {
            if ((hidden[i] >> d) & 1) {
                for (b = 0; b < p->ell_bytes; b++) {
                    wk->columns[base + d][b] ^= c[(i - 1) * p->ell_bytes + b];
                }
            }
        }
    }
    faest_tree_residues(p, &wk->columns[0][0], MAX_ROW, residues);
    gate_hashes(p, iv, &wk->columns[0][0], MAX_ROW, NULL, h, NULL);
    faest_gate_keys(p, h, delta_prime, c_mult, gate_keys);
    faest_masks_tags(p, residues, gate_keys, out->q_bar);
    lift_rows(p, &wk->columns[0][0], MAX_ROW, out->q, wk->lifted);
}

static void
soft_vole_hash(const faest_params *p, const uint8_t *chall_1, const uint8_t *bits,
               const uint8_t *rows, const uint8_t masks[FAEST_N_MASK][FAEST_MAX_LAMBDA_BYTES],
               uint8_t *out)
{
    unsigned L = p->lambda, lb = p->lambda_bytes, i, k, j;
    fe       r[4], z[5], y[5];

    for (i = 0; i < 4; i++) {
        r[i] = fe_load(L, chall_1 + i * lb);
        z[i] = fe_load(L, chall_1 + (4 + i) * lb);
    }
    z[4] = fe_from_u64(load64_le(chall_1 + 8 * lb));
    for (k = 0; k < 5; k++) {
        y[k] = fe_zero();
    }
    for (i = 0; i < p->ell; i++) {
        fe x = bits != NULL ? fe_from_u64(get_bit(bits, i)) : fe_load(L, rows + (size_t) i * lb);

        for (k = 0; k < 5; k++) {
            y[k] = fe_add(fe_mul(L, y[k], z[k]), x);
        }
    }
    for (j = 0; j < FAEST_D_ZK - 1; j++) {
        fe x = fe_load(L, masks[j]);

        for (k = 0; k < 5; k++) {
            y[k] = fe_add(fe_mul(L, y[k], z[k]), x);
        }
    }
    for (i = 0; i < 4; i++) {
        fe h =
            fe_add(fe_add(fe_mul(L, r[i], y[0]), y[i + 1]), fe_load(L, masks[FAEST_D_ZK - 1 + i]));

        fe_store(L, out + i * lb, h);
    }
}

#define MAX_STREAMS FAEST_D_ZK

typedef struct qs {
    const faest_params *p;
    unsigned            L;
    int                 proving;
    fe                  r0, r1, z[2];
    unsigned            streams;
    fe                  h[MAX_STREAMS][2];
    /* Verifier only: delta^(i + 1). */
    fe delta_pow[FAEST_D_ZK];
    fe alpha[7];
    fe conj_powers[8][7];
    fe sbox_c[9];
    fe sbox_pair_bits[4][8];
} qs;

/*
 * The prover's commitments are polynomials of degree up to 7, lowest coefficient first, whose top coefficient is the value.
 * The verifier only keeps c[0], their evaluation at delta.
 */
typedef struct poly {
    fe c[8];
} poly;

typedef struct qbits {
    uint8_t val;
    fe      tags[8];
} qbits;

/* The image of the AES byte 0x02 in GF(2^lambda), for lambda = 128, 192 and 256 (spec appendix A.1). */
static const char *const alpha_hex[3] = {
    "0dce6055ace83fa11c9a97a955853d05",
    "6397386fd5a3c8cceabd6e966cd765e662366b0e14c80b31",
    "e7fede0b42889796674e47a0388dd6be6ae1f1f8459822df3358c920cfa8c904",
};

static fe
fe_from_hex(unsigned L, const char *hex)
{
    uint8_t  bytes[32];
    unsigned i;

    for (i = 0; i < L / 8; i++) {
        unsigned hi = (unsigned) hex[2 * i], lo = (unsigned) hex[2 * i + 1];

        hi       = hi <= '9' ? hi - '0' : hi - 'a' + 10;
        lo       = lo <= '9' ? lo - '0' : lo - 'a' + 10;
        bytes[i] = (uint8_t) (hi << 4 | lo);
    }
    return fe_load(L, bytes);
}

static fe
from_byte_public(const qs *q, uint8_t x)
{
    fe       r = (x & 1) ? fe_one() : fe_zero();
    unsigned i;

    for (i = 1; i < 8; i++) {
        if ((x >> i) & 1) {
            r = fe_add(r, q->alpha[i - 1]);
        }
    }
    return r;
}

static void
qs_init(qs *q, const faest_params *p, int proving, const uint8_t *seed)
{
    static const uint8_t sbox_bytes[9] = { 0x05, 0x09, 0xf9, 0x25, 0xf4, 0x01, 0xb5, 0x8f, 0x63 };
    unsigned             L = p->lambda, lb = p->lambda_bytes, i, j, b;

    memset(q, 0, sizeof *q);
    q->p        = p;
    q->L        = L;
    q->proving  = proving;
    q->streams  = proving ? FAEST_D_ZK : 1;
    q->r0       = fe_load(L, seed);
    q->r1       = fe_load(L, seed + lb);
    q->z[0]     = fe_load(L, seed + 2 * lb);
    q->z[1]     = fe_from_u64(load64_le(seed + 3 * lb));
    q->alpha[0] = fe_from_hex(L, alpha_hex[L / 64 - 2]);
    for (i = 1; i < 7; i++) {
        q->alpha[i] = fe_mul(L, q->alpha[i - 1], q->alpha[0]);
    }
    for (i = 0; i < 7; i++) {
        q->conj_powers[0][i] = q->alpha[i];
    }
    for (j = 1; j < 8; j++) {
        for (i = 0; i < 7; i++) {
            q->conj_powers[j][i] = fe_sq(L, q->conj_powers[j - 1][i]);
        }
    }
    for (i = 0; i < 9; i++) {
        q->sbox_c[i] = from_byte_public(q, sbox_bytes[i]);
    }
    for (i = 0; i < 4; i++) {
        for (b = 0; b < 8; b++) {
            fe high = b == 0 ? fe_one() : q->conj_powers[2 * i + 1][b - 1];
            fe low  = b == 0 ? fe_one() : q->conj_powers[2 * i][b - 1];

            q->sbox_pair_bits[i][b] =
                fe_add(fe_mul(L, q->sbox_c[2 * i], high), fe_mul(L, q->sbox_c[2 * i + 1], low));
        }
    }
}

static void
qs_update(qs *q, const fe *v)
{
    unsigned s, k;

    for (s = 0; s < q->streams; s++) {
        for (k = 0; k < 2; k++) {
            q->h[s][k] = fe_add(fe_mul(q->L, q->h[s][k], q->z[k]), v[s]);
        }
    }
}

/* A degree-2 constraint raised to degree 7: only coefficients 5 and 6 are non-zero. */
static void
qs_update_top2(qs *q, fe a, fe b)
{
    fe       all[MAX_STREAMS];
    unsigned s;

    for (s = 0; s < q->streams; s++) {
        all[s] = fe_zero();
    }
    all[q->streams - 2] = a;
    all[q->streams - 1] = b;
    qs_update(q, all);
}

static fe
qs_conjugate(const qs *q, const fe *x, unsigned j)
{
    fe       r = x[0];
    unsigned i;

    for (i = 1; i < 8; i++) {
        r = fe_add(r, fe_mul(q->L, x[i], q->conj_powers[j][i - 1]));
    }
    return r;
}

static fe
from_byte_conjugate(const qs *q, uint8_t b, unsigned j)
{
    fe       r = fe_from_u64(b & 1);
    unsigned i;

    for (i = 1; i < 8; i++) {
        r = fe_add(r, fe_mul_bit(q->conj_powers[j][i - 1], b >> i));
    }
    return r;
}

static poly
p_zero(void)
{
    poly r;

    memset(&r, 0, sizeof r);
    return r;
}

static poly
p_add(const qs *q, poly a, poly b)
{
    unsigned i;

    for (i = 0; i < (q->proving ? 8u : 1u); i++) {
        a.c[i] = fe_add(a.c[i], b.c[i]);
    }
    return a;
}

static poly
p_mul(const qs *q, poly a, unsigned da, poly b, unsigned db)
{
    poly     r = p_zero();
    unsigned i, j;

    if (!q->proving) {
        r.c[0] = fe_mul(q->L, a.c[0], b.c[0]);
        return r;
    }
    for (i = 0; i <= da; i++) {
        for (j = 0; j <= db; j++) {
            r.c[i + j] = fe_add(r.c[i + j], fe_mul(q->L, a.c[i], b.c[j]));
        }
    }
    return r;
}

static poly
p_scale(const qs *q, poly a, fe c)
{
    unsigned i;

    for (i = 0; i < (q->proving ? 8u : 1u); i++) {
        a.c[i] = fe_mul(q->L, a.c[i], c);
    }
    return a;
}

static poly
p_linear(fe tag, fe val)
{
    poly r = p_zero();

    r.c[0] = tag;
    r.c[1] = val;
    return r;
}

static void
qb_load(const qs *q, qbits *r, const uint8_t *w_bytes, const uint8_t *tags, unsigned i)
{
    unsigned b, lb = q->p->lambda_bytes;

    r->val = q->proving ? w_bytes[i] : 0;
    for (b = 0; b < 8; b++) {
        r->tags[b] = fe_load(q->L, tags + (size_t) (8 * i + b) * lb);
    }
}

static void
qb_constant(const qs *q, qbits *r, uint8_t c)
{
    unsigned i;

    r->val = c;
    for (i = 0; i < 8; i++) {
        r->tags[i] = q->proving ? fe_zero() : fe_mul_bit(q->delta_pow[0], c >> i);
    }
}

static void
qb_xor(qbits *r, const qbits *a, const qbits *b)
{
    unsigned i;

    r->val = a->val ^ b->val;
    for (i = 0; i < 8; i++) {
        r->tags[i] = fe_add(a->tags[i], b->tags[i]);
    }
}

static void
qb_xor_constant(const qs *q, qbits *r, const qbits *a, uint8_t c)
{
    unsigned i;

    r->val = a->val ^ c;
    for (i = 0; i < 8; i++) {
        r->tags[i] =
            q->proving ? a->tags[i] : fe_add(a->tags[i], fe_mul_bit(q->delta_pow[0], c >> i));
    }
}

static void
qb_inverse_affine(const qs *q, qbits *r, const qbits *x)
{
    unsigned i;
    uint8_t  v = x->val;

    r->val =
        (uint8_t) (((v << 1) | (v >> 7)) ^ ((v << 3) | (v >> 5)) ^ ((v << 6) | (v >> 2)) ^ 0x05);
    for (i = 0; i < 8; i++) {
        r->tags[i] =
            fe_add(fe_add(x->tags[(i + 7) % 8], x->tags[(i + 5) % 8]), x->tags[(i + 2) % 8]);
    }
    if (!q->proving) {
        r->tags[0] = fe_add(r->tags[0], q->delta_pow[0]);
        r->tags[2] = fe_add(r->tags[2], q->delta_pow[0]);
    }
}

static void
qb_xtime(qbits *r, const qbits *a)
{
    const fe *t = a->tags;

    r->val     = aes_xtime(a->val);
    r->tags[0] = t[7];
    r->tags[1] = fe_add(t[0], t[7]);
    r->tags[2] = t[1];
    r->tags[3] = fe_add(t[2], t[7]);
    r->tags[4] = fe_add(t[3], t[7]);
    r->tags[5] = t[4];
    r->tags[6] = t[5];
    r->tags[7] = t[6];
}

/* The commitment to x^(2^j) in the big field. */
static poly
qb_lift(const qs *q, const qbits *x, unsigned j)
{
    return p_linear(qs_conjugate(q, x->tags, j),
                    q->proving ? from_byte_conjugate(q, x->val, j) : fe_zero());
}

static fe
select_sum(uint8_t b, const fe table[8])
{
    fe       r = fe_zero();
    unsigned i;

    for (i = 0; i < 8; i++) {
        r = fe_add(r, fe_mul_bit(table[i], b >> i));
    }
    return r;
}

static poly
qs_sbox(const qs *q, const qbits *x)
{
    poly     conj[8], prod1[4], sum1[4], prod2[2], sum2[2], r;
    unsigned i;

    for (i = 0; i < 8; i++) {
        conj[i] = qb_lift(q, x, i);
    }
    for (i = 0; i < 4; i++) {
        fe tag = fe_add(fe_mul(q->L, q->sbox_c[2 * i], conj[2 * i + 1].c[0]),
                        fe_mul(q->L, q->sbox_c[2 * i + 1], conj[2 * i].c[0]));

        prod1[i] = p_mul(q, conj[2 * i], 1, conj[2 * i + 1], 1);
        sum1[i]  = p_linear(tag, q->proving ? select_sum(x->val, q->sbox_pair_bits[i]) : fe_zero());
    }
    for (i = 0; i < 2; i++) {
        prod2[i] = p_mul(q, prod1[2 * i], 2, prod1[2 * i + 1], 2);
        sum2[i]  = p_add(q, p_mul(q, sum1[2 * i], 1, prod1[2 * i + 1], 2),
                         p_mul(q, sum1[2 * i + 1], 1, prod1[2 * i], 2));
    }
    r = p_add(q, p_mul(q, sum2[0], 3, prod2[1], 4), p_mul(q, sum2[1], 3, prod2[0], 4));
    if (q->proving) {
        r.c[7] = fe_add(r.c[7], q->sbox_c[8]);
    } else {
        r.c[0] = fe_add(r.c[0], fe_mul(q->L, q->sbox_c[8], q->delta_pow[6]));
    }
    return r;
}

static poly
qs_inverse_sbox(const qs *q, const qbits *y)
{
    qbits    x;
    poly     conj[8], a, b, c;
    unsigned i;

    qb_inverse_affine(q, &x, y);
    for (i = 1; i < 8; i++) {
        conj[i] = qb_lift(q, &x, i);
    }
    a = p_mul(q, conj[1], 1, conj[2], 1);
    b = p_mul(q, conj[3], 1, conj[4], 1);
    c = p_mul(q, conj[5], 1, conj[6], 1);
    return p_mul(q, p_mul(q, a, 2, b, 2), 4, p_mul(q, c, 2, conj[7], 1), 3);
}

/* a + k, with the degree-1 k raised to degree 7. */
static poly
qs_add_lifted(const qs *q, poly a, poly k)
{
    if (!q->proving) {
        a.c[0] = fe_add(a.c[0], fe_mul(q->L, k.c[0], q->delta_pow[5]));
        return a;
    }
    a.c[6] = fe_add(a.c[6], k.c[0]);
    a.c[7] = fe_add(a.c[7], k.c[1]);
    return a;
}

static void
qs_constrain2(qs *q, poly c)
{
    if (q->proving) {
        qs_update_top2(q, c.c[0], c.c[1]);
    } else {
        fe v = fe_mul(q->L, c.c[0], q->delta_pow[4]);

        qs_update(q, &v);
    }
}

static poly
qs_raise(const qs *q, poly x)
{
    poly r = p_zero();

    if (!q->proving) {
        r.c[0] = fe_mul(q->L, q->delta_pow[0], x.c[0]);
        return r;
    }
    r.c[1] = x.c[0];
    r.c[2] = x.c[1];
    return r;
}

/* Constrain x y = 1 unless both are zero, with x^2 y = x and x y^2 = y. */
static void
qs_constrain_inverse(qs *q, const qbits *x, const qbits *y)
{
    poly x1 = qb_lift(q, x, 0), x2 = qb_lift(q, x, 1), y1 = qb_lift(q, y, 0), y2 = qb_lift(q, y, 1);

    qs_constrain2(q, p_add(q, p_mul(q, x2, 1, y1, 1), qs_raise(q, x1)));
    qs_constrain2(q, p_add(q, p_mul(q, x1, 1, y2, 1), qs_raise(q, y1)));
}

typedef struct qs_round_keys {
    qbits   bits[15 * 32];
    uint8_t bytes[15 * 32];
} qs_round_keys;

static void
qs_add_round_key(const qs *q, qbits *r, const qbits *a, const qs_round_keys *keys, unsigned i)
{
    if (q->p->em) {
        qb_xor_constant(q, r, a, keys->bytes[i]);
    } else {
        qb_xor(r, a, &keys->bits[i]);
    }
}

static poly
qs_lift_round_key(const qs *q, const qs_round_keys *keys, unsigned i)
{
    fe c;

    if (!q->p->em) {
        return qb_lift(q, &keys->bits[i], 0);
    }
    c = from_byte_public(q, keys->bytes[i]);
    return q->proving ? p_linear(fe_zero(), c)
                      : p_linear(fe_mul(q->L, c, q->delta_pow[0]), fe_zero());
}

static void
qs_encryption(qs *q, const qbits *in, const qbits *out, const uint8_t *w_bytes, const uint8_t *tags,
              unsigned first, const qs_round_keys *keys)
{
    const faest_params   *p   = q->p;
    unsigned              nst = p->nst, bl = 4 * nst, rounds = p->rounds, r, c, row, i;
    static const unsigned shifts4[4] = { 0, 1, 2, 3 }, shifts8[4] = { 0, 1, 3, 4 };
    const unsigned       *shifts = nst == 8 ? shifts8 : shifts4;
    qbits                 state[32], shifted[32];

    for (i = 0; i < bl; i++) {
        qs_add_round_key(q, &state[i], &in[i], keys, i);
    }
    for (r = 0; r < rounds / 2; r++) {
        poly after_sbox[32], forward[32];

        for (i = 0; i < bl; i++) {
            after_sbox[i] = qs_sbox(q, &state[i]);
        }
        for (c = 0; c < nst; c++) {
            poly col[4], sum;

            for (row = 0; row < 4; row++) {
                col[row] = after_sbox[4 * ((c + shifts[row]) % nst) + row];
            }
            sum = p_add(q, p_add(q, col[0], col[1]), p_add(q, col[2], col[3]));
            for (row = 0; row < 4; row++) {
                poly mixed = p_add(q, p_add(q, col[row], sum),
                                   p_scale(q, p_add(q, col[row], col[(row + 1) % 4]), q->alpha[0]));
                poly rk    = qs_lift_round_key(q, keys, (2 * r + 1) * bl + 4 * c + row);

                forward[4 * c + row] = qs_add_lifted(q, mixed, rk);
            }
        }
        if (r == rounds / 2 - 1) {
            for (i = 0; i < bl; i++) {
                qs_add_round_key(q, &shifted[i], &out[i], keys, rounds * bl + i);
            }
        } else {
            for (i = 0; i < bl; i++) {
                qb_load(q, &shifted[i], w_bytes, tags, first + r * bl + i);
            }
        }
        for (c = 0; c < nst; c++) {
            for (row = 0; row < 4; row++) {
                unsigned src = 4 * ((c + nst - shifts[row]) % nst) + row;
                poly     d   = p_add(q, qs_inverse_sbox(q, &shifted[src]), forward[4 * c + row]);

                qs_update(q, d.c);
            }
        }
        if (r != rounds / 2 - 1) {
            for (c = 0; c < nst; c++) {
                const qbits *a = &shifted[4 * c];
                qbits        doubled[4], sum, t;

                for (row = 0; row < 4; row++) {
                    qb_xtime(&doubled[row], &a[row]);
                }
                qb_xor(&sum, &a[0], &a[1]);
                qb_xor(&sum, &sum, &a[2]);
                qb_xor(&sum, &sum, &a[3]);
                for (row = 0; row < 4; row++) {
                    qbits *next = &state[4 * c + row];

                    qb_xor(&t, &a[row], &sum);
                    qb_xor(&t, &t, &doubled[row]);
                    qb_xor(next, &t, &doubled[(row + 1) % 4]);
                    qs_add_round_key(q, next, next, keys, (2 * r + 2) * bl + 4 * c + row);
                }
            }
        }
    }
}

static void
qs_run(qs *q, const uint8_t *w_bytes, const uint8_t *tags, const uint8_t *owf_in,
       const uint8_t *owf_out, qs_round_keys *keys)
{
    const faest_params *p = q->p;
    unsigned            L = q->L, lb = p->lambda_bytes, bl = 4 * p->nst, i, k, b;
    fe                  plain[2] = { fe_zero(), fe_zero() }, squared[2] = { fe_zero(), fe_zero() };
    qbits               in[32], out[64];

    /* Every witness bit satisfies x^2 + x = 0. */
    for (i = 0; i < p->ell; i++) {
        fe t = fe_load(L, tags + (size_t) i * lb);

        for (k = 0; k < 2; k++) {
            plain[k]   = fe_add(fe_mul(L, plain[k], q->z[k]), t);
            squared[k] = fe_add(fe_mul(L, squared[k], q->z[k]), fe_sq(L, t));
        }
    }
    if (q->proving) {
        q->h[FAEST_D_ZK - 2][0] = squared[0], q->h[FAEST_D_ZK - 2][1] = squared[1];
        q->h[FAEST_D_ZK - 1][0] = plain[0], q->h[FAEST_D_ZK - 1][1] = plain[1];
    } else {
        for (k = 0; k < 2; k++) {
            q->h[0][k] = fe_add(fe_mul(L, squared[k], q->delta_pow[4]),
                                fe_mul(L, plain[k], q->delta_pow[5]));
        }
    }

    /* The two low bits of the key aren't both set. */
    {
        fe t0 = fe_load(L, tags), t1 = fe_load(L, tags + lb);

        if (q->proving) {
            qs_update_top2(q, fe_mul(L, t0, t1),
                           fe_add(fe_mul_bit(t0, w_bytes[0] >> 1), fe_mul_bit(t1, w_bytes[0])));
        } else {
            fe v = fe_mul(L, fe_mul(L, t0, t1), q->delta_pow[4]);

            qs_update(q, &v);
        }
    }

    if (p->em) {
        uint32_t w[120];

        soft_expand_key(w, owf_in, p->nk, p->nk, 0);
        for (i = 0; i < (p->rounds + 1) * p->nk; i++) {
            store32_le(keys->bytes + 4 * i, w[i]);
        }
        for (i = 0; i < bl; i++) {
            qb_load(q, &in[i], w_bytes, tags, i);
            qb_xor_constant(q, &out[i], &in[i], owf_out[i]);
        }
    } else {
        unsigned word, from_witness = lb, s = 0;
        uint8_t  rcon = 1;
        qbits    o, io;

        for (i = 0; i < bl; i++) {
            qb_constant(q, &in[i], owf_in[i]);
        }
        for (i = 0; i < 16 * p->beta; i++) {
            qb_constant(q, &out[i], owf_out[i]);
        }
        for (i = 0; i < lb; i++) {
            qb_load(q, &keys->bits[i], w_bytes, tags, i);
        }
        for (word = p->nk; word < 4 * (p->rounds + 1); word++) {
            if (rijndael_ks_sub_word(word % p->nk, p->nk)) {
                for (i = 0; i < 4; i++) {
                    qb_load(q, &keys->bits[4 * word + i], w_bytes, tags, from_witness + i);
                }
                from_witness += 4;
            } else {
                for (i = 0; i < 4; i++) {
                    qb_xor(&keys->bits[4 * word + i], &keys->bits[4 * (word - p->nk) + i],
                           &keys->bits[4 * (word - 1) + i]);
                }
            }
        }
        for (word = p->nk; s < p->ske; word++) {
            const unsigned col = word % p->nk;

            if (!rijndael_ks_sub_word(col, p->nk)) {
                continue;
            }
            for (b = 0; b < 4; b++, s++) {
                qb_xor(&o, &keys->bits[4 * word + b], &keys->bits[4 * (word - p->nk) + b]);
                if (b == 0 && col == 0) {
                    qb_xor_constant(q, &o, &o, rcon);
                    rcon = aes_xtime(rcon);
                }
                qb_inverse_affine(q, &io, &o);
                qs_constrain_inverse(q, &keys->bits[4 * (word - 1) + (col == 0 ? (b + 1) % 4 : b)],
                                     &io);
            }
        }
    }
    for (b = 0; b < p->beta; b++) {
        if (b == 1) {
            qb_xor_constant(q, &in[0], &in[0], 1);
        }
        qs_encryption(q, in, out + b * bl, w_bytes, tags, (p->lke + b * p->lenc) / 8, keys);
    }
}

typedef struct soft_qs_work {
    qs            q;
    qs_round_keys keys;
} soft_qs_work;

typedef union soft_workspace {
    soft_vole_work vole;
    soft_qs_work   qs;
} soft_workspace;

static void
soft_prove(const faest_params *p, const uint8_t *witness, const faest_commitment *com,
           const uint8_t *owf_in, const uint8_t *owf_out, const uint8_t *chall_2,
           uint8_t a[FAEST_D_ZK][FAEST_MAX_LAMBDA_BYTES], void *work)
{
    qs            *qp   = &((soft_qs_work *) work)->q;
    qs_round_keys *keys = &((soft_qs_work *) work)->keys;
    unsigned       L    = p->lambda, j;
    fe             masks[FAEST_D_ZK];

    qs_init(qp, p, 1, chall_2);
    qs_run(qp, witness, com->v, owf_in, owf_out, keys);
    masks[0] = fe_load(L, com->v_bar[0]);
    for (j = 1; j < FAEST_D_ZK - 1; j++) {
        masks[j] = fe_add(fe_load(L, com->u_bar[j - 1]), fe_load(L, com->v_bar[j]));
    }
    masks[FAEST_D_ZK - 1] = fe_load(L, com->u_bar[FAEST_D_ZK - 2]);
    for (j = 0; j < FAEST_D_ZK; j++) {
        fe h = fe_add(fe_add(fe_mul(L, qp->r0, qp->h[j][0]), fe_mul(L, qp->r1, qp->h[j][1])),
                      masks[j]);

        fe_store(L, a[j], h);
    }
}

static void
soft_verify(const faest_params *p, const uint8_t *d, faest_reconstruction *rec,
            const uint8_t *owf_in, const uint8_t *owf_out, const uint8_t *chall_2,
            const uint8_t *a_tilde, uint8_t *a0_out, void *work)
{
    qs            *qp   = &((soft_qs_work *) work)->q;
    qs_round_keys *keys = &((soft_qs_work *) work)->keys;
    unsigned       L = p->lambda, lb = p->lambda_bytes, i, j;
    fe             delta = fe_load(L, rec->delta), q_star, a0;

    qs_init(qp, p, 0, chall_2);
    qp->delta_pow[0] = delta;
    for (i = 1; i < FAEST_D_ZK; i++) {
        qp->delta_pow[i] = fe_mul(L, qp->delta_pow[i - 1], delta);
    }
    for (i = 0; i < p->ell; i++) {
        uint8_t *k = rec->q + (size_t) i * lb;

        fe_store(L, k, fe_add(fe_load(L, k), fe_mul_bit(delta, get_bit(d, i))));
    }
    qs_run(qp, NULL, rec->q, owf_in, owf_out, keys);
    q_star = fe_load(L, rec->q_bar[0]);
    for (j = 1; j < FAEST_D_ZK - 1; j++) {
        q_star = fe_add(q_star, fe_mul(L, fe_load(L, rec->q_bar[j]), qp->delta_pow[j - 1]));
    }
    a0 = fe_add(fe_add(fe_mul(L, qp->r0, qp->h[0][0]), fe_mul(L, qp->r1, qp->h[0][1])), q_star);
    for (j = 0; j < FAEST_D_ZK - 1; j++) {
        a0 = fe_add(a0, fe_mul(L, fe_load(L, a_tilde + j * lb), qp->delta_pow[j]));
    }
    fe_store(L, a0_out, a0);
}

static uint32_t
soft_grind(const faest_params *p, const uint8_t *prefix, size_t prefix_len, uint8_t *chall_3)
{
    faest_hash_state base, h;
    uint32_t         ctr;

    faest_hash_init(&base, p->lambda);
    faest_hash_update(&base, prefix, prefix_len);
    for (ctr = 0;; ctr++) {
        uint8_t c[4];

        store32_le(c, ctr);
        h = base;
        faest_hash_update(&h, c, 4);
        faest_hash_final(&h, FAEST_H2_3);
        faest_hash_squeeze(&h, chall_3, p->lambda_bytes);
        if (faest_grinding_bits_zero(p, chall_3) && faest_opening_fits(p, chall_3)) {
            return ctr;
        }
    }
}

static size_t
soft_work_bytes(const faest_params *p)
{
    (void) p;
    return sizeof(soft_workspace);
}

const faest_implementation faest_soft_implementation = {
    .name              = "soft",
    .work_bytes        = soft_work_bytes,
    .secret_work_bytes = soft_work_bytes,
    .prg_many          = soft_prg_many,
    .leaf_hash         = soft_leaf_hash,
    .owf               = soft_owf,
    .extend_witness    = soft_extend_witness,
    .field_mul         = soft_field_mul,
    .commit            = soft_commit,
    .reconstruct       = soft_reconstruct,
    .vole_hash         = soft_vole_hash,
    .prove             = soft_prove,
    .verify            = soft_verify,
    .grind             = soft_grind,
};
