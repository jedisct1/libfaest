/* VOLECommit and VOLEReconstruct in one pass over the tree. */

/* In nodes: the leaves left from the last window, then room to expand a chunk in place. */
#define STREAM_NODES (BATCH * FAEST_MAX_TAU + (CHUNK_GROUP << (CHUNK_LEVELS + 1)) + 2 * BATCH)
/* Bytes of commitments a vector buffers between two flushes into its sponge. */
#define COM_WINDOW (128 * 96 + 168)

/* The pointers go into the work area after this structure, see vole_layout(). */
typedef struct vole_work {
    uint8_t       *columns;
    uint8_t       *pending;
    uint8_t       *u;
    uint8_t       *acc;
    uint8_t       *mid;
    uint8_t       *stream;
    uint8_t       *com;
    uint8_t       *planes; /* byte planes with GFNI, Four Russians tables without */
    uint64_t       sponge[FAEST_MAX_TAU][25];
    leaf_seeds     seeds[FAEST_MAX_TAU];
    V              vole_rk[2][15][4];
    leaf_pass      lp;
    faest_paths    paths;
    revealed_nodes rv;
    uint8_t        leaf_hash_key[3 * FAEST_MAX_LAMBDA_BYTES];
} vole_work;

static void
flush_commitments(vole_work *wk, const unsigned rate)
{
    const faest_params *p = wk->lp.p;
    const uint8_t      *data[FAEST_MAX_TAU];
    unsigned            nblocks[FAEST_MAX_TAU], i;

    for (i = 0; i < p->tau; i++) {
        data[i]    = wk->com + (size_t) i * COM_WINDOW;
        nblocks[i] = wk->lp.com_fill[i] / rate;
    }
    absorb_many(rate, wk->sponge, data, nblocks, p->tau);
    for (i = 0; i < p->tau; i++) {
        uint8_t       *buf  = wk->com + (size_t) i * COM_WINDOW;
        const unsigned used = nblocks[i] * rate;

        memmove(buf, buf + used, wk->lp.com_fill[i] - used);
        wk->lp.com_fill[i] -= used;
    }
}

static void
finish_commitments(vole_work *wk, const unsigned rate, uint8_t *hcom)
{
    const faest_params *p = wk->lp.p;
    const uint8_t      *data[FAEST_MAX_TAU];
    unsigned            nblocks[FAEST_MAX_TAU], i, w;
    uint8_t             h[FAEST_MAX_TAU * 64];

    flush_commitments(wk, rate);
    for (i = 0; i < p->tau; i++) {
        uint8_t       *buf  = wk->com + (size_t) i * COM_WINDOW;
        const unsigned fill = wk->lp.com_fill[i];

        memset(buf + fill, 0, rate - fill);
        buf[fill] ^= FAEST_H1;
        buf[fill + 1] ^= 0x1f;
        buf[rate - 1] ^= 0x80;
        data[i]    = buf;
        nblocks[i] = 1;
    }
    absorb_many(rate, wk->sponge, data, nblocks, p->tau);
    for (i = 0; i < p->tau; i++) {
        for (w = 0; w < p->lambda / 32; w++) {
            store64_le(h + i * 2 * p->lambda_bytes + 8 * w, wk->sponge[i][w]);
        }
    }
    faest_hash(p->lambda, FAEST_H1, hcom, 2 * p->lambda_bytes, h, p->tau * 2 * p->lambda_bytes,
               NULL, 0, NULL, 0, NULL, 0, NULL, 0);
}

static FAEST_ALWAYS_INLINE void
consume_stream(const unsigned lambda, vole_work *wk, unsigned *have, unsigned *pos,
               const uint16_t *hidden, const uint8_t *opening)
{
    const faest_params *p    = wk->lp.p;
    const unsigned      lb   = lambda / 8;
    const unsigned      rate = faest_rate(lambda);
    const unsigned      half = 1u << (p->k - 1);
    unsigned            done = 0;

    for (;;) {
        const unsigned nv     = *pos < p->tau * half ? p->tau : p->tau1;
        const unsigned window = BATCH * nv;
        unsigned       i;

        if (window == 0 || *have - done < window) {
            break;
        }
        if (wk->lp.com_fill[0] + BATCH * p->com_length > COM_WINDOW) {
            flush_commitments(wk, rate);
        }
        for (i = 0; i < nv; i++) {
            /* The same for every vector, but computing it before the loop made the verifier slower. */
            const unsigned j0 =
                *pos < p->tau * half ? *pos / p->tau : half + (*pos - p->tau * half) / p->tau1;
            const unsigned fill = wk->lp.com_fill[i];

            leaf_commit(lambda, &wk->lp, i, wk->stream + (size_t) (done + i) * lb, (size_t) nv * lb,
                        &wk->seeds[i]);
            if (hidden != NULL && hidden[i] >= j0 && hidden[i] < j0 + BATCH) {
                /* The commitment of the hidden leaf comes from the signature. */
                memcpy(wk->com + (size_t) i * COM_WINDOW + fill + (hidden[i] - j0) * p->com_length,
                       opening + i * p->com_length, p->com_length);
            }
        }
        /* The key schedule for vector i + 1 runs ahead of the encryption for vector i. */
        ks_expand(lambda, wk->seeds[0].lo, wk->seeds[0].hi, wk->vole_rk[0]);
        for (i = 0; i < nv; i++) {
            if (i + 1 < nv) {
                ks_expand(lambda, wk->seeds[i + 1].lo, wk->seeds[i + 1].hi,
                          wk->vole_rk[(i + 1) & 1]);
            }
            leaf_vole(lambda, &wk->lp, i, wk->vole_rk[i & 1]);
        }
        done += window;
        *pos += window;
    }
    memmove(wk->stream, wk->stream + (size_t) done * lb, (size_t) (*have - done) * lb);
    *have -= done;
}

static FAEST_ALWAYS_INLINE void
expand_chunk(const unsigned lambda, vole_work *wk, const unsigned mid_level,
             const uint32_t first_mid, const uint32_t count, const revealed_nodes *rv, uint8_t *buf)
{
    const unsigned lb    = lambda / 8;
    uint32_t       first = ((1u << mid_level) - 1) + first_mid, n = count;
    unsigned       level;

    memcpy(buf, wk->mid + (size_t) first_mid * lb, (size_t) count * lb);
    for (level = 0; level < CHUNK_LEVELS; level++) {
        expand_level(lambda, wk->lp.iv, buf, first, n, rv);
        first = 2 * first + 1;
        n *= 2;
    }
}

/* Leaves sit on the last two levels and reach the stream in node order, the order the vectors need them in. */
static FAEST_ALWAYS_INLINE void
vole_pass(const unsigned lambda, vole_work *wk, const faest_params *p, const uint8_t iv[16],
          const uint8_t *root, const uint16_t *hidden, const uint8_t *opening, uint8_t *hcom)
{
    const unsigned        lb        = lambda / 8;
    const unsigned        D         = p->deep_level;
    const unsigned        mid_level = D - 1 - CHUNK_LEVELS;
    const uint32_t        level_up  = (1u << (D - 1)) - 1;
    const uint32_t        up_lo     = p->first_leaf - level_up;
    const revealed_nodes *rv        = hidden != NULL ? &wk->rv : NULL;
    unsigned              have = 0, pos = 0, level, i;
    uint32_t              m, n;

    memset(&wk->lp, 0, sizeof wk->lp);
    wk->lp.p          = p;
    wk->lp.iv         = V_BCAST128(iv);
    wk->lp.nb         = (p->ell_hat_bytes + 15) / 16;
    wk->lp.stride     = vole_row_stride(p);
    wk->lp.columns    = wk->columns;
    wk->lp.pending    = wk->pending;
    wk->lp.u          = wk->u;
    wk->lp.com        = wk->com;
    wk->lp.com_window = COM_WINDOW;
    wk->lp.acc        = wk->acc;
    wk->lp.acc_stride = wk->lp.stride * FOLD_ACC * LANES;
    memset(wk->acc, 0, (size_t) p->tau * wk->lp.acc_stride);
    memset(wk->columns, 0, (size_t) p->delta_bits * wk->lp.stride);
    memset(wk->sponge, 0, sizeof wk->sponge);
    if (!p->em) {
        uint8_t *h = wk->leaf_hash_key;

        memset(h, 0, sizeof wk->leaf_hash_key);
        faest_hash(lambda, FAEST_H0, h, 3 * lb, iv, 16, NULL, 0, NULL, 0, NULL, 0, NULL, 0);
        for (i = 0; i < (3 * lb + 15) / 16; i++) {
            wk->lp.uhash[i]   = V_BCAST128(h + 16 * i);
            wk->lp.uhash_f[i] = V_XOR(wk->lp.uhash[i], V_SWAP64(wk->lp.uhash[i]));
        }
    }

    if (root != NULL) {
        memcpy(wk->mid, root, lb);
    } else {
        memset(wk->mid, 0, lb);
    }
    for (level = 0, n = 1; level < mid_level; level++, n *= 2) {
        expand_level(lambda, wk->lp.iv, wk->mid, (1u << level) - 1, n, rv);
    }

    for (m = up_lo >> CHUNK_LEVELS; m < (1u << mid_level); m += CHUNK_GROUP) {
        const uint32_t count =
            (1u << mid_level) - m < CHUNK_GROUP ? (1u << mid_level) - m : CHUNK_GROUP;
        const uint32_t from  = m << CHUNK_LEVELS;
        const uint32_t skip  = up_lo > from ? up_lo - from : 0;
        const uint32_t nodes = count << CHUNK_LEVELS;
        uint8_t *const at    = wk->stream + (size_t) have * lb;

        expand_chunk(lambda, wk, mid_level, m, count, rv, at);
        /* The first chunk can start with internal nodes: drop them. */
        if (skip > 0) {
            memmove(at, at + (size_t) skip * lb, (size_t) (nodes - skip) * lb);
        }
        have += nodes - skip;
        consume_stream(lambda, wk, &have, &pos, hidden, opening);
    }
    for (m = 0; (m << CHUNK_LEVELS) < up_lo; m += CHUNK_GROUP) {
        const uint32_t count =
            (1u << mid_level) - m < CHUNK_GROUP ? (1u << mid_level) - m : CHUNK_GROUP;
        const uint32_t from    = m << CHUNK_LEVELS;
        uint8_t *const at      = wk->stream + (size_t) have * lb;
        uint32_t       parents = count << CHUNK_LEVELS;

        if (from + parents > up_lo) {
            parents = up_lo - from;
        }
        /* Only the mid nodes above these parents: the rest of the upper level is leaves, already streamed. */
        expand_chunk(lambda, wk, mid_level, m, (parents + (1u << CHUNK_LEVELS) - 1) >> CHUNK_LEVELS,
                     rv, at);
        expand_level(lambda, wk->lp.iv, at, level_up + from, parents, rv);
        have += 2 * parents;
        consume_stream(lambda, wk, &have, &pos, hidden, opening);
    }
    finish_commitments(wk, faest_rate(lambda), hcom);
    for (i = 0; i < p->tau; i++) {
        leaf_finish(&wk->lp, i);
    }
}
