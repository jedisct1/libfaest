/* GGM tree expansion, BATCH consecutive nodes of a level at a time. */

#define CHUNK_LEVELS 5
#define CHUNK_GROUP  16

/* The nodes that the opening reveals, sorted, with their index in the opening. */
typedef struct revealed_nodes {
    uint32_t       node[FAEST_MAX_MARKED];
    uint16_t       at[FAEST_MAX_MARKED];
    unsigned       count;
    const uint8_t *opening;
} revealed_nodes;

static void
revealed_init(const faest_params *p, const faest_paths *paths, const uint8_t *opening,
              revealed_nodes *rv)
{
    unsigned i, n = 0, m = 0;

    /* The parents are in decreasing order: walk them backwards to merge their children with `marked`. */
    for (i = paths->parents_count; i-- > 0;) {
        const uint32_t left = 2 * paths->parents[i] + 1;

        while (m < paths->marked_count && paths->marked[m] < left) {
            m++;
        }
        rv->node[n] = m < paths->marked_count && paths->marked[m] == left ? left + 1 : left;
        rv->at[n]   = (uint16_t) i;
        n++;
    }
    rv->count   = n;
    rv->opening = opening + p->tau * p->com_length;
}

/* `nodes` holds nodes first to first + count - 1: copy the revealed ones from the opening. */
static void
revealed_patch(const revealed_nodes *rv, const unsigned lb, uint8_t *nodes, uint32_t first,
               uint32_t count)
{
    unsigned lo = 0, hi;

    if (rv->count == 0) {
        return;
    }
    hi = rv->count;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;

        if (rv->node[mid] < first) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    for (; lo < rv->count && rv->node[lo] < first + count; lo++) {
        memcpy(nodes + (size_t) (rv->node[lo] - first) * lb, rv->opening + (size_t) rv->at[lo] * lb,
               lb);
    }
}

static FAEST_ALWAYS_INLINE void
expand_batch(const unsigned lambda, const V iv, const uint8_t *parents, const uint32_t n0,
             uint8_t *children)
{
    const unsigned lb = lambda / 8;
    V              klo[4], khi[4], ctr[4], e[4][4];
    unsigned       q, k;

    FAEST_UNROLL
    for (q = 0; q < 4; q++) {
        klo[q] = V_LOAD_LANES(parents + q * LANES * lb, lb);
        khi[q] = lambda > 128 ? V_LOAD_LANES(parents + q * LANES * lb + 16, lb) : V_ZERO();
        ctr[q] = V_ADD32(V_ADD32(iv, V_SET4_32(0, 0, 0, n0 + q * LANES)), V_LANE_INDEX_W3());
    }
    aes_ctr_otf(lambda, klo, khi, ctr, 0, 2 * lambda / 128, e);
    FAEST_UNROLL
    for (q = 0; q < 4; q++) {
        V blocks[4];

        FAEST_UNROLL
        for (k = 0; k < 2 * lambda / 128; k++) {
            blocks[k] = e[k][q];
        }
        store_lanes(children + (size_t) q * LANES * 2 * lb, blocks, 2 * lb);
    }
}

/* Replace nodes first to first + count - 1 at buf with their children: buf needs room for 2 * count + 2 * BATCH nodes. */
static FAEST_ALWAYS_INLINE void
expand_level(const unsigned lambda, const V iv, uint8_t *buf, const uint32_t first,
             const uint32_t count, const revealed_nodes *rv)
{
    const unsigned lb  = lambda / 8;
    uint32_t       pos = (count + BATCH - 1) / BATCH * BATCH;

    /* Children land above their parents, so go from the right. */
    while (pos > 0) {
        pos -= BATCH;
        expand_batch(lambda, iv, buf + (size_t) pos * lb, first + pos, buf + (size_t) 2 * pos * lb);
    }
    if (rv != NULL) {
        revealed_patch(rv, lb, buf, 2 * first + 1, 2 * count);
    }
}
