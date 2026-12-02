#include "../common/common.h"
#include "bavc.h"
#include "bits.h"

void
faest_decode_challenge(const faest_params *p, const uint8_t *chall, uint16_t *hidden)
{
    unsigned i;

    for (i = 0; i < p->tau; i++) {
        hidden[i] = (uint16_t) extract_bits(chall, faest_column_offset(p, i), faest_depth(p, i));
    }
}

int
faest_grinding_bits_zero(const faest_params *p, const uint8_t *chall)
{
    return faest_grinding_word_zero(p, load64_le(chall + p->lambda_bytes - 8));
}

static void
sort_u32(uint32_t *a, unsigned n)
{
    unsigned i, j;

    for (i = 1; i < n; i++) {
        uint32_t x = a[i];

        for (j = i; j > 0 && a[j - 1] > x; j--) {
            a[j] = a[j - 1];
        }
        a[j] = x;
    }
}

static unsigned
faest_opening_size(const faest_params *p, const uint16_t *hidden)
{
    uint32_t keys[FAEST_MAX_TAU];
    unsigned total = 0, i;

    /* Left-aligned paths, so that leaves on both levels sort from left to right. */
    for (i = 0; i < p->tau; i++) {
        uint32_t node  = faest_pos_in_tree(p, i, hidden[i]);
        unsigned level = log2_u32(node + 1);

        keys[i] = (node + 1) << (p->deep_level - level);
        total += level + 1;
    }
    sort_u32(keys, p->tau);
    /* Once sorted, each path shares the most with the previous one: count that part once. */
    for (i = 0; i + 1 < p->tau; i++) {
        total -= p->deep_level - log2_u32(keys[i] ^ keys[i + 1]);
    }
    return total - 2 * p->tau + 1;
}

void
faest_paths_init(const faest_params *p, const uint16_t *hidden, faest_paths *paths)
{
    uint32_t leaves[FAEST_MAX_TAU];
    uint32_t level_nodes[2][FAEST_MAX_TAU];
    unsigned level_starts[20], level_counts[20];
    unsigned count = 0, cur = 0, level, total = 0, i, j, c;

    for (i = 0; i < p->tau; i++) {
        leaves[i] = faest_pos_in_tree(p, i, hidden[i]);
    }
    sort_u32(leaves, p->tau);

    level = p->deep_level;
    for (;;) {
        uint32_t lo = (1u << level) - 1, hi = (2u << level) - 1;
        unsigned n = 0, a = 0;

        for (i = 0; i < p->tau; i++) {
            if (leaves[i] < lo || leaves[i] >= hi) {
                continue;
            }
            while (a < count && level_nodes[cur][a] < leaves[i]) {
                level_nodes[cur ^ 1][n++] = level_nodes[cur][a++];
            }
            if (a < count && level_nodes[cur][a] == leaves[i]) {
                a++;
            }
            level_nodes[cur ^ 1][n++] = leaves[i];
        }
        while (a < count) {
            level_nodes[cur ^ 1][n++] = level_nodes[cur][a++];
        }
        cur ^= 1;
        count = n;
        /* `parents` is scratch space until the end. */
        level_starts[level] = total;
        level_counts[level] = count;
        memcpy(&paths->parents[total], level_nodes[cur], count * sizeof(uint32_t));
        total += count;
        if (level == 0) {
            break;
        }
        n = 0;
        for (i = 0; i < count; i++) {
            uint32_t parent = (level_nodes[cur][i] - 1) / 2;

            if (n == 0 || level_nodes[cur ^ 1][n - 1] != parent) {
                level_nodes[cur ^ 1][n++] = parent;
            }
        }
        cur ^= 1;
        count = n;
        level--;
    }
    paths->marked_count = 0;
    for (level = 0; level <= p->deep_level; level++) {
        for (j = 0; j < level_counts[level]; j++) {
            paths->marked[paths->marked_count++] = paths->parents[level_starts[level] + j];
        }
    }

    /*
     * Going down `marked`, `c` only moves back, and once it is past both children, one of them is at c - 1.
     * The node has a single marked child unless the other one is at c - 2.
     */
    paths->parents_count = 0;
    i                    = paths->marked_count;
    c                    = paths->marked_count;
    while (i > 0) {
        const uint32_t node = paths->marked[--i];

        if (node >= p->first_leaf) {
            continue;
        }
        while (c > 0 && paths->marked[c - 1] > 2 * node + 2) {
            c--;
        }
        if (c < 2 || paths->marked[c - 2] < 2 * node + 1) {
            paths->parents[paths->parents_count++] = node;
        }
    }
}

int
faest_opening_fits(const faest_params *p, const uint8_t *chall)
{
    uint16_t hidden[FAEST_MAX_TAU];

    faest_decode_challenge(p, chall, hidden);
    return faest_opening_size(p, hidden) <= p->t_open;
}

int
faest_opening_is_canonical(const faest_params *p, const uint16_t *hidden, const uint8_t *opening)
{
    unsigned size = faest_opening_size(p, hidden), i;
    uint8_t  acc  = 0;

    if (size > p->t_open) {
        return 0;
    }
    for (i = p->tau * p->com_length + size * p->lambda_bytes; i < p->opening_length; i++) {
        acc |= opening[i];
    }
    return acc == 0;
}
