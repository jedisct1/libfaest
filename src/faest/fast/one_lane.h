/* Lane helpers for the implementations with a single 128-bit lane, built on their V_* primitives. */

static FAEST_ALWAYS_INLINE V
V_LOAD_LANES(const uint8_t *p, size_t stride)
{
    (void) stride;
    return V_LOAD(p);
}

static FAEST_ALWAYS_INLINE V
V_LOAD_LANES_PTR(const uint8_t *const p[1])
{
    return V_LOAD(p[0]);
}

static FAEST_ALWAYS_INLINE void
V_STORE_LANE_PART(uint8_t *p, V v, unsigned g, unsigned n)
{
    (void) g;
    if (n == 16) {
        V_STORE(p, v);
    } else {
        uint8_t t[16];

        V_STORE(t, v);
        memcpy(p, t, n);
    }
}

/* x[0][q] is the block of leaf q: acc gets one sum for the leaves with bit 0 set and one for bit 1, total the sum of all four. */
#define FOLD_ACC 2

static FAEST_ALWAYS_INLINE void
fold_group(V x[1][4], uint8_t *acc, V *total, const unsigned n)
{
    const V x23 = V_XOR(x[0][2], x[0][3]);

    (void) n;

    V_STORE(acc, V_XOR3(V_LOAD(acc), x[0][1], x[0][3]));
    V_STORE(acc + 16, V_XOR(V_LOAD(acc + 16), x23));
    *total = V_XOR3(x[0][0], x[0][1], x23);
}

static FAEST_ALWAYS_INLINE void
fold_finish(const uint8_t *acc, V out[2])
{
    out[0] = V_LOAD(acc);
    out[1] = V_LOAD(acc + 16);
}
