/* AES-CTR with 4 * LANES keys, key q * LANES + g in lane g of register q, or in dword q of lane g for the sliced key schedule. */

static FAEST_ALWAYS_INLINE void
transpose4x32(V *a, V *b, V *c, V *d)
{
    const V t0 = V_UNPACKLO32(*a, *b), t1 = V_UNPACKHI32(*a, *b);
    const V t2 = V_UNPACKLO32(*c, *d), t3 = V_UNPACKHI32(*c, *d);

    *a = V_UNPACKLO64(t0, t2);
    *b = V_UNPACKHI64(t0, t2);
    *c = V_UNPACKLO64(t1, t3);
    *d = V_UNPACKHI64(t1, t3);
}

/* SubWord of each sliced word, after RotWord if `rot` is set, plus k: the shuffle cancels the ShiftRows of AESENCLAST. */
static FAEST_ALWAYS_INLINE V
sub_words(const V t, const int rot, const V k)
{
    const V m = rot ? V_SET_BYTES(1, 14, 11, 4, 5, 2, 15, 8, 9, 6, 3, 12, 13, 10, 7, 0)
                    : V_SET_BYTES(0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3);

    return V_AESENCLAST(V_SHUFB(t, m), k);
}

static const uint8_t aes_rcon[10] = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36 };

/*
 * The key schedule is a chain of single words: the last word of each round key, or of each group of six words for AES-192.
 * A step is one shuffle and one AES instruction, and the other words are sums of chain values computed off the chain, which keeps a round key at about 5 cycles of latency.
 */
#define KS_CHAIN0 8

typedef struct ks_state {
    V z[KS_CHAIN0 + 15];
    V w[56]; /* AES-192 only */
} ks_state;

#define KS_Z(I) ks->z[KS_CHAIN0 + (I)]

static FAEST_ALWAYS_INLINE void
ks_init(const unsigned lambda, ks_state *ks, const V klo[4], const V khi[4])
{
    V a = klo[0], b = klo[1], c = klo[2], d = klo[3];

    transpose4x32(&a, &b, &c, &d);
    if (lambda == 128) {
        KS_Z(0)  = d;
        KS_Z(-1) = V_XOR(c, d);
        KS_Z(-2) = V_XOR(b, d);
        KS_Z(-3) = V_XOR(V_XOR(a, b), V_XOR(c, d));
    } else if (lambda == 256) {
        V e = khi[0], f = khi[1], g = khi[2], h = khi[3];

        transpose4x32(&e, &f, &g, &h);
        KS_Z(0)  = d;
        KS_Z(-2) = V_XOR(c, d);
        KS_Z(-4) = V_XOR(b, d);
        KS_Z(-6) = V_XOR(V_XOR(a, b), V_XOR(c, d));
        KS_Z(1)  = h;
        KS_Z(-1) = V_XOR(g, h);
        KS_Z(-3) = V_XOR(f, h);
        KS_Z(-5) = V_XOR(V_XOR(e, f), V_XOR(g, h));
    } else {
        V e = khi[0], f = khi[1], g = khi[2], h = khi[3];

        transpose4x32(&e, &f, &g, &h);
        ks->w[0] = a, ks->w[1] = b, ks->w[2] = c, ks->w[3] = d, ks->w[4] = e, ks->w[5] = f;
        KS_Z(0)  = f;
        KS_Z(-1) = V_XOR(e, f);
        KS_Z(-2) = V_XOR(d, f);
        KS_Z(-3) = V_XOR(V_XOR(c, d), V_XOR(e, f));
        KS_Z(-4) = V_XOR(b, f);
        KS_Z(-5) = V_XOR(V_XOR(a, b), V_XOR(e, f));
    }
}

static FAEST_ALWAYS_INLINE void
ks192_group(ks_state *ks, const unsigned n)
{
    const V y = sub_words(
        KS_Z(n - 1), 1,
        V_XOR(V_XOR(KS_Z(n - 2), KS_Z(n - 4)), V_XOR(KS_Z(n - 6), V_SET1_32(aes_rcon[n - 1]))));
    const V y1 = V_XOR(y, KS_Z(n - 1));
    V      *w  = ks->w + 6 * n;

    KS_Z(n) = y;
    w[5]    = y;
    w[4]    = y1;
    w[3]    = V_XOR(y, KS_Z(n - 2));
    w[2]    = V_XOR(y1, V_XOR(KS_Z(n - 2), KS_Z(n - 3)));
    w[1]    = V_XOR(y, KS_Z(n - 4));
    w[0]    = V_XOR(y1, V_XOR(KS_Z(n - 4), KS_Z(n - 5)));
}

/* Round keys must be computed in order: each one builds on the chain values the previous ones left in ks. */
static FAEST_ALWAYS_INLINE void
ks_round_key(const unsigned lambda, ks_state *ks, const unsigned r, V rk[4], const V klo[4],
             const V khi[4])
{
    V a, b, c, d;

    if (r == 0) {
        rk[0] = klo[0], rk[1] = klo[1], rk[2] = klo[2], rk[3] = klo[3];
        return;
    }
    if (r == 1 && lambda == 256) {
        rk[0] = khi[0], rk[1] = khi[1], rk[2] = khi[2], rk[3] = khi[3];
        return;
    }
    if (lambda == 128) {
        const V z = sub_words(KS_Z(r - 1), 1, V_XOR(KS_Z(r - 4), V_SET1_32(aes_rcon[r - 1])));

        KS_Z(r) = z;
        a       = V_XOR(V_XOR(z, KS_Z(r - 1)), V_XOR(KS_Z(r - 2), KS_Z(r - 3)));
        b       = V_XOR(z, KS_Z(r - 2));
        c       = V_XOR(z, KS_Z(r - 1));
        d       = z;
    } else if (lambda == 256) {
        const V z = r % 2 == 0 ? sub_words(KS_Z(r - 1), 1,
                                           V_XOR(KS_Z(r - 8), V_SET1_32(aes_rcon[r / 2 - 1])))
                               : sub_words(KS_Z(r - 1), 0, KS_Z(r - 8));

        KS_Z(r) = z;
        c       = V_XOR(z, KS_Z(r - 2));
        a       = V_XOR(c, V_XOR(KS_Z(r - 4), KS_Z(r - 6)));
        b       = V_XOR(z, KS_Z(r - 4));
        d       = z;
    } else {
        unsigned n;

        /* The groups that round key r needs and the previous round keys didn't compute. */
        FAEST_UNROLL
        for (n = (4 * r - 1) / 6 + 1; n <= (4 * r + 3) / 6; n++) {
            ks192_group(ks, n);
        }
        a = ks->w[4 * r], b = ks->w[4 * r + 1], c = ks->w[4 * r + 2], d = ks->w[4 * r + 3];
    }
    transpose4x32(&a, &b, &c, &d);
    rk[0] = a, rk[1] = b, rk[2] = c, rk[3] = d;
}

#undef KS_Z

static FAEST_ALWAYS_INLINE void
ks_expand(const unsigned lambda, const V klo[4], const V khi[4], V rk[][4])
{
    const unsigned rounds = lambda / 32 + 6;
    ks_state       ks;
    unsigned       r;

    ks_init(lambda, &ks, klo, khi);
    FAEST_UNROLL
    for (r = 0; r <= rounds; r++) {
        ks_round_key(lambda, &ks, r, rk[r], klo, khi);
    }
}

static FAEST_ALWAYS_INLINE V
ctr_block(const V ctr0, const unsigned n)
{
    return V_ADD32(ctr0, V_SET4_32(n, 0, 0, 0));
}

/* Encrypt counter blocks first to first + n - 1 of every key, expanding the keys on the fly. */
static FAEST_ALWAYS_INLINE void
aes_ctr_otf(const unsigned lambda, const V klo[4], const V khi[4], const V ctr0[4],
            const unsigned first, const unsigned n, V out[][4])
{
    const unsigned rounds = lambda / 32 + 6;
    ks_state       ks;
    V              rk[2][4]; /* two because the ARM rounds also need the previous round key */
    unsigned       r, b, q;

    ks_init(lambda, &ks, klo, khi);
    FAEST_UNROLL
    for (r = 0; r <= rounds; r++) {
        ks_round_key(lambda, &ks, r, rk[r % 2], klo, khi);
        FAEST_UNROLL
        for (b = 0; b < n; b++) {
            FAEST_UNROLL
            for (q = 0; q < 4; q++) {
                if (r == 0) {
                    out[b][q] = AES_START(ctr_block(ctr0[q], first + b), rk[0][q]);
                } else if (r < rounds) {
                    out[b][q] = AES_ROUND(out[b][q], rk[(r + 1) % 2][q], rk[r % 2][q]);
                } else {
                    out[b][q] = AES_LAST(out[b][q], rk[(r + 1) % 2][q], rk[r % 2][q]);
                }
            }
        }
    }
}

static FAEST_ALWAYS_INLINE void
aes_ctr_rk(const unsigned lambda, const V rk[][4], const V ctr0[4], const unsigned first,
           const unsigned n, V out[][4])
{
    const unsigned rounds = lambda / 32 + 6;
    unsigned       r, b, q;

    FAEST_UNROLL
    for (b = 0; b < n; b++) {
        FAEST_UNROLL
        for (q = 0; q < 4; q++) {
            out[b][q] = AES_START(ctr_block(ctr0[q], first + b), rk[0][q]);
        }
    }
    FAEST_UNROLL
    for (r = 1; r < rounds; r++) {
        FAEST_UNROLL
        for (b = 0; b < n; b++) {
            FAEST_UNROLL
            for (q = 0; q < 4; q++) {
                out[b][q] = AES_ROUND(out[b][q], rk[r - 1][q], rk[r][q]);
            }
        }
    }
    FAEST_UNROLL
    for (b = 0; b < n; b++) {
        FAEST_UNROLL
        for (q = 0; q < 4; q++) {
            out[b][q] = AES_LAST(out[b][q], rk[rounds - 1][q], rk[rounds][q]);
        }
    }
}
