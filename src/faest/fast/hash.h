/* Hashing on the KECCAK_LANES lanes of the Keccak permutation: commitment sponges, gate hashes and grinding. */

typedef struct lane_segment {
    unsigned sponge;
    unsigned first_block;
    unsigned start;
    unsigned count;
} lane_segment;

#ifndef HAVE_KECCAK_LANES_ABSORB
/* Lane l absorbs nblocks blocks from data[l], or zeros if it is NULL. */
static void
keccak_lanes_absorb(uint64_t s[25][KECCAK_LANES], const uint8_t *data[KECCAK_LANES],
                    const unsigned nblocks, const unsigned rate)
{
    static const uint8_t zeros[168];
    unsigned             l, b;

    for (b = 0; b < nblocks; b++) {
        const uint8_t *dp[KECCAK_LANES];

        for (l = 0; l < KECCAK_LANES; l++) {
            dp[l] = data[l] != NULL ? data[l] + (size_t) b * rate : zeros;
        }
#    ifdef HAVE_KECCAK_XOR_BLOCK
        keccak_xor_block(s, dp, rate);
#    else
        for (l = 0; l < KECCAK_LANES; l++) {
            unsigned w;

            for (w = 0; w < rate / 8; w++) {
                s[w][l] ^= load64_le(dp[l] + 8 * w);
            }
        }
#    endif
        keccak_permute_lanes(s);
    }
}
#endif

/* McNaughton's rule: a sponge that doesn't fit at the end of a lane starts on the next one, so its blocks stay in order. */
static void
absorb_many(const unsigned rate, uint64_t (*sponges)[25], const uint8_t *const *data,
            const unsigned *nblocks, const unsigned n)
{
    lane_segment seg[KECCAK_LANES][FAEST_MAX_TAU + 2];
    unsigned     nseg[KECCAK_LANES] = { 0 };
    unsigned     total = 0, longest = 0, T, lane = 0, t = 0, i, l, w;
    unsigned     bounds[2 * (FAEST_MAX_TAU + 2 * KECCAK_LANES) + 2], nbounds = 0;
    uint64_t     s[25][KECCAK_LANES] CRYPTO_ALIGN(64);
    int          in_lane[KECCAK_LANES];

    for (i = 0; i < n; i++) {
        total += nblocks[i];
        if (nblocks[i] > longest) {
            longest = nblocks[i];
        }
    }
    if (total == 0) {
        return;
    }
    T = (total + KECCAK_LANES - 1) / KECCAK_LANES;
    if (T < longest) {
        T = longest;
    }
    for (i = 0; i < n; i++) {
        unsigned k = nblocks[i];

        if (k == 0) {
            continue;
        }
        if (t + k <= T) {
            seg[lane][nseg[lane]++] = (lane_segment) { i, 0, t, k };
            t += k;
        } else {
            const unsigned first = k - (T - t);

            seg[lane + 1][nseg[lane + 1]++] = (lane_segment) { i, 0, 0, first };
            seg[lane][nseg[lane]++]         = (lane_segment) { i, first, t, T - t };
            lane++;
            t = first;
            continue;
        }
        if (t == T) {
            lane++;
            t = 0;
        }
    }
    bounds[nbounds++] = 0;
    bounds[nbounds++] = T;
    for (l = 0; l < KECCAK_LANES; l++) {
        for (i = 0; i < nseg[l]; i++) {
            bounds[nbounds++] = seg[l][i].start;
            bounds[nbounds++] = seg[l][i].start + seg[l][i].count;
        }
    }
    for (i = 1; i < nbounds; i++) {
        unsigned x = bounds[i], j = i;

        while (j > 0 && bounds[j - 1] > x) {
            bounds[j] = bounds[j - 1];
            j--;
        }
        bounds[j] = x;
    }
    memset(s, 0, sizeof s);
    for (l = 0; l < KECCAK_LANES; l++) {
        in_lane[l] = -1;
    }
    for (i = 0; i + 1 < nbounds; i++) {
        const unsigned from = bounds[i], to = bounds[i + 1];
        const uint8_t *dp[KECCAK_LANES];
        int            want[KECCAK_LANES];

        if (to == from) {
            continue;
        }
        for (l = 0; l < KECCAK_LANES; l++) {
            unsigned k;

            want[l] = -1;
            dp[l]   = NULL;
            for (k = 0; k < nseg[l]; k++) {
                const lane_segment *sg = &seg[l][k];

                if (sg->start <= from && from < sg->start + sg->count) {
                    want[l] = (int) sg->sponge;
                    dp[l] = data[sg->sponge] + (size_t) (sg->first_block + from - sg->start) * rate;
                }
            }
        }
        /* All write-backs first: a sponge can leave one lane and enter another at the same time. */
        for (l = 0; l < KECCAK_LANES; l++) {
            if (in_lane[l] >= 0 && in_lane[l] != want[l]) {
                for (w = 0; w < 25; w++) {
                    sponges[in_lane[l]][w] = s[w][l];
                }
            }
        }
        for (l = 0; l < KECCAK_LANES; l++) {
            if (want[l] >= 0 && want[l] != in_lane[l]) {
                for (w = 0; w < 25; w++) {
                    s[w][l] = sponges[want[l]][w];
                }
            }
            in_lane[l] = want[l];
        }
        keccak_lanes_absorb(s, dp, to - from, rate);
    }
    for (l = 0; l < KECCAK_LANES; l++) {
        if (in_lane[l] >= 0) {
            for (w = 0; w < 25; w++) {
                sponges[in_lane[l]][w] = s[w][l];
            }
        }
    }
}

#ifndef HAVE_KECCAK_LANES_ONCE
/* The caller wipes the state when the blocks are secret, since the permutation can be inverted. */
typedef struct keccak_lanes_once_state {
    uint64_t        s[25][KECCAK_LANES] CRYPTO_ALIGN(64);
    const uint64_t *s0;
    const uint64_t (*blk)[KECCAK_LANES];
    unsigned rate_words;
} keccak_lanes_once_state;

static FAEST_ALWAYS_INLINE void
keccak_lanes_once_init(keccak_lanes_once_state *ks, const uint64_t         s0[25],
                       const uint64_t (*blk)[KECCAK_LANES], const unsigned rate_words)
{
    ks->s0         = s0;
    ks->blk        = blk;
    ks->rate_words = rate_words;
}

static FAEST_ALWAYS_INLINE void
keccak_lanes_once(keccak_lanes_once_state *ks)
{
    unsigned w, l;

    for (w = 0; w < 25; w++) {
        for (l = 0; l < KECCAK_LANES; l++) {
            ks->s[w][l] = ks->s0[w] ^ (w < ks->rate_words ? ks->blk[w][l] : 0);
        }
    }
    keccak_permute_lanes(ks->s);
}

#    define keccak_lanes_once_out(KS, I, L) ((KS)->s[(I)][(L)])
#endif

/* Only the signer passes `shift`, and its labels are secret: h1 then gets the hashes of the labels plus shift. */
static void
lanes_gate_hashes(const unsigned lambda, const faest_params *p, const uint8_t iv[16],
                  const uint8_t (*labels)[32], const uint8_t *shift, uint16_t *h0, uint16_t *h1)
{
    /* One block per hash: the IV, the 4-byte gate number, the label, the domain byte and the padding. */
    static const uint64_t   zero_state[25];
    const unsigned          lb = lambda / 8, rw = faest_rate(lambda) / 8;
    const unsigned          total = (shift != NULL ? 2 : 1) * p->n_mult;
    uint64_t                blk[21][KECCAK_LANES] CRYPTO_ALIGN(64);
    keccak_lanes_once_state ks;
    unsigned                first, l;

    memset(blk, 0, sizeof blk);
    for (l = 0; l < KECCAK_LANES; l++) {
        blk[0][l]      = load64_le(iv);
        blk[1][l]      = load64_le(iv + 8);
        blk[rw - 1][l] = (uint64_t) 0x80 << 56;
    }
    keccak_lanes_once_init(&ks, zero_state, (const uint64_t (*)[KECCAK_LANES]) blk, rw);
    for (first = 0; first < total; first += KECCAK_LANES) {
        for (l = 0; l < KECCAK_LANES && first + l < total; l++) {
            const unsigned m = first + l, e = shift != NULL ? m / 2 : m;
            uint64_t       prev = e, cur;
            unsigned       k;

            /* Built in registers: going through a byte buffer made the word loads stall on the byte stores. */
            for (k = 0; k <= lb / 8; k++) {
                if (k < lb / 8) {
                    cur = load64_le(labels[e] + 8 * k);
                    if (shift != NULL && (m & 1)) {
                        cur ^= load64_le(shift + 8 * k);
                    }
                } else {
                    cur = FAEST_H5 | 0x1f00;
                }
                blk[2 + k][l] = (prev & 0xffffffff) | (cur << 32);
                prev          = cur >> 32;
            }
        }
        keccak_lanes_once(&ks);
        for (l = 0; l < KECCAK_LANES && first + l < total; l++) {
            const unsigned m = first + l;
            const uint16_t h =
                (uint16_t) (keccak_lanes_once_out(&ks, 0, l) & ((1u << FAEST_N_MASK) - 1));

            if (shift == NULL) {
                h0[m] = h;
            } else if (m & 1) {
                h1[m / 2] = h;
            } else {
                h0[m / 2] = h;
            }
        }
    }
    if (shift != NULL) {
        faest_memzero(blk, sizeof blk);
        faest_memzero(&ks, sizeof ks);
    }
}

/* The prefix is absorbed once, then each lane tries a counter, which only changes one word of the last block. */
static uint32_t
fast_grind(const faest_params *p, const uint8_t *prefix, size_t prefix_len, uint8_t *chall_3)
{
    const unsigned          lb = p->lambda_bytes, rw = faest_rate(p->lambda) / 8;
    faest_hash_state        h;
    uint64_t                blk[21][KECCAK_LANES] CRYPTO_ALIGN(64);
    keccak_lanes_once_state ks;
    unsigned                cw, l, i;
    uint32_t                first;

    faest_hash_init(&h, p->lambda);
    faest_hash_update(&h, prefix, prefix_len);
    /* The counter, domain byte and padding follow the prefix, whose length must be a multiple of 8. */
    cw = h.pos / 8;
    h.st[cw] ^= ((uint64_t) FAEST_H2_3 << 32) | ((uint64_t) 0x1f << 40);
    h.st[rw - 1] ^= (uint64_t) 0x80 << 56;
    memset(blk, 0, sizeof blk);
    keccak_lanes_once_init(&ks, h.st, (const uint64_t (*)[KECCAK_LANES]) blk, rw);
    for (first = 0;; first += KECCAK_LANES) {
        for (l = 0; l < KECCAK_LANES; l++) {
            blk[cw][l] = first + l;
        }
        keccak_lanes_once(&ks);
        for (l = 0; l < KECCAK_LANES; l++) {
            if (!faest_grinding_word_zero(p, keccak_lanes_once_out(&ks, lb / 8 - 1, l))) {
                continue;
            }
            for (i = 0; i < lb / 8; i++) {
                store64_le(chall_3 + 8 * i, keccak_lanes_once_out(&ks, i, l));
            }
            if (faest_opening_fits(p, chall_3)) {
                return first + l;
            }
        }
    }
}
