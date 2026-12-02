#ifndef faest_params_H
#define faest_params_H

#include <stddef.h>
#include <stdint.h>

#include "tables.h"

#define FAEST_D_ZK 7
/* FAEST_D_ZK - 1 masks for the proof, and four for the VOLE check. */
#define FAEST_N_MASK           (FAEST_D_ZK + 3)
#define FAEST_IV_LENGTH        16
#define FAEST_MAX_LAMBDA_BYTES 32
#define FAEST_MAX_TAU          33
#define FAEST_MAX_ELL          2208
#define FAEST_MAX_ELL_BYTES    (FAEST_MAX_ELL / 8)
#define FAEST_MAX_DELTA_BITS   250
#define FAEST_MAX_N_MULT       704

enum faest_domain {
    FAEST_H0   = 0,
    FAEST_H1   = 1,
    FAEST_H3   = 3,
    FAEST_H4   = 4,
    FAEST_H5   = 5,
    FAEST_H2_0 = 8,
    FAEST_H2_1 = 9,
    FAEST_H2_2 = 10,
    FAEST_H2_3 = 11,
};

typedef struct faest_params {
    const char *name;
    unsigned    lambda;
    unsigned    lambda_bytes;
    int         em;
    unsigned    tau;
    unsigned    w_grind;
    unsigned    t_open;
    /* AND gates of the circuit that multiplies a mask by the challenge. */
    unsigned            n_mult;
    const faest_tables *tables;

    unsigned nk;
    unsigned nst;
    unsigned rounds;
    unsigned beta;
    unsigned ske;
    unsigned lke;
    unsigned lenc;
    unsigned ell;
    unsigned ell_bytes;
    unsigned delta_bits;
    unsigned k;
    unsigned tau1;
    unsigned max_depth;
    unsigned leaves;
    /* The witness rows, then the rows the masks are built from. */
    unsigned ell_hat;
    unsigned ell_hat_bytes;
    unsigned com_length;
    unsigned n_mult_bytes;
    unsigned owf_input_length;
    unsigned owf_output_length;
    unsigned sk_length;
    unsigned pk_length;
    unsigned opening_length;
    unsigned sig_length;
    unsigned off_c;
    unsigned off_c_mult;
    unsigned off_u_tilde;
    unsigned off_d;
    unsigned off_a_tilde;
    unsigned off_decom;
    unsigned off_chall_3;
    unsigned off_iv_pre;
    unsigned off_ctr;
    /* Nodes are numbered like a binary heap, and the leaves are the last `leaves` nodes. */
    unsigned first_leaf;
    /* Level of the last node; leaves sit on this level and the one above. */
    unsigned deep_level;
} faest_params;

#define FAEST_LOG2_(n)   \
    ((n) >= 65536   ? 16 \
     : (n) >= 32768 ? 15 \
     : (n) >= 16384 ? 14 \
     : (n) >= 8192  ? 13 \
     : (n) >= 4096  ? 12 \
     : (n) >= 2048  ? 11 \
     : (n) >= 1024  ? 10 \
     : (n) >= 512   ? 9  \
     : (n) >= 256   ? 8  \
     : (n) >= 128   ? 7  \
     : (n) >= 64    ? 6  \
                    : 5)
#define FAEST_LOG2(n) ((n) >= 131072 ? 17 : FAEST_LOG2_(n))

#define FAEST_P_NK(L)          ((L) / 32)
#define FAEST_P_NST(L, EM)     ((EM) ? (L) / 32 : 4)
#define FAEST_P_ROUNDS(L)      ((L) / 32 + 6)
#define FAEST_P_BETA(L, EM)    ((!(EM) && (L) > 128) ? 2 : 1)
#define FAEST_P_SKE(L, EM)     ((EM) ? 0 : (L) == 128 ? 40 : (L) == 192 ? 32 : 52)
#define FAEST_P_LKE(L, EM)     ((L) + 8 * FAEST_P_SKE(L, EM))
#define FAEST_P_LENC(L, EM)    ((FAEST_P_ROUNDS(L) / 2 - 1) * 32 * FAEST_P_NST(L, EM))
#define FAEST_P_ELL(L, EM)     (FAEST_P_LKE(L, EM) + FAEST_P_BETA(L, EM) * FAEST_P_LENC(L, EM))
#define FAEST_P_DELTA(L, WG)   ((L) - (WG))
#define FAEST_P_K(L, T, WG)    (FAEST_P_DELTA(L, WG) / (T) + 1)
#define FAEST_P_TAU1(L, T, WG) (FAEST_P_DELTA(L, WG) % (T))
#define FAEST_P_LEAVES(L, T, WG)                            \
    (FAEST_P_TAU1(L, T, WG) * (1u << FAEST_P_K(L, T, WG)) + \
     ((T) - FAEST_P_TAU1(L, T, WG)) * (1u << (FAEST_P_K(L, T, WG) - 1)))
#define FAEST_P_MAXD(L, T, WG) \
    (FAEST_P_TAU1(L, T, WG) ? FAEST_P_K(L, T, WG) : FAEST_P_K(L, T, WG) - 1)
#define FAEST_P_ELL_HAT(L, EM, T, WG) (FAEST_P_ELL(L, EM) + FAEST_N_MASK * FAEST_P_MAXD(L, T, WG))
#define FAEST_P_COM(L, EM)            (((EM) ? 2 : 3) * ((L) / 8))
#define FAEST_P_NMB(NM)               (((NM) + 7) / 8)
#define FAEST_P_IN(L, EM)             ((EM) ? (L) / 8 : 16)
#define FAEST_P_OUT(L, EM)            ((EM) ? (L) / 8 : 16 * FAEST_P_BETA(L, EM))
#define FAEST_P_OPENING(L, EM, T, TO) ((T) * FAEST_P_COM(L, EM) + (TO) * ((L) / 8))
#define FAEST_P_C_MULT(L, EM, T)      (((T) - 1) * (FAEST_P_ELL(L, EM) / 8))
#define FAEST_P_U_TILDE(L, EM, T, NM) (FAEST_P_C_MULT(L, EM, T) + FAEST_N_MASK * FAEST_P_NMB(NM))
#define FAEST_P_D(L, EM, T, NM)       (FAEST_P_U_TILDE(L, EM, T, NM) + 4 * ((L) / 8))
#define FAEST_P_A_TILDE(L, EM, T, NM) (FAEST_P_D(L, EM, T, NM) + FAEST_P_ELL(L, EM) / 8)
#define FAEST_P_DECOM(L, EM, T, NM)   (FAEST_P_A_TILDE(L, EM, T, NM) + (FAEST_D_ZK - 1) * ((L) / 8))
#define FAEST_P_CHALL3(L, EM, T, NM, TO) \
    (FAEST_P_DECOM(L, EM, T, NM) + FAEST_P_OPENING(L, EM, T, TO))
#define FAEST_P_IV_PRE(L, EM, T, NM, TO) (FAEST_P_CHALL3(L, EM, T, NM, TO) + (L) / 8)
#define FAEST_P_CTR(L, EM, T, NM, TO)    (FAEST_P_IV_PRE(L, EM, T, NM, TO) + FAEST_IV_LENGTH)
#define FAEST_P_SIG(L, EM, T, NM, TO)    (FAEST_P_CTR(L, EM, T, NM, TO) + 4)

#define FAEST_PARAMS(NAME, L, EM, T, WG, TO, NM, TABLES) \
    { NAME,                                              \
      L,                                                 \
      (L) / 8,                                           \
      EM,                                                \
      T,                                                 \
      WG,                                                \
      TO,                                                \
      NM,                                                \
      TABLES,                                            \
      FAEST_P_NK(L),                                     \
      FAEST_P_NST(L, EM),                                \
      FAEST_P_ROUNDS(L),                                 \
      FAEST_P_BETA(L, EM),                               \
      FAEST_P_SKE(L, EM),                                \
      FAEST_P_LKE(L, EM),                                \
      FAEST_P_LENC(L, EM),                               \
      FAEST_P_ELL(L, EM),                                \
      FAEST_P_ELL(L, EM) / 8,                            \
      FAEST_P_DELTA(L, WG),                              \
      FAEST_P_K(L, T, WG),                               \
      FAEST_P_TAU1(L, T, WG),                            \
      FAEST_P_MAXD(L, T, WG),                            \
      FAEST_P_LEAVES(L, T, WG),                          \
      FAEST_P_ELL_HAT(L, EM, T, WG),                     \
      (FAEST_P_ELL_HAT(L, EM, T, WG) + 7) / 8,           \
      FAEST_P_COM(L, EM),                                \
      FAEST_P_NMB(NM),                                   \
      FAEST_P_IN(L, EM),                                 \
      FAEST_P_OUT(L, EM),                                \
      FAEST_P_IN(L, EM) + (L) / 8,                       \
      FAEST_P_IN(L, EM) + FAEST_P_OUT(L, EM),            \
      FAEST_P_OPENING(L, EM, T, TO),                     \
      FAEST_P_SIG(L, EM, T, NM, TO),                     \
      0,                                                 \
      FAEST_P_C_MULT(L, EM, T),                          \
      FAEST_P_U_TILDE(L, EM, T, NM),                     \
      FAEST_P_D(L, EM, T, NM),                           \
      FAEST_P_A_TILDE(L, EM, T, NM),                     \
      FAEST_P_DECOM(L, EM, T, NM),                       \
      FAEST_P_CHALL3(L, EM, T, NM, TO),                  \
      FAEST_P_IV_PRE(L, EM, T, NM, TO),                  \
      FAEST_P_CTR(L, EM, T, NM, TO),                     \
      FAEST_P_LEAVES(L, T, WG) - 1,                      \
      FAEST_LOG2(2 * FAEST_P_LEAVES(L, T, WG) - 1) }

#define faest_params_128s    libfaest_params_128s
#define faest_params_128f    libfaest_params_128f
#define faest_params_192s    libfaest_params_192s
#define faest_params_192f    libfaest_params_192f
#define faest_params_256s    libfaest_params_256s
#define faest_params_256f    libfaest_params_256f
#define faest_params_em_128s libfaest_params_em_128s
#define faest_params_em_128f libfaest_params_em_128f
#define faest_params_em_192s libfaest_params_em_192s
#define faest_params_em_192f libfaest_params_em_192f
#define faest_params_em_256s libfaest_params_em_256s
#define faest_params_em_256f libfaest_params_em_256f

extern const faest_params faest_params_128s, faest_params_128f, faest_params_192s,
    faest_params_192f, faest_params_256s, faest_params_256f, faest_params_em_128s,
    faest_params_em_128f, faest_params_em_192s, faest_params_em_192f, faest_params_em_256s,
    faest_params_em_256f;

static inline unsigned
faest_depth(const faest_params *p, unsigned i)
{
    return i < p->tau1 ? p->k : p->k - 1;
}

static inline unsigned
faest_column_offset(const faest_params *p, unsigned i)
{
    return i < p->tau1 ? i * p->k : p->tau1 * p->k + (i - p->tau1) * (p->k - 1);
}

#endif
