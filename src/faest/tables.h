#ifndef faest_tables_H
#define faest_tables_H

#include <stdint.h>

/* The CRT tables of FAEST v3.0 (spec appendix B), every matrix row by row in little-endian 64-bit words. */
typedef struct faest_tables {
    const uint64_t *f;
    const uint64_t *g;
    const uint64_t *w_tree;
    const uint64_t *w_gate;
    const uint64_t *w_crt;
    const uint64_t *m_tree;
    /* Leading coefficient included. */
    const uint16_t *tree_moduli;
    /*
     * The same matrices in 8x8 blocks for gf2p8affineqb, output byte o by input byte g.
     * Byte 7 - i of block (o, g) holds row 8 o + i, bits 8 g to 8 g + 7.
     */
    const uint64_t *w_crt_gfni;
    const uint64_t *g_gfni;
    /* Grouped by eight output bytes: block (8 o8 + j, g) is at (o8 ng + g) 8 + j, zero past the last row. */
    const uint64_t *f_gfni;
    const uint64_t *w_tree_gfni;
    const uint64_t *w_gate_gfni;
    /* For the Four Russians lift (linalg_generic.h): 32 (16 g + bits 4 g to 4 g + 3 of row o of W_crt), at o ng + g. */
    const uint16_t *w_crt_m4r;
} faest_tables;

#define faest_tables_128s    libfaest_tables_128s
#define faest_tables_128f    libfaest_tables_128f
#define faest_tables_192s    libfaest_tables_192s
#define faest_tables_192f    libfaest_tables_192f
#define faest_tables_256s    libfaest_tables_256s
#define faest_tables_256f    libfaest_tables_256f
#define faest_tables_em_192s libfaest_tables_em_192s
#define faest_tables_em_192f libfaest_tables_em_192f

extern const faest_tables faest_tables_128s;
extern const faest_tables faest_tables_128f;
extern const faest_tables faest_tables_192s;
extern const faest_tables faest_tables_192f;
extern const faest_tables faest_tables_256s;
extern const faest_tables faest_tables_256f;
extern const faest_tables faest_tables_em_192s;
extern const faest_tables faest_tables_em_192f;

#endif
