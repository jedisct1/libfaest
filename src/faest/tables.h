#ifndef faest_tables_H
#define faest_tables_H

#include <stdint.h>

typedef struct faest_tables {
    const uint64_t *f;
    const uint64_t *g;
    const uint64_t *w_tree;
    const uint64_t *w_gate;
    const uint64_t *w_crt;
    const uint64_t *m_tree;
    const uint16_t *tree_moduli;
    const uint64_t *w_crt_gfni;
    const uint64_t *g_gfni;
    const uint64_t *f_gfni;
    const uint64_t *w_tree_gfni;
    const uint64_t *w_gate_gfni;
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
