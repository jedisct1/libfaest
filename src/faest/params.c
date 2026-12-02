#include "params.h"

const faest_params faest_params_128s =
    FAEST_PARAMS("FAEST-128s", 128, 0, 11, 7, 102, 312, &faest_tables_128s);
const faest_params faest_params_128f =
    FAEST_PARAMS("FAEST-128f", 128, 0, 17, 8, 108, 312, &faest_tables_128f);
const faest_params faest_params_192s =
    FAEST_PARAMS("FAEST-192s", 192, 0, 16, 12, 162, 504, &faest_tables_192s);
const faest_params faest_params_192f =
    FAEST_PARAMS("FAEST-192f", 192, 0, 24, 8, 163, 504, &faest_tables_192f);
const faest_params faest_params_256s =
    FAEST_PARAMS("FAEST-256s", 256, 0, 22, 6, 225, 696, &faest_tables_256s);
const faest_params faest_params_256f =
    FAEST_PARAMS("FAEST-256f", 256, 0, 33, 8, 229, 704, &faest_tables_256f);
const faest_params faest_params_em_128s =
    FAEST_PARAMS("FAEST-EM-128s", 128, 1, 11, 7, 103, 312, &faest_tables_128s);
const faest_params faest_params_em_128f =
    FAEST_PARAMS("FAEST-EM-128f", 128, 1, 17, 8, 105, 312, &faest_tables_128f);
const faest_params faest_params_em_192s =
    FAEST_PARAMS("FAEST-EM-192s", 192, 1, 16, 8, 162, 504, &faest_tables_em_192s);
const faest_params faest_params_em_192f =
    FAEST_PARAMS("FAEST-EM-192f", 192, 1, 25, 8, 171, 504, &faest_tables_em_192f);
const faest_params faest_params_em_256s =
    FAEST_PARAMS("FAEST-EM-256s", 256, 1, 22, 6, 218, 696, &faest_tables_256s);
const faest_params faest_params_em_256f =
    FAEST_PARAMS("FAEST-EM-256f", 256, 1, 33, 8, 229, 704, &faest_tables_256f);
