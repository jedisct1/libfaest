/* The shared code of the fast implementations, included after their V_* primitives and single-key Rijndael. */

#include "aes.h"
#include "hash.h"
#include "leaves.h"
#include "tree.h"
#include "vole.h"
#ifdef HAVE_GFNI
#    include "linalg_gfni.h"
#else
#    include "linalg_generic.h"
#endif
#include "commit.h"
#include "field.h"
#include "universal.h"
#include "../qs_constants.h"
#include "../soft_aes.h"
#include "qs.h"
#include "proof.h"
#include "ops.h"
