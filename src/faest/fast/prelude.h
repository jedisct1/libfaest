/* Definitions shared by the fast implementations, included first. */

#include "../../common/common.h"
#include "../implementations.h"
#include "../bavc.h"
#include "../bits.h"
#include "../keccak.h"
#include "../params.h"
#include "../vole_common.h"

#if defined(__clang__)
#    define FAEST_UNROLL _Pragma("clang loop unroll(full)")
#elif defined(__GNUC__)
#    define FAEST_UNROLL _Pragma("GCC unroll 64")
#else
#    define FAEST_UNROLL
#endif
