#ifndef faest_H
#define faest_H

/*
 * libfaest: the FAEST v3.0 post-quantum signature scheme.
 *
 * The `s` sets have smaller signatures and the `f` sets are faster.
 * The EM sets use Even-Mansour Rijndael for smaller signatures, at the price of a less studied assumption.
 * Signing and verifying allocate 0.25 to 0.75 MB on the heap, and use up to about 100 KB of stack.
 * All functions are thread-safe.
 */

#if !defined(__clang__) && !defined(__GNUC__)
#    ifdef __attribute__
#        undef __attribute__
#    endif
#    define __attribute__(a)
#endif

#include "faest128f.h"
#include "faest128s.h"
#include "faest192f.h"
#include "faest192s.h"
#include "faest256f.h"
#include "faest256s.h"
#include "faestem128f.h"
#include "faestem128s.h"
#include "faestem192f.h"
#include "faestem192s.h"
#include "faestem256f.h"
#include "faestem256s.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Detect the CPU features and pick the fastest implementation.
 * This already runs when the library is loaded, and calling it again does nothing.
 * Returns 0 on success.
 */
int faest_init(void);

/* The name of the implementation in use, such as "avx512" or "soft". */
const char *faest_implementation_name(void);

#ifdef __cplusplus
}
#endif

#endif
