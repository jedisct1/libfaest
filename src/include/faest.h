#ifndef faest_H
#define faest_H

/* Thread-safe. Uses up to 0.9 MB of heap and 110 KB of stack. */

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

/* Optional, it already runs at load time. Returns 0 on success. */
int faest_init(void);

const char *faest_implementation_name(void);

#ifdef __cplusplus
}
#endif

#endif
