/* For ARMv8 CPUs with AES, PMULL and SHA3. */

#include "implementations.h"

#ifdef FAEST_ARM_IMPLEMENTATIONS

#    include "fast/prelude.h"

#    ifndef __ARM_FEATURE_CRYPTO
#        define __ARM_FEATURE_CRYPTO 1
#    endif
#    ifndef __ARM_FEATURE_AES
#        define __ARM_FEATURE_AES 1
#    endif
#    ifndef __ARM_FEATURE_SHA3
#        define __ARM_FEATURE_SHA3 1
#    endif

#    ifdef __clang__
#        pragma clang attribute push(__attribute__((target("neon,crypto,aes,sha3"))), \
                                     apply_to = function)
#    elif defined(__GNUC__)
#        pragma GCC push_options
#        if __GNUC__ < 14
#            pragma GCC target("arch=armv8.2-a+simd+crypto+sha3")
#        else
#            pragma GCC target("+simd+crypto+sha3")
#        endif
#    endif

#    define FAEST_NEON_SHA3
#    include "fast/neon.h"

FAST_IMPLEMENTATION(faest_neon_sha3_implementation, "neon_sha3");

#    ifdef __clang__
#        pragma clang attribute pop
#    elif defined(__GNUC__)
#        pragma GCC pop_options
#    endif

#endif
