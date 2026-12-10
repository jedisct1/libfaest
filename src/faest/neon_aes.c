/* For ARMv8 CPUs with AES and PMULL but no SHA3. */

#include "implementations.h"

#ifdef FAEST_ARM_IMPLEMENTATIONS

#    include "fast/prelude.h"

#    ifndef __ARM_FEATURE_CRYPTO
#        define __ARM_FEATURE_CRYPTO 1
#    endif
#    ifndef __ARM_FEATURE_AES
#        define __ARM_FEATURE_AES 1
#    endif

#    ifdef __clang__
#        pragma clang attribute push(__attribute__((target("neon,crypto,aes"))), \
                                     apply_to = function)
#    elif defined(__GNUC__)
#        pragma GCC push_options
#        pragma GCC target("+simd+crypto")
#    endif

#    include "fast/neon.h"

FAST_IMPLEMENTATION(faest_neon_aes_implementation, "neon_aes");

#    ifdef __clang__
#        pragma clang attribute pop
#    elif defined(__GNUC__)
#        pragma GCC pop_options
#    endif

#endif
