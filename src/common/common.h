#ifndef common_H
#define common_H

#include <stddef.h>
#include <stdint.h>

#if defined(__wasm__) && !defined(__wasi__)
#    define memcpy(A, B, C) __builtin_memcpy((A), (B), (C))
#    define memset(A, B, C) __builtin_memset((A), (B), (C))
#    define memcmp(A, B, C) __builtin_memcmp((A), (B), (C))
#else
#    include <stdlib.h>
#    include <string.h>
#endif

#ifdef __linux__
#    define HAVE_SYS_AUXV_H
#    define HAVE_GETAUXVAL
#endif
#if defined(__i386__) || defined(_M_IX86) || defined(__x86_64__) || defined(_M_AMD64)
#    define NATIVE_LITTLE_ENDIAN
#endif
#if defined(__x86_64__) || defined(_M_AMD64)
#    define HAVE_CPUID
#    if defined(__clang__) || defined(__GNUC__)
#        define HAVE_AVX_ASM
#    endif

/* clang-cl's target pragmas don't define these. */
#    if defined(__clang__) && defined(_MSC_BUILD) && defined(_MSC_VER) && \
        (defined(_M_IX86) || defined(_M_AMD64)) && !defined(__SSE3__)
#        undef __SSE3__
#        undef __SSSE3__
#        undef __SSE4_1__
#        undef __AVX__
#        undef __AVX2__
#        undef __AVX512F__
#        undef __AES__
#        undef __VAES__

#        define __SSE3__    1
#        define __SSSE3__   1
#        define __SSE4_1__  1
#        define __AVX__     1
#        define __AVX2__    1
#        define __AVX512F__ 1
#        define __AES__     1
#        define __VAES__    1
#    endif

#endif

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#    ifndef NATIVE_LITTLE_ENDIAN
#        define NATIVE_LITTLE_ENDIAN
#    endif
#endif

#if defined(__INTEL_COMPILER) || defined(_MSC_VER)
#    define CRYPTO_ALIGN(x) __declspec(align(x))
#else
#    define CRYPTO_ALIGN(x) __attribute__((aligned(x)))
#endif

#if (defined(__GNUC__) || defined(__clang__)) && !defined(__OPTIMIZE__)
/* Unoptimized builds give every inlined local its own stack slot: forced inlining would need over 100 MB of stack. */
#    define FAEST_ALWAYS_INLINE inline
#    define FAEST_NOINLINE      __attribute__((noinline))
#elif defined(__GNUC__) || defined(__clang__)
#    define FAEST_ALWAYS_INLINE inline __attribute__((always_inline))
#    define FAEST_NOINLINE      __attribute__((noinline))
#elif defined(_MSC_VER)
#    define FAEST_ALWAYS_INLINE __forceinline
#    define FAEST_NOINLINE      __declspec(noinline)
#endif

static inline uint32_t
load32_le(const uint8_t src[4])
{
#ifdef NATIVE_LITTLE_ENDIAN
    uint32_t w;
    memcpy(&w, src, sizeof w);
    return w;
#else
    return (uint32_t) src[0] | (uint32_t) src[1] << 8 | (uint32_t) src[2] << 16 |
           (uint32_t) src[3] << 24;
#endif
}

static inline void
store32_le(uint8_t dst[4], uint32_t w)
{
#ifdef NATIVE_LITTLE_ENDIAN
    memcpy(dst, &w, sizeof w);
#else
    dst[0] = (uint8_t) w;
    dst[1] = (uint8_t) (w >> 8);
    dst[2] = (uint8_t) (w >> 16);
    dst[3] = (uint8_t) (w >> 24);
#endif
}

static inline uint64_t
load64_le(const uint8_t src[8])
{
#ifdef NATIVE_LITTLE_ENDIAN
    uint64_t w;
    memcpy(&w, src, sizeof w);
    return w;
#else
    return (uint64_t) load32_le(src) | (uint64_t) load32_le(src + 4) << 32;
#endif
}

static inline void
store64_le(uint8_t dst[8], uint64_t w)
{
#ifdef NATIVE_LITTLE_ENDIAN
    memcpy(dst, &w, sizeof w);
#else
    store32_le(dst, (uint32_t) w);
    store32_le(dst + 4, (uint32_t) (w >> 32));
#endif
}

static inline uint64_t
rotl64(const uint64_t x, const int b)
{
    return (x << b) | (x >> ((64 - b) & 63));
}

#define COMPILER_ASSERT(X) (void) sizeof(char[(X) ? 1 : -1])

#define ROUND64(X) (((X) + 63) & ~(size_t) 63)

/* Hides a value from the optimizer, so a mask built from a secret bit doesn't become a branch. */
#if defined(__GNUC__) || defined(__clang__)
#    define VALUE_BARRIER_U64(X)     \
        __extension__({              \
            uint64_t vb_ = (X);      \
            __asm__("" : "+r"(vb_)); \
            vb_;                     \
        })
#else
#    define VALUE_BARRIER_U64(X) (X)
#endif

/* For the valgrind constant-time test: marks a value derived from secrets as public. */
#ifdef FAEST_CTGRIND
#    include <valgrind/memcheck.h>
#    define FAEST_CT_DECLASSIFY(P, N) ((void) VALGRIND_MAKE_MEM_DEFINED((P), (N)))
#else
#    define FAEST_CT_DECLASSIFY(P, N) ((void) (P), (void) (N))
#endif

void faest_memzero(void *pnt, size_t len);

int faest_verify_n(const uint8_t *x, const uint8_t *y, size_t n);

#endif
