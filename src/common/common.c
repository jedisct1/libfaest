#include <stddef.h>
#include <stdint.h>

#include "common.h"

void
faest_memzero(void *const pnt, const size_t len)
{
#if defined(__GNUC__) || defined(__clang__)
    memset(pnt, 0, len);
    __asm__ __volatile__("" : : "r"(pnt) : "memory");
#else
    volatile unsigned char *volatile pnt_ = (volatile unsigned char *volatile) pnt;
    size_t i                              = 0U;

    while (i < len) {
        pnt_[i++] = 0U;
    }
#endif
}

int
faest_verify_n(const uint8_t *x, const uint8_t *y, const size_t n)
{
    volatile uint8_t acc = 0U;
    size_t           i;

    for (i = 0; i < n; i++) {
        acc |= x[i] ^ y[i];
    }
    return (int) ((((unsigned) acc - 1U) >> 8) & 1U) - 1;
}
