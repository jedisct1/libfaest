#include "cpu.h"
#include "common.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __APPLE__
#    include <mach/machine.h>
#    include <sys/sysctl.h>
#    include <sys/types.h>
#endif
#ifdef HAVE_SYS_AUXV_H
#    include <sys/auxv.h>
#endif
#if defined(_MSC_VER) && defined(_M_X64)
#    include <intrin.h>
#endif
#if defined(_WIN32) && defined(_M_ARM64)
#    include <windows.h>
#endif

typedef struct CPUFeatures_ {
    int has_neon;
    int has_neon_aes;
    int has_neon_pmull;
    int has_neon_sha3;
    int has_avx;
    int has_avx2;
    int has_bmi1;
    int has_bmi2;
    int has_avx512f;
    int has_avx512bw;
    int has_avx512dq;
    int has_avx512vl;
    int has_avx512vbmi;
    int has_avx512vbmi2;
    int has_aesni;
    int has_pclmul;
    int has_popcnt;
    int is_amd;
    int has_vaes;
    int has_vpclmulqdq;
    int has_gfni;
} CPUFeatures;

static CPUFeatures _cpu_features;

#define CPUID_EBX_BMI1     0x00000008
#define CPUID_EBX_AVX2     0x00000020
#define CPUID_EBX_BMI2     0x00000100
#define CPUID_EBX_AVX512F  0x00010000
#define CPUID_EBX_AVX512DQ 0x00020000
#define CPUID_EBX_AVX512BW 0x40000000
#define CPUID_EBX_AVX512VL 0x80000000

#define CPUID_ECX_PCLMUL  0x00000002
#define CPUID_ECX_POPCNT  0x00800000
#define CPUID_ECX_AESNI   0x02000000
#define CPUID_ECX_XSAVE   0x04000000
#define CPUID_ECX_OSXSAVE 0x08000000
#define CPUID_ECX_AVX     0x10000000

#define CPUID_ECX7_AVX512VBMI  0x00000002
#define CPUID_ECX7_AVX512VBMI2 0x00000040
#define CPUID_ECX7_GFNI        0x00000100
#define CPUID_ECX7_VAES        0x00000200
#define CPUID_ECX7_VPCLMULQDQ  0x00000400

#define XCR0_SSE       0x00000002
#define XCR0_AVX       0x00000004
#define XCR0_OPMASK    0x00000020
#define XCR0_ZMM_HI256 0x00000040
#define XCR0_HI16_ZMM  0x00000080

/* Our own copies, so an old auxv header doesn't turn features off. */
#define FAEST_AARCH64_HWCAP_AES   (1L << 3)
#define FAEST_AARCH64_HWCAP_PMULL (1L << 4)
#define FAEST_AARCH64_HWCAP_SHA3  (1L << 17)

#if defined(__APPLE__) && defined(CPU_TYPE_ARM64) && defined(CPU_SUBTYPE_ARM64E)
static inline int __attribute__((unused))
_have_arm_feature(const char *feature)
{
    int64_t feature_present = 0;
    size_t  size            = sizeof(feature_present);
    if (sysctlbyname(feature, &feature_present, &size, NULL, 0) != 0) {
        return 0;
    }
    return feature_present;
}

#elif defined(__aarch64__) && defined(AT_HWCAP)
static inline int
_have_hwcap(int hwcap_id, int bit)
{
    unsigned long buf = 0;
#    ifdef HAVE_GETAUXVAL
    buf = getauxval(hwcap_id);
#    endif
    return (buf & bit) != 0;
}
#endif

static int
_runtime_arm_cpu_features(CPUFeatures *const cpu_features)
{
#if !defined(__ARM_ARCH) && !defined(_M_ARM64)
    return -1; /* LCOV_EXCL_LINE */
#endif

#if defined(__ARM_NEON) || defined(__aarch64__) || defined(_M_ARM64)
    cpu_features->has_neon = 1;
#endif

    if (cpu_features->has_neon == 0) {
        return 0;
    }

#if __ARM_FEATURE_CRYPTO || __ARM_FEATURE_AES
    cpu_features->has_neon_aes = 1;
#elif defined(_M_ARM64) && defined(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE)
    cpu_features->has_neon_aes = IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE);
#elif defined(__APPLE__) && defined(CPU_TYPE_ARM64) && defined(CPU_SUBTYPE_ARM64E)
    cpu_features->has_neon_aes = _have_arm_feature("hw.optional.arm.FEAT_AES");
#elif defined(__aarch64__) && defined(AT_HWCAP)
    cpu_features->has_neon_aes = _have_hwcap(AT_HWCAP, FAEST_AARCH64_HWCAP_AES);
#endif

    /* Both NEON implementations need AES. */
    if (cpu_features->has_neon_aes == 0) {
        return 0;
    }

#if __ARM_FEATURE_CRYPTO || __ARM_FEATURE_AES
    cpu_features->has_neon_pmull = 1;
#elif defined(_M_ARM64) && defined(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE)
    /* On Windows, the crypto extensions flag covers PMULL too. */
    cpu_features->has_neon_pmull =
        IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE);
#elif defined(__APPLE__) && defined(CPU_TYPE_ARM64) && defined(CPU_SUBTYPE_ARM64E)
    cpu_features->has_neon_pmull = _have_arm_feature("hw.optional.arm.FEAT_PMULL");
#elif defined(__aarch64__) && defined(AT_HWCAP)
    cpu_features->has_neon_pmull = _have_hwcap(AT_HWCAP, FAEST_AARCH64_HWCAP_PMULL);
#endif

    /* Windows can't detect FEAT_SHA3, but FEAT_SVE_AES requires it. */
#if __ARM_FEATURE_SHA3
    cpu_features->has_neon_sha3 = 1;
#elif defined(_M_ARM64) && defined(PF_ARM_SVE_AES_INSTRUCTIONS_AVAILABLE)
    cpu_features->has_neon_sha3 = IsProcessorFeaturePresent(PF_ARM_SVE_AES_INSTRUCTIONS_AVAILABLE);
#elif defined(__APPLE__) && defined(CPU_TYPE_ARM64) && defined(CPU_SUBTYPE_ARM64E)
    cpu_features->has_neon_sha3 = _have_arm_feature("hw.optional.arm.FEAT_SHA3");
#elif defined(__aarch64__) && defined(AT_HWCAP)
    cpu_features->has_neon_sha3 = _have_hwcap(AT_HWCAP, FAEST_AARCH64_HWCAP_SHA3);
#endif

    return 0;
}

static void
_cpuid(unsigned int cpu_info[4U], const unsigned int cpu_info_type)
{
#if defined(_MSC_VER) && defined(_M_X64) && \
    !defined(__cpuid) /* Outside MSVC, __cpuid can be an incompatible macro. */
    __cpuid((int *) cpu_info, cpu_info_type);
#elif defined(HAVE_CPUID)
    __asm__ __volatile__("xchgq %%rbx, %q1; cpuid; xchgq %%rbx, %q1"
                         : "=a"(cpu_info[0]), "=&r"(cpu_info[1]), "=c"(cpu_info[2]),
                           "=d"(cpu_info[3])
                         : "0"(cpu_info_type), "2"(0U));
#else
    (void) cpu_info_type;
    cpu_info[0] = cpu_info[1] = cpu_info[2] = cpu_info[3] = 0;
#endif
}

static int
_runtime_intel_cpu_features(CPUFeatures *const cpu_features)
{
    unsigned int cpu_info[4];
    unsigned int cpu_info7[4] = { 0, 0, 0, 0 };
    uint32_t     xcr0         = 0U;

    _cpuid(cpu_info, 0x0);
    if (cpu_info[0] == 0U) {
        return -1; /* LCOV_EXCL_LINE */
    }
    /* "AuthenticAMD", spread over EBX, EDX and ECX. */
    cpu_features->is_amd =
        cpu_info[1] == 0x68747541 && cpu_info[3] == 0x69746e65 && cpu_info[2] == 0x444d4163;
    _cpuid(cpu_info, 0x00000001);

    if ((cpu_info[2] & (CPUID_ECX_AVX | CPUID_ECX_XSAVE | CPUID_ECX_OSXSAVE)) ==
        (CPUID_ECX_AVX | CPUID_ECX_XSAVE | CPUID_ECX_OSXSAVE)) {
#if defined(_MSC_VER) && defined(_XCR_XFEATURE_ENABLED_MASK) && _MSC_FULL_VER >= 160040219
        xcr0 = (uint32_t) _xgetbv(0);
#elif defined(HAVE_AVX_ASM)
        __asm__ __volatile__(".byte 0x0f, 0x01, 0xd0" /* XGETBV */
                             : "=a"(xcr0)
                             : "c"((uint32_t) 0U)
                             : "%edx");
#endif
        if ((xcr0 & (XCR0_SSE | XCR0_AVX)) == (XCR0_SSE | XCR0_AVX)) {
            cpu_features->has_avx = 1;
        }
    }

    cpu_features->has_aesni  = ((cpu_info[2] & CPUID_ECX_AESNI) != 0x0);
    cpu_features->has_pclmul = ((cpu_info[2] & CPUID_ECX_PCLMUL) != 0x0);
    cpu_features->has_popcnt = ((cpu_info[2] & CPUID_ECX_POPCNT) != 0x0);

    if (cpu_features->has_avx) {
        _cpuid(cpu_info7, 0x00000007);
        cpu_features->has_avx2 = ((cpu_info7[1] & CPUID_EBX_AVX2) != 0x0);
        cpu_features->has_bmi1 = ((cpu_info7[1] & CPUID_EBX_BMI1) != 0x0);
        cpu_features->has_bmi2 = ((cpu_info7[1] & CPUID_EBX_BMI2) != 0x0);
        cpu_features->has_vaes =
            cpu_features->has_aesni && ((cpu_info7[2] & CPUID_ECX7_VAES) != 0x0);
        cpu_features->has_vpclmulqdq =
            cpu_features->has_pclmul && ((cpu_info7[2] & CPUID_ECX7_VPCLMULQDQ) != 0x0);
        cpu_features->has_gfni = ((cpu_info7[2] & CPUID_ECX7_GFNI) != 0x0);
    }

    /* LCOV_EXCL_START */
    if (cpu_features->has_avx2 && (cpu_info7[1] & CPUID_EBX_AVX512F) == CPUID_EBX_AVX512F &&
        (xcr0 & (XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM)) ==
            (XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM)) {
        cpu_features->has_avx512f     = 1;
        cpu_features->has_avx512bw    = ((cpu_info7[1] & CPUID_EBX_AVX512BW) != 0x0);
        cpu_features->has_avx512dq    = ((cpu_info7[1] & CPUID_EBX_AVX512DQ) != 0x0);
        cpu_features->has_avx512vl    = ((cpu_info7[1] & CPUID_EBX_AVX512VL) != 0x0);
        cpu_features->has_avx512vbmi  = ((cpu_info7[2] & CPUID_ECX7_AVX512VBMI) != 0x0);
        cpu_features->has_avx512vbmi2 = ((cpu_info7[2] & CPUID_ECX7_AVX512VBMI2) != 0x0);
    }
    /* LCOV_EXCL_STOP */

    return 0;
}

int
faest_runtime_get_cpu_features(void)
{
    int ret = -1;

    memset(&_cpu_features, 0, sizeof _cpu_features);
    ret &= _runtime_arm_cpu_features(&_cpu_features);
    ret &= _runtime_intel_cpu_features(&_cpu_features);

    return ret;
}

int
faest_runtime_has_neon_aes(void)
{
    return _cpu_features.has_neon_aes;
}

int
faest_runtime_has_neon_pmull(void)
{
    return _cpu_features.has_neon_pmull;
}

int
faest_runtime_has_neon_sha3(void)
{
    return _cpu_features.has_neon_sha3;
}

int
faest_runtime_has_avx2(void)
{
    return _cpu_features.has_avx2;
}

int
faest_runtime_has_bmi1(void)
{
    return _cpu_features.has_bmi1;
}

int
faest_runtime_has_bmi2(void)
{
    return _cpu_features.has_bmi2;
}

int
faest_runtime_has_avx512f(void)
{
    return _cpu_features.has_avx512f;
}

int
faest_runtime_has_avx512bw(void)
{
    return _cpu_features.has_avx512bw;
}

int
faest_runtime_has_avx512dq(void)
{
    return _cpu_features.has_avx512dq;
}

int
faest_runtime_has_avx512vl(void)
{
    return _cpu_features.has_avx512vl;
}

int
faest_runtime_has_aesni(void)
{
    return _cpu_features.has_aesni;
}

int
faest_runtime_has_pclmul(void)
{
    return _cpu_features.has_pclmul;
}

int
faest_runtime_has_popcnt(void)
{
    return _cpu_features.has_popcnt;
}

int
faest_runtime_is_amd(void)
{
    return _cpu_features.is_amd;
}

int
faest_runtime_has_vaes(void)
{
    return _cpu_features.has_vaes;
}

int
faest_runtime_has_vpclmulqdq(void)
{
    return _cpu_features.has_vpclmulqdq;
}

int
faest_runtime_has_avx512vbmi(void)
{
    return _cpu_features.has_avx512vbmi;
}

int
faest_runtime_has_avx512vbmi2(void)
{
    return _cpu_features.has_avx512vbmi2;
}

int
faest_runtime_has_gfni(void)
{
    return _cpu_features.has_gfni;
}
