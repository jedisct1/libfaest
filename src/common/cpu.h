#ifndef cpu_H
#define cpu_H

int faest_runtime_get_cpu_features(void);

int faest_runtime_has_neon_aes(void);

int faest_runtime_has_neon_pmull(void);

int faest_runtime_has_neon_sha3(void);

int faest_runtime_has_avx2(void);

int faest_runtime_has_bmi1(void);

int faest_runtime_has_bmi2(void);

int faest_runtime_has_avx512f(void);

int faest_runtime_has_avx512bw(void);

int faest_runtime_has_avx512dq(void);

int faest_runtime_has_avx512vl(void);

int faest_runtime_has_aesni(void);

int faest_runtime_has_pclmul(void);

int faest_runtime_has_popcnt(void);

int faest_runtime_is_amd(void);

int faest_runtime_has_vaes(void);

int faest_runtime_has_vpclmulqdq(void);

int faest_runtime_has_avx512vbmi(void);

int faest_runtime_has_avx512vbmi2(void);

int faest_runtime_has_gfni(void);

#endif
