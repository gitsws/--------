#ifndef CPU_DETECT_H
#define CPU_DETECT_H

#include "common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* CPU 特性标志 */
typedef struct {
    /* x86 */
    int has_sse2, has_ssse3, has_sse4_1;
    int has_aes_ni, has_pclmulqdq;
    int has_avx, has_avx2;
    int has_avx512f, has_avx512bw, has_avx512vl;
    int has_vaes, has_vpclmulqdq, has_gfni;
    int has_sha_ni, has_bmi2;

    /* ARM64 */
    int has_neon, has_arm_aes, has_pmull, has_sha3;

    int cpu_features_valid;
} cpu_features_t;

void detect_cpu_features(cpu_features_t *feat);
void print_cpu_features(const cpu_features_t *feat);

#ifdef __cplusplus
}
#endif

#endif /* CPU_DETECT_H */
