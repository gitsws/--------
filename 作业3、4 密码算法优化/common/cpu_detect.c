#include "cpu_detect.h"

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
#include <cpuid.h>
#endif

/* ---- x86 CPUID + XSAVE helpers ---- */
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)

static void cpuid(uint32_t leaf, uint32_t sub,
                  uint32_t *eax, uint32_t *ebx,
                  uint32_t *ecx, uint32_t *edx)
    { __cpuid_count(leaf, sub, *eax, *ebx, *ecx, *edx); }

static int xgetbv_supported(void)
{
    uint32_t eax, ebx, ecx, edx;
    cpuid(1, 0, &eax, &ebx, &ecx, &edx);
    return (ecx & (1u << 27)) != 0;  /* OSXSAVE */
}

static uint64_t xgetbv(uint32_t xcr)
{
    uint32_t eax, edx;
    __asm__ volatile("xgetbv" : "=a"(eax), "=d"(edx) : "c"(xcr));
    return ((uint64_t)edx << 32) | eax;
}

static int os_avx_supported(void)
{
    if (!xgetbv_supported()) return 0;
    return (xgetbv(0) & 0x6) == 0x6;  /* SSE + AVX state */
}

static int os_avx512_supported(void)
{
    if (!xgetbv_supported()) return 0;
    return (xgetbv(0) & 0xE6) == 0xE6;  /* OPMASK + ZMM state */
}

#endif /* x86 */

/* ---- Main detection ---- */
void detect_cpu_features(cpu_features_t *feat)
{
    memset(feat, 0, sizeof(*feat));
    feat->cpu_features_valid = 0;

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
    {
        uint32_t eax, ebx, ecx, edx;

        /* Leaf 1: SSE, AES, PCLMUL, AVX */
        cpuid(1, 0, &eax, &ebx, &ecx, &edx);
        feat->has_sse2      = (edx & (1u << 26)) != 0;
        feat->has_ssse3     = (ecx & (1u << 9))  != 0;
        feat->has_sse4_1    = (ecx & (1u << 19)) != 0;
        feat->has_aes_ni    = (ecx & (1u << 25)) != 0;
        feat->has_pclmulqdq = (ecx & (1u << 1))  != 0;
        feat->has_avx       = (ecx & (1u << 28)) != 0;

        if (feat->has_avx && !os_avx_supported())
            feat->has_avx = 0;

        /* Leaf 7: AVX2, AVX512, SHA, VAES, GFNI */
        cpuid(7, 0, &eax, &ebx, &ecx, &edx);
        feat->has_avx2       = (ebx & (1u << 5))  != 0;
        feat->has_bmi2       = (ebx & (1u << 8))  != 0;
        feat->has_avx512f    = (ebx & (1u << 16)) != 0;
        feat->has_avx512bw   = (ebx & (1u << 30)) != 0;
        feat->has_avx512vl   = (ebx & (1u << 31)) != 0;
        feat->has_sha_ni     = (ebx & (1u << 29)) != 0;
        feat->has_vaes       = (ecx & (1u << 9))  != 0;
        feat->has_vpclmulqdq = (ecx & (1u << 10)) != 0;
        feat->has_gfni       = (ecx & (1u << 8))  != 0;

        if (feat->has_avx512f && !os_avx512_supported()) {
            feat->has_avx512f  = 0;
            feat->has_avx512bw = 0;
            feat->has_avx512vl = 0;
            feat->has_vaes     = 0;
            feat->has_vpclmulqdq = 0;
        }
        if (feat->has_avx2 && !os_avx_supported())
            feat->has_avx2 = 0;

        feat->cpu_features_valid = 1;
    }
#elif defined(__aarch64__)
    /* ARM64: NEON 在 ARMv8 上始终可用 */
    feat->has_neon    = 1;
    feat->has_arm_aes = 1;
    feat->has_pmull   = 1;
#if defined(__ARM_FEATURE_SHA3)
    feat->has_sha3 = 1;
#endif
    feat->cpu_features_valid = 1;
#endif
}

/* ---- Print ---- */
void print_cpu_features(const cpu_features_t *feat)
{
    printf("=== CPU Features ===\n");
    if (!feat->cpu_features_valid) {
        printf("  CPU feature detection: FAILED\n");
        return;
    }
#if defined(__x86_64__) || defined(_M_X64)
    printf("  SSE2:      %s\n", feat->has_sse2      ? "YES" : "NO");
    printf("  SSSE3:     %s\n", feat->has_ssse3     ? "YES" : "NO");
    printf("  SSE4.1:    %s\n", feat->has_sse4_1    ? "YES" : "NO");
    printf("  AES-NI:    %s\n", feat->has_aes_ni    ? "YES" : "NO");
    printf("  PCLMULQDQ: %s\n", feat->has_pclmulqdq ? "YES" : "NO");
    printf("  AVX:       %s\n", feat->has_avx       ? "YES" : "NO");
    printf("  AVX2:      %s\n", feat->has_avx2      ? "YES" : "NO");
    printf("  AVX512F:   %s\n", feat->has_avx512f   ? "YES" : "NO");
    printf("  AVX512BW:  %s\n", feat->has_avx512bw  ? "YES" : "NO");
    printf("  AVX512VL:  %s\n", feat->has_avx512vl  ? "YES" : "NO");
    printf("  VAES:      %s\n", feat->has_vaes      ? "YES" : "NO");
    printf("  VPCLMULQDQ:%s\n", feat->has_vpclmulqdq ? "YES" : "NO");
    printf("  GFNI:      %s\n", feat->has_gfni      ? "YES" : "NO");
    printf("  SHA-NI:    %s\n", feat->has_sha_ni    ? "YES" : "NO");
    printf("  BMI2:      %s\n", feat->has_bmi2      ? "YES" : "NO");
#elif defined(__aarch64__)
    printf("  NEON:      %s\n", feat->has_neon    ? "YES" : "NO");
    printf("  ARM-AES:   %s\n", feat->has_arm_aes ? "YES" : "NO");
    printf("  PMULL:     %s\n", feat->has_pmull   ? "YES" : "NO");
    printf("  SHA-3:     %s\n", feat->has_sha3    ? "YES" : "NO");
#endif
    printf("====================\n\n");
}
