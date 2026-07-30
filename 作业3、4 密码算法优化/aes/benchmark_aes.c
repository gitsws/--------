#include "aes.h"
#include "../modes/modes.h"
#include "../common/cpu_detect.h"
#include "../common/test_utils.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* ================================================================
 * FIPS-197 AES 已知答案测试向量 (Appendix C)
 * ================================================================ */

/* AES-128: key = 2b7e151628aed2a6abf7158809cf4f3c
 * plaintext  = 6bc1bee22e409f96e93d7e117393172a
 * ciphertext = 3ad77bb40d7a3660a89ecaf32466ef97 */
static const uint8_t tv_aes128_key[] = {
    0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
    0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
};
static const uint8_t tv_aes128_pt[] = {
    0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
    0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
};
static const uint8_t tv_aes128_ct[] = {
    0x3a,0xd7,0x7b,0xb4,0x0d,0x7a,0x36,0x60,
    0xa8,0x9e,0xca,0xf3,0x24,0x66,0xef,0x97
};

/* AES-192 test vector (FIPS-197 Appendix C.2) */
static const uint8_t tv_aes192_key[] = {
    0x8e,0x73,0xb0,0xf7,0xda,0x0e,0x64,0x52,
    0xc8,0x10,0xf3,0x2b,0x80,0x90,0x79,0xe5,
    0x62,0xf8,0xea,0xd2,0x52,0x2c,0x6b,0x7b
};
static const uint8_t tv_aes192_pt[] = {
    0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
    0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
};
static const uint8_t tv_aes192_ct[] = {
    0xbd,0x33,0x4f,0x1d,0x6e,0x45,0xf2,0x5f,
    0xf7,0x12,0xa2,0x14,0x57,0x1f,0xa5,0xcc
};

/* AES-256 test vector (FIPS-197 Appendix C.3) */
static const uint8_t tv_aes256_key[] = {
    0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,
    0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,
    0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,
    0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4
};
static const uint8_t tv_aes256_pt[] = {
    0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
    0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
};
static const uint8_t tv_aes256_ct[] = {
    0xf3,0xee,0xd1,0xbd,0xb5,0xd2,0xa0,0x3c,
    0x06,0x4b,0x5a,0x7e,0x3d,0xb1,0x81,0xf8
};

/* ================================================================
 * 正确性测试
 * ================================================================ */

/* Forward declaration: 所有加密实现 */
extern void aes_ttable_decrypt(const aes_ctx_t *ctx,
    const uint8_t in[16], uint8_t out[16]);

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
extern void aes_ni_decrypt(const aes_ctx_t *ctx,
    const uint8_t in[16], uint8_t out[16]);
#endif

typedef enum {
    AES_IMPL_TTABLE,
    AES_IMPL_SHUFFLE,
    AES_IMPL_NI
} aes_impl_t;

/* 统一的加密/解密接口 */
static void aes_encrypt_by_impl(aes_impl_t impl, const aes_ctx_t *ctx,
                                 const uint8_t *in, uint8_t *out)
{
    switch (impl) {
    case AES_IMPL_TTABLE:
        aes_ttable_encrypt(ctx, in, out);
        break;
    case AES_IMPL_SHUFFLE:
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
        aes_shuffle_encrypt(ctx, in, out);
#else
        aes_ttable_encrypt(ctx, in, out);
#endif
        break;
    case AES_IMPL_NI:
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
        aes_ni_encrypt(ctx, in, out);
#else
        aes_ttable_encrypt(ctx, in, out);
#endif
        break;
    }
}

static void aes_decrypt_by_impl(aes_impl_t impl, const aes_ctx_t *ctx,
                                 const uint8_t *in, uint8_t *out)
{
    switch (impl) {
    case AES_IMPL_TTABLE:
        aes_ttable_decrypt(ctx, in, out);
        break;
    case AES_IMPL_SHUFFLE:
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
        aes_shuffle_decrypt(ctx, in, out);
#else
        aes_ttable_decrypt(ctx, in, out);
#endif
        break;
    case AES_IMPL_NI:
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
        aes_ni_decrypt(ctx, in, out);
#else
        aes_ttable_decrypt(ctx, in, out);
#endif
        break;
    }
}

static const char *impl_name(aes_impl_t impl) {
    switch (impl) {
    case AES_IMPL_TTABLE:  return "T-table";
    case AES_IMPL_SHUFFLE: return "Shuffle (SSSE3)";
    case AES_IMPL_NI:      return "AES-NI";
    default: return "Unknown";
    }
}

/* 单向量测试: 加密 + 解密往返 */
static int test_vector(aes_impl_t impl,
                        const uint8_t *key, int key_len,
                        const uint8_t *pt, const uint8_t *expected_ct,
                        const char *label)
{
    aes_ctx_t ctx;
    if (impl == AES_IMPL_SHUFFLE) {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
        aes_shuffle_init(&ctx, key, key_len);
#else
        aes_ttable_init(&ctx, key, key_len);
#endif
    } else {
        aes_ttable_init(&ctx, key, key_len);
    }

    uint8_t ct[16], recovered[16];

    /* 加密 */
    aes_encrypt_by_impl(impl, &ctx, pt, ct);

    if (!mem_eq(ct, expected_ct, 16)) {
        printf("  FAIL [%s] %s: ciphertext mismatch\n", impl_name(impl), label);
        print_hex("    expected", expected_ct, 16);
        print_hex("    got     ", ct, 16);
        return 0;
    }

    /* 解密 */
    aes_decrypt_by_impl(impl, &ctx, ct, recovered);

    if (!mem_eq(recovered, pt, 16)) {
        printf("  FAIL [%s] %s: decrypt mismatch\n", impl_name(impl), label);
        return 0;
    }

    printf("  PASS [%s] %s\n", impl_name(impl), label);
    return 1;
}

/* ================================================================
 * GCM 测试向量 (NIST SP 800-38D, Test Case 1)
 * ================================================================ */
static int test_gcm(void)
{
    /* Test Case 1 from NIST CAVP */
    const uint8_t key[16] = {
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    };
    const uint8_t iv[12] = {
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00
    };
    const uint8_t pt[] = "";
    const uint8_t aad[] = "";
    /* 已知正确值: tag = 58e2fccefa7e3061367f1d57a4e7455a (空消息, 零key) */
    const uint8_t expected_tag[] = {
        0x58,0xe2,0xfc,0xce,0xfa,0x7e,0x30,0x61,
        0x36,0x7f,0x1d,0x57,0xa4,0xe7,0x45,0x5a
    };

    aes_gcm_ctx_t gcm;
    aes_gcm_init(&gcm, key, 16, iv, 12);

    uint8_t ct[1] = {0};
    aes_gcm_update_aad(&gcm, aad, 0);
    aes_gcm_encrypt(&gcm, pt, ct, 0);

    uint8_t tag[16];
    aes_gcm_finalize(&gcm, tag);

    if (mem_eq(tag, expected_tag, 16)) {
        printf("  PASS [GCM] NIST SP800-38D Test Case 1\n");
        return 1;
    } else {
        printf("  FAIL [GCM] tag mismatch\n");
        print_hex("    expected", expected_tag, 16);
        print_hex("    got     ", tag, 16);
        return 0;
    }
}

/* ================================================================
 * 性能基准
 * ================================================================ */
#define BENCH_WARMUP   4
#define BENCH_REPEAT   50
#define BENCH_BUF_SIZE (16 * 1024 * 1024)  /* 16 MB */

static void bench_encrypt(aes_impl_t impl, const aes_ctx_t *ctx,
                           const uint8_t *in, uint8_t *out,
                           size_t num_blocks, const bench_timer_t *t)
{
    /* dummy: 这个bench用单块测量, 只做固定次重复 */
    (void)num_blocks;
    (void)t;
    for (size_t i = 0; i < BENCH_REPEAT; i++) {
        aes_encrypt_by_impl(impl, ctx, in + (i % 16), out + (i % 16));
    }
    /* 但每次16字节偏移会导致未对齐... 实际bench直接固定in/out */
}

/* 正确的benchmark: 重复加密同一个块, 测量cycles */
static double bench_single_block(aes_impl_t impl, const aes_ctx_t *ctx)
{
    uint8_t in[16], out[16];
    memcpy(in, tv_aes128_pt, 16);

    bench_timer_t t;
    int iterations = 100000;

    /* 预热 */
    for (int i = 0; i < 1000; i++) {
        aes_encrypt_by_impl(impl, ctx, in, out);
    }

    timer_start(&t);
    for (int i = 0; i < iterations; i++) {
        aes_encrypt_by_impl(impl, ctx, in, out);
    }
    timer_stop(&t);

    dont_optimize(&out);

    uint64_t cycles = timer_elapsed_cycles(&t);
    return (double)cycles / (double)iterations;
}

/* 大规模吞吐量测试 */
static double bench_throughput(aes_impl_t impl, const aes_ctx_t *ctx,
                                size_t total_bytes,
                                void (*encrypt_fn)(const aes_ctx_t*,
                                    const uint8_t*, uint8_t*))
{
    uint8_t *buf = (uint8_t *)aligned_alloc(64, total_bytes);
    if (!buf) return 0.0;

    memset(buf, 0xAA, total_bytes);

    size_t num_blocks = total_bytes / 16;
    bench_timer_t t;

    /* 统一用T-table初始化ctx, 但加密用指定的fn */
    (void)impl; (void)ctx;

    timer_start(&t);
    for (size_t i = 0; i < num_blocks; i++) {
        encrypt_fn(ctx, buf + i * 16, buf + i * 16);
    }
    timer_stop(&t);

    dont_optimize(buf);

    double elapsed_ns = timer_elapsed_ns(&t);
    double mb_per_sec = (total_bytes / (elapsed_ns / 1e9)) / (1024.0 * 1024.0);

    free(buf);
    return mb_per_sec;
}

/* Wrappers for shared modes */
static void aes_enc_wrap(const void *c, const uint8_t *in, uint8_t *out)
    { aes_ttable_encrypt((const aes_ctx_t*)c, in, out); }
static void aes_dec_wrap(const void *c, const uint8_t *in, uint8_t *out)
    { aes_ttable_decrypt((const aes_ctx_t*)c, in, out); }

/* ================================================================
 * 主程序
 * ================================================================ */
int main(int argc, char **argv)
{
    (void)argc; (void)argv;

    /* 检测CPU */
    cpu_features_t feat;
    detect_cpu_features(&feat);
    print_cpu_features(&feat);

    /* ---- 正确性测试 ---- */
    printf("=== AES Correctness Tests ===\n\n");

    int total = 0;

    /* T-table 测试 */
    total += test_vector(AES_IMPL_TTABLE, tv_aes128_key, 16,
                         tv_aes128_pt, tv_aes128_ct, "AES-128") ? 1 : 0;
    total += test_vector(AES_IMPL_TTABLE, tv_aes192_key, 24,
                         tv_aes192_pt, tv_aes192_ct, "AES-192") ? 1 : 0;
    total += test_vector(AES_IMPL_TTABLE, tv_aes256_key, 32,
                         tv_aes256_pt, tv_aes256_ct, "AES-256") ? 1 : 0;

    (void)total; /* T-table baseline count */

    /* Shuffle 测试 (x86 only) */
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    test_vector(AES_IMPL_SHUFFLE, tv_aes128_key, 16,
                tv_aes128_pt, tv_aes128_ct, "AES-128");
    test_vector(AES_IMPL_SHUFFLE, tv_aes192_key, 24,
                tv_aes192_pt, tv_aes192_ct, "AES-192");
    test_vector(AES_IMPL_SHUFFLE, tv_aes256_key, 32,
                tv_aes256_pt, tv_aes256_ct, "AES-256");
#endif

    /* AES-NI 测试 (x86 only) */
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    test_vector(AES_IMPL_NI, tv_aes128_key, 16,
                tv_aes128_pt, tv_aes128_ct, "AES-128");
    test_vector(AES_IMPL_NI, tv_aes192_key, 24,
                tv_aes192_pt, tv_aes192_ct, "AES-192");
    test_vector(AES_IMPL_NI, tv_aes256_key, 32,
                tv_aes256_pt, tv_aes256_ct, "AES-256");
#endif

    /* GCM 测试 */
    printf("\n--- GCM Tests ---\n");
    test_gcm();

    /* XTS 测试 (via shared modes/) */
    printf("\n--- XTS Test (shared modes) ---\n");
    {
        aes_ctx_t k1, k2;
        uint8_t key2[16];
        for (int i = 0; i < 16; i++) key2[i] = tv_aes128_key[i] ^ 0xFF;
        aes_ttable_init(&k1, tv_aes128_key, 16);
        aes_ttable_init(&k2, key2, 16);

        xts_ctx_t xts;
        uint8_t iv[16] = {0};
        xts_init(&xts, aes_enc_wrap, aes_dec_wrap, &k1, &k2, iv);

        uint8_t pt[64], ct[64], pt2[64];
        memset(pt, 0xAA, 64);
        xts_encrypt(&xts, pt, ct, 64);
        xts_init(&xts, aes_enc_wrap, aes_dec_wrap, &k1, &k2, iv);
        xts_decrypt(&xts, ct, pt2, 64);

        if (mem_eq(pt, pt2, 64))
            printf("  PASS [XTS] encrypt/decrypt 4 blocks (shared modes)\n");
        else
            printf("  FAIL [XTS] roundtrip\n");
    }

    /* CTR cross-check: shared modes vs built-in AES CTR */
    printf("\n--- CTR Cross-Check: shared vs built-in ---\n");
    {
        aes_ctx_t asc; aes_ttable_init(&asc, tv_aes128_key, 16);
        ctr_ctx_t sctr;
        uint8_t niv[12] = {0}, spt[32]="AES CTR test 0123456789abcd", sct[32], spt2[32];
        ctr_init(&sctr, aes_enc_wrap, &asc, 16, niv, 12);
        ctr_crypt(&sctr, spt, sct, 32);
        /* decrypt via shared CTR */
        ctr_init(&sctr, aes_enc_wrap, &asc, 16, niv, 12);
        ctr_crypt(&sctr, sct, spt2, 32);
        if (mem_eq(spt, spt2, 32))
            printf("  PASS [CTR shared] encrypt/decrypt\n");
        else
            printf("  FAIL [CTR shared]\n");
    }

    /* T-table vs AES-NI cross-check */
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    printf("\n--- Cross-check: T-table vs AES-NI ---\n");
    {
        uint8_t ct_tt[16], ct_ni[16], ct_sh[16];
        aes_ctx_t ctx;
        aes_ttable_init(&ctx, tv_aes128_key, 16);

        aes_ttable_encrypt(&ctx, tv_aes128_pt, ct_tt);
        aes_ni_encrypt(&ctx, tv_aes128_pt, ct_ni);
        aes_shuffle_encrypt(&ctx, tv_aes128_pt, ct_sh);

        printf("  AES-NI:       "); for(int i=0;i<16;i++) printf("%02x",ct_ni[i]); printf("\n");
        printf("  T-table:      "); for(int i=0;i<16;i++) printf("%02x",ct_tt[i]); printf("\n");
        printf("  Shuffle:      "); for(int i=0;i<16;i++) printf("%02x",ct_sh[i]); printf("\n");
        printf("  Expected:     "); for(int i=0;i<16;i++) printf("%02x",tv_aes128_ct[i]); printf("\n");
        printf("  T-table==NI?  %s\n", mem_eq(ct_tt, ct_ni, 16) ? "YES" : "NO");
        printf("  Shuffle==NI?  %s\n", mem_eq(ct_sh, ct_ni, 16) ? "YES" : "NO");

        /* Zero-key zero-pt test */
        printf("\n  Zero key / zero pt test:\n");
        uint8_t zk[16] = {0}, zp[16] = {0}, zct_t[16], zct_ni[16], zct_sh[16];
        aes_ttable_init(&ctx, zk, 16);
        aes_ttable_encrypt(&ctx, zp, zct_t);
        aes_ni_encrypt(&ctx, zp, zct_ni);
        aes_shuffle_encrypt(&ctx, zp, zct_sh);
        printf("  AES-NI(0,0):  "); for(int i=0;i<16;i++) printf("%02x",zct_ni[i]); printf("\n");
        printf("  T-table(0,0): "); for(int i=0;i<16;i++) printf("%02x",zct_t[i]); printf("\n");
        printf("  Shuffle(0,0): "); for(int i=0;i<16;i++) printf("%02x",zct_sh[i]); printf("\n");
        printf("  Zero match?   %s\n", mem_eq(zct_t, zct_ni, 16) ? "YES" : "NO");
        printf("  Shuf match?   %s\n", mem_eq(zct_sh, zct_ni, 16) ? "YES" : "NO");
    }
#endif

    /* ---- 性能测试 ---- */
    printf("\n=== AES Performance Benchmarks ===\n");

    aes_ctx_t ctx;
    aes_ttable_init(&ctx, tv_aes128_key, 16);

    /* 单块延迟 */
    printf("\nSingle-block latency (AES-128, cycles/block):\n");

    double cycles_ttable = bench_single_block(AES_IMPL_TTABLE, &ctx);
    printf("  %-25s %8.1f\n", "T-table", cycles_ttable);

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    double cycles_shuffle = bench_single_block(AES_IMPL_SHUFFLE, &ctx);
    printf("  %-25s %8.1f\n", "Shuffle (SSSE3)", cycles_shuffle);

    double cycles_ni = bench_single_block(AES_IMPL_NI, &ctx);
    printf("  %-25s %8.1f\n", "AES-NI", cycles_ni);
#endif

    /* 吞吐量 */
    printf("\nThroughput (AES-128 ECB, MB/s):\n");
    size_t bench_bytes = 16 * 1024 * 1024; /* 16 MB */

    /* T-table throughput */
    {
        uint8_t *buf = (uint8_t *)aligned_alloc(64, bench_bytes);
        memset(buf, 0xAA, bench_bytes);
        size_t nblocks = bench_bytes / 16;
        bench_timer_t t;

        /* warmup */
        for (size_t i = 0; i < 1000; i++) aes_ttable_encrypt(&ctx, buf, buf);

        timer_start(&t);
        for (size_t i = 0; i < nblocks; i++)
            aes_ttable_encrypt(&ctx, buf + i*16, buf + i*16);
        timer_stop(&t);
        dont_optimize(buf);

        double mbps = (bench_bytes / (timer_elapsed_ns(&t) / 1e9)) / (1024.*1024.);
        printf("  %-25s %8.1f MB/s\n", "T-table", mbps);
        free(buf);
    }

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    /* Shuffle throughput */
    {
        uint8_t *buf = (uint8_t *)aligned_alloc(64, bench_bytes);
        memset(buf, 0xAA, bench_bytes);
        size_t nblocks = bench_bytes / 16;
        bench_timer_t t;

        for (size_t i = 0; i < 100; i++) aes_shuffle_encrypt(&ctx, buf, buf);

        timer_start(&t);
        for (size_t i = 0; i < nblocks; i++)
            aes_shuffle_encrypt(&ctx, buf + i*16, buf + i*16);
        timer_stop(&t);
        dont_optimize(buf);

        double mbps = (bench_bytes / (timer_elapsed_ns(&t) / 1e9)) / (1024.*1024.);
        printf("  %-25s %8.1f MB/s\n", "Shuffle (SSSE3)", mbps);
        free(buf);
    }

    /* AES-NI throughput */
    {
        uint8_t *buf = (uint8_t *)aligned_alloc(64, bench_bytes);
        memset(buf, 0xAA, bench_bytes);
        size_t nblocks = bench_bytes / 16;
        bench_timer_t t;

        for (size_t i = 0; i < 10000; i++) aes_ni_encrypt(&ctx, buf, buf);

        timer_start(&t);
        for (size_t i = 0; i < nblocks; i++)
            aes_ni_encrypt(&ctx, buf + i*16, buf + i*16);
        timer_stop(&t);
        dont_optimize(buf);

        double mbps = (bench_bytes / (timer_elapsed_ns(&t) / 1e9)) / (1024.*1024.);
        printf("  %-25s %8.1f MB/s\n", "AES-NI", mbps);
        free(buf);
    }
#endif

    /* GCM throughput */
    printf("\nGCM throughput (AES-128-GCM, 16 MB):\n");
    {
        const uint8_t gcm_iv[12] = {0};
        size_t data_len = 16 * 1024 * 1024;
        uint8_t *pt = (uint8_t *)aligned_alloc(64, data_len);
        uint8_t *ct = (uint8_t *)aligned_alloc(64, data_len + 16);
        memset(pt, 0x55, data_len);

        bench_timer_t t;
        aes_gcm_ctx_t gcm_ctx;

        /* warmup */
        aes_gcm_init(&gcm_ctx, tv_aes128_key, 16, gcm_iv, 12);
        aes_gcm_encrypt(&gcm_ctx, pt, ct, 1024);

        aes_gcm_init(&gcm_ctx, tv_aes128_key, 16, gcm_iv, 12);
        timer_start(&t);
        aes_gcm_encrypt(&gcm_ctx, pt, ct, data_len);
        timer_stop(&t);
        dont_optimize(ct);

        double mbps = (data_len / (timer_elapsed_ns(&t) / 1e9)) / (1024.*1024.);
        printf("  %-25s %8.1f MB/s\n", "GCM (T-table AES)", mbps);

        free(pt);
        free(ct);
    }

    printf("\n=== AES Tests Complete ===\n");
    return 0;
}
