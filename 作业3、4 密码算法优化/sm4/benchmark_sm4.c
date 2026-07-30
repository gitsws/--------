#include "sm4.h"
#include "../modes/modes.h"
#include "../common/cpu_detect.h"
#include "../common/test_utils.h"

/* SM4 测试向量 (GB/T 32907-2016 附录 A) */
static const uint8_t tv_key[16] = {
    0x01,0x23,0x45,0x67, 0x89,0xab,0xcd,0xef,
    0xfe,0xdc,0xba,0x98, 0x76,0x54,0x32,0x10
};
static const uint8_t tv_pt[16] = {
    0x01,0x23,0x45,0x67, 0x89,0xab,0xcd,0xef,
    0xfe,0xdc,0xba,0x98, 0x76,0x54,0x32,0x10
};
static const uint8_t tv_ct[16] = {
    0x68,0x1e,0xdf,0x34, 0xd2,0x06,0x96,0x5e,
    0x86,0xb3,0xe9,0x4f, 0x53,0x6e,0x42,0x46
};

/* 测试单块加密 */
static int test_encrypt(const char *label,
    void (*init_fn)(sm4_ctx_t*, const uint8_t*),
    void (*enc_fn)(const sm4_ctx_t*, const uint8_t*, uint8_t*))
{
    sm4_ctx_t ctx; uint8_t out[16];
    init_fn(&ctx, tv_key);
    enc_fn(&ctx, tv_pt, out);
    if (mem_eq(out, tv_ct, 16)) { printf("  PASS [%s] encrypt\n", label); return 1; }
    printf("  FAIL [%s] encrypt\n", label);
    print_hex("    expected", tv_ct, 16);
    print_hex("    got     ", out, 16);
    return 0;
}

/* 测试往返 */
static int test_roundtrip(const char *label,
    void (*init_fn)(sm4_ctx_t*, const uint8_t*),
    void (*enc_fn)(const sm4_ctx_t*, const uint8_t*, uint8_t*),
    void (*dec_fn)(const sm4_ctx_t*, const uint8_t*, uint8_t*))
{
    sm4_ctx_t ctx; uint8_t ct[16], pt[16];
    init_fn(&ctx, tv_key);
    enc_fn(&ctx, tv_pt, ct);
    dec_fn(&ctx, ct, pt);
    if (mem_eq(pt, tv_pt, 16)) { printf("  PASS [%s] roundtrip\n", label); return 1; }
    printf("  FAIL [%s] roundtrip\n", label);
    return 0;
}

/* 跨实现一致性 */
static int test_cross(const char *a, const char *b,
    void (*init_a)(sm4_ctx_t*, const uint8_t*),
    void (*enc_a)(const sm4_ctx_t*, const uint8_t*, uint8_t*),
    void (*init_b)(sm4_ctx_t*, const uint8_t*),
    void (*enc_b)(const sm4_ctx_t*, const uint8_t*, uint8_t*))
{
    sm4_ctx_t ca, cb; uint8_t oa[16], ob[16];
    init_a(&ca, tv_key); enc_a(&ca, tv_pt, oa);
    init_b(&cb, tv_key); enc_b(&cb, tv_pt, ob);
    if (mem_eq(oa, ob, 16)) { printf("  PASS [%s==%s] cross-check\n", a, b); return 1; }
    printf("  FAIL [%s==%s] cross-check\n", a, b);
    return 0;
}

/* 封装为 modes 层需要的函数指针 */
static void sm4_basic_enc(const void *c, const uint8_t *in, uint8_t *out)
    { sm4_basic_encrypt((const sm4_ctx_t*)c, in, out); }
static void sm4_basic_dec(const void *c, const uint8_t *in, uint8_t *out)
    { sm4_basic_decrypt((const sm4_ctx_t*)c, in, out); }
static void sm4_ttable_enc(const void *c, const uint8_t *in, uint8_t *out)
    { sm4_ttable_encrypt((const sm4_ctx_t*)c, in, out); }
static void sm4_ttable_dec(const void *c, const uint8_t *in, uint8_t *out)
    { sm4_ttable_decrypt((const sm4_ctx_t*)c, in, out); }

/* 性能基准 */
static double bench_enc(const char *label,
    void (*init_fn)(sm4_ctx_t*, const uint8_t*),
    void (*enc_fn)(const sm4_ctx_t*, const uint8_t*, uint8_t*),
    size_t n_blocks, int iterations)
{
    sm4_ctx_t ctx;
    init_fn(&ctx, tv_key);
    uint8_t *buf = (uint8_t *)aligned_alloc(64, n_blocks * 16);
    memset(buf, 0x55, n_blocks * 16);
    uint8_t out[16];
    bench_timer_t t;

    for (int w = 0; w < 3; w++)
        for (size_t i = 0; i < n_blocks; i++)
            enc_fn(&ctx, buf + i*16, out);

    timer_start(&t);
    for (int iter = 0; iter < iterations; iter++)
        for (size_t i = 0; i < n_blocks; i++)
            enc_fn(&ctx, buf + i*16, out);
    timer_stop(&t);
    dont_optimize(&out);

    double mbps = ((uint64_t)n_blocks * 16 * iterations /
                   (timer_elapsed_ns(&t) / 1e9)) / (1024.*1024.);
    printf("  %-30s %8.1f MB/s\n", label, mbps);
    free(buf);
    return mbps;
}

int main(int argc, char **argv)
{
    (void)argc; (void)argv;

    cpu_features_t feat;
    detect_cpu_features(&feat);
    print_cpu_features(&feat);

    printf("=== SM4 Correctness Tests ===\n\n");

    test_encrypt("Basic",    sm4_basic_init,   sm4_basic_encrypt);
    test_encrypt("T-table",  sm4_ttable_init,  sm4_ttable_encrypt);
    test_encrypt("Shuffle",  sm4_shuffle_init, sm4_shuffle_encrypt);

    test_roundtrip("Basic",   sm4_basic_init,   sm4_basic_encrypt,   sm4_basic_decrypt);
    test_roundtrip("T-table", sm4_ttable_init,  sm4_ttable_encrypt,  sm4_ttable_decrypt);
    test_roundtrip("Shuffle", sm4_shuffle_init, sm4_shuffle_encrypt, sm4_shuffle_decrypt);

    test_cross("Basic","T-table", sm4_basic_init,sm4_basic_encrypt,
                                   sm4_ttable_init,sm4_ttable_encrypt);
    test_cross("Basic","Shuffle", sm4_basic_init,sm4_basic_encrypt,
                                   sm4_shuffle_init,sm4_shuffle_encrypt);

    /* ---- 工作模式测试 ---- */
    printf("\n--- Work Modes (via shared modes/) ---\n");

    /* CTR */
    {
        sm4_ctx_t sc; sm4_basic_init(&sc, tv_key);
        ctr_ctx_t ctr;
        uint8_t iv12[12] = {0};
        ctr_init(&ctr, sm4_basic_enc, &sc, 16, iv12, 12);
        uint8_t pt[32] = "abcdefghijklmnopqrstuvwxyz012345";
        uint8_t ct[32], pt2[32];
        ctr_crypt(&ctr, pt, ct, 32);
        ctr_init(&ctr, sm4_basic_enc, &sc, 16, iv12, 12);
        ctr_crypt(&ctr, ct, pt2, 32);
        if (mem_eq(pt, pt2, 32))
            printf("  PASS [CTR mode] encrypt/decrypt\n");
        else
            printf("  FAIL [CTR mode]\n");
    }

    /* GCM */
    {
        sm4_ctx_t sc; sm4_basic_init(&sc, tv_key);
        gcm_ctx_t gcm;
        uint8_t iv12[12] = {0};
        gcm_init(&gcm, sm4_basic_enc, &sc, iv12, 12);
        uint8_t pt[32] = "SM4 GCM test message 0123456789";
        uint8_t ct[32], pt2[32], tag[16];
        gcm_encrypt(&gcm, pt, ct, 32);
        gcm_finalize(&gcm, tag);

        gcm_init(&gcm, sm4_basic_enc, &sc, iv12, 12);
        gcm_decrypt(&gcm, ct, pt2, 32);
        uint8_t tag2[16];
        gcm_finalize(&gcm, tag2);
        if (mem_eq(pt, pt2, 32) && mem_eq(tag, tag2, 16))
            printf("  PASS [GCM mode] encrypt/decrypt + tag\n");
        else
            printf("  FAIL [GCM mode]\n");
    }

    /* XTS */
    {
        sm4_ctx_t k1, k2;
        uint8_t key2[16];
        for (int i = 0; i < 16; i++) key2[i] = tv_key[i] ^ 0xFF;
        sm4_basic_init(&k1, tv_key);
        sm4_basic_init(&k2, key2);
        xts_ctx_t xts;
        uint8_t iv[16] = {0};
        xts_init(&xts, sm4_basic_enc, sm4_basic_dec, &k1, &k2, iv);
        uint8_t pt[64], ct[64], pt2[64];
        memset(pt, 0xAA, 64);
        xts_encrypt(&xts, pt, ct, 64);
        xts_init(&xts, sm4_basic_enc, sm4_basic_dec, &k1, &k2, iv);
        xts_decrypt(&xts, ct, pt2, 64);
        if (mem_eq(pt, pt2, 64))
            printf("  PASS [XTS mode] encrypt/decrypt 4 blocks\n");
        else
            printf("  FAIL [XTS mode]\n");
    }

    /* ---- 性能 ---- */
    printf("\n=== SM4 Performance Benchmarks ===\n\n");
    printf("1 MB throughput:\n");
    bench_enc("Basic",   sm4_basic_init,   sm4_basic_encrypt,   1024*64, 10);
    bench_enc("T-table", sm4_ttable_init,  sm4_ttable_encrypt,  1024*64, 10);
    bench_enc("Shuffle", sm4_shuffle_init, sm4_shuffle_encrypt, 1024*64, 10);

    printf("\n=== SM4 Tests Complete ===\n");
    return 0;
}
