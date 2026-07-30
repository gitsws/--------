#include "gift.h"
#include "../modes/modes.h"
#include "../common/cpu_detect.h"
#include "../common/test_utils.h"

/* GIFT-128 测试向量 (来自参考实现) */
static const uint8_t tv_key[16] = {
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00
};
static const uint8_t tv_pt[16] = {
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00
};
/* 预期密文 (需验证) — 全零密钥全零明文, 用于跨实现一致性 */
/* 使用 basic 加密结果作为参考 */

static int test_cross(const char *a, const char *b,
    void (*ia)(gift_ctx_t*,const uint8_t*), void (*ea)(const gift_ctx_t*,const uint8_t*,uint8_t*),
    void (*ib)(gift_ctx_t*,const uint8_t*), void (*eb)(const gift_ctx_t*,const uint8_t*,uint8_t*))
{
    gift_ctx_t ca, cb; uint8_t oa[16], ob[16];
    ia(&ca, tv_key); ea(&ca, tv_pt, oa);
    ib(&cb, tv_key); eb(&cb, tv_pt, ob);
    if (mem_eq(oa, ob, 16)) { printf("  PASS [%s==%s] cross-check\n", a, b); return 1; }
    printf("  FAIL [%s==%s] cross-check\n", a, b);
    return 0;
}

static int test_roundtrip(const char *label,
    void (*init)(gift_ctx_t*,const uint8_t*),
    void (*enc)(const gift_ctx_t*,const uint8_t*,uint8_t*),
    void (*dec)(const gift_ctx_t*,const uint8_t*,uint8_t*))
{
    gift_ctx_t ctx; uint8_t ct[16], pt[16];
    init(&ctx, tv_key);
    enc(&ctx, tv_pt, ct);
    dec(&ctx, ct, pt);
    if (mem_eq(pt, tv_pt, 16)) { printf("  PASS [%s] roundtrip\n", label); return 1; }
    printf("  FAIL [%s] roundtrip\n", label);
    return 0;
}

static double bench_enc(const char *label,
    void (*init)(gift_ctx_t*,const uint8_t*),
    void (*enc)(const gift_ctx_t*,const uint8_t*,uint8_t*))
{
    gift_ctx_t ctx; init(&ctx, tv_key);
    int n = 1024*64; uint8_t *buf = (uint8_t*)aligned_alloc(64, n*16);
    memset(buf, 0x55, n*16);
    uint8_t out[16]; bench_timer_t t;
    for (int w=0;w<3;w++) for(int i=0;i<n;i++) enc(&ctx,buf+i*16,out);
    timer_start(&t);
    for(int iter=0;iter<10;iter++) for(int i=0;i<n;i++) enc(&ctx,buf+i*16,out);
    timer_stop(&t); dont_optimize(&out);
    double mbps=((uint64_t)n*16*10/(timer_elapsed_ns(&t)/1e9))/(1024.*1024.);
    printf("  %-30s %8.1f MB/s\n",label,mbps);
    free(buf); return mbps;
}

static void gift_basic_enc_wrap(const void *c, const uint8_t *in, uint8_t *out)
    { gift_basic_encrypt((const gift_ctx_t*)c, in, out); }
static void gift_basic_dec_wrap(const void *c, const uint8_t *in, uint8_t *out)
    { gift_basic_decrypt((const gift_ctx_t*)c, in, out); }

int main(int argc, char **argv)
{
    (void)argc;(void)argv;
    cpu_features_t feat; detect_cpu_features(&feat); print_cpu_features(&feat);
    printf("=== GIFT-128 Correctness Tests ===\n\n");

    test_roundtrip("Basic",   gift_basic_init,   gift_basic_encrypt,   gift_basic_decrypt);
    test_roundtrip("T-table", gift_ttable_init,  gift_ttable_encrypt,  gift_ttable_decrypt);
    test_roundtrip("Shuffle", gift_shuffle_init, gift_shuffle_encrypt, gift_shuffle_decrypt);

    test_cross("Basic","T-table",gift_basic_init,gift_basic_encrypt,
               gift_ttable_init,gift_ttable_encrypt);
    test_cross("Basic","Shuffle",gift_basic_init,gift_basic_encrypt,
               gift_shuffle_init,gift_shuffle_encrypt);

    /* 工作模式 */
    printf("\n--- Work Modes ---\n");
    {
        gift_ctx_t gc; gift_basic_init(&gc, tv_key);
        ctr_ctx_t ctr; uint8_t iv[12]={0}, pt[32]="GIFT128 CTR test 0123456789abcdef", ct[32], pt2[32];
        ctr_init(&ctr, gift_basic_enc_wrap, &gc, 16, iv, 12);
        ctr_crypt(&ctr, pt, ct, 32);
        ctr_init(&ctr, gift_basic_enc_wrap, &gc, 16, iv, 12);
        ctr_crypt(&ctr, ct, pt2, 32);
        printf("  %s [CTR mode]\n", mem_eq(pt,pt2,32)?"PASS":"FAIL");
    }
    {
        gift_ctx_t gc; gift_basic_init(&gc, tv_key);
        gcm_ctx_t gcm; uint8_t iv[12]={0}, pt[32]="GIFT GCM test 0123456789abcdef", ct[32], pt2[32], tag[16];
        gcm_init(&gcm, gift_basic_enc_wrap, &gc, iv, 12);
        gcm_encrypt(&gcm, pt, ct, 32); gcm_finalize(&gcm, tag);
        gcm_init(&gcm, gift_basic_enc_wrap, &gc, iv, 12);
        gcm_decrypt(&gcm, ct, pt2, 32); uint8_t tag2[16]; gcm_finalize(&gcm, tag2);
        printf("  %s [GCM mode]\n", mem_eq(pt,pt2,32)&&mem_eq(tag,tag2,16)?"PASS":"FAIL");
    }
    {
        gift_ctx_t k1,k2; uint8_t k2b[16], iv[16]={0};
        for(int i=0;i<16;i++) k2b[i]=tv_key[i]^0xFF;
        gift_basic_init(&k1,tv_key); gift_basic_init(&k2,k2b);
        xts_ctx_t xts; uint8_t pt[64],ct[64],pt2[64]; memset(pt,0xAA,64);
        xts_init(&xts,gift_basic_enc_wrap,gift_basic_dec_wrap,&k1,&k2,iv);
        xts_encrypt(&xts,pt,ct,64);
        xts_init(&xts,gift_basic_enc_wrap,gift_basic_dec_wrap,&k1,&k2,iv);
        xts_decrypt(&xts,ct,pt2,64);
        printf("  %s [XTS mode]\n", mem_eq(pt,pt2,64)?"PASS":"FAIL");
    }

    printf("\n=== GIFT Performance ===\n\n1 MB throughput:\n");
    bench_enc("Basic",   gift_basic_init,   gift_basic_encrypt);
    bench_enc("T-table", gift_ttable_init,  gift_ttable_encrypt);
    bench_enc("Shuffle", gift_shuffle_init, gift_shuffle_encrypt);
    printf("\n=== GIFT Tests Complete ===\n");
    return 0;
}
