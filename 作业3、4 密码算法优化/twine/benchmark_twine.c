#include "twine.h"
#include "../modes/modes.h"
#include "../common/cpu_detect.h"
#include "../common/test_utils.h"

static const uint8_t tv_key[16] = {
    0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
    0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
};
static const uint8_t tv_pt[8] = {
    0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef
};

static int test_cross(const char *a, const char *b,
    void (*ia)(twine_ctx_t*,const uint8_t*), void (*ea)(const twine_ctx_t*,const uint8_t*,uint8_t*),
    void (*ib)(twine_ctx_t*,const uint8_t*), void (*eb)(const twine_ctx_t*,const uint8_t*,uint8_t*))
{
    twine_ctx_t ca,cb; uint8_t oa[8],ob[8];
    ia(&ca,tv_key);ea(&ca,tv_pt,oa);
    ib(&cb,tv_key);eb(&cb,tv_pt,ob);
    if(mem_eq(oa,ob,8)){printf("  PASS [%s==%s] cross-check\n",a,b);return 1;}
    printf("  FAIL [%s==%s] cross-check\n",a,b);return 0;
}

static int test_roundtrip(const char *label,
    void (*init)(twine_ctx_t*,const uint8_t*),
    void (*enc)(const twine_ctx_t*,const uint8_t*,uint8_t*),
    void (*dec)(const twine_ctx_t*,const uint8_t*,uint8_t*))
{
    twine_ctx_t ctx; uint8_t ct[8],pt[8];
    init(&ctx,tv_key);enc(&ctx,tv_pt,ct);dec(&ctx,ct,pt);
    if(mem_eq(pt,tv_pt,8)){printf("  PASS [%s] roundtrip\n",label);return 1;}
    printf("  FAIL [%s] roundtrip\n",label);return 0;
}

static double bench_enc(const char *label,
    void (*init)(twine_ctx_t*,const uint8_t*),
    void (*enc)(const twine_ctx_t*,const uint8_t*,uint8_t*))
{
    twine_ctx_t ctx; init(&ctx,tv_key);
    int n=1024*128; uint8_t *buf=(uint8_t*)aligned_alloc(64,n*8);
    memset(buf,0x55,n*8); uint8_t out[8]; bench_timer_t t;
    for(int w=0;w<3;w++) for(int i=0;i<n;i++) enc(&ctx,buf+i*8,out);
    timer_start(&t);
    for(int iter=0;iter<10;iter++) for(int i=0;i<n;i++) enc(&ctx,buf+i*8,out);
    timer_stop(&t);dont_optimize(&out);
    double mbps=((uint64_t)n*8*10/(timer_elapsed_ns(&t)/1e9))/(1024.*1024.);
    printf("  %-30s %8.1f MB/s\n",label,mbps);
    free(buf); return mbps;
}

static void twine_basic_enc_w(const void *c,const uint8_t *in,uint8_t *out)
    { twine_basic_encrypt((const twine_ctx_t*)c,in,out); }

int main(int argc,char **argv)
{
    (void)argc;(void)argv;
    cpu_features_t feat; detect_cpu_features(&feat); print_cpu_features(&feat);
    printf("=== TWINE-128 Correctness Tests ===\n\n");

    test_roundtrip("Basic",   twine_basic_init,   twine_basic_encrypt,   twine_basic_decrypt);
    test_roundtrip("T-table", twine_ttable_init,  twine_ttable_encrypt,  twine_ttable_decrypt);
    test_roundtrip("Shuffle", twine_shuffle_init, twine_shuffle_encrypt, twine_shuffle_decrypt);

    test_cross("Basic","T-table",twine_basic_init,twine_basic_encrypt,
               twine_ttable_init,twine_ttable_encrypt);
    test_cross("Basic","Shuffle",twine_basic_init,twine_basic_encrypt,
               twine_shuffle_init,twine_shuffle_encrypt);

    /* CTR mode (64-bit block) */
    printf("\n--- CTR Mode (64-bit block) ---\n");
    {
        twine_ctx_t tc; twine_basic_init(&tc,tv_key);
        ctr_ctx_t ctr; uint8_t iv[8]={0}, pt[32]="TWINE CTR 0123456789ab", ct[32], pt2[32];
        ctr_init(&ctr,twine_basic_enc_w,&tc,8,iv,8);
        ctr_crypt(&ctr,pt,ct,32);
        ctr_init(&ctr,twine_basic_enc_w,&tc,8,iv,8);
        ctr_crypt(&ctr,ct,pt2,32);
        printf("  %s [CTR mode]\n",mem_eq(pt,pt2,32)?"PASS":"FAIL");
        printf("  Note: GCM/XTS not supported for 64-bit block ciphers\n");
    }

    printf("\n=== TWINE Performance ===\n\n1 MB throughput:\n");
    bench_enc("Basic",   twine_basic_init,   twine_basic_encrypt);
    bench_enc("T-table", twine_ttable_init,  twine_ttable_encrypt);
    bench_enc("Shuffle", twine_shuffle_init, twine_shuffle_encrypt);
    printf("\n=== TWINE Tests Complete ===\n");
    return 0;
}
