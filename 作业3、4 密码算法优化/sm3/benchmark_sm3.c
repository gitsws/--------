#include "sm3.h"
#include "../common/cpu_detect.h"
#include "../common/test_utils.h"

/* SM3 测试向量 (GB/T 32905-2016) */

/* Test 1: "abc" (3 bytes, 24 bits) */
static const uint8_t tv_sm3_abc[] = {'a', 'b', 'c'};
static const uint8_t tv_abc_hash[] = {
    0x66,0xc7,0xf0,0xf4, 0x62,0xee,0xed,0xd9,
    0xd1,0xf2,0xd4,0x6b, 0xdc,0x10,0xe4,0xe2,
    0x41,0x67,0xc4,0x87, 0x5c,0xf2,0xf7,0xa2,
    0x29,0x7d,0xa0,0x2b, 0x8f,0x4b,0xa8,0xe0
};

/* Test 2: 64 bytes "abcd..." (512 bits, 1 block) */
static const uint8_t tv_sm3_64b[] = {
    'a','b','c','d','a','b','c','d','a','b','c','d','a','b','c','d',
    'a','b','c','d','a','b','c','d','a','b','c','d','a','b','c','d',
    'a','b','c','d','a','b','c','d','a','b','c','d','a','b','c','d',
    'a','b','c','d','a','b','c','d','a','b','c','d','a','b','c','d'
};
static const uint8_t tv_64b_hash[] = {
    0xde,0xbe,0x9f,0xf9, 0x22,0x75,0xb8,0xa1,
    0x38,0x60,0x48,0x89, 0xc1,0x8e,0x5a,0x4d,
    0x6f,0xdb,0x70,0xe5, 0x38,0x7e,0x57,0x65,
    0x29,0x3d,0xcb,0xa3, 0x9c,0x0c,0x57,0x32
};

static int test_vector(const uint8_t *msg, size_t len,
                        const uint8_t *expected, const char *label,
                        void (*hash_fn)(const uint8_t*, size_t, uint8_t*))
{
    uint8_t digest[SM3_DIGEST_SIZE];
    hash_fn(msg, len, digest);
    if (mem_eq(digest, expected, SM3_DIGEST_SIZE)) {
        printf("  PASS [%s]\n", label);
        return 1;
    }
    printf("  FAIL [%s]\n", label);
    print_hex("    expected", expected, SM3_DIGEST_SIZE);
    print_hex("    got     ", digest, SM3_DIGEST_SIZE);
    return 0;
}

static double bench_throughput(
    void (*hash_fn)(const uint8_t*, size_t, uint8_t*),
    size_t msg_size, int iterations, const char *label)
{
    uint8_t *msg = (uint8_t *)aligned_alloc(64, msg_size);
    memset(msg, 0x55, msg_size);
    uint8_t digest[SM3_DIGEST_SIZE];
    bench_timer_t t;

    for (int i = 0; i < 3; i++) hash_fn(msg, msg_size, digest);
    timer_start(&t);
    for (int i = 0; i < iterations; i++) hash_fn(msg, msg_size, digest);
    timer_stop(&t);
    dont_optimize(&digest);

    double mbps = ((uint64_t)msg_size * iterations /
                   (timer_elapsed_ns(&t) / 1e9)) / (1024.0 * 1024.0);
    printf("  %-30s %8.1f MB/s\n", label, mbps);
    free(msg);
    return mbps;
}

int main(int argc, char **argv)
{
    (void)argc; (void)argv;

    cpu_features_t feat;
    detect_cpu_features(&feat);
    print_cpu_features(&feat);

    printf("=== SM3 Correctness Tests ===\n\n");

    test_vector(tv_sm3_abc, 3, tv_abc_hash,
                 "Baseline - \"abc\"", sm3_baseline_hash);
    test_vector(tv_sm3_64b, 64, tv_64b_hash,
                 "Baseline - 64 bytes", sm3_baseline_hash);

#if defined(__x86_64__) && defined(__AVX2__)
    printf("\n--- AVX2 Batch (8 messages) ---\n");
    {
        const uint8_t *msgs[8]; size_t lens[8];
        uint8_t digests[8][SM3_DIGEST_SIZE];
        for (int i = 0; i < 8; i++) { msgs[i] = tv_sm3_abc; lens[i] = 3; }
        sm3_avx2_hash_batch(msgs, lens, digests, 8);

        int ok = 1;
        for (int i = 0; i < 8; i++)
            if (!mem_eq(digests[i], tv_abc_hash, SM3_DIGEST_SIZE))
                { printf("  FAIL [AVX2 batch] msg %d mismatch\n", i); ok = 0; }
        if (ok) printf("  PASS [AVX2 batch] 8× \"abc\"\n");
    }
#endif

    printf("\n=== SM3 Performance Benchmarks ===\n\n");

    printf("Small message (64 bytes):\n");
    bench_throughput(sm3_baseline_hash, 64, 100000, "Baseline (C)");

    printf("\nMedium message (1 KB):\n");
    bench_throughput(sm3_baseline_hash, 1024, 10000, "Baseline (C)");

    printf("\nLarge message (1 MB):\n");
    bench_throughput(sm3_baseline_hash, 1024*1024, 20, "Baseline (C)");

#if defined(__x86_64__) && defined(__AVX2__)
    printf("\n--- AVX2 Batch Performance ---\n");
    {
        uint8_t *mbuf[8]; const uint8_t *msgs[8]; size_t lens[8];
        uint8_t digests[8][SM3_DIGEST_SIZE];
        size_t per = 1024 * 1024;
        for (int i = 0; i < 8; i++) {
            mbuf[i] = (uint8_t *)aligned_alloc(64, per);
            memset(mbuf[i], 0x55, per);
            msgs[i] = mbuf[i]; lens[i] = per;
        }

        bench_timer_t t;
        timer_start(&t);
        for (int iter = 0; iter < 10; iter++)
            sm3_avx2_hash_batch(msgs, lens, digests, 8);
        timer_stop(&t);
        dont_optimize(&digests);

        double mbps = ((uint64_t)per * 8 * 10 /
                       (timer_elapsed_ns(&t) / 1e9)) / (1024.*1024.);
        printf("  %-30s %8.1f MB/s (8-way parallel)\n", "AVX2 batch", mbps);
        for (int i = 0; i < 8; i++) free(mbuf[i]);
    }
#endif

    printf("\n=== SM3 Tests Complete ===\n");
    return 0;
}
