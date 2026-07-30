#include "sm3.h"

#if defined(__x86_64__) && defined(__AVX2__)

#include <x86intrin.h>

/* SM3 AVX2 — 8路消息并行 (YMM 256-bit = 8×32-bit lanes) */

static const uint32_t SM3_T0 = 0x79cc4519u;
static const uint32_t SM3_T1 = 0x7a879d8au;

static ALWAYS_INLINE __m256i mm256_rotl32(__m256i x, int n)
{
    return _mm256_or_si256(
        _mm256_slli_epi32(x, n),
        _mm256_srli_epi32(x, 32 - n));
}

static ALWAYS_INLINE __m256i mm256_P0(__m256i x)
{
    return _mm256_xor_si256(_mm256_xor_si256(x, mm256_rotl32(x, 9)),
                            mm256_rotl32(x, 17));
}

static ALWAYS_INLINE __m256i mm256_P1(__m256i x)
{
    return _mm256_xor_si256(_mm256_xor_si256(x, mm256_rotl32(x, 15)),
                            mm256_rotl32(x, 23));
}

static ALWAYS_INLINE __m256i mm256_FF(int j, __m256i x, __m256i y, __m256i z)
{
    if (j < 16) return _mm256_xor_si256(_mm256_xor_si256(x, y), z);
    __m256i xy = _mm256_and_si256(x, y);
    __m256i xz = _mm256_and_si256(x, z);
    __m256i yz = _mm256_and_si256(y, z);
    return _mm256_or_si256(_mm256_or_si256(xy, xz), yz);
}

static ALWAYS_INLINE __m256i mm256_GG(int j, __m256i x, __m256i y, __m256i z)
{
    if (j < 16) return _mm256_xor_si256(_mm256_xor_si256(x, y), z);
    return _mm256_or_si256(_mm256_and_si256(x, y),
                           _mm256_andnot_si256(x, z));
}

/* 将8个消息块从 (8×64) 字节转置为16个YMM寄存器 */
static void sm3_transpose_8x64(const uint8_t **msgs, __m256i W[16])
{
    for (int wi = 0; wi < 16; wi++) {
        uint32_t words[8];
        for (int m = 0; m < 8; m++)
            words[m] = load32_be(msgs[m] + wi * 4);
        W[wi] = _mm256_setr_epi32(
            (int)words[0], (int)words[1], (int)words[2], (int)words[3],
            (int)words[4], (int)words[5], (int)words[6], (int)words[7]);
    }
}

/* 转置8个YMM状态回8×32字节digests */
static void sm3_store_8_digests(__m256i state[8],
                                 uint8_t digests[][SM3_DIGEST_SIZE])
{
    for (int m = 0; m < 8; m++) {
        for (int wi = 0; wi < 8; wi++) {
            uint32_t tmp[8];
            _mm256_storeu_si256((__m256i *)tmp, state[wi]);
            store32_be(digests[m] + wi * 4, tmp[m]);
        }
    }
}

/* SM3 压缩函数 — 8路并行 */
static void sm3_compress_avx2(__m256i state[8], const __m256i block_W[16])
{
    __m256i W[68];
    for (int i = 0; i < 16; i++) W[i] = block_W[i];

    for (int t = 16; t < 68; t++) {
        __m256i tmp = _mm256_xor_si256(W[t-16], W[t-9]);
        tmp = _mm256_xor_si256(tmp, mm256_rotl32(W[t-3], 15));
        tmp = mm256_P1(tmp);
        W[t] = _mm256_xor_si256(
            _mm256_xor_si256(tmp, mm256_rotl32(W[t-13], 7)), W[t-6]);
    }

    __m256i A = state[0], B = state[1], C = state[2], D = state[3];
    __m256i E = state[4], F = state[5], G = state[6], H = state[7];
    __m256i T0 = _mm256_set1_epi32((int)SM3_T0);
    __m256i T1 = _mm256_set1_epi32((int)SM3_T1);

    for (int j = 0; j < 64; j++) {
        __m256i Tj  = (j < 16) ? T0 : T1;
        __m256i Wp_j = _mm256_xor_si256(W[j], W[j + 4]);
        __m256i A12  = mm256_rotl32(A, 12);
        __m256i Tj_rol = mm256_rotl32(Tj, j % 32);
        __m256i SS1 = mm256_rotl32(
            _mm256_add_epi32(_mm256_add_epi32(A12, E), Tj_rol), 7);
        __m256i SS2 = _mm256_xor_si256(SS1, A12);
        __m256i TT1 = _mm256_add_epi32(
            _mm256_add_epi32(_mm256_add_epi32(mm256_FF(j,A,B,C), D), SS2), Wp_j);
        __m256i TT2 = _mm256_add_epi32(
            _mm256_add_epi32(_mm256_add_epi32(mm256_GG(j,E,F,G), H), SS1), W[j]);
        D = C;  C = mm256_rotl32(B, 9);  B = A;  A = TT1;
        H = G;  G = mm256_rotl32(F, 19); F = E;  E = mm256_P0(TT2);
    }

    state[0] = _mm256_xor_si256(state[0], A);
    state[1] = _mm256_xor_si256(state[1], B);
    state[2] = _mm256_xor_si256(state[2], C);
    state[3] = _mm256_xor_si256(state[3], D);
    state[4] = _mm256_xor_si256(state[4], E);
    state[5] = _mm256_xor_si256(state[5], F);
    state[6] = _mm256_xor_si256(state[6], G);
    state[7] = _mm256_xor_si256(state[7], H);
}

/* 填充一块消息 (8路并行, 同一填充逻辑) */
static void sm3_pad_one_block(uint8_t block[SM3_BLOCK_SIZE],
                               const uint8_t *msg, size_t msg_len,
                               size_t n_full, size_t rem)
{
    memset(block, 0, SM3_BLOCK_SIZE);
    if (rem > 0) memcpy(block, msg + n_full * 64, rem);
    block[rem] = 0x80;

    if (rem + 1 <= SM3_BLOCK_SIZE - 8) {
        uint64_t bits = (uint64_t)msg_len * 8;
        for (int i = 0; i < 8; i++)
            block[SM3_BLOCK_SIZE - 8 + i] = (uint8_t)(bits >> (56 - i * 8));
    }
}

/* 需要额外长度块的情况: 处理溢出填充 */
static int sm3_needs_extra_block(size_t rem)
    { return (rem + 1 > SM3_BLOCK_SIZE - 8); }

/* 8路批量哈希 (仅支持等长消息; 不等长回退baseline) */
void sm3_avx2_hash_batch(const uint8_t **msgs, const size_t *lens,
                          uint8_t digests[][SM3_DIGEST_SIZE], int count)
{
    uint32_t iv[8] = {
        0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
        0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
    };

    for (int base = 0; base < count; base += 8) {
        int batch_size = (count - base >= 8) ? 8 : (count - base);

        /* 简化: 不等长或不足8个回退baseline */
        int all_eq = (batch_size == 8);
        for (int m = 1; all_eq && m < 8; m++)
            if (lens[base + m] != lens[base]) all_eq = 0;

        if (!all_eq) {
            for (int m = 0; m < batch_size; m++) {
                uint8_t digest[SM3_DIGEST_SIZE];
                sm3_baseline_hash(msgs[base + m], lens[base + m], digest);
                memcpy(digests[base + m], digest, SM3_DIGEST_SIZE);
            }
            continue;
        }

        /* 初始化state为IV */
        __m256i state[8];
        for (int i = 0; i < 8; i++)
            state[i] = _mm256_set1_epi32((int)iv[i]);

        size_t msg_len  = lens[base];
        size_t n_full   = msg_len / 64;
        size_t rem      = msg_len % 64;
        int overflow    = sm3_needs_extra_block(rem);

        /* 处理所有完整块 (逐列) */
        for (size_t blk = 0; blk < n_full; blk++) {
            const uint8_t *ptr[8];
            for (int m = 0; m < 8; m++)
                ptr[m] = msgs[base + m] + blk * 64;
            __m256i W16[16];
            sm3_transpose_8x64(ptr, W16);
            sm3_compress_avx2(state, W16);
        }

        /* 处理填充块 */
        if (overflow) {
            /* 溢出: 第一块填满 → 压缩 → 第二块纯长度 */
            uint8_t blk1[8][SM3_BLOCK_SIZE];
            for (int m = 0; m < 8; m++) {
                memset(blk1[m], 0, SM3_BLOCK_SIZE);
                if (rem > 0) memcpy(blk1[m], msgs[base + m] + n_full * 64, rem);
                blk1[m][rem] = 0x80;
            }
            const uint8_t *p1[8];
            for (int m = 0; m < 8; m++) p1[m] = blk1[m];
            __m256i W16_1[16];
            sm3_transpose_8x64(p1, W16_1);
            sm3_compress_avx2(state, W16_1);

            uint8_t blk2[8][SM3_BLOCK_SIZE];
            uint64_t bits = (uint64_t)msg_len * 8;
            for (int m = 0; m < 8; m++) {
                memset(blk2[m], 0, SM3_BLOCK_SIZE);
                for (int i = 0; i < 8; i++)
                    blk2[m][SM3_BLOCK_SIZE - 8 + i] = (uint8_t)(bits >> (56 - i * 8));
            }
            const uint8_t *p2[8];
            for (int m = 0; m < 8; m++) p2[m] = blk2[m];
            __m256i W16_2[16];
            sm3_transpose_8x64(p2, W16_2);
            sm3_compress_avx2(state, W16_2);
        } else {
            uint8_t last[8][SM3_BLOCK_SIZE];
            const uint8_t *ptr[8];
            for (int m = 0; m < 8; m++) {
                sm3_pad_one_block(last[m], msgs[base + m], msg_len, n_full, rem);
                ptr[m] = last[m];
            }
            __m256i W16[16];
            sm3_transpose_8x64(ptr, W16);
            sm3_compress_avx2(state, W16);
        }

        sm3_store_8_digests(state, digests + base);
    }
}

/* ---- 单消息串行接口 (回退baseline) ---- */
void sm3_avx2_init(sm3_ctx_t *ctx)   { sm3_baseline_init(ctx); }
void sm3_avx2_update(sm3_ctx_t *ctx, const uint8_t *data, size_t len)
    { sm3_baseline_update(ctx, data, len); }
void sm3_avx2_final(sm3_ctx_t *ctx, uint8_t digest[SM3_DIGEST_SIZE])
    { sm3_baseline_final(ctx, digest); }

#endif /* __x86_64__ && __AVX2__ */
