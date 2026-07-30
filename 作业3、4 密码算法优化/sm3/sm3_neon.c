#include "sm3.h"

#if defined(__aarch64__) || defined(__ARM_NEON)

#include <arm_neon.h>

/* SM3 ARM64 NEON — 4路消息并行 (128-bit = 4×32-bit lanes) */

static ALWAYS_INLINE uint32x4_t neon_rotl32(uint32x4_t x, int n)
    { return vorrq_u32(vshlq_n_u32(x, n), vshrq_n_u32(x, 32 - n)); }

static ALWAYS_INLINE uint32x4_t neon_P0(uint32x4_t x)
{
    return veorq_u32(veorq_u32(x, neon_rotl32(x, 9)), neon_rotl32(x, 17));
}

static ALWAYS_INLINE uint32x4_t neon_P1(uint32x4_t x)
{
    return veorq_u32(veorq_u32(x, neon_rotl32(x, 15)), neon_rotl32(x, 23));
}

static ALWAYS_INLINE uint32x4_t neon_FF(int j, uint32x4_t x,
                                          uint32x4_t y, uint32x4_t z)
{
    if (j < 16) return veorq_u32(veorq_u32(x, y), z);
    uint32x4_t xy = vandq_u32(x, y), xz = vandq_u32(x, z), yz = vandq_u32(y, z);
    return vorrq_u32(vorrq_u32(xy, xz), yz);
}

static ALWAYS_INLINE uint32x4_t neon_GG(int j, uint32x4_t x,
                                          uint32x4_t y, uint32x4_t z)
{
    if (j < 16) return veorq_u32(veorq_u32(x, y), z);
    return vorrq_u32(vandq_u32(x, y), vandq_u32(vmvnq_u32(x), z));
}

/* 将4个消息块转置为16个uint32x4_t */
static void sm3_transpose_4x64(const uint8_t **msgs, uint32x4_t W[16])
{
    for (int wi = 0; wi < 16; wi++) {
        uint32_t w[4];
        for (int m = 0; m < 4; m++)
            w[m] = load32_be(msgs[m] + wi * 4);
        W[wi] = vld1q_u32(w);
    }
}

/* SM3 压缩函数 — 4路并行 */
static void sm3_compress_neon(uint32x4_t state[8],
                               const uint32x4_t block_W[16])
{
    uint32x4_t W[68];
    for (int i = 0; i < 16; i++) W[i] = block_W[i];

    for (int t = 16; t < 68; t++) {
        uint32x4_t tmp = veorq_u32(W[t-16], W[t-9]);
        tmp = veorq_u32(tmp, neon_rotl32(W[t-3], 15));
        tmp = neon_P1(tmp);
        W[t] = veorq_u32(veorq_u32(tmp, neon_rotl32(W[t-13], 7)), W[t-6]);
    }

    uint32x4_t A = state[0], B = state[1], C = state[2], D = state[3];
    uint32x4_t E = state[4], F = state[5], G = state[6], H = state[7];
    uint32x4_t T0 = vdupq_n_u32(0x79cc4519u);
    uint32x4_t T1 = vdupq_n_u32(0x7a879d8au);

    for (int j = 0; j < 64; j++) {
        uint32x4_t Tj  = (j < 16) ? T0 : T1;
        uint32x4_t Wp_j = veorq_u32(W[j], W[j + 4]);
        uint32x4_t A12  = neon_rotl32(A, 12);
        uint32x4_t Tj_rol = neon_rotl32(Tj, j % 32);
        uint32x4_t SS1 = neon_rotl32(
            vaddq_u32(vaddq_u32(A12, E), Tj_rol), 7);
        uint32x4_t SS2 = veorq_u32(SS1, A12);
        uint32x4_t TT1 = vaddq_u32(
            vaddq_u32(vaddq_u32(neon_FF(j,A,B,C), D), SS2), Wp_j);
        uint32x4_t TT2 = vaddq_u32(
            vaddq_u32(vaddq_u32(neon_GG(j,E,F,G), H), SS1), W[j]);
        D = C;  C = neon_rotl32(B, 9);  B = A;  A = TT1;
        H = G;  G = neon_rotl32(F, 19); F = E;  E = neon_P0(TT2);
    }

    state[0] = veorq_u32(state[0], A);
    state[1] = veorq_u32(state[1], B);
    state[2] = veorq_u32(state[2], C);
    state[3] = veorq_u32(state[3], D);
    state[4] = veorq_u32(state[4], E);
    state[5] = veorq_u32(state[5], F);
    state[6] = veorq_u32(state[6], G);
    state[7] = veorq_u32(state[7], H);
}

/* 4路批量哈希 (仅支持等长消息; 不等长回退baseline) */
void sm3_neon_hash_batch(const uint8_t **msgs, const size_t *lens,
                          uint8_t digests[][SM3_DIGEST_SIZE], int count)
{
    uint32_t iv[8] = {
        0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
        0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
    };

    for (int base = 0; base < count; base += 4) {
        int batch_size = (count - base >= 4) ? 4 : (count - base);

        int all_eq = (batch_size == 4);
        for (int m = 1; all_eq && m < 4; m++)
            if (lens[base + m] != lens[base]) all_eq = 0;

        if (!all_eq) {
            for (int m = 0; m < batch_size; m++) {
                uint8_t digest[SM3_DIGEST_SIZE];
                sm3_baseline_hash(msgs[base + m], lens[base + m], digest);
                memcpy(digests[base + m], digest, SM3_DIGEST_SIZE);
            }
            continue;
        }

        uint32x4_t state[8];
        for (int i = 0; i < 8; i++)
            state[i] = vdupq_n_u32(iv[i]);

        size_t msg_len = lens[base];
        size_t n_full  = msg_len / 64;
        size_t rem     = msg_len % 64;

        for (size_t blk = 0; blk < n_full; blk++) {
            const uint8_t *ptr[4];
            for (int m = 0; m < 4; m++)
                ptr[m] = msgs[base + m] + blk * 64;
            uint32x4_t W16[16];
            sm3_transpose_4x64(ptr, W16);
            sm3_compress_neon(state, W16);
        }

        /* 填充块 */
        if (rem + 1 > SM3_BLOCK_SIZE - 8) {
            uint8_t blk1[4][SM3_BLOCK_SIZE];
            for (int m = 0; m < 4; m++) {
                memset(blk1[m], 0, SM3_BLOCK_SIZE);
                if (rem > 0) memcpy(blk1[m], msgs[base + m] + n_full * 64, rem);
                blk1[m][rem] = 0x80;
            }
            const uint8_t *p1[4];
            for (int m = 0; m < 4; m++) p1[m] = blk1[m];
            uint32x4_t W16_1[16];
            sm3_transpose_4x64(p1, W16_1);
            sm3_compress_neon(state, W16_1);

            uint8_t blk2[4][SM3_BLOCK_SIZE];
            uint64_t bits = (uint64_t)msg_len * 8;
            for (int m = 0; m < 4; m++) {
                memset(blk2[m], 0, SM3_BLOCK_SIZE);
                for (int i = 0; i < 8; i++)
                    blk2[m][SM3_BLOCK_SIZE - 8 + i] = (uint8_t)(bits >> (56 - i * 8));
            }
            const uint8_t *p2[4];
            for (int m = 0; m < 4; m++) p2[m] = blk2[m];
            uint32x4_t W16_2[16];
            sm3_transpose_4x64(p2, W16_2);
            sm3_compress_neon(state, W16_2);
        } else {
            uint8_t last[4][SM3_BLOCK_SIZE];
            const uint8_t *ptr[4];
            uint64_t bits = (uint64_t)msg_len * 8;
            for (int m = 0; m < 4; m++) {
                memset(last[m], 0, SM3_BLOCK_SIZE);
                if (rem > 0) memcpy(last[m], msgs[base + m] + n_full * 64, rem);
                last[m][rem] = 0x80;
                for (int i = 0; i < 8; i++)
                    last[m][SM3_BLOCK_SIZE - 8 + i] = (uint8_t)(bits >> (56 - i * 8));
                ptr[m] = last[m];
            }
            uint32x4_t W16[16];
            sm3_transpose_4x64(ptr, W16);
            sm3_compress_neon(state, W16);
        }

        for (int m = 0; m < 4; m++) {
            for (int wi = 0; wi < 8; wi++) {
                uint32_t tmp[4];
                vst1q_u32(tmp, state[wi]);
                store32_be(digests[base + m] + wi * 4, tmp[m]);
            }
        }
    }
}

/* ---- 单消息串行接口 (回退baseline) ---- */
void sm3_neon_init(sm3_ctx_t *ctx)   { sm3_baseline_init(ctx); }
void sm3_neon_update(sm3_ctx_t *ctx, const uint8_t *data, size_t len)
    { sm3_baseline_update(ctx, data, len); }
void sm3_neon_final(sm3_ctx_t *ctx, uint8_t digest[SM3_DIGEST_SIZE])
    { sm3_baseline_final(ctx, digest); }

#endif /* __aarch64__ || __ARM_NEON */
