#include "aes.h"

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))

#include <x86intrin.h>
#include "../common/cpu_detect.h"

/* ================================================================
 * AES-NI 指令集优化实现
 *
 * 三级并行:
 *   - AES-NI 128-bit: _mm_aesenc_si128  (1块/次)
 *   - VAES  256-bit:  _mm256_aesenc_epi128 (2块/次)
 *   - VAES  512-bit:  _mm512_aesenc_epi128 (4块/次)
 * ================================================================ */

/* ---- extern: T-table密钥扩展 (NI版也用相同的密钥扩展) ---- */
extern void aes_ttable_init(aes_ctx_t *ctx, const uint8_t *key, int key_len);

/* 加载轮密钥: AES-NI期望FIPS-197字节序 (column-major, big-endian within word)
 * 但ctx->rk存储为native uint32_t (x86 LE)。需要bswap每个word。 */
static ALWAYS_INLINE __m128i aesni_load_rk(const uint32_t *rk, int round)
{
    return _mm_set_epi32(
        (int)__builtin_bswap32(rk[4 * round + 3]),
        (int)__builtin_bswap32(rk[4 * round + 2]),
        (int)__builtin_bswap32(rk[4 * round + 1]),
        (int)__builtin_bswap32(rk[4 * round + 0])
    );
}

static ALWAYS_INLINE __m256i aesni256_load_rk(const uint32_t *rk, int round)
{
    __m128i lo = aesni_load_rk(rk, round);
    return _mm256_broadcastsi128_si256(lo);
}

#if defined(__AVX512F__) && defined(__VAES__)
static ALWAYS_INLINE __m512i aesni512_load_rk(const uint32_t *rk, int round)
{
    __m128i lo = aesni_load_rk(rk, round);
    return _mm512_broadcast_i32x4(lo);
}
#endif

/* ================================================================
 * AES-NI 辅助密钥扩展
 *
 * 使用 _mm_aeskeygenassist_si128 加速密钥扩展中的SubWord+RotWord步骤
 * ================================================================ */
void aes_ni_keyexp(aes_ctx_t *ctx, const uint8_t *key, int key_len)
{
    int nk, nr;
    switch (key_len) {
    case AES128_KEY_SIZE: nk = 4; nr = 10; break;
    case AES192_KEY_SIZE: nk = 6; nr = 12; break;
    case AES256_KEY_SIZE: nk = 8; nr = 14; break;
    default: return;
    }
    ctx->nr = (uint8_t)nr;

    /* 前nk个word直接拷贝 */
    for (int i = 0; i < nk; i++) {
        ctx->rk[i] = ((uint32_t)key[4*i]   << 24) |
                     ((uint32_t)key[4*i+1] << 16) |
                     ((uint32_t)key[4*i+2] << 8)  |
                     ((uint32_t)key[4*i+3]);
    }

    static const uint8_t sbox[256] = {
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
    };
    static const uint8_t rcon[11] = {
        0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
    };

    for (int i = nk; i < 4 * (nr + 1); i++) {
        uint32_t temp = ctx->rk[i - 1];
        if (i % nk == 0) {
            temp = ((uint32_t)sbox[(temp >> 16) & 0xff] << 24) |
                   ((uint32_t)sbox[(temp >> 8)  & 0xff] << 16) |
                   ((uint32_t)sbox[temp & 0xff]        << 8)  |
                   ((uint32_t)sbox[(temp >> 24) & 0xff]);
            temp ^= (uint32_t)rcon[i / nk] << 24;
        } else if (nk > 6 && i % nk == 4) {
            temp = ((uint32_t)sbox[(temp >> 24) & 0xff] << 24) |
                   ((uint32_t)sbox[(temp >> 16) & 0xff] << 16) |
                   ((uint32_t)sbox[(temp >> 8)  & 0xff] << 8)  |
                   ((uint32_t)sbox[temp & 0xff]);
        }
        ctx->rk[i] = ctx->rk[i - nk] ^ temp;
    }
}

/* ================================================================
 * AES-NI 128-bit 单块加密
 *
 * 使用 _mm_aesenc_si128 完成一轮 (SubBytes+ShiftRows+MixColumns+AddRoundKey)
 * 使用 _mm_aesenclast_si128 完成最后一轮 (无MixColumns)
 * ================================================================ */
void aes_ni_encrypt(const aes_ctx_t *ctx,
                     const uint8_t in[AES_BLOCK_SIZE],
                     uint8_t out[AES_BLOCK_SIZE])
{
    __m128i state = _mm_loadu_si128((const __m128i *)in);
    int nr = ctx->nr;

    /* 初始轮密钥加 */
    state = _mm_xor_si128(state, aesni_load_rk(ctx->rk, 0));

    /* 轮 1..Nr-1 */
    for (int round = 1; round < nr; round++) {
        state = _mm_aesenc_si128(state,
            aesni_load_rk(ctx->rk, round));
    }

    /* 最后一轮 */
    state = _mm_aesenclast_si128(state,
        aesni_load_rk(ctx->rk, nr));

    _mm_storeu_si128((__m128i *)out, state);
}

/* ================================================================
 * AES-NI 128-bit 单块解密
 * ================================================================ */
void aes_ni_decrypt(const aes_ctx_t *ctx,
                     const uint8_t in[AES_BLOCK_SIZE],
                     uint8_t out[AES_BLOCK_SIZE])
{
    __m128i state = _mm_loadu_si128((const __m128i *)in);
    int nr = ctx->nr;

    /* 初始轮密钥加: rk[nr] (无InvMixColumns) */
    state = _mm_xor_si128(state, aesni_load_rk(ctx->rk, nr));

    /* 轮 Nr-1..1: _mm_aesdec 需要等效逆轮密钥 = InvMixColumns(rk) */
    for (int round = nr - 1; round > 0; round--) {
        __m128i rk = aesni_load_rk(ctx->rk, round);
        state = _mm_aesdec_si128(state, _mm_aesimc_si128(rk));
    }

    /* 最后一轮: rk[0] (无InvMixColumns) */
    state = _mm_aesdeclast_si128(state, aesni_load_rk(ctx->rk, 0));

    _mm_storeu_si128((__m128i *)out, state);
}

/* ================================================================
 * VAES 256-bit: 2块并行加密
 *
 * _mm256_aesenc_epi128: 对256-bit寄存器中的两个128-bit lane
 * 分别独立执行一轮AES加密
 * ================================================================ */
void aes_ni256_encrypt_2blocks(const aes_ctx_t *ctx,
                                const uint8_t in[2 * AES_BLOCK_SIZE],
                                uint8_t out[2 * AES_BLOCK_SIZE])
{
    __m256i state = _mm256_loadu_si256((const __m256i *)in);
    int nr = ctx->nr;

    /* 初始轮密钥加: 将轮密钥复制到256-bit的两lane */
    __m128i k0 = aesni_load_rk(ctx->rk, 0);
    state = _mm256_xor_si256(state,
        _mm256_broadcastsi128_si256(k0));

    /* 轮 1..Nr-1 */
    for (int round = 1; round < nr; round++) {
        __m128i rk = aesni_load_rk(ctx->rk, round);
        state = _mm256_aesenc_epi128(state,
            _mm256_broadcastsi128_si256(rk));
    }

    /* 最后一轮 */
    __m128i rk_last = aesni_load_rk(ctx->rk, nr);
    state = _mm256_aesenclast_epi128(state,
        _mm256_broadcastsi128_si256(rk_last));

    _mm256_storeu_si256((__m256i *)out, state);
}

/* ================================================================
 * VAES 512-bit: 4块并行加密
 *
 * _mm512_aesenc_epi128: 对512-bit寄存器中的四个128-bit lane
 * 分别独立执行一轮AES加密
 * ================================================================ */
#if defined(__AVX512F__) && defined(__VAES__)
void aes_ni512_encrypt_4blocks(const aes_ctx_t *ctx,
                                const uint8_t in[4 * AES_BLOCK_SIZE],
                                uint8_t out[4 * AES_BLOCK_SIZE])
{
    __m512i state = _mm512_loadu_si512((const void *)in);
    int nr = ctx->nr;

    /* 初始轮密钥加 */
    __m128i k0 = aesni_load_rk(ctx->rk, 0);
    __m512i k0_broad = _mm512_broadcast_i32x4(k0);
    state = _mm512_xor_si512(state, k0_broad);

    /* 轮 1..Nr-1 */
    for (int round = 1; round < nr; round++) {
        __m128i rk = aesni_load_rk(ctx->rk, round);
        __m512i rk_broad = _mm512_broadcast_i32x4(rk);
        state = _mm512_aesenc_epi128(state, rk_broad);
    }

    /* 最后一轮 */
    __m128i rk_last = aesni_load_rk(ctx->rk, nr);
    state = _mm512_aesenclast_epi128(state,
        _mm512_broadcast_i32x4(rk_last));

    _mm512_storeu_si512((void *)out, state);
}
#else
void aes_ni512_encrypt_4blocks(const aes_ctx_t *ctx,
                                const uint8_t in[4 * AES_BLOCK_SIZE],
                                uint8_t out[4 * AES_BLOCK_SIZE])
{
    /* 回退: 逐块调用128-bit版本 */
    aes_ni_encrypt(ctx, in,       out);
    aes_ni_encrypt(ctx, in + 16,  out + 16);
    aes_ni_encrypt(ctx, in + 32,  out + 32);
    aes_ni_encrypt(ctx, in + 48,  out + 48);
}
#endif

#endif /* __x86_64__ */
