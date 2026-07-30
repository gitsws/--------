#include "aes.h"

/* ================================================================
 * AES S-box (256 bytes)
 * ================================================================ */
static const uint8_t sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
    0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
    0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
    0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
    0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
    0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
    0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
    0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
    0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
    0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

/* Inverse S-box */
static const uint8_t inv_sbox[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38,
    0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87,
    0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d,
    0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2,
    0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16,
    0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda,
    0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a,
    0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02,
    0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea,
    0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85,
    0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89,
    0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20,
    0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31,
    0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d,
    0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0,
    0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26,
    0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
};

/* ================================================================
 * Rcon 常量 (用于密钥扩展)
 * ================================================================ */
static const uint8_t rcon[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

/* ================================================================
 * GF(2^8) 乘法 (用于T-table生成)
 * ================================================================ */
static uint8_t gf_mul2(uint8_t x) {
    return (uint8_t)((x << 1) ^ (((x >> 7) & 1) * 0x1b));
}

static uint8_t gf_mul3(uint8_t x) {
    return gf_mul2(x) ^ x;
}

static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) r ^= a;
        uint8_t hi = (uint8_t)(a & 0x80);
        a <<= 1;
        if (hi) a ^= 0x1b;
        b >>= 1;
    }
    return r;
}

/* ================================================================
 * T-tables: 合并 SubBytes + ShiftRows + MixColumns
 *
 * Te0[x] = {S[x]*2, S[x],     S[x],     S[x]*3}
 * Te1[x] = {S[x]*3, S[x]*2,   S[x],     S[x]}
 * Te2[x] = {S[x],   S[x]*3,   S[x]*2,   S[x]}
 * Te3[x] = {S[x],   S[x],     S[x]*3,   S[x]*2}
 *
 * 最后一轮用 S-box 直接查表 (不需要 MixColumns)
 * ================================================================ */
static uint32_t Te0[256];
static uint32_t Te1[256];
static uint32_t Te2[256];
static uint32_t Te3[256];

/* Inverse T-tables (使用 inverse S-box + inverse MixColumns系数 {0e,0b,0d,09}) */
static uint32_t Td0[256];
static uint32_t Td1[256];
static uint32_t Td2[256];
static uint32_t Td3[256];

static int g_tables_initialized = 0;

static void init_tables(void)
{
    if (g_tables_initialized) return;

    for (int i = 0; i < 256; i++) {
        uint8_t s = sbox[i];
        uint8_t s2 = gf_mul2(s);
        uint8_t s3 = gf_mul3(s);

        Te0[i] = ((uint32_t)s2 << 24) | ((uint32_t)s  << 16) |
                 ((uint32_t)s  << 8)  |  (uint32_t)s3;
        Te1[i] = ((uint32_t)s3 << 24) | ((uint32_t)s2 << 16) |
                 ((uint32_t)s  << 8)  |  (uint32_t)s;
        Te2[i] = ((uint32_t)s  << 24) | ((uint32_t)s3 << 16) |
                 ((uint32_t)s2 << 8)  |  (uint32_t)s;
        Te3[i] = ((uint32_t)s  << 24) | ((uint32_t)s  << 16) |
                 ((uint32_t)s3 << 8)  |  (uint32_t)s2;

        /* Inverse MixColumns: 系数 = {0e, 0b, 0d, 09} */
        uint8_t is = inv_sbox[i];
        uint8_t is_e = gf_mul(is, 0x0e);
        uint8_t is_b = gf_mul(is, 0x0b);
        uint8_t is_d = gf_mul(is, 0x0d);
        uint8_t is_9 = gf_mul(is, 0x09);

        /* InvMixColumns = [0e 0b 0d 09; 09 0e 0b 0d; 0d 09 0e 0b; 0b 0d 09 0e]
         * Td0 = col0: {0e·is, 09·is, 0d·is, 0b·is}  (row0=0e, row1=09, row2=0d, row3=0b)
         * Td1 = col1: {0b·is, 0e·is, 09·is, 0d·is}
         * Td2 = col2: {0d·is, 0b·is, 0e·is, 09·is}
         * Td3 = col3: {09·is, 0d·is, 0b·is, 0e·is} */
        Td0[i] = ((uint32_t)is_e << 24) | ((uint32_t)is_9 << 16) |
                 ((uint32_t)is_d << 8)  |  (uint32_t)is_b;
        Td1[i] = ((uint32_t)is_b << 24) | ((uint32_t)is_e << 16) |
                 ((uint32_t)is_9 << 8)  |  (uint32_t)is_d;
        Td2[i] = ((uint32_t)is_d << 24) | ((uint32_t)is_b << 16) |
                 ((uint32_t)is_e << 8)  |  (uint32_t)is_9;
        Td3[i] = ((uint32_t)is_9 << 24) | ((uint32_t)is_d << 16) |
                 ((uint32_t)is_b << 8)  |  (uint32_t)is_e;
    }
    g_tables_initialized = 1;
}

/* ================================================================
 * 密钥扩展
 * ================================================================ */
static void key_expansion(uint32_t *rk, const uint8_t *key,
                           int nk, int nr)
{
    /* 前 nk 个 word 直接拷贝 */
    for (int i = 0; i < nk; i++) {
        rk[i] = ((uint32_t)key[4*i]   << 24) |
                ((uint32_t)key[4*i+1] << 16) |
                ((uint32_t)key[4*i+2] << 8)  |
                ((uint32_t)key[4*i+3]);
    }

    for (int i = nk; i < 4 * (nr + 1); i++) {
        uint32_t temp = rk[i - 1];
        if (i % nk == 0) {
            /* RotWord + SubWord + Rcon */
            temp = ((uint32_t)sbox[(temp >> 16) & 0xff] << 24) |
                   ((uint32_t)sbox[(temp >> 8)  & 0xff] << 16) |
                   ((uint32_t)sbox[temp & 0xff]        << 8)  |
                   ((uint32_t)sbox[(temp >> 24) & 0xff]);
            temp ^= (uint32_t)rcon[i / nk] << 24;
        } else if (nk > 6 && i % nk == 4) {
            /* AES-256 额外 SubWord */
            temp = ((uint32_t)sbox[(temp >> 24) & 0xff] << 24) |
                   ((uint32_t)sbox[(temp >> 16) & 0xff] << 16) |
                   ((uint32_t)sbox[(temp >> 8)  & 0xff] << 8)  |
                   ((uint32_t)sbox[temp & 0xff]);
        }
        rk[i] = rk[i - nk] ^ temp;
    }
}

/* ================================================================
 * InvMixColumns 应用于单个列 (32-bit word, big-endian)
 *
 * 等效逆轮密钥需要对中间轮密钥施加 InvMixColumns:
 *   [0e 0b 0d 09] [k0]
 *   [09 0e 0b 0d] [k1]
 *   [0d 09 0e 0b] [k2]
 *   [0b 0d 09 0e] [k3]
 * ================================================================ */
static uint32_t inv_mix_col(uint32_t w)
{
    uint8_t a = (uint8_t)(w >> 24);
    uint8_t b = (uint8_t)(w >> 16);
    uint8_t c = (uint8_t)(w >> 8);
    uint8_t d = (uint8_t)(w);

    return ((uint32_t)(gf_mul(a,0x0e) ^ gf_mul(b,0x0b) ^ gf_mul(c,0x0d) ^ gf_mul(d,0x09)) << 24) |
           ((uint32_t)(gf_mul(a,0x09) ^ gf_mul(b,0x0e) ^ gf_mul(c,0x0b) ^ gf_mul(d,0x0d)) << 16) |
           ((uint32_t)(gf_mul(a,0x0d) ^ gf_mul(b,0x09) ^ gf_mul(c,0x0e) ^ gf_mul(d,0x0b)) << 8)  |
           ((uint32_t)(gf_mul(a,0x0b) ^ gf_mul(b,0x0d) ^ gf_mul(c,0x09) ^ gf_mul(d,0x0e)));
}

/* ================================================================
 * 公开API: 初始化
 * ================================================================ */
void aes_ttable_init(aes_ctx_t *ctx, const uint8_t *key, int key_len)
{
    init_tables();

    int nk, nr;
    switch (key_len) {
    case AES128_KEY_SIZE: nk = 4; nr = 10; break;
    case AES192_KEY_SIZE: nk = 6; nr = 12; break;
    case AES256_KEY_SIZE: nk = 8; nr = 14; break;
    default: return;
    }
    ctx->nr = (uint8_t)nr;
    key_expansion(ctx->rk, key, nk, nr);
}

/* ================================================================
 * T-table 加密
 *
 * 输入: 16字节明文块 (列优先: s0=bytes[0..3], s1=bytes[4..7], ...)
 * 状态用4个uint32_t表示: s0(column 0), s1, s2, s3
 * ================================================================ */
void aes_ttable_encrypt(const aes_ctx_t *ctx,
                         const uint8_t in[AES_BLOCK_SIZE],
                         uint8_t out[AES_BLOCK_SIZE])
{
    const uint32_t *rk = ctx->rk;
    int nr = ctx->nr;

    /* 加载明文 + 初始轮密钥加 */
    uint32_t s0 = load32_be(in)      ^ rk[0];
    uint32_t s1 = load32_be(in + 4)  ^ rk[1];
    uint32_t s2 = load32_be(in + 8)  ^ rk[2];
    uint32_t s3 = load32_be(in + 12) ^ rk[3];

    /* 轮 1 .. Nr-1: T-table 查表 */
    for (int round = 1; round < nr; round++) {
        uint32_t t0 = Te0[(s0 >> 24)       ] ^
                      Te1[(s1 >> 16) & 0xff] ^
                      Te2[(s2 >> 8)  & 0xff] ^
                      Te3[ s3        & 0xff] ^ rk[4 * round];
        uint32_t t1 = Te0[(s1 >> 24)       ] ^
                      Te1[(s2 >> 16) & 0xff] ^
                      Te2[(s3 >> 8)  & 0xff] ^
                      Te3[ s0        & 0xff] ^ rk[4 * round + 1];
        uint32_t t2 = Te0[(s2 >> 24)       ] ^
                      Te1[(s3 >> 16) & 0xff] ^
                      Te2[(s0 >> 8)  & 0xff] ^
                      Te3[ s1        & 0xff] ^ rk[4 * round + 2];
        uint32_t t3 = Te0[(s3 >> 24)       ] ^
                      Te1[(s0 >> 16) & 0xff] ^
                      Te2[(s1 >> 8)  & 0xff] ^
                      Te3[ s2        & 0xff] ^ rk[4 * round + 3];
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }

    /* 最后一轮: SubBytes + ShiftRows + AddRoundKey (无 MixColumns) */
    uint32_t last_rk = 4 * nr;
    uint32_t t0,t1,t2,t3;
    t0 = (((uint32_t)sbox[(s0 >> 24)       ] << 24) |
          ((uint32_t)sbox[(s1 >> 16) & 0xff] << 16) |
          ((uint32_t)sbox[(s2 >> 8)  & 0xff] << 8)  |
          ((uint32_t)sbox[ s3        & 0xff]       )) ^ rk[last_rk];
    t1 = (((uint32_t)sbox[(s1 >> 24)       ] << 24) |
          ((uint32_t)sbox[(s2 >> 16) & 0xff] << 16) |
          ((uint32_t)sbox[(s3 >> 8)  & 0xff] << 8)  |
          ((uint32_t)sbox[ s0        & 0xff]       )) ^ rk[last_rk + 1];
    t2 = (((uint32_t)sbox[(s2 >> 24)       ] << 24) |
          ((uint32_t)sbox[(s3 >> 16) & 0xff] << 16) |
          ((uint32_t)sbox[(s0 >> 8)  & 0xff] << 8)  |
          ((uint32_t)sbox[ s1        & 0xff]       )) ^ rk[last_rk + 2];
    t3 = (((uint32_t)sbox[(s3 >> 24)       ] << 24) |
          ((uint32_t)sbox[(s0 >> 16) & 0xff] << 16) |
          ((uint32_t)sbox[(s1 >> 8)  & 0xff] << 8)  |
          ((uint32_t)sbox[ s2        & 0xff]       )) ^ rk[last_rk + 3];

    s0 = t0; s1 = t1; s2 = t2; s3 = t3;

    /* 存储密文 */
    store32_be(out,      s0);
    store32_be(out + 4,  s1);
    store32_be(out + 8,  s2);
    store32_be(out + 12, s3);
}

/* ================================================================
 * T-table 解密
 * ================================================================ */
void aes_ttable_decrypt(const aes_ctx_t *ctx,
                         const uint8_t in[AES_BLOCK_SIZE],
                         uint8_t out[AES_BLOCK_SIZE])
{
    const uint32_t *rk = ctx->rk;
    int nr = ctx->nr;

    /* 加载密文 + 初始轮密钥加 (最后一轮加密密钥) */
    uint32_t s0 = load32_be(in)      ^ rk[4 * nr];
    uint32_t s1 = load32_be(in + 4)  ^ rk[4 * nr + 1];
    uint32_t s2 = load32_be(in + 8)  ^ rk[4 * nr + 2];
    uint32_t s3 = load32_be(in + 12) ^ rk[4 * nr + 3];

    /* 轮 Nr-1 .. 1: Inverse T-table
     * Td表已内置InvMixColumns, 需对轮密钥施加InvMixColumns
     * (首尾轮密钥rk[0]和rk[nr]不需要InvMixColumns) */
    for (int round = nr - 1; round > 0; round--) {
        uint32_t t0 = Td0[(s0 >> 24)       ] ^
                      Td1[(s3 >> 16) & 0xff] ^
                      Td2[(s2 >> 8)  & 0xff] ^
                      Td3[ s1        & 0xff] ^ inv_mix_col(rk[4 * round]);
        uint32_t t1 = Td0[(s1 >> 24)       ] ^
                      Td1[(s0 >> 16) & 0xff] ^
                      Td2[(s3 >> 8)  & 0xff] ^
                      Td3[ s2        & 0xff] ^ inv_mix_col(rk[4 * round + 1]);
        uint32_t t2 = Td0[(s2 >> 24)       ] ^
                      Td1[(s1 >> 16) & 0xff] ^
                      Td2[(s0 >> 8)  & 0xff] ^
                      Td3[ s3        & 0xff] ^ inv_mix_col(rk[4 * round + 2]);
        uint32_t t3 = Td0[(s3 >> 24)       ] ^
                      Td1[(s2 >> 16) & 0xff] ^
                      Td2[(s1 >> 8)  & 0xff] ^
                      Td3[ s0        & 0xff] ^ inv_mix_col(rk[4 * round + 3]);
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }

    /* 最后一轮: InvSubBytes + InvShiftRows + AddRoundKey */
    uint32_t t0,t1,t2,t3;
    t0 = (((uint32_t)inv_sbox[(s0 >> 24)       ] << 24) |
          ((uint32_t)inv_sbox[(s3 >> 16) & 0xff] << 16) |
          ((uint32_t)inv_sbox[(s2 >> 8)  & 0xff] << 8)  |
          ((uint32_t)inv_sbox[ s1        & 0xff]       )) ^ rk[0];
    t1 = (((uint32_t)inv_sbox[(s1 >> 24)       ] << 24) |
          ((uint32_t)inv_sbox[(s0 >> 16) & 0xff] << 16) |
          ((uint32_t)inv_sbox[(s3 >> 8)  & 0xff] << 8)  |
          ((uint32_t)inv_sbox[ s2        & 0xff]       )) ^ rk[1];
    t2 = (((uint32_t)inv_sbox[(s2 >> 24)       ] << 24) |
          ((uint32_t)inv_sbox[(s1 >> 16) & 0xff] << 16) |
          ((uint32_t)inv_sbox[(s0 >> 8)  & 0xff] << 8)  |
          ((uint32_t)inv_sbox[ s3        & 0xff]       )) ^ rk[2];
    t3 = (((uint32_t)inv_sbox[(s3 >> 24)       ] << 24) |
          ((uint32_t)inv_sbox[(s2 >> 16) & 0xff] << 16) |
          ((uint32_t)inv_sbox[(s1 >> 8)  & 0xff] << 8)  |
          ((uint32_t)inv_sbox[ s0        & 0xff]       )) ^ rk[3];

    s0 = t0; s1 = t1; s2 = t2; s3 = t3;

    /* 存储明文 */
    store32_be(out,      s0);
    store32_be(out + 4,  s1);
    store32_be(out + 8,  s2);
    store32_be(out + 12, s3);
}
