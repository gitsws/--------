#include "gift.h"

/* GIFT 4-bit S-box: {1,10,4,12,6,15,3,9,2,13,11,7,5,0,8,14} */
static const uint8_t GIFT_S[16] = {
    0x1, 0xa, 0x4, 0xc, 0x6, 0xf, 0x3, 0x9,
    0x2, 0xd, 0xb, 0x7, 0x5, 0x0, 0x8, 0xe
};
static const uint8_t GIFT_S_INV[16] = {
    13, 0, 8, 6, 2, 12, 4, 11, 14, 7, 1, 10, 3, 9, 15, 5
};

/* GIFT-128 位排列: bit i → P[i]
 * P[i] = 4*floor(i/16) + 16*((3*(i/4 mod 4) + i%4) mod 4) + i%4
 */
static int perm[128], perm_inv[128];
static int perm_ready = 0;

static void build_perm(void)
{
    if (perm_ready) return;
    for (int i = 0; i < 128; i++) {
        int a = i / 16;                /* 0..7, 16-bit group */
        int b = (i % 16) / 4;          /* 0..3, within group */
        int c = i % 4;                 /* 0..3, bit within nibble */
        int p = 4 * a + 16 * ((3 * b + c) % 4) + c;
        perm[i] = p;
        perm_inv[p] = i;
    }
    perm_ready = 1;
}

/* 按位排列 128-bit 状态 (4 × uint32_t) */
static void apply_perm(uint32_t s[4])
{
    uint32_t out[4] = {0};
    for (int i = 0; i < 128; i++) {
        int src_bit = perm[i];
        int src_word = src_bit / 32;
        int src_off  = src_bit % 32;
        uint32_t bit = (s[src_word] >> src_off) & 1;
        int dst_word = i / 32;
        int dst_off  = i % 32;
        out[dst_word] |= bit << dst_off;
    }
    s[0] = out[0]; s[1] = out[1]; s[2] = out[2]; s[3] = out[3];
}

static void apply_perm_inv(uint32_t s[4])
{
    uint32_t out[4] = {0};
    for (int i = 0; i < 128; i++) {
        int src_bit = perm_inv[i];
        int src_word = src_bit / 32;
        int src_off  = src_bit % 32;
        uint32_t bit = (s[src_word] >> src_off) & 1;
        int dst_word = i / 32;
        int dst_off  = i % 32;
        out[dst_word] |= bit << dst_off;
    }
    s[0] = out[0]; s[1] = out[1]; s[2] = out[2]; s[3] = out[3];
}

/* SubCells: 对每个 nibble (4-bit) 应用 S-box */
static void sub_cells(uint32_t s[4])
{
    for (int w = 0; w < 4; w++) {
        uint32_t v = s[w], r = 0;
        for (int n = 0; n < 8; n++) {
            r |= (uint32_t)GIFT_S[(v >> (n*4)) & 0xF] << (n*4);
        }
        s[w] = r;
    }
}

static void sub_cells_inv(uint32_t s[4])
{
    for (int w = 0; w < 4; w++) {
        uint32_t v = s[w], r = 0;
        for (int n = 0; n < 8; n++) {
            r |= (uint32_t)GIFT_S_INV[(v >> (n*4)) & 0xF] << (n*4);
        }
        s[w] = r;
    }
}

/* 轮常量: bit 0 始终为1, bit (r*4+3)%32 也为1 */
static uint32_t round_const(int r)
{
    uint32_t c = 1;  /* bit 0 */
    c |= 1u << ((r * 4 + 3) % 32);
    return c;
}

/* ---- 密钥扩展 ---- */
void gift_basic_init(gift_ctx_t *ctx, const uint8_t key[GIFT_KEY_SIZE])
{
    build_perm();
    /* Key state as 4 uint32_t (big-endian word 顺序) */
    uint32_t k[4];
    for (int i = 0; i < 4; i++)
        k[i] = load32_be(key + i * 4);

    for (int r = 0; r < GIFT_ROUNDS; r++) {
        /* 轮密钥: k[0] 的低16位 + k[2] 的低16位 → 拼成32位 */
        uint32_t rk = (k[0] & 0xFFFF) | ((k[2] & 0xFFFF) << 16);
        /* 扩展为4个uint32_t, 分别放在低16位和高16位 */
        ctx->rk[r][0] = rk & 0xFFFF;
        ctx->rk[r][1] = 0;
        ctx->rk[r][2] = (rk >> 16) & 0xFFFF;
        ctx->rk[r][3] = 0;

        /* 更新密钥状态: k ← PermBits(SubCells(k)) */
        sub_cells(k);
        apply_perm(k);
    }
}

/* ---- 加密 ---- */
void gift_basic_encrypt(const gift_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    uint32_t s[4];
    for (int i = 0; i < 4; i++)
        s[i] = load32_be(in + i * 4);

    for (int r = 0; r < GIFT_ROUNDS; r++) {
        sub_cells(s);
        apply_perm(s);
        /* AddRoundKey: XOR 到特定位置 */
        s[0] ^= ctx->rk[r][0];  /* 低16位 */
        s[2] ^= ctx->rk[r][2];  /* 低16位 */
        /* AddConstant */
        s[3] ^= round_const(r);
    }

    for (int i = 0; i < 4; i++)
        store32_be(out + i * 4, s[i]);
}

/* ---- 解密 ---- */
void gift_basic_decrypt(const gift_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    uint32_t s[4];
    for (int i = 0; i < 4; i++)
        s[i] = load32_be(in + i * 4);

    for (int r = GIFT_ROUNDS - 1; r >= 0; r--) {
        /* 逆 AddConstant */
        s[3] ^= round_const(r);
        /* 逆 AddRoundKey */
        s[0] ^= ctx->rk[r][0];
        s[2] ^= ctx->rk[r][2];
        /* 逆操作 */
        apply_perm_inv(s);
        sub_cells_inv(s);
    }

    for (int i = 0; i < 4; i++)
        store32_be(out + i * 4, s[i]);
}
