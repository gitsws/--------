#include "gift.h"

/* GIFT S-box */
static const uint8_t SBOX[16] = {
    0x1, 0xa, 0x4, 0xc, 0x6, 0xf, 0x3, 0x9,
    0x2, 0xd, 0xb, 0x7, 0x5, 0x0, 0x8, 0xe
};
static const uint8_t SBOX_INV[16] = {
    13, 0, 8, 6, 2, 12, 4, 11, 14, 7, 1, 10, 3, 9, 15, 5
};

/* 位排列 (与 basic 相同) */
static int perm[128], perm_inv[128];
static int perm_ok = 0;

/* T-table: nibble_table[pos][val][word] = 该nibble在perm后对word的贡献
 * 32 个nibble位置 × 16 个值 × 4 个uint32_t = 2048 个uint32_t (8KB)
 */
static uint32_t nibble_tbl[32][16][4];
static uint32_t nibble_tbl_inv[32][16][4];

static void build(void)
{
    if (perm_ok) return;
    for (int i = 0; i < 128; i++) {
        int a = i/16, b = (i%16)/4, c = i%4;
        int p = 4*a + 16*((3*b + c)%4) + c;
        perm[i] = p;
        perm_inv[p] = i;
    }
    /* 预计算 T-table */
    for (int pos = 0; pos < 32; pos++) {
        for (int val = 0; val < 16; val++) {
            uint32_t s_val = SBOX[val];
            /* 构造只有此nibble位置非零的输入 */
            uint32_t in[4] = {0};
            int w_in = pos / 8, shift_in = (pos % 8) * 4;
            in[w_in] = s_val << shift_in;
            /* 应用位排列 */
            uint32_t out[4] = {0};
            for (int b = 0; b < 4; b++) {
                int bit_pos = shift_in + b;
                int full_pos = w_in * 32 + bit_pos;
                if ((s_val >> b) & 1) {
                    int dst = perm[full_pos];
                    out[dst/32] |= 1u << (dst%32);
                }
            }
            for (int w = 0; w < 4; w++)
                nibble_tbl[pos][val][w] = out[w];
            /* 逆表 */
            s_val = SBOX_INV[val];
            in[w_in] = s_val << shift_in;
            for (int w = 0; w < 4; w++) out[w] = 0;
            for (int b = 0; b < 4; b++) {
                int full_pos = w_in*32 + shift_in + b;
                if ((s_val >> b) & 1) {
                    int dst = perm_inv[full_pos];
                    out[dst/32] |= 1u << (dst%32);
                }
            }
            for (int w = 0; w < 4; w++)
                nibble_tbl_inv[pos][val][w] = out[w];
        }
    }
    perm_ok = 1;
}

static uint32_t round_const(int r)
{
    uint32_t c = 1;
    c |= 1u << ((r * 4 + 3) % 32);
    return c;
}

/* ---- 密钥扩展 ---- */
void gift_ttable_init(gift_ctx_t *ctx, const uint8_t key[GIFT_KEY_SIZE])
{
    build();
    uint32_t k[4], rk_tbl[32][16][4];
    /* Use the precomputed table for key schedule too */
    for (int i = 0; i < 4; i++)
        k[i] = load32_be(key + i * 4);

    (void)rk_tbl; /* suppress unused warning */
    for (int r = 0; r < GIFT_ROUNDS; r++) {
        ctx->rk[r][0] = k[0] & 0xFFFF;
        ctx->rk[r][1] = 0;
        ctx->rk[r][2] = (k[2] & 0xFFFF);
        ctx->rk[r][3] = 0;

        /* 更新密钥: SubCells via T-table */
        uint32_t nk[4] = {0};
        for (int pos = 0; pos < 32; pos++) {
            int w = pos/8, sh = (pos%8)*4;
            uint8_t nib = (k[w] >> sh) & 0xF;
            for (int ww = 0; ww < 4; ww++)
                nk[ww] ^= nibble_tbl[pos][nib][ww];
        }
        k[0] = nk[0]; k[1] = nk[1]; k[2] = nk[2]; k[3] = nk[3];
    }
}

/* T-table 加密: 一轮 = 查32次nibble表 + XOR */
void gift_ttable_encrypt(const gift_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    uint32_t s[4];
    for (int i = 0; i < 4; i++)
        s[i] = load32_be(in + i * 4);

    for (int r = 0; r < GIFT_ROUNDS; r++) {
        uint32_t ns[4] = {0};
        for (int pos = 0; pos < 32; pos++) {
            int w = pos/8, sh = (pos%8)*4;
            uint8_t nib = (s[w] >> sh) & 0xF;
            for (int ww = 0; ww < 4; ww++)
                ns[ww] ^= nibble_tbl[pos][nib][ww];
        }
        ns[0] ^= ctx->rk[r][0];
        ns[2] ^= ctx->rk[r][2];
        ns[3] ^= round_const(r);
        s[0] = ns[0]; s[1] = ns[1]; s[2] = ns[2]; s[3] = ns[3];
    }

    for (int i = 0; i < 4; i++)
        store32_be(out + i * 4, s[i]);
}

void gift_ttable_decrypt(const gift_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    uint32_t s[4];
    for (int i = 0; i < 4; i++)
        s[i] = load32_be(in + i * 4);

    for (int r = GIFT_ROUNDS - 1; r >= 0; r--) {
        s[3] ^= round_const(r);
        s[0] ^= ctx->rk[r][0];
        s[2] ^= ctx->rk[r][2];
        uint32_t ns[4] = {0};
        for (int pos = 0; pos < 32; pos++) {
            int w = pos/8, sh = (pos%8)*4;
            uint8_t nib = (s[w] >> sh) & 0xF;
            for (int ww = 0; ww < 4; ww++)
                ns[ww] ^= nibble_tbl_inv[pos][nib][ww];
        }
        s[0] = ns[0]; s[1] = ns[1]; s[2] = ns[2]; s[3] = ns[3];
    }

    for (int i = 0; i < 4; i++)
        store32_be(out + i * 4, s[i]);
}
