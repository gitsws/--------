#include "sm3.h"

/* SM3 baseline — 纯C通用寄存器实现 (GB/T 32905-2016) */

static const uint32_t SM3_IV[8] = {
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
    0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
};

static ALWAYS_INLINE uint32_t sm3_T(int j)
    { return (j < 16) ? 0x79cc4519u : 0x7a879d8au; }

static ALWAYS_INLINE uint32_t sm3_FF(int j, uint32_t x, uint32_t y, uint32_t z)
    { return (j < 16) ? (x ^ y ^ z) : ((x & y) | (x & z) | (y & z)); }

static ALWAYS_INLINE uint32_t sm3_GG(int j, uint32_t x, uint32_t y, uint32_t z)
    { return (j < 16) ? (x ^ y ^ z) : ((x & y) | ((~x) & z)); }

static ALWAYS_INLINE uint32_t sm3_P0(uint32_t x)
    { return x ^ rotl32(x, 9) ^ rotl32(x, 17); }

static ALWAYS_INLINE uint32_t sm3_P1(uint32_t x)
    { return x ^ rotl32(x, 15) ^ rotl32(x, 23); }

static void sm3_load_state(uint32_t s[8], const uint8_t digest[32])
{
    for (int i = 0; i < 8; i++)
        s[i] = load32_be(digest + i * 4);
}

static void sm3_store_state(uint8_t digest[32], const uint32_t s[8])
{
    for (int i = 0; i < 8; i++)
        store32_be(digest + i * 4, s[i]);
}

/* ---- 消息扩展 ---- */
static void sm3_message_expand(uint32_t W[68], uint32_t Wp[64],
                                const uint8_t block[SM3_BLOCK_SIZE])
{
    for (int t = 0; t < 16; t++)
        W[t] = load32_be(block + t * 4);
    for (int t = 16; t < 68; t++) {
        uint32_t tmp = sm3_P1(W[t-16] ^ W[t-9] ^ rotl32(W[t-3], 15));
        W[t] = tmp ^ rotl32(W[t-13], 7) ^ W[t-6];
    }
    for (int t = 0; t < 64; t++)
        Wp[t] = W[t] ^ W[t + 4];
}

/* ---- 压缩函数 CF(V, B) ---- */
static void sm3_compress(uint32_t state[8], const uint8_t block[SM3_BLOCK_SIZE])
{
    uint32_t W[68], Wp[64];
    sm3_message_expand(W, Wp, block);

    uint32_t A = state[0], B = state[1], C = state[2], D = state[3];
    uint32_t E = state[4], F = state[5], G = state[6], H = state[7];

    for (int j = 0; j < 64; j++) {
        uint32_t Tj  = sm3_T(j);
        uint32_t SS1 = rotl32(rotl32(A, 12) + E + rotl32(Tj, j), 7);
        uint32_t SS2 = SS1 ^ rotl32(A, 12);
        uint32_t TT1 = sm3_FF(j, A, B, C) + D + SS2 + Wp[j];
        uint32_t TT2 = sm3_GG(j, E, F, G) + H + SS1 + W[j];
        D = C;  C = rotl32(B, 9);  B = A;  A = TT1;
        H = G;  G = rotl32(F, 19); F = E;  E = sm3_P0(TT2);
    }

    state[0] ^= A; state[1] ^= B; state[2] ^= C; state[3] ^= D;
    state[4] ^= E; state[5] ^= F; state[6] ^= G; state[7] ^= H;
}

static void sm3_process_block(sm3_ctx_t *ctx)
{
    uint32_t state[8];
    sm3_load_state(state, ctx->digest);
    sm3_compress(state, ctx->block);
    sm3_store_state(ctx->digest, state);
}

/* ---- 填充 (Merkle-Damgård) ---- */
static void sm3_pad_and_process(sm3_ctx_t *ctx)
{
    uint64_t msg_bits = ctx->msg_len_bits;
    size_t buf_len = ctx->buf_len;

    ctx->block[buf_len++] = 0x80;

    if (buf_len > SM3_BLOCK_SIZE - 8) {
        memset(ctx->block + buf_len, 0, SM3_BLOCK_SIZE - buf_len);
        sm3_process_block(ctx);
        buf_len = 0;
    }

    memset(ctx->block + buf_len, 0, SM3_BLOCK_SIZE - buf_len - 8);
    for (int i = 0; i < 8; i++)
        ctx->block[SM3_BLOCK_SIZE - 8 + i] = (uint8_t)(msg_bits >> (56 - i * 8));

    sm3_process_block(ctx);
}

/* ---- Public API ---- */

void sm3_baseline_init(sm3_ctx_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    sm3_store_state(ctx->digest, SM3_IV);
}

void sm3_baseline_update(sm3_ctx_t *ctx, const uint8_t *data, size_t len)
{
    ctx->msg_len_bits += (uint64_t)len * 8;
    while (len > 0) {
        size_t space = SM3_BLOCK_SIZE - ctx->buf_len;
        size_t n = (len < space) ? len : space;
        memcpy(ctx->block + ctx->buf_len, data, n);
        ctx->buf_len += n; data += n; len -= n;
        if (ctx->buf_len == SM3_BLOCK_SIZE) {
            sm3_process_block(ctx);
            ctx->buf_len = 0;
        }
    }
}

void sm3_baseline_final(sm3_ctx_t *ctx, uint8_t digest[SM3_DIGEST_SIZE])
{
    sm3_pad_and_process(ctx);
    memcpy(digest, ctx->digest, SM3_DIGEST_SIZE);
}

void sm3_baseline_hash(const uint8_t *data, size_t len,
                        uint8_t digest[SM3_DIGEST_SIZE])
{
    sm3_ctx_t ctx;
    sm3_baseline_init(&ctx);
    sm3_baseline_update(&ctx, data, len);
    sm3_baseline_final(&ctx, digest);
}
