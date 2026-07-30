#include "modes.h"

/* CTR 递增 (big-endian, 从最后字节开始) */
static void ctr_increment(uint8_t *ctr, int block_size)
{
    for (int i = block_size - 1; i >= 0; i--) {
        ctr[i]++;
        if (ctr[i] != 0) break;
    }
}

void ctr_init(ctr_ctx_t *ctx, block_encrypt_fn encrypt, const void *cipher_ctx,
              int block_size, const uint8_t *nonce, size_t nonce_len)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->encrypt    = encrypt;
    ctx->cipher_ctx = cipher_ctx;
    ctx->block_size = block_size;
    /* 复制 nonce 到 counter 开头, 剩余字节置零 (counter 从0开始) */
    size_t copy = (nonce_len < (size_t)block_size) ? nonce_len : (size_t)block_size;
    memcpy(ctx->counter, nonce, copy);
    ctx->ks_pos = block_size; /* 强制首次生成密钥流 */
}

void ctr_crypt(ctr_ctx_t *ctx, const uint8_t *in, uint8_t *out, size_t len)
{
    int bs = ctx->block_size;
    for (size_t i = 0; i < len; i++) {
        if (ctx->ks_pos >= (size_t)bs) {
            ctx->encrypt(ctx->cipher_ctx, ctx->counter, ctx->ks_buf);
            ctr_increment(ctx->counter, bs);
            ctx->ks_pos = 0;
        }
        out[i] = in[i] ^ ctx->ks_buf[ctx->ks_pos++];
    }
}
