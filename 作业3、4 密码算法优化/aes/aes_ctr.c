#include "aes.h"

/* ================================================================
 * CTR (Counter) 模式实现
 *
 * CTR模式将AES转换为流密码:
 *   密钥流: keystream_i = AES_K(counter_i)
 *   加密:   ciphertext_i = plaintext_i ⊕ keystream_i
 *   解密:   plaintext_i  = ciphertext_i ⊕ keystream_i  (完全相同!)
 *
 * counter递增: 从counter[16]的低位开始 (big-endian)
 * 标准: NIST SP 800-38A
 * ================================================================ */

void aes_ctr_increment(uint8_t ctr[AES_BLOCK_SIZE])
{
    /* 大端递增: 从最后字节开始 */
    for (int i = AES_BLOCK_SIZE - 1; i >= 0; i--) {
        ctr[i]++;
        if (ctr[i] != 0) break;
    }
}

void aes_ctr_init(aes_ctr_ctx_t *ctx, const uint8_t *key, int key_len,
                  const uint8_t iv[AES_BLOCK_SIZE])
{
    aes_ttable_init(&ctx->aes_ctx, key, key_len);
    memcpy(ctx->ctr, iv, AES_BLOCK_SIZE);
    memset(ctx->ks_buf, 0, AES_BLOCK_SIZE);
    ctx->ks_pos = AES_BLOCK_SIZE;  /* 需要先生成密钥流 */
}

/* 生成下一个密钥流块 */
static void ctr_keystream_block(aes_ctr_ctx_t *ctx,
                                 uint8_t ks[AES_BLOCK_SIZE])
{
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    /* x86: 使用AES-NI (如果可用, 在编译时有AVX512则用4路) */
    extern void aes_ni_encrypt(const aes_ctx_t *ctx,
                                const uint8_t in[AES_BLOCK_SIZE],
                                uint8_t out[AES_BLOCK_SIZE]);
    aes_ni_encrypt(&ctx->aes_ctx, ctx->ctr, ks);
#else
    aes_ttable_encrypt(&ctx->aes_ctx, ctx->ctr, ks);
#endif
    aes_ctr_increment(ctx->ctr);
}

/* ================================================================
 * CTR 加密/解密 (两者相同)
 *
 * 优化: 对对齐的批量数据, 使用AES-NI批量加密生成密钥流,
 * 减少函数调用开销
 * ================================================================ */
void aes_ctr_crypt(aes_ctr_ctx_t *ctx, const uint8_t *in, uint8_t *out,
                   size_t len)
{
    while (len > 0) {
        /* 使用缓冲中剩余的密钥流 */
        if (ctx->ks_pos >= AES_BLOCK_SIZE) {
            ctr_keystream_block(ctx, ctx->ks_buf);
            ctx->ks_pos = 0;
        }

        size_t n = AES_BLOCK_SIZE - ctx->ks_pos;
        if (n > len) n = len;

        for (size_t i = 0; i < n; i++) {
            out[i] = in[i] ^ ctx->ks_buf[ctx->ks_pos + i];
        }

        len -= n;
        in  += n;
        out += n;
        ctx->ks_pos += n;
    }
}
