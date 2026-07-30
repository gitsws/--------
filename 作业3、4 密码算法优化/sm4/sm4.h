#ifndef SM4_H
#define SM4_H

#include "../common/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* SM4 分组密码 (GB/T 32907-2016)
 * 128-bit 块, 128-bit 密钥, 32 轮非平衡 Feistel
 */

#define SM4_BLOCK_SIZE 16
#define SM4_KEY_SIZE   16
#define SM4_ROUNDS     32

typedef struct {
    uint32_t rk[SM4_ROUNDS];  /* 轮密钥 */
} sm4_ctx_t;

/* ---- 基本实现 ---- */
void sm4_basic_init(sm4_ctx_t *ctx, const uint8_t key[SM4_KEY_SIZE]);
void sm4_basic_encrypt(const sm4_ctx_t *ctx, const uint8_t in[SM4_BLOCK_SIZE],
                        uint8_t out[SM4_BLOCK_SIZE]);
void sm4_basic_decrypt(const sm4_ctx_t *ctx, const uint8_t in[SM4_BLOCK_SIZE],
                        uint8_t out[SM4_BLOCK_SIZE]);

/* ---- T-table 优化 ---- */
void sm4_ttable_init(sm4_ctx_t *ctx, const uint8_t key[SM4_KEY_SIZE]);
void sm4_ttable_encrypt(const sm4_ctx_t *ctx, const uint8_t in[SM4_BLOCK_SIZE],
                         uint8_t out[SM4_BLOCK_SIZE]);
void sm4_ttable_decrypt(const sm4_ctx_t *ctx, const uint8_t in[SM4_BLOCK_SIZE],
                         uint8_t out[SM4_BLOCK_SIZE]);

/* ---- PSHUFB Shuffle 优化 ---- */
void sm4_shuffle_init(sm4_ctx_t *ctx, const uint8_t key[SM4_KEY_SIZE]);
void sm4_shuffle_encrypt(const sm4_ctx_t *ctx, const uint8_t in[SM4_BLOCK_SIZE],
                          uint8_t out[SM4_BLOCK_SIZE]);
void sm4_shuffle_decrypt(const sm4_ctx_t *ctx, const uint8_t in[SM4_BLOCK_SIZE],
                          uint8_t out[SM4_BLOCK_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* SM4_H */
