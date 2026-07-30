#ifndef TWINE_H
#define TWINE_H

#include "../common/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* TWINE-128 轻量级分组密码
 * 64-bit 块, 128-bit 密钥, 36 轮 GFN
 * 16 分支 (各 4-bit nibble)
 */

#define TWINE_BLOCK_SIZE  8
#define TWINE_KEY_SIZE   16
#define TWINE_ROUNDS     36

typedef struct {
    uint8_t rk[TWINE_ROUNDS][8];  /* 每轮 8 个 nibble 轮密钥 */
} twine_ctx_t;

void twine_basic_init(twine_ctx_t *ctx, const uint8_t key[TWINE_KEY_SIZE]);
void twine_basic_encrypt(const twine_ctx_t *ctx, const uint8_t in[8], uint8_t out[8]);
void twine_basic_decrypt(const twine_ctx_t *ctx, const uint8_t in[8], uint8_t out[8]);

void twine_ttable_init(twine_ctx_t *ctx, const uint8_t key[TWINE_KEY_SIZE]);
void twine_ttable_encrypt(const twine_ctx_t *ctx, const uint8_t in[8], uint8_t out[8]);
void twine_ttable_decrypt(const twine_ctx_t *ctx, const uint8_t in[8], uint8_t out[8]);

void twine_shuffle_init(twine_ctx_t *ctx, const uint8_t key[TWINE_KEY_SIZE]);
void twine_shuffle_encrypt(const twine_ctx_t *ctx, const uint8_t in[8], uint8_t out[8]);
void twine_shuffle_decrypt(const twine_ctx_t *ctx, const uint8_t in[8], uint8_t out[8]);

#ifdef __cplusplus
}
#endif

#endif /* TWINE_H */
