#ifndef GIFT_H
#define GIFT_H

#include "../common/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* GIFT-128-128 轻量级分组密码
 * 128-bit 块, 128-bit 密钥, 40 轮
 * SubCells (4-bit S-box) + PermBits + AddRoundKey + AddConstant
 */

#define GIFT_BLOCK_SIZE 16
#define GIFT_KEY_SIZE   16
#define GIFT_ROUNDS     40

typedef struct {
    uint32_t rk[GIFT_ROUNDS][4];  /* 轮密钥, 每轮 128-bit */
} gift_ctx_t;

/* ---- 基本实现 ---- */
void gift_basic_init(gift_ctx_t *ctx, const uint8_t key[GIFT_KEY_SIZE]);
void gift_basic_encrypt(const gift_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void gift_basic_decrypt(const gift_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);

/* ---- T-table 优化 ---- */
void gift_ttable_init(gift_ctx_t *ctx, const uint8_t key[GIFT_KEY_SIZE]);
void gift_ttable_encrypt(const gift_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void gift_ttable_decrypt(const gift_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);

/* ---- PSHUFB Shuffle 优化 ---- */
void gift_shuffle_init(gift_ctx_t *ctx, const uint8_t key[GIFT_KEY_SIZE]);
void gift_shuffle_encrypt(const gift_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void gift_shuffle_decrypt(const gift_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);

#ifdef __cplusplus
}
#endif

#endif /* GIFT_H */
