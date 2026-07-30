#ifndef SM3_H
#define SM3_H

#include "../common/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ================================================================
 * SM3 密码杂凑算法 (GM/T 0004-2012)
 *
 * 输入: 任意长度消息
 * 输出: 256-bit (32-byte) 哈希值
 * 块大小: 512-bit (64-byte)
 * ================================================================ */

/* ---- SM3 上下文 ---- */
typedef struct {
    uint8_t  digest[SM3_DIGEST_SIZE];  /* 当前哈希状态 (256-bit, 8×32-bit) */
    uint8_t  block[SM3_BLOCK_SIZE];    /* 消息块缓冲 */
    uint64_t msg_len_bits;             /* 已处理消息长度 (bits) */
    size_t   buf_len;                  /* 缓冲区中的字节数 */
} sm3_ctx_t;

/* ================================================================
 * 基线实现 (纯C, 通用寄存器)
 * ================================================================ */
void sm3_baseline_init(sm3_ctx_t *ctx);
void sm3_baseline_update(sm3_ctx_t *ctx, const uint8_t *data, size_t len);
void sm3_baseline_final(sm3_ctx_t *ctx, uint8_t digest[SM3_DIGEST_SIZE]);

/* 便捷: 一次性哈希 */
void sm3_baseline_hash(const uint8_t *data, size_t len,
                        uint8_t digest[SM3_DIGEST_SIZE]);

/* ================================================================
 * AVX2 优化实现 (x86, 8路并行)
 * ================================================================ */
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
void sm3_avx2_init(sm3_ctx_t *ctx);
void sm3_avx2_update(sm3_ctx_t *ctx, const uint8_t *data, size_t len);
void sm3_avx2_final(sm3_ctx_t *ctx, uint8_t digest[SM3_DIGEST_SIZE]);

/* 8路并行批量哈希 (适用于8个独立消息同时计算) */
void sm3_avx2_hash_batch(const uint8_t **msgs, const size_t *lens,
                          uint8_t digests[][SM3_DIGEST_SIZE], int count);
#endif

/* ================================================================
 * ARM64 NEON 优化实现 (4路并行)
 * ================================================================ */
#if defined(__aarch64__) || defined(__ARM_NEON)
void sm3_neon_init(sm3_ctx_t *ctx);
void sm3_neon_update(sm3_ctx_t *ctx, const uint8_t *data, size_t len);
void sm3_neon_final(sm3_ctx_t *ctx, uint8_t digest[SM3_DIGEST_SIZE]);

void sm3_neon_hash_batch(const uint8_t **msgs, const size_t *lens,
                          uint8_t digests[][SM3_DIGEST_SIZE], int count);
#endif

#ifdef __cplusplus
}
#endif

#endif /* SM3_H */
