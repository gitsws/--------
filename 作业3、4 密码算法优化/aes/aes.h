#ifndef AES_H
#define AES_H

#include "../common/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ================================================================
 * AES 上下文
 * ================================================================ */
typedef struct {
    uint32_t rk[AES_MAX_RK_WORDS];  /* 轮密钥 (4*(Nr+1) words) */
    uint8_t  nr;                     /* 轮数: 10/12/14 */
} aes_ctx_t;

/* ================================================================
 * T-table 实现 API
 * ================================================================ */
void aes_ttable_init(aes_ctx_t *ctx, const uint8_t *key, int key_len);
void aes_ttable_encrypt(const aes_ctx_t *ctx, const uint8_t in[AES_BLOCK_SIZE],
                         uint8_t out[AES_BLOCK_SIZE]);
void aes_ttable_decrypt(const aes_ctx_t *ctx, const uint8_t in[AES_BLOCK_SIZE],
                         uint8_t out[AES_BLOCK_SIZE]);

/* ================================================================
 * Shuffle (SSSE3) 实现 API
 * ================================================================ */
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
void aes_shuffle_init(aes_ctx_t *ctx, const uint8_t *key, int key_len);
void aes_shuffle_encrypt(const aes_ctx_t *ctx,
                          const uint8_t in[AES_BLOCK_SIZE],
                          uint8_t out[AES_BLOCK_SIZE]);
void aes_shuffle_decrypt(const aes_ctx_t *ctx,
                          const uint8_t in[AES_BLOCK_SIZE],
                          uint8_t out[AES_BLOCK_SIZE]);
#endif

/* ================================================================
 * AES-NI 实现 API
 * ================================================================ */
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
/* 单块 */
void aes_ni_encrypt(const aes_ctx_t *ctx,
                     const uint8_t in[AES_BLOCK_SIZE],
                     uint8_t out[AES_BLOCK_SIZE]);
void aes_ni_decrypt(const aes_ctx_t *ctx,
                     const uint8_t in[AES_BLOCK_SIZE],
                     uint8_t out[AES_BLOCK_SIZE]);

/* VAES-256: 2块并行 */
void aes_ni256_encrypt_2blocks(const aes_ctx_t *ctx,
                                const uint8_t in[2 * AES_BLOCK_SIZE],
                                uint8_t out[2 * AES_BLOCK_SIZE]);

/* VAES-512: 4块并行 */
void aes_ni512_encrypt_4blocks(const aes_ctx_t *ctx,
                                const uint8_t in[4 * AES_BLOCK_SIZE],
                                uint8_t out[4 * AES_BLOCK_SIZE]);

/* 密钥扩展 (AES-NI辅助) */
void aes_ni_keyexp(aes_ctx_t *ctx, const uint8_t *key, int key_len);
#endif

/* ================================================================
 * CTR 模式 API
 * ================================================================ */
typedef struct {
    aes_ctx_t aes_ctx;
    uint8_t   ctr[AES_BLOCK_SIZE];  /* 当前计数器值 */
    uint8_t   ks_buf[AES_BLOCK_SIZE]; /* 密钥流缓冲 */
    size_t    ks_pos;                /* 缓冲区位置 */
} aes_ctr_ctx_t;

void aes_ctr_init(aes_ctr_ctx_t *ctx, const uint8_t *key, int key_len,
                  const uint8_t iv[AES_BLOCK_SIZE]);
void aes_ctr_crypt(aes_ctr_ctx_t *ctx, const uint8_t *in, uint8_t *out,
                   size_t len);
void aes_ctr_increment(uint8_t ctr[AES_BLOCK_SIZE]);

/* ================================================================
 * GCM 模式 API
 * ================================================================ */
typedef struct {
    aes_ctx_t  aes_ctx;
    uint8_t    H[AES_BLOCK_SIZE];       /* GHASH子密钥 */
    uint8_t    Y[AES_BLOCK_SIZE];       /* GHASH累加器 */
    uint8_t    EK_Y0[AES_BLOCK_SIZE];   /* E_K(J0) 用于计算tag */
    uint8_t    J0[AES_BLOCK_SIZE];      /* 初始计数器 */
    uint64_t   len_aad;                 /* AAD长度 (bits) */
    uint64_t   len_ct;                  /* 密文长度 (bits) */
} aes_gcm_ctx_t;

/* GCM初始化: key + IV (推荐12字节IV) */
void aes_gcm_init(aes_gcm_ctx_t *ctx, const uint8_t *key, int key_len,
                  const uint8_t *iv, size_t iv_len);

/* 处理AAD (可在加密前多次调用) */
void aes_gcm_update_aad(aes_gcm_ctx_t *ctx, const uint8_t *aad, size_t aad_len);

/* GCM加密 (可多次调用) */
void aes_gcm_encrypt(aes_gcm_ctx_t *ctx, const uint8_t *plaintext,
                      uint8_t *ciphertext, size_t len);

/* GCM解密 (可多次调用) */
void aes_gcm_decrypt(aes_gcm_ctx_t *ctx, const uint8_t *ciphertext,
                      uint8_t *plaintext, size_t len);

/* 生成认证标签 (16字节) */
void aes_gcm_finalize(aes_gcm_ctx_t *ctx, uint8_t tag[16]);

#ifdef __cplusplus
}
#endif

#endif /* AES_H */
