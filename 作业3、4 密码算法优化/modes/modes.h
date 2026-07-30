#ifndef MODES_H
#define MODES_H

#include "../common/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 块密码抽象接口 */
typedef void (*block_encrypt_fn)(const void *ctx, const uint8_t *in, uint8_t *out);
typedef void (*block_decrypt_fn)(const void *ctx, const uint8_t *in, uint8_t *out);

/* ---- CTR 模式 (任意块大小) ---- */
typedef struct {
    block_encrypt_fn encrypt;
    const void *cipher_ctx;
    uint8_t counter[16];
    uint8_t ks_buf[16];
    size_t ks_pos;
    int block_size;
} ctr_ctx_t;

void ctr_init(ctr_ctx_t *ctx, block_encrypt_fn encrypt, const void *cipher_ctx,
              int block_size, const uint8_t *nonce, size_t nonce_len);
void ctr_crypt(ctr_ctx_t *ctx, const uint8_t *in, uint8_t *out, size_t len);

/* ---- GCM 模式 (仅128-bit块) ---- */
typedef struct {
    block_encrypt_fn encrypt;
    const void *cipher_ctx;
    uint8_t H[16];
    uint8_t Y[16];
    uint8_t J0[16];
    uint8_t EK_Y0[16];
    uint64_t len_aad;
    uint64_t len_ct;
} gcm_ctx_t;

void gcm_init(gcm_ctx_t *ctx, block_encrypt_fn encrypt, const void *cipher_ctx,
              const uint8_t *iv, size_t iv_len);
void gcm_update_aad(gcm_ctx_t *ctx, const uint8_t *aad, size_t len);
void gcm_encrypt(gcm_ctx_t *ctx, const uint8_t *pt, uint8_t *ct, size_t len);
void gcm_decrypt(gcm_ctx_t *ctx, const uint8_t *ct, uint8_t *pt, size_t len);
void gcm_finalize(gcm_ctx_t *ctx, uint8_t tag[16]);

/* ---- XTS 模式 (仅128-bit块, IEEE 1619) ---- */
typedef struct {
    block_encrypt_fn encrypt;
    block_decrypt_fn decrypt;
    const void *cipher_ctx1;  /* key1 */
    const void *cipher_ctx2;  /* key2 */
    uint8_t tweak[16];
} xts_ctx_t;

void xts_init(xts_ctx_t *ctx, block_encrypt_fn encrypt, block_decrypt_fn decrypt,
              const void *ctx1, const void *ctx2, const uint8_t *iv);
void xts_encrypt(xts_ctx_t *ctx, const uint8_t *pt, uint8_t *ct, size_t len);
void xts_decrypt(xts_ctx_t *ctx, const uint8_t *ct, uint8_t *pt, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* MODES_H */
