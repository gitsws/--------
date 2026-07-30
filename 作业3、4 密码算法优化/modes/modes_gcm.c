#include "modes.h"

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <x86intrin.h>
#endif

/* ================================================================
 * GCM: CTR 加密 + GHASH 认证 (GF(2^128))
 * ================================================================ */

/* ---- GHASH GF(2^128) 乘法 ---- */

#if defined(__x86_64__) && defined(__PCLMUL__)

/* PCLMULQDQ Karatsuba: 128×128→256, then fast reduction */
static void ghash_mul_pclmul(uint8_t result[16],
                              const uint8_t x[16], const uint8_t h[16])
{
    __m128i X = _mm_loadu_si128((const __m128i *)x);
    __m128i H = _mm_loadu_si128((const __m128i *)h);
    __m128i X_swap = _mm_shuffle_epi32(X, _MM_SHUFFLE(1,0,3,2));
    __m128i H_swap = _mm_shuffle_epi32(H, _MM_SHUFFLE(1,0,3,2));

    __m128i T1 = _mm_clmulepi64_si128(X, H, 0x00);
    __m128i T2 = _mm_clmulepi64_si128(X, H, 0x11);
    __m128i T3 = _mm_clmulepi64_si128(
        _mm_xor_si128(X, X_swap), _mm_xor_si128(H, H_swap), 0x00);

    __m128i mid = _mm_xor_si128(T3, _mm_xor_si128(T1, T2));
    __m128i PH  = _mm_xor_si128(T2, _mm_srli_si128(mid, 8));
    __m128i PL  = _mm_xor_si128(T1, _mm_slli_si128(mid, 8));

    /* Reduction: result = PL ⊕ PH·R mod P, R = 0x87 */
    __m128i red1  = _mm_clmulepi64_si128(PH, _mm_set_epi64x(0, 0x87), 0x00);
    __m128i res1  = _mm_xor_si128(PL, red1);
    __m128i hi8   = _mm_srli_si128(res1, 15);
    __m128i red2  = _mm_clmulepi64_si128(hi8, _mm_set_epi64x(0, 0x87), 0x00);
    __m128i final = _mm_xor_si128(res1, red2);

    _mm_storeu_si128((__m128i *)result, final);
}

#define ghash_mul ghash_mul_pclmul

#else /* software GF(2^128) */

static void ghash_mul_soft(uint8_t result[16],
                            const uint8_t x[16], const uint8_t h[16])
{
    uint64_t Z[2] = {0, 0};
    uint64_t V[2] = {
        load32_be(h)     | ((uint64_t)load32_be(h+4)  << 32),
        load32_be(h+8)   | ((uint64_t)load32_be(h+12) << 32)
    };
    for (int i = 0; i < 16; i++) {
        uint8_t xi = x[i];
        for (int bit = 0; bit < 8; bit++) {
            if (xi & (0x80 >> bit)) { Z[0] ^= V[0]; Z[1] ^= V[1]; }
            uint64_t carry = (V[0] & 1) ? 0xE100000000000000ULL : 0;
            V[0] = (V[0] >> 1) | (V[1] << 63);
            V[1] = (V[1] >> 1) ^ carry;
        }
    }
    store64_be(result,     Z[0]);
    store64_be(result + 8, Z[1]);
}

#define ghash_mul ghash_mul_soft

#endif

/* ---- GHASH 单块 ---- */
static void gcm_ghash_block(gcm_ctx_t *ctx, const uint8_t block[16])
{
    for (int i = 0; i < 16; i++) ctx->Y[i] ^= block[i];
    uint8_t tmp[16]; memcpy(tmp, ctx->Y, 16);
    ghash_mul(ctx->Y, tmp, ctx->H);
}

/* ---- CTR 递增 (big-endian 128-bit) ---- */
static void ctr_inc(uint8_t ctr[16])
{
    for (int i = 15; i >= 0; i--) {
        ctr[i]++;
        if (ctr[i] != 0) break;
    }
}

/* ---- GCM Init ---- */
void gcm_init(gcm_ctx_t *ctx, block_encrypt_fn encrypt, const void *cipher_ctx,
              const uint8_t *iv, size_t iv_len)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->encrypt    = encrypt;
    ctx->cipher_ctx = cipher_ctx;

    /* H = E_K(0^128) */
    uint8_t zeros[16] = {0};
    encrypt(cipher_ctx, zeros, ctx->H);

    /* J0: 96-bit IV → IV || 0^31 || 1;  otherwise GHASH(iv) */
    if (iv_len == 12) {
        memcpy(ctx->J0, iv, 12);
        ctx->J0[12] = ctx->J0[13] = ctx->J0[14] = 0;
        ctx->J0[15] = 1;
    } else {
        for (size_t i = 0; i + 16 <= iv_len; i += 16)
            gcm_ghash_block(ctx, iv + i);
        size_t rem = iv_len % 16;
        if (rem) {
            uint8_t pad[16] = {0};
            memcpy(pad, iv + iv_len - rem, rem);
            gcm_ghash_block(ctx, pad);
        }
        uint8_t lb[16] = {0};
        store64_be(lb + 8, (uint64_t)iv_len * 8);
        gcm_ghash_block(ctx, lb);
        memcpy(ctx->J0, ctx->Y, 16);
    }
    /* EK_Y0 = E_K(J0) */
    encrypt(cipher_ctx, ctx->J0, ctx->EK_Y0);
}

/* ---- AAD ---- */
void gcm_update_aad(gcm_ctx_t *ctx, const uint8_t *aad, size_t len)
{
    ctx->len_aad += (uint64_t)len * 8;
    for (size_t i = 0; i + 16 <= len; i += 16)
        gcm_ghash_block(ctx, aad + i);
    size_t rem = len % 16;
    if (rem) {
        uint8_t pad[16] = {0};
        memcpy(pad, aad + len - rem, rem);
        gcm_ghash_block(ctx, pad);
    }
}

/* ---- GCM Encrypt ---- */
void gcm_encrypt(gcm_ctx_t *ctx, const uint8_t *pt, uint8_t *ct, size_t len)
{
    ctx->len_ct += (uint64_t)len * 8;
    uint8_t ctr[16]; memcpy(ctr, ctx->J0, 16);
    ctr_inc(ctr);

    for (size_t i = 0; i < len; i += 16) {
        uint8_t ks[16];
        ctx->encrypt(ctx->cipher_ctx, ctr, ks);
        ctr_inc(ctr);
        size_t n = (len - i < 16) ? (len - i) : 16;
        for (size_t j = 0; j < n; j++) ct[i+j] = pt[i+j] ^ ks[j];
        if (n == 16) gcm_ghash_block(ctx, ct + i);
        else {
            uint8_t pad[16] = {0};
            memcpy(pad, ct + i, n);
            gcm_ghash_block(ctx, pad);
        }
    }
}

/* ---- GCM Decrypt ---- */
void gcm_decrypt(gcm_ctx_t *ctx, const uint8_t *ct, uint8_t *pt, size_t len)
{
    ctx->len_ct += (uint64_t)len * 8;
    uint8_t ctr[16]; memcpy(ctr, ctx->J0, 16);
    ctr_inc(ctr);

    for (size_t i = 0; i < len; i += 16) {
        size_t n = (len - i < 16) ? (len - i) : 16;
        if (n == 16) gcm_ghash_block(ctx, ct + i);
        else {
            uint8_t pad[16] = {0};
            memcpy(pad, ct + i, n);
            gcm_ghash_block(ctx, pad);
        }
        uint8_t ks[16];
        ctx->encrypt(ctx->cipher_ctx, ctr, ks);
        ctr_inc(ctr);
        for (size_t j = 0; j < n; j++) pt[i+j] = ct[i+j] ^ ks[j];
    }
}

/* ---- GCM Finalize (tag) ---- */
void gcm_finalize(gcm_ctx_t *ctx, uint8_t tag[16])
{
    uint8_t fb[16] = {0};
    store64_be(fb,     ctx->len_aad);
    store64_be(fb + 8, ctx->len_ct);
    gcm_ghash_block(ctx, fb);
    for (int i = 0; i < 16; i++)
        tag[i] = ctx->Y[i] ^ ctx->EK_Y0[i];
}
