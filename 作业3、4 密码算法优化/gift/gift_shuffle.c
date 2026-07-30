#include "gift.h"

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <x86intrin.h>

static const uint8_t SBOX[16] = {
    0x1, 0xa, 0x4, 0xc, 0x6, 0xf, 0x3, 0x9,
    0x2, 0xd, 0xb, 0x7, 0x5, 0x0, 0x8, 0xe
};
static const uint8_t SBOX_INV[16] = {
    13, 0, 8, 6, 2, 12, 4, 11, 14, 7, 1, 10, 3, 9, 15, 5
};

/* PSHUFB S-box表: 16字节, lo nibble直接查表 */
static uint8_t ALIGNED(16) sbox_vec[16], sbox_inv_vec[16];
/* 位排列相关 */
static int perm[128], perm_inv[128];
/* 简化: 复用 basic.c 的排列逻辑, PSHUFB加速S-box */
static int ready = 0;

static void init(void)
{
    if (ready) return;
    for (int i = 0; i < 16; i++) {
        sbox_vec[i] = SBOX[i];
        sbox_inv_vec[i] = SBOX_INV[i];
    }
    for (int i = 0; i < 128; i++) {
        int a = i/16, b = (i%16)/4, c = i%4;
        int p = 4*a + 16*((3*b + c)%4) + c;
        perm[i] = p;
        perm_inv[p] = i;
    }
    ready = 1;
}

/* PSHUFB SubCells: 16 nibbles per call */
static ALWAYS_INLINE void sub_cells_simd_core(uint32_t s[4], const __m128i sv)
{
    for (int w = 0; w < 4; w++) {
        __m128i v  = _mm_set1_epi32((int)s[w]);
        __m128i lo = _mm_and_si128(v, _mm_set1_epi8(0x0F));
        __m128i hi = _mm_and_si128(_mm_srli_epi32(v, 4), _mm_set1_epi8(0x0F));
        __m128i r_lo = _mm_shuffle_epi8(sv, lo);
        s[w] = (uint32_t)_mm_extract_epi32(r_lo, 0) & 0x0F0F0F0Fu;
        __m128i r_hi = _mm_shuffle_epi8(sv, hi);
        s[w] |= ((uint32_t)_mm_extract_epi32(r_hi, 0) & 0x0F0F0F0Fu) << 4;
    }
}

static ALWAYS_INLINE void sub_cells_simd(uint32_t s[4]) {
    sub_cells_simd_core(s, _mm_load_si128((const __m128i*)sbox_vec));
}
static ALWAYS_INLINE void sub_cells_inv_simd(uint32_t s[4]) {
    sub_cells_simd_core(s, _mm_load_si128((const __m128i*)sbox_inv_vec));
}

static void apply_perm(uint32_t s[4])
{
    uint32_t out[4] = {0};
    for (int i = 0; i < 128; i++) {
        int src = perm[i];
        if ((s[src/32] >> (src%32)) & 1)
            out[i/32] |= 1u << (i%32);
    }
    s[0]=out[0]; s[1]=out[1]; s[2]=out[2]; s[3]=out[3];
}

static void apply_perm_inv(uint32_t s[4])
{
    uint32_t out[4] = {0};
    for (int i = 0; i < 128; i++) {
        int src = perm_inv[i];
        if ((s[src/32] >> (src%32)) & 1)
            out[i/32] |= 1u << (i%32);
    }
    s[0]=out[0]; s[1]=out[1]; s[2]=out[2]; s[3]=out[3];
}

static uint32_t round_const(int r)
{
    uint32_t c = 1;
    c |= 1u << ((r*4+3)%32);
    return c;
}

void gift_shuffle_init(gift_ctx_t *ctx, const uint8_t key[GIFT_KEY_SIZE])
{
    init();
    uint32_t k[4];
    for (int i = 0; i < 4; i++)
        k[i] = load32_be(key + i*4);
    for (int r = 0; r < GIFT_ROUNDS; r++) {
        ctx->rk[r][0] = k[0] & 0xFFFF;
        ctx->rk[r][1] = 0;
        ctx->rk[r][2] = k[2] & 0xFFFF;
        ctx->rk[r][3] = 0;
        sub_cells_simd(k);
        apply_perm(k);
    }
}

void gift_shuffle_encrypt(const gift_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    uint32_t s[4];
    for (int i = 0; i < 4; i++)
        s[i] = load32_be(in + i*4);
    for (int r = 0; r < GIFT_ROUNDS; r++) {
        sub_cells_simd(s);
        apply_perm(s);
        s[0] ^= ctx->rk[r][0];
        s[2] ^= ctx->rk[r][2];
        s[3] ^= round_const(r);
    }
    for (int i = 0; i < 4; i++)
        store32_be(out + i*4, s[i]);
}

void gift_shuffle_decrypt(const gift_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    uint32_t s[4];
    for (int i = 0; i < 4; i++)
        s[i] = load32_be(in + i*4);
    for (int r = GIFT_ROUNDS-1; r >= 0; r--) {
        s[3] ^= round_const(r);
        s[0] ^= ctx->rk[r][0];
        s[2] ^= ctx->rk[r][2];
        apply_perm_inv(s);
        sub_cells_inv_simd(s);
    }
    for (int i = 0; i < 4; i++)
        store32_be(out + i*4, s[i]);
}

#else
void gift_shuffle_init(gift_ctx_t *ctx, const uint8_t key[GIFT_KEY_SIZE])
    { gift_basic_init(ctx, key); }
void gift_shuffle_encrypt(const gift_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
    { gift_basic_encrypt(ctx, in, out); }
void gift_shuffle_decrypt(const gift_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
    { gift_basic_decrypt(ctx, in, out); }
#endif
