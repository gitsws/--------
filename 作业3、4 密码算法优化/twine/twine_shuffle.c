#include "twine.h"

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <x86intrin.h>

static const uint8_t SBOX[16] = {
    0xC,0x0,0xF,0xA,0x2,0xB,0x9,0x5,0x8,0x3,0xD,0x7,0x1,0xE,0x6,0x4
};
static const uint8_t SBOX_INV[16] = {
    0x1,0xC,0x4,0x9,0xF,0x7,0xE,0xB,0x8,0x6,0x3,0x5,0x0,0xA,0xD,0x2
};
static const int SHUFFLE[16] = {5,0,1,4,7,12,3,8,13,6,9,2,15,10,11,14};
static int SHUFFLE_INV[16];
static uint8_t ALIGNED(16) sbox_vec[16], sbox_inv_vec[16];
static int ready=0;

static void init_tables(void)
{
    if(ready)return;
    for(int i=0;i<16;i++){
        SHUFFLE_INV[SHUFFLE[i]]=i;
        sbox_vec[i]=SBOX[i];
        sbox_inv_vec[i]=SBOX_INV[i];
    }
    ready=1;
}

static ALWAYS_INLINE uint8_t get_nib(const uint8_t b[8],int i){return (b[i/2]>>((i%2)*4))&0xF;}
static ALWAYS_INLINE void set_nib(uint8_t b[8],int i,uint8_t v){int idx=i/2,sh=(i%2)*4;b[idx]=(b[idx]&~(0xF<<sh))|((v&0xF)<<sh);}

/* PSHUFB 加速 4-bit S-box: 8 nibbles 同时查表 */
static ALWAYS_INLINE __m128i twine_sbox_pshufb(__m128i nibbles, __m128i sv)
{
    return _mm_shuffle_epi8(sv, nibbles);
}

void twine_shuffle_init(twine_ctx_t *ctx, const uint8_t key[TWINE_KEY_SIZE])
    { twine_basic_init(ctx,key); init_tables(); }

void twine_shuffle_encrypt(const twine_ctx_t *ctx, const uint8_t in[8], uint8_t out[8])
{
    init_tables();
    uint8_t b[8]; memcpy(b,in,8);
    __m128i sv=_mm_load_si128((const __m128i*)sbox_vec);

    for(int r=0;r<TWINE_ROUNDS;r++){
        /* Gather 8 odd nibbles into XMM register for PSHUFB */
        uint8_t nibs[16];
        for(int i=0;i<8;i++) nibs[i]=get_nib(b,i*2+1);
        __m128i nv=_mm_loadu_si128((const __m128i*)nibs);
        nv=twine_sbox_pshufb(nv,sv);
        _mm_storeu_si128((__m128i*)nibs,nv);
        for(int i=0;i<8;i++) set_nib(b,i*2+1,nibs[i]&0xF);
        /* XOR round key */
        for(int i=0;i<8;i++) set_nib(b,i*2,get_nib(b,i*2)^ctx->rk[r][i]);
        /* Shuffle */
        uint8_t t[8];memcpy(t,b,8);
        for(int i=0;i<16;i++) set_nib(b,i,get_nib(t,SHUFFLE[i]));
    }
    memcpy(out,b,8);
}

void twine_shuffle_decrypt(const twine_ctx_t *ctx, const uint8_t in[8], uint8_t out[8])
{
    init_tables();
    uint8_t b[8]; memcpy(b,in,8);
    __m128i svinv=_mm_load_si128((const __m128i*)sbox_inv_vec);

    for(int r=TWINE_ROUNDS-1;r>=0;r--){
        uint8_t t[8];memcpy(t,b,8);
        for(int i=0;i<16;i++) set_nib(b,i,get_nib(t,SHUFFLE_INV[i]));
        for(int i=0;i<8;i++) set_nib(b,i*2,get_nib(b,i*2)^ctx->rk[r][i]);
        uint8_t nibs[16];
        for(int i=0;i<8;i++) nibs[i]=get_nib(b,i*2+1);
        __m128i nv=_mm_loadu_si128((const __m128i*)nibs);
        nv=twine_sbox_pshufb(nv,svinv);
        _mm_storeu_si128((__m128i*)nibs,nv);
        for(int i=0;i<8;i++) set_nib(b,i*2+1,nibs[i]&0xF);
    }
    memcpy(out,b,8);
}

#else
void twine_shuffle_init(twine_ctx_t *ctx, const uint8_t key[TWINE_KEY_SIZE])
    { twine_basic_init(ctx,key); }
void twine_shuffle_encrypt(const twine_ctx_t *ctx, const uint8_t in[8], uint8_t out[8])
    { twine_basic_encrypt(ctx,in,out); }
void twine_shuffle_decrypt(const twine_ctx_t *ctx, const uint8_t in[8], uint8_t out[8])
    { twine_basic_decrypt(ctx,in,out); }
#endif
