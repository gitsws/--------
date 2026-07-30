#include "twine.h"

/* TWINE 4-bit S-box */
static const uint8_t TWINE_S[16] = {
    0xC, 0x0, 0xF, 0xA, 0x2, 0xB, 0x9, 0x5,
    0x8, 0x3, 0xD, 0x7, 0x1, 0xE, 0x6, 0x4
};
static const uint8_t TWINE_S_INV[16] = {
    0x1, 0xC, 0x4, 0x9, 0xF, 0x7, 0xE, 0xB,
    0x8, 0x6, 0x3, 0x5, 0x0, 0xA, 0xD, 0x2
};

/* Nibble shuffle: Π_{TWINE} */
static const int SHUFFLE[16] = {5,0,1,4,7,12,3,8,13,6,9,2,15,10,11,14};
static int SHUFFLE_INV[16];

/* 64-bit 块访问辅助: nibble i = 块的第 i 个 4-bit */
static ALWAYS_INLINE uint8_t get_nib(const uint8_t b[8], int i)
    { return (b[i/2] >> ((i%2)*4)) & 0xF; }
static ALWAYS_INLINE void set_nib(uint8_t b[8], int i, uint8_t v)
    { int idx=i/2, sh=(i%2)*4; b[idx]=(b[idx]&~(0xF<<sh))|((v&0xF)<<sh); }

static void build_shuffle_inv(void)
{
    static int done=0;
    if(done)return;
    for(int i=0;i<16;i++) SHUFFLE_INV[SHUFFLE[i]]=i;
    done=1;
}

/* ---- 密钥扩展 (TWINE-128) ---- */
void twine_basic_init(twine_ctx_t *ctx, const uint8_t key[TWINE_KEY_SIZE])
{
    build_shuffle_inv();
    /* Key state: 32 nibbles = 16 bytes */
    uint8_t WK[16];
    for(int i=0;i<16;i++) WK[i]=key[i];

    for(int r=0;r<TWINE_ROUNDS;r++) {
        /* 提取轮密钥: nibbles at positions 1,3,4,6,13,15,17,24 */
        int rk_pos[8]={1,3,4,6,13,15,17,24};
        for(int i=0;i<8;i++)
            ctx->rk[r][i]=get_nib(WK,rk_pos[i]);

        /* 更新密钥: S-box at positions {0,2,4,6,8,10,12,14} */
        for(int i=0;i<8;i++) {
            int pos=i*2;
            uint8_t v=get_nib(WK,pos);
            set_nib(WK,pos,TWINE_S[v]);
        }
        /* 旋转: WK ← WK << 1 (nibble-wise circular shift left) */
        uint8_t first=get_nib(WK,0);
        uint8_t nxt[16];
        for(int i=0;i<31;i++)
            nxt[i]=get_nib(WK,i+1);
        nxt[31]=first;
        for(int i=0;i<32;i++)
            set_nib(WK,i,nxt[i]);
    }
}

/* ---- 轮函数 ---- */
static void twine_round_enc(uint8_t b[8], const uint8_t rk[8])
{
    /* S-box on odd nibbles: 1,3,5,7,9,11,13,15 */
    for(int i=0;i<8;i++) {
        int pos=i*2+1;
        set_nib(b,pos,TWINE_S[get_nib(b,pos)]);
    }
    /* XOR round key to even nibbles: 0,2,4,6,8,10,12,14 */
    for(int i=0;i<8;i++)
        set_nib(b,i*2,get_nib(b,i*2)^rk[i]);
    /* Shuffle */
    uint8_t t[8]; memcpy(t,b,8);
    for(int i=0;i<16;i++)
        set_nib(b,i,get_nib(t,SHUFFLE[i]));
}

static void twine_round_dec(uint8_t b[8], const uint8_t rk[8])
{
    /* 逆 Shuffle */
    uint8_t t[8]; memcpy(t,b,8);
    for(int i=0;i<16;i++)
        set_nib(b,i,get_nib(t,SHUFFLE_INV[i]));
    /* 逆 XOR round key */
    for(int i=0;i<8;i++)
        set_nib(b,i*2,get_nib(b,i*2)^rk[i]);
    /* 逆 S-box */
    for(int i=0;i<8;i++) {
        int pos=i*2+1;
        set_nib(b,pos,TWINE_S_INV[get_nib(b,pos)]);
    }
}

void twine_basic_encrypt(const twine_ctx_t *ctx, const uint8_t in[8], uint8_t out[8])
{
    uint8_t b[8]; memcpy(b,in,8);
    for(int r=0;r<TWINE_ROUNDS;r++) twine_round_enc(b,ctx->rk[r]);
    memcpy(out,b,8);
}

void twine_basic_decrypt(const twine_ctx_t *ctx, const uint8_t in[8], uint8_t out[8])
{
    uint8_t b[8]; memcpy(b,in,8);
    for(int r=TWINE_ROUNDS-1;r>=0;r--) twine_round_dec(b,ctx->rk[r]);
    memcpy(out,b,8);
}
