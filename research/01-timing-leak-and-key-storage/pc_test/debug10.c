#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"
#include "k512_m5_testdata.h"

static int popcount8(uint8_t x){int c=0; while(x){c+=x&1;x>>=1;} return c;}

/* SAFE (non-aliased) cbd3/cbd2: snapshot input bytes to a local temp BEFORE writing output. */
static void cbd3_safe(void){
    uint8_t tmp[192];
    memcpy(tmp, GB_SQZBUF, 192);
    for(int i=0;i<64;i++){
        uint32_t t=(uint32_t)tmp[3*i]|((uint32_t)tmp[3*i+1]<<8)|((uint32_t)tmp[3*i+2]<<16);
        for(int j=0;j<4;j++){
            uint8_t g=(uint8_t)((t>>(6*j))&0x3F);
            g_b[4*i+j] = (int16_t)(popcount8(g&0x07) - popcount8(g>>3));
        }
    }
}
static void cbd2_safe(void){
    uint8_t tmp[128];
    memcpy(tmp, GB_SQZBUF, 128);
    for(int i=0;i<64;i++){
        uint16_t t=(uint16_t)tmp[2*i]|((uint16_t)tmp[2*i+1]<<8);
        for(int j=0;j<4;j++){
            uint8_t g=(uint8_t)((t>>(4*j))&0xF);
            g_b[4*i+j] = (int16_t)(popcount8(g&0x3) - popcount8(g>>2));
        }
    }
}
static void gen_sp_poly_safe(const uint8_t sigma[32], uint8_t nonce){
    uint8_t *extkey = GB_SQZBUF;
    memcpy(extkey, sigma, 32); extkey[32]=nonce;
    keccak_absorb_raw(GB_KECCAK, SHAKE256_RATE, extkey, 33, 0x1F);
    keccak_squeeze_raw(GB_SQZBUF, 2, GB_KECCAK, SHAKE256_RATE);
    cbd3_safe();
}
static void gen_ep_poly_safe(const uint8_t sigma[32], uint8_t nonce){
    uint8_t *extkey = GB_SQZBUF;
    memcpy(extkey, sigma, 32); extkey[32]=nonce;
    keccak_absorb_raw(GB_KECCAK, SHAKE256_RATE, extkey, 33, 0x1F);
    keccak_squeeze_raw(GB_SQZBUF, 1, GB_KECCAK, SHAKE256_RATE);
    cbd2_safe();
}

/* Re-derive enc/dec using the SAFE cbd (copy of k512_stream_enc/dec with gen_sp/ep_poly_safe) */
static void stream_enc_safe(const uint8_t *pk_pgm, const uint8_t msg[32], const uint8_t coins[32]){
    int i,j;
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K512_K*K512_POLYBYTES);
    for(i=0;i<K512_K;i++){
        memset(g_c,0,sizeof(g_c));
        for(j=0;j<K512_K;j++){
            gen_matrix_poly((uint8_t)i,(uint8_t)j,pub_seed_pgm);
            gen_sp_poly_safe(coins,(uint8_t)j);
            ntt_fwd(g_b); poly_reduce(g_b);
            basemul_acc(g_c,g_a,g_b);
        }
        poly_reduce(g_c); ntt_inv(g_c);
        gen_ep_poly_safe(coins,(uint8_t)(K512_K+i));
        for(j=0;j<256;j++) g_c[j]+=g_b[j];
        poly_reduce(g_c);
        compress_u_to_eeprom(g_c, i*320);
    }
    memset(g_c,0,sizeof(g_c));
    for(j=0;j<K512_K;j++){
        poly_from_pgm(g_a, pk_pgm + (uint16_t)((unsigned int)j*K512_POLYBYTES));
        gen_sp_poly_safe(coins,(uint8_t)j);
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c,g_a,g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    gen_ep_poly_safe(coins,(uint8_t)(2*K512_K));
    for(j=0;j<256;j++) g_c[j]+=g_b[j];
    poly_frommsg(g_a,msg);
    for(j=0;j<256;j++) g_c[j]+=g_a[j];
    poly_reduce(g_c);
    compress_v_to_eeprom(g_c,640);
}

int main(void){
    uint8_t coins[32]; memset(coins,0x11,32);
    uint8_t m[32]; memcpy(m,m_kem,32);
    memset(host_eeprom,0,sizeof(host_eeprom));

    stream_enc_safe(pk_pgm, m, coins);
    uint8_t m2[32];
    k512_stream_dec(sk_pgm, m2);   // dec doesn't call cbd at all, unaffected -- real dec is fine to reuse

    printf("SAFE cbd, full EEPROM pipeline, m match: %d\n", memcmp(m,m2,32)==0);
    int agree=0;
    for(int i=0;i<32;i++){ uint8_t x=m[i]^m2[i]; for(int b=0;b<8;b++) if(!((x>>b)&1)) agree++; }
    printf("bit agreement: %d/256\n", agree);
    return 0;
}
