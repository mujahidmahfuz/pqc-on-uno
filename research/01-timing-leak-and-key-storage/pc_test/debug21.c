// Trace error magnitude with GOLDEN (correct) CBD, real (not zero) noise.
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"

static int popcount8(uint8_t x){int c=0; while(x){c+=x&1;x>>=1;} return c;}

static void gen_sp_poly_golden(const uint8_t sigma[32], uint8_t nonce) {
    uint8_t extkey[33]; memcpy(extkey, sigma, 32); extkey[32] = nonce;
    uint64_t s[25]; keccak_absorb_raw(s, SHAKE256_RATE, extkey, 33, 0x1F);
    uint8_t clean[272]; keccak_squeeze_raw(clean, 2, s, SHAKE256_RATE);
    for (int i = 0; i < 64; i++) {
        uint32_t t = (uint32_t)clean[3*i] | ((uint32_t)clean[3*i+1]<<8) | ((uint32_t)clean[3*i+2]<<16);
        for (int j = 0; j < 4; j++) {
            uint8_t g=(uint8_t)((t>>(6*j))&0x3F);
            g_b[4*i+j] = (int16_t)(popcount8(g&0x07) - popcount8(g>>3));
        }
    }
}
static void gen_ep_poly_golden(const uint8_t sigma[32], uint8_t nonce) {
    uint8_t extkey[33]; memcpy(extkey, sigma, 32); extkey[32] = nonce;
    uint64_t s[25]; keccak_absorb_raw(s, SHAKE256_RATE, extkey, 33, 0x1F);
    uint8_t clean[136]; keccak_squeeze_raw(clean, 1, s, SHAKE256_RATE);
    for (int i = 0; i < 64; i++) {
        uint16_t t = (uint16_t)clean[2*i] | ((uint16_t)clean[2*i+1]<<8);
        for (int j = 0; j < 4; j++) {
            uint8_t g=(uint8_t)((t>>(4*j))&0xF);
            g_b[4*i+j] = (int16_t)(popcount8(g&0x3) - popcount8(g>>2));
        }
    }
}

#include "k512_m5_testdata.h"

int main(void){
    uint8_t coins[32]; memset(coins, 0x11, 32);
    uint8_t m[32]; memcpy(m, m_kem, 32);
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K512_K * K512_POLYBYTES);

    // replicate k512_stream_enc but with GOLDEN sp/ep and print sp/ep magnitude stats
    int sp_min=999, sp_max=-999, ep_min=999, ep_max=-999;
    int16_t u[K512_K][256];
    for (int i=0;i<K512_K;i++){
        memset(g_c,0,sizeof(g_c));
        for (int j=0;j<K512_K;j++){
            gen_matrix_poly((uint8_t)i,(uint8_t)j,pub_seed_pgm);
            gen_sp_poly_golden(coins,(uint8_t)j);
            for(int k=0;k<256;k++){ if(g_b[k]<sp_min)sp_min=g_b[k]; if(g_b[k]>sp_max)sp_max=g_b[k]; }
            ntt_fwd(g_b); poly_reduce(g_b);
            basemul_acc(g_c,g_a,g_b);
        }
        poly_reduce(g_c); ntt_inv(g_c);
        gen_ep_poly_golden(coins,(uint8_t)(K512_K+i));
        for(int k=0;k<256;k++){ if(g_b[k]<ep_min)ep_min=g_b[k]; if(g_b[k]>ep_max)ep_max=g_b[k]; }
        for(int j=0;j<256;j++) g_c[j]+=g_b[j];
        poly_reduce(g_c);
        memcpy(u[i], g_c, sizeof(g_c));
    }
    printf("sp range: [%d,%d]  ep range: [%d,%d]  (expect within [-3,3])\n", sp_min,sp_max,ep_min,ep_max);

    int16_t v[256];
    memset(g_c,0,sizeof(g_c));
    for(int j=0;j<K512_K;j++){
        poly_from_pgm(g_a, pk_pgm + (uint16_t)((unsigned int)j*K512_POLYBYTES));
        gen_sp_poly_golden(coins,(uint8_t)j);
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c,g_a,g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    gen_ep_poly_golden(coins,(uint8_t)(2*K512_K));
    for(int j=0;j<256;j++) g_c[j]+=g_b[j];
    poly_frommsg(g_a,m);
    for(int j=0;j<256;j++) g_c[j]+=g_a[j];
    poly_reduce(g_c);
    memcpy(v,g_c,sizeof(g_c));

    int16_t acc[256]; memset(acc,0,sizeof(acc));
    for(int i=0;i<K512_K;i++){
        int16_t uu[256]; memcpy(uu,u[i],sizeof(uu));
        ntt_fwd(uu); poly_reduce(uu);
        poly_from_pgm(g_a, sk_pgm + (uint16_t)((unsigned int)i*K512_POLYBYTES));
        basemul_acc(acc, g_a, uu);
    }
    poly_reduce(acc); ntt_inv(acc);
    int16_t mp[256];
    for(int i=0;i<256;i++) mp[i]=v[i]-acc[i];
    poly_reduce(mp);

    int maxerr=0;
    for(int i=0;i<256;i++){
        int16_t x = mp[i] % K512_Q; if(x<0) x+=K512_Q;
        int d0 = x; int dQ2 = (x>K512_Q/2)? x-K512_Q/2 : K512_Q/2-x;
        int e = d0<dQ2? d0:dQ2;
        if(e>maxerr) maxerr=e;
    }
    printf("max decode error magnitude (need < ~Q/4=832 to decode correctly): %d\n", maxerr);
    return 0;
}
