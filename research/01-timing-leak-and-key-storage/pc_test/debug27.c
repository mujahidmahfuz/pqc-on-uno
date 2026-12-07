#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"

static int popcount8(uint8_t x){int c=0; while(x){c+=x&1;x>>=1;} return c;}
static void gen_sp_golden(const uint8_t sigma[32], uint8_t nonce, int16_t out[256]) {
    uint8_t extkey[33]; memcpy(extkey, sigma, 32); extkey[32] = nonce;
    uint64_t s[25]; keccak_absorb_raw(s, SHAKE256_RATE, extkey, 33, 0x1F);
    uint8_t clean[272]; keccak_squeeze_raw(clean, 2, s, SHAKE256_RATE);
    for (int i = 0; i < 64; i++) {
        uint32_t t = (uint32_t)clean[3*i] | ((uint32_t)clean[3*i+1]<<8) | ((uint32_t)clean[3*i+2]<<16);
        for (int j = 0; j < 4; j++) {
            uint8_t g=(uint8_t)((t>>(6*j))&0x3F);
            out[4*i+j] = (int16_t)(popcount8(g&0x07) - popcount8(g>>3));
        }
    }
}
static void schoolbook_mul_add(int32_t acc[256], const int16_t a[256], const int16_t b[256]) {
    for (int i = 0; i < 256; i++) {
        int32_t v = 0;
        for (int k = 0; k <= i; k++) v += (int32_t)a[k] * b[i-k];
        for (int k = i+1; k < 256; k++) v -= (int32_t)a[k] * b[256+i-k];
        acc[i] += v;
    }
}

#include "k512_m5_testdata.h"

int main(void){
    uint8_t coins[32]; memset(coins, 0x11, 32);
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K512_K * K512_POLYBYTES);

    int16_t At00[256], sp0[256];
    gen_matrix_poly(0, 0, pub_seed_pgm); memcpy(At00, g_a, sizeof(At00));
    gen_sp_golden(coins, 0, sp0);

    int32_t ref32[256]; memset(ref32,0,sizeof(ref32));
    schoolbook_mul_add(ref32, At00, sp0);
    int16_t ref[256];
    for (int i=0;i<256;i++){
        int32_t v = ref32[i] % K512_Q; if (v<0) v+=K512_Q; if (v>K512_Q/2) v-=K512_Q;
        ref[i]=(int16_t)v;
    }

    memset(g_c, 0, sizeof(g_c));
    gen_matrix_poly(0, 0, pub_seed_pgm);
    gen_sp_golden(coins, 0, g_b);
    // sanity: does g_b match sp0 right now?
    int presanity=0; for(int i=0;i<256;i++) if(g_b[i]!=sp0[i]) presanity++;
    printf("g_b vs sp0 before ntt: %d/256 differ\n", presanity);

    ntt_fwd(g_b); poly_reduce(g_b);
    basemul_acc(g_c, g_a, g_b);
    poly_reduce(g_c); ntt_inv(g_c); poly_reduce(g_c);

    int bad = 0;
    for (int i = 0; i < 256; i++) {
        int16_t c = g_c[i] % K512_Q; if (c<0) c+=K512_Q; if (c>K512_Q/2) c-=K512_Q;
        if (c != ref[i]) { bad++; if (bad<=8) printf("  i=%d ref=%d got=%d\n", i, ref[i], c); }
    }
    printf("single-term (j=0 only) mismatches: %d/256\n", bad);
    return 0;
}
