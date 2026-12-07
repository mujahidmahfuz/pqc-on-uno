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

#include "k512_m5_testdata.h"

int main(void){
    uint8_t coins[32]; memset(coins, 0x11, 32);
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K512_K * K512_POLYBYTES);

    // fresh standalone call
    gen_matrix_poly(0, 1, pub_seed_pgm);
    int16_t fresh[256]; memcpy(fresh, g_a, sizeof(fresh));

    // now do it in the SAME sequence as debug25's loop: j=0 first (matrix+sp+ntt+basemul), THEN j=1's matrix call
    memset(g_c, 0, sizeof(g_c));
    gen_matrix_poly(0, 0, pub_seed_pgm);
    int16_t sp0[256]; gen_sp_golden(coins, 0, sp0);
    memcpy(g_b, sp0, sizeof(sp0));
    ntt_fwd(g_b); poly_reduce(g_b);
    basemul_acc(g_c, g_a, g_b);

    gen_matrix_poly(0, 1, pub_seed_pgm);   // <-- the call under test, after prior activity
    int16_t after[256]; memcpy(after, g_a, sizeof(after));

    int bad = 0;
    for (int i = 0; i < 256; i++) if (fresh[i] != after[i]) { bad++; if (bad<=8) printf("  i=%d fresh=%d after=%d\n", i, fresh[i], after[i]); }
    printf("gen_matrix_poly(0,1) fresh vs after-prior-activity: %d/256 differ\n", bad);
    return 0;
}
