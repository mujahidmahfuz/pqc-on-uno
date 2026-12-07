// Same multi-trial test but with the OLD (pre-NW-4, self-aliasing) cbd
// reintroduced, to see if IT was reliable or also only lucky on one vector.
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#define gen_sp_poly gen_sp_poly_NEW
#define gen_ep_poly gen_ep_poly_NEW
#define cbd3_inplace cbd3_inplace_NEW
#define cbd2_inplace cbd2_inplace_NEW
#include "../src/k512_kem.c"
#undef gen_sp_poly
#undef gen_ep_poly
#undef cbd3_inplace
#undef cbd2_inplace

static void cbd3_inplace_OLD(void) {
    uint8_t *buf = GB_SQZBUF;
    int16_t *r   = g_b;
    for (int i = 0; i < 64; i++) {
        uint32_t t = (uint32_t)buf[3*i] | ((uint32_t)buf[3*i+1]<<8) | ((uint32_t)buf[3*i+2]<<16);
        for (int j = 0; j < 4; j++) {
            uint8_t g = (uint8_t)((t >> (6*j)) & 0x3F);
            int16_t a = __builtin_popcount(g & 0x07);
            int16_t bv = __builtin_popcount(g >> 3);
            r[4*i+j] = a - bv;
        }
    }
}
static void cbd2_inplace_OLD(void) {
    uint8_t *buf = GB_SQZBUF;
    int16_t *r   = g_b;
    for (int i = 0; i < 64; i++) {
        uint16_t t = (uint16_t)buf[2*i] | ((uint16_t)buf[2*i+1]<<8);
        for (int j = 0; j < 4; j++) {
            uint8_t g = (uint8_t)((t >> (4*j)) & 0xF);
            int16_t a = __builtin_popcount(g & 0x3);
            int16_t bv = __builtin_popcount(g >> 2);
            r[4*i+j] = a - bv;
        }
    }
}
static void gen_sp_poly(const uint8_t sigma[32], uint8_t nonce) {
    uint8_t *extkey = GB_SQZBUF;
    memcpy(extkey, sigma, 32);
    extkey[32] = nonce;
    keccak_absorb_raw(GB_KECCAK, SHAKE256_RATE, extkey, 33, 0x1F);
    keccak_squeeze_raw(GB_SQZBUF, 2, GB_KECCAK, SHAKE256_RATE);
    cbd3_inplace_OLD();
}
static void gen_ep_poly(const uint8_t sigma[32], uint8_t nonce) {
    uint8_t *extkey = GB_SQZBUF;
    memcpy(extkey, sigma, 32);
    extkey[32] = nonce;
    keccak_absorb_raw(GB_KECCAK, SHAKE256_RATE, extkey, 33, 0x1F);
    keccak_squeeze_raw(GB_SQZBUF, 1, GB_KECCAK, SHAKE256_RATE);
    cbd2_inplace_OLD();
}

#include "k512_m5_testdata.h"

int main(void){
    for (int trial = 0; trial < 8; trial++) {
        uint8_t m[32], K_enc[32], K_dec[32];
        for (int i=0;i<32;i++) m[i]=(uint8_t)(trial*37+i*7+3);
        memset(host_eeprom, 0, sizeof(host_eeprom));
        k512_kem_enc(pk_pgm, H_pk_pgm, m, K_enc);
        uint8_t r = k512_kem_dec(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, K_dec);
        printf("trial %d: ret=%u match=%d\n", trial, r, memcmp(K_enc,K_dec,32)==0);
    }
    return 0;
}
