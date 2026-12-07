// GOLDEN reference: gen_sp_poly/gen_ep_poly use entirely SEPARATE (non-g_b)
// scratch for their squeeze output -- impossible on AVR (no spare RAM), but
// useful here to isolate whether the full-pipeline failure is really about
// GB_CBD3_BUF/TMP placement, or something else entirely.
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#define gen_sp_poly gen_sp_poly_ORIG
#define gen_ep_poly gen_ep_poly_ORIG
#include "../src/k512_kem.c"
#undef gen_sp_poly
#undef gen_ep_poly

static int popcount8(uint8_t x){int c=0; while(x){c+=x&1;x>>=1;} return c;}

static void gen_sp_poly(const uint8_t sigma[32], uint8_t nonce) {
    uint8_t extkey[33];
    memcpy(extkey, sigma, 32);
    extkey[32] = nonce;
    uint64_t s[25];
    keccak_absorb_raw(s, SHAKE256_RATE, extkey, 33, 0x1F);
    uint8_t clean[272];
    keccak_squeeze_raw(clean, 2, s, SHAKE256_RATE);
    for (int i = 0; i < 64; i++) {
        uint32_t t = (uint32_t)clean[3*i] | ((uint32_t)clean[3*i+1]<<8) | ((uint32_t)clean[3*i+2]<<16);
        for (int j = 0; j < 4; j++) {
            uint8_t g=(uint8_t)((t>>(6*j))&0x3F);
            g_b[4*i+j] = (int16_t)(popcount8(g&0x07) - popcount8(g>>3));
        }
    }
}

static void gen_ep_poly(const uint8_t sigma[32], uint8_t nonce) {
    uint8_t extkey[33];
    memcpy(extkey, sigma, 32);
    extkey[32] = nonce;
    uint64_t s[25];
    keccak_absorb_raw(s, SHAKE256_RATE, extkey, 33, 0x1F);
    uint8_t clean[136];
    keccak_squeeze_raw(clean, 1, s, SHAKE256_RATE);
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
    uint8_t K_enc[32], K_dec[32], m[32];
    memcpy(m, m_kem, 32);
    memset(host_eeprom, 0, sizeof(host_eeprom));
    k512_kem_enc(pk_pgm, H_pk_pgm, m, K_enc);
    uint8_t r0 = k512_kem_dec(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, K_dec);
    printf("GOLDEN (fully non-aliased CBD): valid ret=%u K match=%d\n", r0, memcmp(K_enc, K_dec, 32) == 0);
    return 0;
}
