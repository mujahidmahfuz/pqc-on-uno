// Verify NW-4 fix (v2): cbd3_inplace/cbd2_inplace must match a clean,
// non-aliased reference computation exactly (0 mismatches), using the
// ACTUAL gen_sp_poly/gen_ep_poly call sequence (not a hand-placed snapshot).
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"

static int popcount8(uint8_t x){int c=0; while(x){c+=x&1;x>>=1;} return c;}

int main(void){
    uint8_t sigma[32]; memset(sigma, 0x42, 32);

    // ---- cbd3 (via the real gen_sp_poly path) ----
    {
        // Independently derive the SAME 192-byte SHAKE256 stream using the
        // library's own (correct, unmodified) absorb/squeeze primitives
        // into a CLEAN, non-aliased buffer, as the reference.
        uint64_t s[25];
        uint8_t extkey[33];
        memcpy(extkey, sigma, 32); extkey[32] = 7;
        keccak_absorb_raw(s, SHAKE256_RATE, extkey, 33, 0x1F);
        uint8_t clean[272];
        keccak_squeeze_raw(clean, 2, s, SHAKE256_RATE);

        int16_t ref[256];
        for (int i=0;i<64;i++){
            uint32_t t = (uint32_t)clean[3*i] | ((uint32_t)clean[3*i+1]<<8) | ((uint32_t)clean[3*i+2]<<16);
            for (int j=0;j<4;j++){
                uint8_t g=(uint8_t)((t>>(6*j))&0x3F);
                ref[4*i+j] = popcount8(g&0x07) - popcount8(g>>3);
            }
        }

        gen_sp_poly(sigma, 7);   // the real function under test

        int bad=0;
        for (int i=0;i<256;i++) if (g_b[i]!=ref[i]) bad++;
        printf("cbd3 (via gen_sp_poly, FIXED) mismatches vs clean reference: %d / 256\n", bad);
    }

    // ---- cbd2 (via the real gen_ep_poly path) ----
    {
        uint64_t s[25];
        uint8_t extkey[33];
        memcpy(extkey, sigma, 32); extkey[32] = 9;
        keccak_absorb_raw(s, SHAKE256_RATE, extkey, 33, 0x1F);
        uint8_t clean[136];
        keccak_squeeze_raw(clean, 1, s, SHAKE256_RATE);

        int16_t ref[256];
        for (int i=0;i<64;i++){
            uint16_t t = (uint16_t)clean[2*i] | ((uint16_t)clean[2*i+1]<<8);
            for (int j=0;j<4;j++){
                uint8_t g=(uint8_t)((t>>(4*j))&0xF);
                ref[4*i+j] = popcount8(g&0x3) - popcount8(g>>2);
            }
        }

        gen_ep_poly(sigma, 9);

        int bad=0;
        for (int i=0;i<256;i++) if (g_b[i]!=ref[i]) bad++;
        printf("cbd2 (via gen_ep_poly, FIXED) mismatches vs clean reference: %d / 256\n", bad);
    }
    return 0;
}
