#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"

int main(void){
    uint8_t sigma[32]; memset(sigma, 0x42, 32);

    uint64_t s[25];
    uint8_t extkey[33];
    memcpy(extkey, sigma, 32); extkey[32] = 7;
    keccak_absorb_raw(s, SHAKE256_RATE, extkey, 33, 0x1F);
    uint8_t clean[272];
    keccak_squeeze_raw(clean, 2, s, SHAKE256_RATE);

    // Now do gen_sp_poly's own squeeze/relocate steps directly (not via the
    // function, so we can inspect GB_CBD3_BUF BEFORE cbd3_inplace runs).
    uint8_t extkey2[33];
    memcpy(extkey2, sigma, 32); extkey2[32] = 7;
    memcpy(GB_SQZBUF, extkey2, 33);   // matches gen_sp_poly's own extkey placement
    keccak_absorb_raw(GB_KECCAK, SHAKE256_RATE, GB_SQZBUF, 33, 0x1F);
    keccak_squeeze_raw(GB_CBD3_BUF, 1, GB_KECCAK, SHAKE256_RATE);
    keccak_squeeze_raw(GB_CBD3_TMP, 1, GB_KECCAK, SHAKE256_RATE);
    memcpy(GB_CBD3_BUF + 136, GB_CBD3_TMP, 56);

    int bad = 0;
    for (int i = 0; i < 192; i++) {
        if (GB_CBD3_BUF[i] != clean[i]) {
            bad++;
            if (bad <= 10) printf("byte %3d: buf=%02X clean=%02X\n", i, GB_CBD3_BUF[i], clean[i]);
        }
    }
    printf("192-byte stream mismatches: %d/192\n", bad);
    return 0;
}
