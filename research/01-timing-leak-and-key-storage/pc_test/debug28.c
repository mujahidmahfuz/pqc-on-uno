// Does the CURRENT (NW-4-fixed) code round-trip for MULTIPLE different
// messages/coins, or only fail on this one? And for comparison, does the
// OLD buggy in-place cbd (reintroduced here standalone) pass reliably too,
// or was ITS pass on the fixed test vector also a fluke?
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"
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
