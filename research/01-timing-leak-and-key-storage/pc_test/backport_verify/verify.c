// Verifies the BACKPORTED claude work/method5_kyber512_kem/k512_kem.c
// (not the new-work copy) round-trips correctly with both fixes applied.
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "k512_kem.h"
#include "k512_m5_testdata.h"

int main(void){
    uint8_t K_enc[32], K_dec[32], m[32];
    memcpy(m, m_kem, 32);
    memset(host_eeprom, 0, sizeof(host_eeprom));
    k512_kem_enc(pk_pgm, H_pk_pgm, m, K_enc);
    uint8_t r0 = k512_kem_dec(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, K_dec);
    printf("valid:    ret=%u K match=%d\n", r0, memcmp(K_enc, K_dec, 32) == 0);

    host_eeprom[0] ^= 1;
    uint8_t K_dec2[32];
    uint8_t r1 = k512_kem_dec(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, K_dec2);
    printf("tampered: ret=%u K differs=%d\n", r1, memcmp(K_enc, K_dec2, 32) != 0);
    return 0;
}
