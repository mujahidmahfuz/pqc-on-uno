#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "k512_kem_OLDCBD.h"
#include "k512_m5_testdata.h"

int main(void){
    uint8_t m[32], K_enc[32], K_dec[32];
    memcpy(m, m_kem, 32);
    memset(host_eeprom, 0, sizeof(host_eeprom));
    k512_kem_enc(pk_pgm, H_pk_pgm, m, K_enc);
    uint8_t r = k512_kem_dec(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, K_dec);
    printf("m_kem, TRULY OLD cbd, current poly_tomsg+barr_red: ret=%u match=%d\n", r, memcmp(K_enc,K_dec,32)==0);
    return 0;
}
