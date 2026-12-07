#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"
#include "k512_m5_testdata.h"

int main(void){
    uint8_t coins[32]; memset(coins,0x11,32);
    uint8_t m[32]; memcpy(m,m_kem,32);
    memset(host_eeprom,0,sizeof(host_eeprom));

    k512_stream_enc(pk_pgm, m, coins);   // REAL library function, writes ct to EEPROM

    uint8_t m2[32];
    k512_stream_dec(sk_pgm, m2);         // REAL library function, reads ct from EEPROM

    printf("REAL lib enc+dec via EEPROM, m match: %d\n", memcmp(m,m2,32)==0);
    printf("m : "); for(int i=0;i<32;i++) printf("%02X",m[i]); printf("\n");
    printf("m2: "); for(int i=0;i<32;i++) printf("%02X",m2[i]); printf("\n");

    // Now decompose: manually verify hamming distance / bit agreement percentage
    int agree=0;
    for(int i=0;i<32;i++){
        uint8_t x = m[i]^m2[i];
        for(int b=0;b<8;b++) if(!((x>>b)&1)) agree++;
    }
    printf("bit agreement: %d/256\n", agree);
    return 0;
}
