#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "k512_kem.h"
#include "fips202.h"
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "k512_m5_testdata.h"

int main(void){
    uint8_t coins[32];
    memset(coins,0x11,32);
    uint8_t m[32]; memcpy(m,m_kem,32);
    memset(host_eeprom,0,sizeof(host_eeprom));
    k512_stream_enc(pk_pgm, m, coins);
    uint8_t m2[32];
    k512_stream_dec(sk_pgm, m2);
    printf("cpa m match: %d\n", memcmp(m,m2,32)==0);
    for(int i=0;i<32;i++) printf("%02X",m[i]); printf("\n");
    for(int i=0;i<32;i++) printf("%02X",m2[i]); printf("\n");
    return 0;
}
