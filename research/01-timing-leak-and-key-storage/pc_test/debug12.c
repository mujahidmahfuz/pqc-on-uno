#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"
#include "k512_m5_testdata.h"

int main(void){
    uint8_t m[32]; memcpy(m,m_kem,32);
    memset(host_eeprom,0,sizeof(host_eeprom));

    int16_t poly[256];
    poly_frommsg(poly, m);
    compress_v_to_eeprom(poly, 640);

    int16_t poly2[256];
    decomp_v_eeprom(poly2);

    uint8_t m2[32];
    poly_tomsg(m2, poly2);

    printf("frommsg->compress_v->decomp_v->tomsg, m match: %d\n", memcmp(m,m2,32)==0);
    int agree=0;
    for(int i=0;i<32;i++){ uint8_t x=m[i]^m2[i]; for(int b=0;b<8;b++) if(!((x>>b)&1)) agree++; }
    printf("bit agreement: %d/256\n", agree);

    // dump first 8 coeffs at each stage
    for(int i=0;i<8;i++) printf("i=%d poly=%d poly2=%d\n", i, poly[i], poly2[i]);
    return 0;
}
