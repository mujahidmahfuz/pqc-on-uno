#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"
#include "k512_m5_testdata.h"

int main(void){
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K512_K * K512_POLYBYTES);
    printf("seed:"); for(int i=0;i<32;i++) printf("%02X", pub_seed_pgm[i]); printf("\n");
    gen_matrix_poly(0,0,pub_seed_pgm);
    printf("first16:"); for(int i=0;i<16;i++) printf(" %d", g_a[i]); printf("\n");
    return 0;
}
