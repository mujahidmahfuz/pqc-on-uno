#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"
#include "k512_m5_testdata.h"

int main(void){
    uint8_t coins[32]; memset(coins, 0x11, 32);
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K512_K * K512_POLYBYTES);

    // Sequence A: matrix(0,0) then matrix(0,1) then sp(0)
    gen_matrix_poly(0, 0, pub_seed_pgm);
    gen_matrix_poly(0, 1, pub_seed_pgm);
    gen_sp_poly(coins, 0);
    int16_t spA[256]; memcpy(spA, g_b, sizeof(spA));

    // Sequence B: matrix(0,0) then sp(0) directly (no intervening matrix(0,1))
    gen_matrix_poly(0, 0, pub_seed_pgm);
    gen_sp_poly(coins, 0);
    int16_t spB[256]; memcpy(spB, g_b, sizeof(spB));

    int bad = 0;
    for (int i = 0; i < 256; i++) if (spA[i] != spB[i]) { bad++; if (bad<=8) printf("  i=%d A=%d B=%d\n", i, spA[i], spB[i]); }
    printf("gen_sp_poly(0) result depends on prior call sequence: %d/256 differ\n", bad);
    return 0;
}
