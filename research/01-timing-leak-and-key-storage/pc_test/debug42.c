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

    memset(g_c, 0, sizeof(g_c));
    for (int j = 0; j < K512_K; j++) {
        gen_matrix_poly((uint8_t)0, (uint8_t)j, pub_seed_pgm);
        gen_sp_poly(coins, (uint8_t)j);
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    printf("g_c[0] before ep add: %d\n", g_c[0]);

    gen_ep_poly(coins, 2);
    printf("g_b[0] (=ep0) after gen_ep_poly: %d\n", g_b[0]);

    printf("g_c[0] STILL before add (unchanged by gen_ep_poly?): %d\n", g_c[0]);

    int16_t before = g_c[0];
    for (int j = 0; j < 256; j++) g_c[j] += g_b[j];
    printf("g_c[0] right after add loop (expect %d): %d\n", before + 1, g_c[0]);

    poly_reduce(g_c);
    printf("g_c[0] after poly_reduce: %d\n", g_c[0]);
    printf("barr_red(g_c[0]-before-reduce) sanity via direct call: %d\n", barr_red((int16_t)(before+1)));
    return 0;
}
