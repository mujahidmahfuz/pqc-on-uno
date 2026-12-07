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

    // "indep": capture then compute off to the side
    gen_matrix_poly(0, 0, pub_seed_pgm);
    int16_t At00[256]; memcpy(At00, g_a, sizeof(At00));
    gen_sp_poly(coins, 0);
    int16_t sp0[256]; memcpy(sp0, g_b, sizeof(sp0));
    int16_t sp0n[256]; memcpy(sp0n, sp0, sizeof(sp0n)); ntt_fwd(sp0n); poly_reduce(sp0n);
    int16_t indep[256]; memset(indep, 0, sizeof(indep));
    basemul_acc(indep, At00, sp0n);

    // "real": same sequence, in place
    memset(g_c, 0, sizeof(g_c));
    gen_matrix_poly((uint8_t)0, (uint8_t)0, pub_seed_pgm);
    gen_sp_poly(coins, (uint8_t)0);
    ntt_fwd(g_b); poly_reduce(g_b);
    basemul_acc(g_c, g_a, g_b);

    int bad = 0;
    for (int i = 0; i < 256; i++) if (indep[i] != g_c[i]) { bad++; if (bad<=8) printf("  i=%d indep=%d real=%d\n", i, indep[i], g_c[i]); }
    printf("single-term j=0 only: indep vs real mismatches: %d/256\n", bad);
    return 0;
}
