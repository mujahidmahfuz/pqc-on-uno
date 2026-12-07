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

    // "indep"
    gen_matrix_poly(0, 0, pub_seed_pgm);
    int16_t At00[256]; memcpy(At00, g_a, sizeof(At00));
    gen_sp_poly(coins, 0);
    int16_t sp0[256]; memcpy(sp0, g_b, sizeof(sp0));
    gen_matrix_poly(0, 1, pub_seed_pgm);
    int16_t At01[256]; memcpy(At01, g_a, sizeof(At01));
    gen_sp_poly(coins, 1);
    int16_t sp1[256]; memcpy(sp1, g_b, sizeof(sp1));
    gen_ep_poly(coins, 2);
    int16_t ep0[256]; memcpy(ep0, g_b, sizeof(ep0));

    int16_t sp0n[256]; memcpy(sp0n, sp0, sizeof(sp0n)); ntt_fwd(sp0n); poly_reduce(sp0n);
    int16_t sp1n[256]; memcpy(sp1n, sp1, sizeof(sp1n)); ntt_fwd(sp1n); poly_reduce(sp1n);
    int16_t indep[256]; memset(indep, 0, sizeof(indep));
    basemul_acc(indep, At00, sp0n);
    basemul_acc(indep, At01, sp1n);
    poly_reduce(indep); ntt_inv(indep);
    printf("indep right after ntt_inv, before +ep0:  ");
    for (int i=0;i<8;i++) printf("%d ", indep[i]);
    printf("\n");
    for (int i = 0; i < 256; i++) indep[i] = (int16_t)(indep[i] + ep0[i]);
    poly_reduce(indep);

    // "real"
    memset(g_c, 0, sizeof(g_c));
    for (int j = 0; j < K512_K; j++) {
        gen_matrix_poly((uint8_t)0, (uint8_t)j, pub_seed_pgm);
        gen_sp_poly(coins, (uint8_t)j);
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    printf("real  right after ntt_inv, before +ep:    ");
    for (int i=0;i<8;i++) printf("%d ", g_c[i]);
    printf("\n");
    gen_ep_poly(coins, 2);
    printf("real g_b (=ep) right after gen_ep_poly:   ");
    for (int i=0;i<8;i++) printf("%d ", g_b[i]);
    printf("\n");
    printf("indep's captured ep0:                     ");
    for (int i=0;i<8;i++) printf("%d ", ep0[i]);
    printf("\n");
    for (int j = 0; j < 256; j++) g_c[j] += g_b[j];
    poly_reduce(g_c);

    int bad = 0;
    for (int i = 0; i < 256; i++) if (indep[i] != g_c[i]) { bad++; if (bad<=8) printf("  i=%d indep=%d real=%d\n", i, indep[i], g_c[i]); }
    printf("FULL u_0 (after +ep, poly_reduce): indep vs real mismatches: %d/256\n", bad);
    return 0;
}
