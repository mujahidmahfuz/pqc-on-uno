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

    gen_matrix_poly(0, 1, pub_seed_pgm);
    int16_t fresh[256]; memcpy(fresh, g_a, sizeof(fresh));

    // exact same sequence as the real k512_stream_enc's inner loop, j=0 then j=1
    memset(g_c, 0, sizeof(g_c));
    gen_matrix_poly(0, 0, pub_seed_pgm);
    gen_sp_poly(coins, 0);   // the REAL (NW-4) function this time
    ntt_fwd(g_b); poly_reduce(g_b);
    basemul_acc(g_c, g_a, g_b);

    gen_matrix_poly(0, 1, pub_seed_pgm);
    int16_t after[256]; memcpy(after, g_a, sizeof(after));

    int bad = 0;
    for (int i = 0; i < 256; i++) if (fresh[i] != after[i]) { bad++; if (bad<=8) printf("  i=%d fresh=%d after=%d\n", i, fresh[i], after[i]); }
    printf("gen_matrix_poly(0,1) fresh vs after REAL gen_sp_poly ran: %d/256 differ\n", bad);
    return 0;
}
