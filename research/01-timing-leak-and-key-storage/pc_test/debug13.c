#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"
#include "k512_m5_testdata.h"

int main(void){
    memset(host_eeprom,0,sizeof(host_eeprom));
    int16_t zero[256]; memset(zero,0,sizeof(zero));
    compress_u_to_eeprom(zero, 0);
    compress_u_to_eeprom(zero, 320);

    // run the SAME accumulation the real k512_stream_dec does
    int16_t acc[256]; memset(acc,0,sizeof(acc));
    for(int i=0;i<K512_K;i++){
        decomp_u_eeprom(g_b, i);
        int allzero=1; for(int k=0;k<256;k++) if(g_b[k]!=0) allzero=0;
        printf("decomp_u[%d] all-zero: %d\n", i, allzero);
        ntt_fwd(g_b); poly_reduce(g_b);
        poly_from_pgm(g_a, sk_pgm + (uint16_t)((unsigned int)i*K512_POLYBYTES));
        basemul_acc(acc, g_a, g_b);
    }
    int allzero_acc=1; for(int k=0;k<256;k++) if(acc[k]!=0) allzero_acc=0;
    printf("acc (raw, before reduce/inv) all-zero: %d\n", allzero_acc);
    poly_reduce(acc); ntt_inv(acc);
    int allzero_final=1; for(int k=0;k<256;k++) if(acc[k]!=0) allzero_final=0;
    printf("acc (after reduce+inv) all-zero: %d\n", allzero_final);
    for(int k=0;k<8;k++) printf("acc[%d]=%d\n", k, acc[k]);
    return 0;
}
