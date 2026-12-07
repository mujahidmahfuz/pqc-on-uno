#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"   /* pull in statics: ntt_fwd, ntt_inv, poly_reduce, fqmul, basemul_acc */

int main(void){
    int16_t r[256];
    for(int i=0;i<256;i++) r[i]=(int16_t)((i*37)%K512_Q);
    int16_t orig[256]; memcpy(orig,r,sizeof(r));

    ntt_fwd(r); poly_reduce(r);
    ntt_inv(r); poly_reduce(r);

    int bad=0;
    for(int i=0;i<256;i++){
        int16_t d = r[i]-orig[i];
        while(d> K512_Q/2) d-=K512_Q;
        while(d< -K512_Q/2) d+=K512_Q;
        if(d!=0){ bad++; if(bad<10) printf("i=%d orig=%d got=%d diff=%d\n", i, orig[i], r[i], d); }
    }
    printf("bad=%d / 256\n", bad);
    return 0;
}
