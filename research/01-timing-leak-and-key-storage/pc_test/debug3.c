#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "fips202.h"
#include <avr/pgmspace.h>
#include "../src/k512_kem.h"
#define K512_Q 3329
extern const uint8_t pk_pgm[800];
#include "k512_m5_testdata.h"

int main(void){
    // print pub_seed (last 32 bytes of pk_pgm)
    printf("seed:"); for(int i=0;i<32;i++) printf("%02X",pk_pgm[768+i]); printf("\n");

    // replicate gen_matrix_poly(row=0,col=0) manually here with visible state
    uint8_t extseed[34];
    for(int i=0;i<32;i++) extseed[i]=pk_pgm[768+i];
    extseed[32]=0; extseed[33]=0;
    uint64_t s[25]; memset(s,0,200);
    keccak_absorb_raw(s, 168, extseed, 34, 0x1F);
    uint8_t buf[168];
    int16_t out[256]; int ctr=0;
    while(ctr<256){
        keccak_squeeze_raw(buf,1,s,168);
        for(int i=0;i+2<168 && ctr<256;i+=3){
            uint16_t v0=(uint16_t)buf[i] | ((uint16_t)(buf[i+1]&0x0F)<<8);
            if(v0<K512_Q) out[ctr++]=(int16_t)v0;
            if(ctr<256){
                uint16_t v1=((uint16_t)buf[i+1]>>4)|((uint16_t)buf[i+2]<<4);
                if(v1<K512_Q) out[ctr++]=(int16_t)v1;
            }
        }
    }
    printf("first16:"); for(int i=0;i<16;i++) printf(" %d",out[i]); printf("\n");
    return 0;
}
