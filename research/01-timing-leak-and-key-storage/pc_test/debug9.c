#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"

static int popcount8(uint8_t x){int c=0; while(x){c+=x&1;x>>=1;} return c;}

int main(void){
    uint8_t snapshot[192];
    for(int i=0;i<192;i++) snapshot[i]=(uint8_t)(i*7+3);   // arbitrary distinct pattern
    memcpy(GB_SQZBUF, snapshot, 192);

    // independent, non-aliased reference CBD3 using the CLEAN snapshot
    int16_t ref[256];
    for(int i=0;i<64;i++){
        uint32_t t = (uint32_t)snapshot[3*i] | ((uint32_t)snapshot[3*i+1]<<8) | ((uint32_t)snapshot[3*i+2]<<16);
        for(int j=0;j<4;j++){
            uint8_t g=(uint8_t)((t>>(6*j))&0x3F);
            ref[4*i+j] = popcount8(g&0x07) - popcount8(g>>3);
        }
    }

    cbd3_inplace();   // buggy in-place version, operates on g_b which aliases GB_SQZBUF

    int bad=0;
    for(int i=0;i<256;i++){
        if(g_b[i]!=ref[i]){
            bad++;
            if(bad<=10) printf("i=%d ref=%d got=%d\n", i, ref[i], g_b[i]);
        }
    }
    printf("cbd3_inplace mismatches vs clean reference: %d / 256\n", bad);
    return 0;
}
