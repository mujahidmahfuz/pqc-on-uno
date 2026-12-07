#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"

int main(void){
    uint8_t msg[32]; for(int i=0;i<32;i++) msg[i]=(uint8_t)(i*7+3);
    int16_t poly[256];
    poly_frommsg(poly, msg);
    uint8_t msg2[32];
    poly_tomsg(msg2, poly);
    printf("frommsg/tomsg identity: %d\n", memcmp(msg,msg2,32)==0);

    // compress/decompress u roundtrip in isolation (no noise, should be near-identity mod quant error)
    int16_t polyu[256];
    for(int i=0;i<256;i++) polyu[i]=(int16_t)((i*13)%K512_Q);
    memset(host_eeprom,0,sizeof(host_eeprom));
    compress_u_to_eeprom(polyu, 0);
    int16_t polyu2[256];
    decomp_u_eeprom(polyu2, 0);
    int maxdiff=0;
    for(int i=0;i<256;i++){
        int d=polyu[i]-polyu2[i];
        if(d<0)d=-d;
        if(d>maxdiff) maxdiff=d;
    }
    printf("compress_u max quant diff (expect small, <~2): %d\n", maxdiff);
    return 0;
}
