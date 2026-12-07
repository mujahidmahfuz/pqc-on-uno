#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"

int main(void){
    for (int i=0;i<256;i++) g_a[i]=(int16_t)((i*37)%K512_Q);
    ntt_fwd(g_a); poly_reduce(g_a);
    printf("expect: ");
    for(int i=0;i<8;i++) printf("%d ", g_a[i]);
    printf("\n");

    printf("mont_red set: ");
    int16_t a_vals[]={1,100,-100,1000,-1000,3328,-3328,32000,-32000};
    for(int i=0;i<9;i++) printf("%d ", mont_red((int32_t)a_vals[i]*100));
    printf("\n");
    printf("fqmul(2,3)=%d fqmul(100,200)=%d\n", fqmul(2,3), fqmul(100,200));
    printf("barr_red(5000)=%d barr_red(-5000)=%d barr_red(1)=%d\n", barr_red(5000), barr_red(-5000), barr_red(1));
    printf("to_pos(-1)=%u to_pos(1665)=%u to_pos(-1664)=%u to_pos(0)=%u\n",
        to_pos(-1), to_pos(1665), to_pos(-1664), to_pos(0));
    return 0;
}
