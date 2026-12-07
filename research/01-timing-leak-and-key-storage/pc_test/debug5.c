#include <stdio.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"

int main(void){
    printf("QINV=%d Q=%d\n", QINV, K512_Q);
    int16_t vals_a[] = {1,100,-100,1000,-1000,3328,-3328,32000,-32000};
    for(size_t i=0;i<sizeof(vals_a)/sizeof(vals_a[0]);i++){
        int16_t a=vals_a[i];
        int16_t r = mont_red((int32_t)a * 100);
        printf("mont_red(%d*100=%ld) = %d\n", a, (long)((int32_t)a*100), r);
    }
    printf("fqmul(2,3)=%d\n", fqmul(2,3));
    printf("fqmul(100,200)=%d\n", fqmul(100,200));
    printf("barr_red(5000)=%d barr_red(-5000)=%d barr_red(1)=%d\n", barr_red(5000), barr_red(-5000), barr_red(1));
    return 0;
}
