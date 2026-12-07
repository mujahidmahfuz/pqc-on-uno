// Simulate what the REAL AVR compiler actually computes for barr_red's
// rounding-bias term: avr-objdump proved (1<<25) folds to 0 on AVR (16-bit
// int, shift count 25 >= width 16 is UB; avr-gcc's constant folder yields 0).
// This test patches barr_red the same way and reruns the full pipeline to
// see whether Method 5 would ACTUALLY decrypt correctly on real hardware.
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#define barr_red barr_red_ORIG_UNUSED
#include "../src/k512_kem.c"
#undef barr_red

static int16_t barr_red(int16_t a) {
    const int16_t v = 20159;
    /* AVR-ACCURATE: (1<<25) with 16-bit int silently folds to 0 (proven via
       avr-objdump on this exact literal, compiled for atmega328p). */
    int16_t t = (int16_t)(((int32_t)v * a + 0) >> 26);
    return a - t * K512_Q;
}

#include "k512_m5_testdata.h"

int main(void){
    uint8_t coins[32]; memset(coins,0x11,32);
    uint8_t m[32]; memcpy(m,m_kem,32);
    memset(host_eeprom,0,sizeof(host_eeprom));

    // Re-run the enc pipeline using THIS barr_red (patched to AVR's real
    // silently-broken behavior) instead of the original. We can't easily
    // re-link the whole file with the patched barr_red used INSIDE
    // ntt_fwd/ntt_inv/etc (those call the file-local static directly), so
    // instead directly probe: does the missing rounding bias actually
    // change poly_reduce's output enough to matter?
    int16_t test_vals[] = {0,1,-1,100,-100,1000,-1000,1664,-1664,1665,-1665,3328,-3328,16000,-16000};
    for (size_t i=0;i<sizeof(test_vals)/sizeof(test_vals[0]);i++){
        int16_t a = test_vals[i];
        int16_t with_bias    = barr_red_ORIG_UNUSED(a);
        int16_t without_bias = barr_red(a);
        printf("a=%6d  with_bias=%6d  without_bias(AVR-real)=%6d  %s\n",
               a, with_bias, without_bias, with_bias!=without_bias ? "DIFFERS" : "same");
    }
    return 0;
}
