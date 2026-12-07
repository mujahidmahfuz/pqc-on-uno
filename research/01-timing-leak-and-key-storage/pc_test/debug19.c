// Does gen_sp_poly(coins, j) give the SAME output every time it's called
// with the same inputs? (k512_stream_enc calls it 3x per j -- once per
// u-row, once for v -- relying on determinism/self-consistency.)
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"

int main(void){
    uint8_t coins[32]; memset(coins, 0x11, 32);

    gen_sp_poly(coins, 0);
    int16_t first[256]; memcpy(first, g_b, sizeof(first));

    gen_sp_poly(coins, 0);
    int16_t second[256]; memcpy(second, g_b, sizeof(second));

    int bad = 0;
    for (int i = 0; i < 256; i++) if (first[i] != second[i]) bad++;
    printf("gen_sp_poly determinism check: %d/256 differ between two calls with same (coins,nonce)\n", bad);
    return 0;
}
