// Compare u_0 computed by the REAL k512_stream_enc (via EEPROM decompress)
// between OLD cbd and NEW (NW-4) cbd, same test vector.
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "K512_IMPL.h"
#include "k512_m5_testdata.h"

int main(void){
    uint8_t coins[32]; memset(coins, 0x11, 32);
    uint8_t m[32]; memcpy(m, m_kem, 32);
    memset(host_eeprom, 0, sizeof(host_eeprom));
    k512_stream_enc(pk_pgm, m, coins);

    // print raw ct bytes (first 32 of u_0, and v's first 16 bytes at offset 640)
    printf("u_0 first 16 EEPROM bytes: ");
    for (int i = 0; i < 16; i++) printf("%02X ", host_eeprom[i]);
    printf("\n");
    printf("v first 16 EEPROM bytes (offset 640): ");
    for (int i = 0; i < 16; i++) printf("%02X ", host_eeprom[640+i]);
    printf("\n");

    uint8_t m2[32];
    k512_stream_dec(sk_pgm, m2);
    printf("dec match: %d\n", memcmp(m, m2, 32) == 0);
    return 0;
}
