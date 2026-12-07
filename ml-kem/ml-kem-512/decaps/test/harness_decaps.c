// Bare AVR main for the emulator. test_decaps.js patches the flash arrays.
// op_pgm: 1 = key generation, 2 = encapsulation, 3 = decapsulation from seed
#include <stdint.h>
#include <string.h>
#include <avr/pgmspace.h>
#include "k512_kem.h"

const uint8_t op_pgm[1] PROGMEM = {0};
const uint8_t d_pgm[32] PROGMEM = {0};
const uint8_t z_pgm[32] PROGMEM = {0};
const uint8_t pk_pgm[800] PROGMEM = {0};
const uint8_t h_pgm[32] PROGMEM = {0};
const uint8_t m_pgm[32] PROGMEM = {0};

uint8_t g_out[32];
volatile uint8_t g_ret;

int main(void) {
    uint8_t buf[32];
    uint8_t op = pgm_read_byte(op_pgm);
    if (op == 1) {
        memcpy_P(buf, d_pgm, 32);
        k512_keygen(buf);
    } else if (op == 2) {
        memcpy_P(buf, m_pgm, 32);
        k512_kem_enc(pk_pgm, h_pgm, buf, g_out);
    } else {
        g_ret = k512_seed_dec(d_pgm, z_pgm, g_out);
    }
    __asm__ volatile("break");
    for (;;) {}
}
