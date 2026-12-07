// Bare AVR main around one KEM source. run.js patches the flash arrays.
// -DSET=512|768|1024 ; flash byte op_pgm: 1 = encapsulate, 2 = decapsulate
#include <stdint.h>
#include <avr/pgmspace.h>

#if SET == 512
#include "k512_kem.h"
#define KK 2
#elif SET == 768
#include "k768_kem.h"
#define KK 3
#else
#include "k1024_kem.h"
#define KK 4
// ciphertext goes through a fake port that the emulator provides
void k1024_put(uint8_t b) { *(volatile uint8_t *)0xC6 = b; }
uint8_t k1024_get(void)   { return *(volatile uint8_t *)0xC6; }
void k1024_rewind(void)   { *(volatile uint8_t *)0xC7 = 1; }
#endif

const uint8_t op_pgm[1] PROGMEM = {0};
const uint8_t pk_pgm[384 * KK + 32] PROGMEM = {0};
const uint8_t sk_pgm[384 * KK] PROGMEM = {0};
const uint8_t h_pgm[32] PROGMEM = {0};
const uint8_t z_pgm[32] PROGMEM = {0};
const uint8_t m_pgm[32] PROGMEM = {0};

uint8_t g_out[32];
volatile uint8_t g_ret;

int main(void) {
    uint8_t op = pgm_read_byte(op_pgm);
#if SET == 512
    if (op == 1) {
        uint8_t m[32];
        for (uint8_t i = 0; i < 32; i++) m[i] = pgm_read_byte(m_pgm + i);
        k512_kem_enc(pk_pgm, h_pgm, m, g_out);
    } else {
        g_ret = k512_kem_dec(sk_pgm, pk_pgm, h_pgm, z_pgm, g_out);
    }
#elif SET == 768
    if (op == 1) k768_kem_enc(pk_pgm, h_pgm, m_pgm, g_out);
    else         g_ret = k768_kem_dec(sk_pgm, pk_pgm, h_pgm, z_pgm, g_out);
#else
    if (op == 1) k1024_kem_enc(pk_pgm, h_pgm, m_pgm, g_out);
    else         g_ret = k1024_kem_dec(sk_pgm, pk_pgm, h_pgm, z_pgm, g_out);
#endif
    __asm__ volatile("break");
    for (;;) {}
}
