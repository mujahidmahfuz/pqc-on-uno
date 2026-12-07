#include <stdint.h>
#include <string.h>
#include <avr/eeprom.h>
#include "k512_kem_body.h"
#include "checkpoint_body.h"
#include "k512_m5_testdata.h"
int main(void) {
    uint8_t m[32]; memcpy_P(m, m_kem, 32);
    ckpt_save(z_pgm, 5, 0x12, m);
    uint16_t seq; uint8_t phase, loop, m_out[32];
    uint8_t ok = ckpt_load(z_pgm, &seq, &phase, &loop, m_out);
    ckpt_clear();
    volatile uint8_t sink = ok + phase + loop;
    (void)sink;
    while (1) {}
}
