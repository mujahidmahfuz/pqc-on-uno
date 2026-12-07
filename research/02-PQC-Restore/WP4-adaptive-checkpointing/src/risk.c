// risk.c — see risk.h for the design and API contract.

#include "risk.h"
#include <avr/eeprom.h>
#include <stdint.h>
#include <stdlib.h>   // uintptr_t via stdint.h already, kept for clarity

static uint16_t risk_read_u16(int base) {
    uint8_t lo = eeprom_read_byte((uint8_t *)(uintptr_t)base);
    uint8_t hi = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 1));
    return (uint16_t)lo | ((uint16_t)hi << 8);
}
static void risk_write_u16(int base, uint16_t v) {
    eeprom_update_byte((uint8_t *)(uintptr_t)base, (uint8_t)(v & 0xFF));
    eeprom_update_byte((uint8_t *)(uintptr_t)(base + 1), (uint8_t)(v >> 8));
}

void risk_record_attempt(void) {
    uint16_t total = risk_read_u16(RISK_TOTAL_OFFSET);
    if (total != 0xFFFF) risk_write_u16(RISK_TOTAL_OFFSET, (uint16_t)(total + 1));
}

void risk_record_interruption(void) {
    uint16_t n = risk_read_u16(RISK_INTERRUPT_OFFSET);
    if (n != 0xFFFF) risk_write_u16(RISK_INTERRUPT_OFFSET, (uint16_t)(n + 1));
}

uint16_t risk_estimate_permille(void) {
    uint16_t total = risk_read_u16(RISK_TOTAL_OFFSET);
    uint16_t interrupted = risk_read_u16(RISK_INTERRUPT_OFFSET);
    if (total < RISK_MIN_SAMPLES) return 0xFFFF;
    uint32_t permille = ((uint32_t)interrupted * 1000UL) / total;
    if (permille > 1000UL) permille = 1000UL;
    return (uint16_t)permille;
}

uint8_t risk_worth_checkpointing(uint16_t k_milli) {
    uint16_t total = risk_read_u16(RISK_TOTAL_OFFSET);
    uint16_t interrupted = risk_read_u16(RISK_INTERRUPT_OFFSET);
    if (total < RISK_MIN_SAMPLES) return 1;   // not enough data -- safe default
    uint32_t lhs = (uint32_t)interrupted * 1000UL;
    uint32_t rhs = (uint32_t)total * (uint32_t)k_milli;
    return lhs > rhs ? 1 : 0;
}

void risk_reset(void) {
    risk_write_u16(RISK_TOTAL_OFFSET, 0);
    risk_write_u16(RISK_INTERRUPT_OFFSET, 0);
}
