/* Fake avr/eeprom.h for PC compilation — 1024B RAM array stands in for EEPROM. */
#ifndef _AVR_EEPROM_H_
#define _AVR_EEPROM_H_
#include <stdint.h>
#include <stdlib.h>

#define HOST_EEPROM_SIZE 1024
extern uint8_t host_eeprom[HOST_EEPROM_SIZE];

static inline uint8_t eeprom_read_byte(const uint8_t *addr) {
    return host_eeprom[(uintptr_t)addr % HOST_EEPROM_SIZE];
}
static inline void eeprom_update_byte(uint8_t *addr, uint8_t val) {
    host_eeprom[(uintptr_t)addr % HOST_EEPROM_SIZE] = val;
}
#endif
