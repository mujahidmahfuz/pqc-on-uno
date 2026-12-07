/* Fake avr/pgmspace.h for PC compilation of Arduino code */
#ifndef _AVR_PGMSPACE_H_
#define _AVR_PGMSPACE_H_
#include <stdint.h>
#define PROGMEM
#define pgm_read_byte(addr)  (*(const uint8_t *)(addr))
#define pgm_read_word(addr)  (*(const uint16_t *)(addr))
#define pgm_read_dword(addr) (*(const uint32_t *)(addr))
#define memcpy_P(dst, src, n) memcpy(dst, src, n)
#endif
