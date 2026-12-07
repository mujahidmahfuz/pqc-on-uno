#ifndef PGMSPACE_STUB_H
#define PGMSPACE_STUB_H
#include <string.h>
#include <stdint.h>
#define PROGMEM
#define memcpy_P memcpy
#define pgm_read_byte(a)  (*(const uint8_t  *)(a))
#define pgm_read_dword(a) (*(const uint32_t *)(a))
#endif
