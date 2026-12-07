#include <stddef.h>
#include <stdint.h>
#include "verify.h"

// Constant-time comparison: returns 0 if equal, 1 otherwise
int verify(const uint8_t *a, const uint8_t *b, size_t len) {
    size_t i;
    uint8_t r = 0;
    for (i = 0; i < len; i++)
        r |= a[i] ^ b[i];
    return (-(uint64_t)r) >> 63;
}

// Constant-time conditional copy: copy x to r if b==1, do nothing if b==0
void cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b) {
    size_t i;
    b = -b; // b=0xFF if b was 1, b=0x00 if b was 0
    for (i = 0; i < len; i++)
        r[i] ^= b & (r[i] ^ x[i]);
}

// Constant-time conditional assign int16: *r = v if b==1, unchanged if b==0
void cmov_int16(int16_t *r, int16_t v, uint16_t b) {
    b = -b;
    *r ^= b & ((*r) ^ v);
}
