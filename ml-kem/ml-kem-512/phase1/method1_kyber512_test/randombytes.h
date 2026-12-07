#ifndef RANDOMBYTES_H
#define RANDOMBYTES_H

#include <stddef.h>
#include <stdint.h>

// Fill x with xlen pseudo-random bytes
// Arduino version: uses ADC noise + timer jitter as entropy source
// WARNING: this is NOT cryptographically secure - for testing only!
void randombytes(uint8_t *x, size_t xlen);

#endif
