// Arduino pseudo-random byte generator
// Used by Kyber-512 for key generation seeds
//
// How it works:
//   - Reads noise from analog pins (ADC low bits are noisy)
//   - Mixes with micros() timer for extra variation
//   - XORs 8 readings per byte
//
// WARNING: This is NOT cryptographically secure!
//          Real deployment needs a hardware RNG or TRNG.
//          This is ONLY for testing that the algorithm runs.

#include <Arduino.h>
#include "randombytes.h"

void randombytes(uint8_t *x, size_t xlen) {
    size_t i;
    int j;
    uint8_t b;

    for (i = 0; i < xlen; i++) {
        b = 0;

        // Mix 8 noisy ADC readings
        for (j = 0; j < 8; j++) {
            // analogRead A0..A5 (cycle through pins for variety)
            b ^= (uint8_t)(analogRead(A0 + (j % 6)) & 0xFF);
            // Also use timer for more variation
            b ^= (uint8_t)(micros() & 0xFF);
            // Rotate bits to spread entropy
            b = (b << 1) | (b >> 7);
        }

        x[i] = b;
    }
}
