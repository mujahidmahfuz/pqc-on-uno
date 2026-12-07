// Standalone SHA3 / SHAKE implementation for Arduino
// Provides the crypto primitives Kyber-512 needs

#ifndef FIPS202_H
#define FIPS202_H

#include <stddef.h>
#include <stdint.h>

// Output block sizes (rate in bytes)
#define SHAKE128_RATE 168
#define SHAKE256_RATE 136
#define SHA3_256_RATE 136
#define SHA3_512_RATE  72

// The Keccak sponge state = 5x5 matrix of 64-bit words = 200 bytes
// IMPORTANT: this is 200 bytes on the stack every time it's used!
typedef struct {
    uint64_t s[25]; // the actual sponge state
    unsigned int pos;
} keccak_state;

// Kyber uses these two names for the XOF state
typedef keccak_state shake128incctx;
typedef keccak_state shake256incctx;

// --- Functions Kyber calls ---

// Initialize an incremental SHAKE-128 context (zeroes state)
void shake128_inc_init(keccak_state *state);

// Absorb all input at once and prepare for squeezing
// domain sep byte = 0x1F for SHAKE
void shake128_absorb_once(keccak_state *state, const uint8_t *in, size_t inlen);

// Release context (no-op for stack-based state)
void shake128_inc_ctx_release(keccak_state *state);

// Squeeze nblocks * 168 bytes out of the state
void shake128_squeezeblocks(uint8_t *out, size_t nblocks, keccak_state *state);

// One-shot SHAKE-256: absorb in, squeeze outlen bytes
void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

// One-shot SHA3-256: 32-byte hash
void sha3_256(uint8_t *out, const uint8_t *in, size_t inlen);

// One-shot SHA3-512: 64-byte hash
void sha3_512(uint8_t *out, const uint8_t *in, size_t inlen);

#endif
