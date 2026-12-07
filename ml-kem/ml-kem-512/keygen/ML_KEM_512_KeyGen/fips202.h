// fips202.h — SHA3/SHAKE for ML-KEM-512 (same file as ML-KEM-768: low stack use)
// Same as method5 but keccak_f1600 uses buffer-resident bc/t (saves 88B stack).
// RAW functions require caller to pass a 512B buffer (g_b), not just 200B.

#ifndef FIPS202_H
#define FIPS202_H

#include <stddef.h>
#include <stdint.h>

#define SHAKE128_RATE 168
#define SHAKE256_RATE 136
#define SHA3_256_RATE 136
#define SHA3_512_RATE  72

typedef struct { uint64_t s[25]; unsigned int pos; } keccak_state;

// RAW keccak — caller owns the state buffer.
// IMPORTANT: s must point to at least 256 bytes (not just 200).
//   s[0..24]  = keccak state (200B)
//   s[25..30] = scratch used by keccak_f1600 for bc[] and t
// In this sketch, only g_b (512B) is passed as s. Safe.
void keccak_absorb_raw(uint64_t *s, unsigned int rate,
                       const uint8_t *in, size_t inlen, uint8_t dsep);
void keccak_squeeze_raw(uint8_t *out, size_t nblocks,
                        uint64_t *s, unsigned int rate);

#ifdef __cplusplus
extern "C" {
#endif

void keccak_absorb_raw(uint64_t *s, unsigned int rate,
                       const uint8_t *in, size_t inlen, uint8_t dsep);
void keccak_squeeze_raw(uint8_t *out, size_t nblocks,
                        uint64_t *s, unsigned int rate);

#ifdef __cplusplus
}
#endif

#endif
