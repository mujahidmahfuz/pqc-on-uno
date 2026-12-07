// mld.h - ML-DSA-44 building blocks sized for 2 KB of RAM.
// The SAME mld.c is compiled by the sketch and by pc_test.c, so the PC test
// checks the code the chip really runs.
#ifndef MLD_H
#define MLD_H
#include <stdint.h>
#include <avr/pgmspace.h>

#define MLD_Q    8380417L
#define MLD_N    256
#define MLD_PACK 768        // one polynomial packed 3 bytes per coefficient

#ifdef __cplusplus
extern "C" {
#endif

int32_t mld_mred(int64_t x);                       // x * 2^-32 mod q

// packed polynomial: 256 values in [0,q), 3 bytes each
int32_t mld_pk_get(const uint8_t *p, uint16_t i);
void    mld_pk_set(uint8_t *p, uint16_t i, int32_t v);

// NTT layers 2..8 on one 128-coefficient half (layer 1 already done)
void mld_ntt_half(int32_t *h, uint8_t half);

// layer 1 straight from z packed 18-bit in FLASH, then layers 2..8
void mld_ntt_z_half(int32_t *h, const uint8_t *z_flash, uint8_t half);

// start SHAKE128(rho || j || i); rho is read from FLASH; first read permutes
void mld_stream_init(uint64_t *ks, uint8_t *pos, const uint8_t *rho,
                     uint8_t j, uint8_t i);

// acc[idx] += A[idx] * h[k] for the next 128 matrix coefficients (rejection
// sampled straight from the Keccak state, nothing buffered)
void mld_mul_acc_half(uint8_t *acc, const int32_t *h, uint64_t *ks,
                      uint8_t *pos, uint8_t half);

// inverse NTT on a packed polynomial, no final scaling: result = 256 * x
void mld_invntt_packed(uint8_t *acc);

#ifdef __cplusplus
}
#endif
#endif
