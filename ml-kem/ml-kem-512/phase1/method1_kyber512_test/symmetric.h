// Symmetric crypto wrappers for Kyber (SHAKE variant - no 90s/AES mode)
// Maps Kyber's hash and PRF calls to our standalone fips202 functions

#ifndef SYMMETRIC_H
#define SYMMETRIC_H

#include <stddef.h>
#include <stdint.h>
#include "params.h"
#include "fips202.h"

typedef shake128incctx xof_state;

#define kyber_shake128_absorb KYBER_NAMESPACE(kyber_shake128_absorb)
void kyber_shake128_absorb(shake128incctx *s,
                           const uint8_t seed[KYBER_SYMBYTES],
                           uint8_t x, uint8_t y);

#define kyber_shake256_prf KYBER_NAMESPACE(kyber_shake256_prf)
void kyber_shake256_prf(uint8_t *out, size_t outlen,
                        const uint8_t key[KYBER_SYMBYTES], uint8_t nonce);

#define XOF_BLOCKBYTES SHAKE128_RATE

// Hash and XOF macros that Kyber uses internally
#define hash_h(OUT, IN, INBYTES)     sha3_256(OUT, IN, INBYTES)
#define hash_g(OUT, IN, INBYTES)     sha3_512(OUT, IN, INBYTES)
#define xof_init(STATE, SEED)        shake128_inc_init(STATE)
#define xof_absorb(STATE, SEED, X, Y) kyber_shake128_absorb(STATE, SEED, X, Y)
#define xof_squeezeblocks(OUT, NBLOCKS, STATE) shake128_squeezeblocks(OUT, NBLOCKS, STATE)
#define xof_release(STATE)           shake128_inc_ctx_release(STATE)
#define prf(OUT, OUTBYTES, KEY, NONCE) kyber_shake256_prf(OUT, OUTBYTES, KEY, NONCE)
#define kdf(OUT, IN, INBYTES)        shake256(OUT, KYBER_SSBYTES, IN, INBYTES)

#endif
