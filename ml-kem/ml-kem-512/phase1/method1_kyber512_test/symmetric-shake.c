#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "symmetric.h"

// Absorb a 32-byte seed + 2 index bytes into SHAKE128 state
// Used by gen_matrix to generate the matrix A deterministically
void kyber_shake128_absorb(shake128incctx *state,
                            const uint8_t seed[KYBER_SYMBYTES],
                            uint8_t x, uint8_t y) {
    uint8_t extseed[KYBER_SYMBYTES + 2];
    memcpy(extseed, seed, KYBER_SYMBYTES);
    extseed[KYBER_SYMBYTES + 0] = x;
    extseed[KYBER_SYMBYTES + 1] = y;
    shake128_absorb_once(state, extseed, sizeof(extseed));
}

// SHAKE256 PRF: concatenate 32-byte key + 1-byte nonce, squeeze outlen bytes
// Used to generate noise polynomials
void kyber_shake256_prf(uint8_t *out, size_t outlen,
                         const uint8_t key[KYBER_SYMBYTES], uint8_t nonce) {
    uint8_t extkey[KYBER_SYMBYTES + 1];
    memcpy(extkey, key, KYBER_SYMBYTES);
    extkey[KYBER_SYMBYTES] = nonce;
    shake256(out, outlen, extkey, sizeof(extkey));
}
