// fips202.h — SHA3/SHAKE for Method 4
// Same as method1 but adds raw keccak functions.
// Raw functions let the CALLER own the state (no stack-local 200B keccak state).

#ifndef FIPS202_H
#define FIPS202_H

#include <stddef.h>
#include <stdint.h>

#define SHAKE128_RATE 168
#define SHAKE256_RATE 136
#define SHA3_256_RATE 136
#define SHA3_512_RATE  72

typedef struct { uint64_t s[25]; unsigned int pos; } keccak_state;
typedef keccak_state shake128incctx;
typedef keccak_state shake256incctx;

#ifdef __cplusplus
extern "C" {
#endif

// Standard SHAKE128 API (used by gen_matrix)
void shake128_inc_init(keccak_state *state);
void shake128_absorb_once(keccak_state *state, const uint8_t *in, size_t inlen);
void shake128_inc_ctx_release(keccak_state *state);
void shake128_squeezeblocks(uint8_t *out, size_t nblocks, keccak_state *state);

// Standard one-shot hashes (used for hash_h, hash_g in enc)
void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);
void sha3_256(uint8_t *out, const uint8_t *in, size_t inlen);
void sha3_512(uint8_t *out, const uint8_t *in, size_t inlen);

// RAW keccak functions — caller provides state buffer (no stack allocation).
// Use these when you want the keccak state in a global array, not the stack.
// s must point to uint64_t[25] (200 bytes) in BSS.
void keccak_absorb_raw(uint64_t s[25], unsigned int rate,
                       const uint8_t *in, size_t inlen, uint8_t dsep);
void keccak_squeeze_raw(uint8_t *out, size_t nblocks,
                        uint64_t s[25], unsigned int rate);

#ifdef K512_COUNT_F1600
extern unsigned long g_f1600_calls;
#endif

#ifdef __cplusplus
}
#endif

#endif
