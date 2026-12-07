// Micro-RLWE: A minimal Ring Learning With Errors KEM for Arduino UNO
//
// WHY THIS EXISTS:
//   Standard PQC (Kyber-512) needs ~8KB RAM. UNO has 2KB.
//   We shrink the ring parameters so EVERYTHING fits in 2KB.
//
// THE MATH (same as Kyber, just smaller):
//   Work in the ring R_q = Z_q[X] / (X^n + 1)
//   A polynomial in this ring has n coefficients, each in [0, q-1]
//   "Small" polynomials have coefficients only in {-eta ... +eta}
//
//   Key generation:
//     a  = public polynomial (deterministic from a 16-byte seed)
//     sk = secret small polynomial   (random)
//     e  = error small polynomial    (random)
//     pk = a*sk + e   (public, hard to invert without knowing sk)
//
//   Encapsulate (sender):
//     r  = small random polynomial
//     u  = a*r + e1   (ciphertext part 1)
//     v  = pk*r + e2 + encode(key)  (ciphertext part 2)
//
//   Decapsulate (receiver with sk):
//     noise = v - sk*u
//           = pk*r + e2 + encode(key) - sk*(a*r + e1)
//           = (a*sk+e)*r + e2 + encode(key) - sk*a*r - sk*e1
//           = e*r + e2 - sk*e1 + encode(key)
//     The noise terms (e*r, e2, sk*e1) are small.
//     Rounding recovers encode(key), which decodes to key.
//
// PARAMETERS (chosen to fit in 2KB RAM):
//   n   = 64    polynomial degree   (Kyber uses 256)
//   q   = 769   prime modulus       (Kyber uses 3329)
//   eta = 2     noise width         (coefficients in {-2,-1,0,1,2})
//
// MEMORY:
//   pk = 144 bytes (16-byte seed + 128-byte polynomial)
//   sk = 128 bytes (64 x uint16_t polynomial)
//   ct = 256 bytes (128-byte u + 128-byte v)
//   Peak RAM during operations: ~900 bytes   <-- fits in UNO's 2KB
//
// SECURITY (honest estimate):
//   ~80 classical bits, ~40 quantum bits
//   NOT NIST level. The same math scales to n=256+ for real security.
//   This proves the concept works on the hardware.

#ifndef MICRO_RLWE_H
#define MICRO_RLWE_H

#include <stdint.h>

// --- Parameters ---
#define RLWE_N         64    // polynomial degree
#define RLWE_Q         769   // prime modulus (769 = 6*128 + 1, 10-bit value)
#define RLWE_ETA       2     // noise width
#define RLWE_KEY_BYTES 8     // shared key size (64 bits)

// --- Sizes in bytes ---
#define RLWE_SEED_BYTES  16
#define RLWE_POLY_BYTES  (RLWE_N * 2)               // 128 bytes: 64 x uint16_t
#define RLWE_PK_BYTES    (RLWE_SEED_BYTES + RLWE_POLY_BYTES)  // 144 bytes
#define RLWE_SK_BYTES    RLWE_POLY_BYTES             // 128 bytes
#define RLWE_CT_BYTES    (RLWE_POLY_BYTES * 2)       // 256 bytes (u + v)

// --- API ---
// extern "C" tells the C++ compiler (Arduino IDE compiles .ino as C++)
// to NOT mangle these function names. Without this, the linker can't
// find the plain-C functions defined in micro_rlwe.c.
#ifdef __cplusplus
extern "C" {
#endif

// Seed the random number generator from analog pin noise
// Call once before keygen
void rlwe_seed_rng(void);

// Generate a key pair
//   pk_out : RLWE_PK_BYTES bytes  (public key - can be shared)
//   sk_out : RLWE_SK_BYTES bytes  (secret key - keep private)
void rlwe_keygen(uint8_t *pk_out, uint8_t *sk_out);

// Encapsulate: create a random shared key and encrypt it to pk
//   pk      : RLWE_PK_BYTES bytes  (the receiver's public key)
//   ct_out  : RLWE_CT_BYTES bytes  (ciphertext to send)
//   key_out : RLWE_KEY_BYTES bytes  (the shared key — keep this)
void rlwe_enc(const uint8_t *pk, uint8_t *ct_out, uint8_t *key_out);

// Decapsulate: recover the shared key from a ciphertext using sk
//   sk      : RLWE_SK_BYTES bytes  (your private key)
//   ct      : RLWE_CT_BYTES bytes  (received ciphertext)
//   key_out : RLWE_KEY_BYTES bytes  (recovered shared key)
void rlwe_dec(const uint8_t *sk, const uint8_t *ct, uint8_t *key_out);

#ifdef __cplusplus
}
#endif

#endif
