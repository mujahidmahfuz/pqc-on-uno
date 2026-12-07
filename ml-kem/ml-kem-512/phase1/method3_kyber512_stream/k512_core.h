// k512_core.h — Kyber-512 streaming decryption for Arduino UNO (2KB RAM)
//
// BIG IDEA (5-year-old version):
//   Kyber-512 keys are 768 bytes. UNO has 2048 bytes total.
//   Keys live in FLASH memory (30KB free) and EEPROM (1KB free).
//   RAM only holds 3 polynomials (512B each = 1536B) at a time.
//   We process ONE polynomial at a time, never all at once.
//
// This file is for:  DECRYPTION ONLY (indcpa_dec)
// Security level:   CPA-secure (not CCA — no re-encryption check)
// Standard:         Kyber-512 reference math, exact same algorithm
// K is fixed at 2  (Kyber-512 only)

#ifndef K512_CORE_H
#define K512_CORE_H

#include <stdint.h>

// --- Kyber-512 fixed parameters ---
#define K512_K    2      // polynomials per vector (Kyber-512 = 2)
#define K512_N  256      // polynomial degree
#define K512_Q 3329      // prime modulus

// --- Byte sizes ---
#define K512_POLYBYTES    384   // packed poly: 256 coeffs × 12 bits = 384 bytes
#define K512_SK_BYTES     768   // secret key: 2 × 384 = 768 bytes
#define K512_CT_U_BYTES   640   // ciphertext u part: 2 polys × 320 bytes (10 bits/coeff)
#define K512_CT_V_BYTES   128   // ciphertext v part: 256 coeffs × 4 bits = 128 bytes
#define K512_CT_BYTES     768   // total ciphertext: 640 + 128 = 768 bytes
#define K512_MSG_BYTES     32   // output message size

// --- EEPROM layout ---
// ct (768B) is stored in EEPROM addresses 0..767.
// UNO has 1024B of EEPROM — plenty.
#define K512_CT_EEPROM_ADDR  0

// --- Polynomial type ---
// One polynomial = 256 coefficients × 2 bytes = 512 bytes
typedef struct { int16_t coeffs[K512_N]; } k512_poly;

// --- Public API ---
#ifdef __cplusplus
extern "C" {
#endif

// Write ciphertext into EEPROM before calling stream_dec.
// ct must be exactly K512_CT_BYTES (768) bytes.
// NOTE: each EEPROM write takes ~3.3ms — 768 bytes = ~2.5 seconds total.
void k512_ct_to_eeprom(const uint8_t *ct);

// Run streaming Kyber-512 indcpa decryption.
//   sk_pgm : pointer to 768-byte secret key stored in PROGMEM
//   m_out  : pointer to 32-byte output buffer in RAM
// Reads ciphertext from EEPROM (must have called k512_ct_to_eeprom first).
void k512_stream_dec(const uint8_t *sk_pgm, uint8_t m_out[K512_MSG_BYTES]);

#ifdef __cplusplus
}
#endif

#endif
