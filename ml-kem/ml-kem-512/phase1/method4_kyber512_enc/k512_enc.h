// k512_enc.h — Streaming Kyber-512 enc + dec for Arduino UNO (2KB RAM)
//
// Method 4: Encrypt AND decrypt — both on the chip.
// pk (800B) + sk (768B) live in PROGMEM (flash). Zero RAM cost.
// Ciphertext (768B) written to / read from EEPROM. Zero RAM during crypto.
// Only 3 polynomials (512B × 3 = 1536B) live in RAM at a time.
//
// HOW ENC FITS IN 2KB:
//   Normal enc needs ~7680B of stack (A matrix + noise polys + ciphertext).
//   We process ONE output polynomial at a time, regenerating noise as needed.
//   Keccak state (200B) lives inside one of the poly buffers (512B each).
//   No extra RAM needed for keccak.

#ifndef K512_ENC_H
#define K512_ENC_H

#include <stdint.h>

// Kyber-512 sizes
#define K512_K            2
#define K512_N          256
#define K512_Q         3329
#define K512_POLYBYTES  384   // packed poly: 12 bits × 256 = 384 bytes
#define K512_PK_BYTES   800   // pk = polyvec (768B) + seed (32B)
#define K512_SK_BYTES   768   // indcpa sk = polyvec (768B)
#define K512_CT_BYTES   768   // ct = u (640B) + v (128B)
#define K512_MSG_BYTES   32
#define K512_SYMBYTES    32
#define K512_CT_EEPROM_ADDR 0

#ifdef __cplusplus
extern "C" {
#endif

// Streaming Kyber-512 indcpa encryption.
//   pk_pgm : 800-byte public key in PROGMEM
//   msg    : 32-byte message in RAM
//   coins  : 32-byte randomness in RAM (use a hardware RNG in production)
// Writes 768-byte ciphertext to EEPROM addresses 0..767.
void k512_stream_enc(const uint8_t *pk_pgm,
                     const uint8_t msg[K512_MSG_BYTES],
                     const uint8_t coins[K512_SYMBYTES]);

// Streaming Kyber-512 indcpa decryption.
//   sk_pgm : 768-byte secret key in PROGMEM
//   m_out  : 32-byte output buffer in RAM
// Reads ciphertext from EEPROM (must call k512_stream_enc or k512_ct_to_eeprom first).
void k512_stream_dec(const uint8_t *sk_pgm, uint8_t m_out[K512_MSG_BYTES]);

// Write a raw ciphertext into EEPROM (for testing: load a PC-generated ct).
void k512_ct_to_eeprom(const uint8_t *ct);

#ifdef __cplusplus
}
#endif

#endif
