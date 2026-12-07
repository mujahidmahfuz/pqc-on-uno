// k1024_kem.h — ML-KEM-1024 (FIPS 203, K=4) for Arduino UNO R3
//
// The big difference from ML-KEM-512/768: the ciphertext (1568B) is larger than
// EEPROM(1024B) + free RAM(~250B) combined. It CANNOT be stored on the board.
// See Problem Phase2-D. Solution: STREAM the ciphertext over serial.
//   - enc emits ct one byte at a time  -> k1024_put()  (implemented in the .ino)
//   - dec pulls ct one byte at a time   -> k1024_get()  (implemented in the .ino)
//   - before each dec pass the crypto calls k1024_rewind() so the PC replays
//     the ct from byte 0.
// The PC is only a dumb relay/buffer for the ct — it does NO crypto.
//
// Memory: pk/sk in PROGMEM (0 RAM). 3 poly buffers (1536B) in BSS. ct never
// fully resident — only 8 coeffs (11 or 5 bytes) are packed/unpacked at a time.

#ifndef K1024_KEM_H
#define K1024_KEM_H

#include <stdint.h>

// ML-KEM-1024 sizes (FIPS 203, K=4)
#define K1024_K           4
#define K1024_N         256
#define K1024_Q        3329
#define K1024_POLYBYTES 384     // n*12/8
#define K1024_PK_BYTES 1568     // K*POLYBYTES + 32
#define K1024_SK_BYTES 1536     // K*POLYBYTES (indcpa sk)
#define K1024_DU         11     // u compressed to 11 bits/coeff
#define K1024_DV          5     // v compressed to  5 bits/coeff
#define K1024_CT_U_BYTES 1408   // K*352  (K * n*du/8)
#define K1024_CT_V_BYTES  160   //        (n*dv/8)
#define K1024_CT_BYTES   1568   // total ciphertext streamed over serial
#define K1024_MSG_BYTES   32
#define K1024_SYMBYTES    32
#define K1024_ETA1         2    // CBD2
#define K1024_ETA2         2    // CBD2

#ifdef __cplusplus
extern "C" {
#endif

// ---- Ciphertext stream hooks (implemented in the .ino over serial) ----
// enc calls k1024_put(b) for each ct byte, in order u[0..3] then v.
extern void    k1024_put(uint8_t b);
// dec calls k1024_get() for each ct byte, in the same order.
extern uint8_t k1024_get(void);
// crypto calls this before every pass that reads the ct, so the PC rewinds.
extern void    k1024_rewind(void);

// Diagnostic: m' (decrypted plaintext); after kem_dec it holds K_dec (see .ino).
extern uint8_t g_m_prime[];

// indcpa encryption: streams ct out via k1024_put().
void k1024_stream_enc(const uint8_t *pk_pgm,
                      const uint8_t msg[K1024_MSG_BYTES],
                      const uint8_t coins[K1024_SYMBYTES]);

// indcpa decryption: pulls ct in via k1024_get(), writes 32B message to m_out.
void k1024_stream_dec(const uint8_t *sk_pgm, uint8_t m_out[K1024_MSG_BYTES]);

// KEM enc (CCA via FO). Outputs shared secret K_out (32B).
void k1024_kem_enc(const uint8_t *pk_pgm,
                   const uint8_t *H_pk_pgm,
                   const uint8_t *m_pgm,
                   uint8_t K_out[K1024_SYMBYTES]);

// KEM dec (CCA via FO). Returns 0 if ct valid (K_out=K'), 1 if tampered.
uint8_t k1024_kem_dec(const uint8_t *sk_pgm,
                      const uint8_t *pk_pgm,
                      const uint8_t *H_pk_pgm,
                      const uint8_t *z_pgm,
                      uint8_t K_out[K1024_SYMBYTES]);

#ifdef __cplusplus
}
#endif

#endif
