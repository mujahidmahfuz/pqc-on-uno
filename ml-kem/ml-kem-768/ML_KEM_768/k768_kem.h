// k768_kem.h — ML-KEM-768 (FIPS 203, K=3) for Arduino UNO R3
//
// Memory layout:
//   pk (1184B) in PROGMEM
//   indcpa_sk (1152B) in PROGMEM
//   H(pk) (32B) + z (32B) in PROGMEM
//   ct (1088B): first 1024B in EEPROM, last 64B in g_ct_ovf (BSS)
//   3 poly buffers (1536B) in BSS

#ifndef K768_KEM_H
#define K768_KEM_H

#include <stdint.h>

// ML-KEM-768 sizes (FIPS 203, K=3)
#define K768_K           3
#define K768_N         256
#define K768_Q        3329
#define K768_POLYBYTES  384    // n*12/8 = packed poly bytes
#define K768_PK_BYTES  1184    // K*POLYBYTES + 32
#define K768_SK_BYTES  1152    // K*POLYBYTES (indcpa_sk only)
#define K768_CT_BYTES  1088    // K*320 + 128
#define K768_CT_U_BYTES 960    // K*320 (u compressed)
#define K768_CT_V_BYTES 128    // 128 (v compressed)
#define K768_MSG_BYTES   32
#define K768_SYMBYTES    32
#define K768_ETA1         2    // CBD2 for sp (K=3 uses eta1=2, NOT eta1=3 like K=2)
#define K768_ETA2         2    // CBD2 for ep

// EEPROM layout:
//   [0..959]   u[0..2] compressed (K*320 = 960B)
//   [960..1023] v[0..63] first half of v (64B)
// g_ct_ovf[0..63]: v[64..127] second half of v (64B, in BSS)
#define K768_EEPROM_BYTES 1024
#define K768_CT_OVF_BYTES  64   // bytes that overflow EEPROM

#ifdef __cplusplus
extern "C" {
#endif

// Diagnostic access to internal BSS state (for Serial print in .ino)
extern uint8_t g_ct_ovf[];   // 64B: last 64B of ct (v coeffs 128..255)
extern uint8_t g_m_prime[];  // 32B: decrypted m' after k768_kem_dec

// Write a precomputed ciphertext (1088B) to EEPROM + g_ct_ovf.
// Use this to load a PC-generated ct for testing.
void k768_ct_to_eeprom(const uint8_t *ct);

// indcpa encryption: pk (1184B PROGMEM), msg (32B), coins (32B)
// Writes ct to EEPROM[0..1023] and g_ct_ovf[0..63].
void k768_stream_enc(const uint8_t *pk_pgm,
                     const uint8_t msg[K768_MSG_BYTES],
                     const uint8_t coins[K768_SYMBYTES]);

// indcpa decryption: sk (1152B PROGMEM)
// Reads ct from EEPROM + g_ct_ovf, writes 32B message to m_out.
void k768_stream_dec(const uint8_t *sk_pgm, uint8_t m_out[K768_MSG_BYTES]);

// KEM enc (CCA-secure via FO transform):
//   m_pgm (32B, PROGMEM) = random seed
//   Internally copies m_pgm to g_m_prime (BSS) to avoid PROGMEM read issues.
//   Derives r = G(m||H(pk))[32..63], encrypts m with r.
//   Outputs K = G(m||H(pk))[0..31] as shared secret.
void k768_kem_enc(const uint8_t *pk_pgm,
                  const uint8_t *H_pk_pgm,
                  const uint8_t *m_pgm,
                  uint8_t K_out[K768_SYMBYTES]);

// KEM dec (CCA-secure via FO transform):
//   Reads ct from EEPROM + g_ct_ovf.
//   Decrypts → m'. Re-derives K'||r'. Re-encrypts and compares.
//   Returns 0 if ct is valid (K_out = K'), 1 if tampered (K_out = SHA3-256(z)).
uint8_t k768_kem_dec(const uint8_t *sk_pgm,
                     const uint8_t *pk_pgm,
                     const uint8_t *H_pk_pgm,
                     const uint8_t *z_pgm,
                     uint8_t K_out[K768_SYMBYTES]);

#ifdef __cplusplus
}
#endif

#endif
