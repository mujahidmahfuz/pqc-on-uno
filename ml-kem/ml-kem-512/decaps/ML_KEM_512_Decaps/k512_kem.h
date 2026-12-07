// k512_kem.h — Full CCA-secure Kyber-512 KEM for Arduino UNO (2KB RAM)
//
// Method 5: Full KEM with Fujisaki-Okamoto transform.
//   indcpa enc + dec (from Method 4) + FO re-encryption check.
//
// Memory layout (same as Method 4):
//   pk (800B) + sk (768B) + H(pk) (32B) + z (32B) in PROGMEM
//   ct (768B) in EEPROM
//   3 poly buffers (1536B) in BSS

#ifndef K512_KEM_H
#define K512_KEM_H

#include <stdint.h>

// Kyber-512 sizes
#define K512_K            2
#define K512_N          256
#define K512_Q         3329
#define K512_POLYBYTES  384
#define K512_PK_BYTES   800
#define K512_SK_BYTES   768
#define K512_CT_BYTES   768
#define K512_MSG_BYTES   32
#define K512_SYMBYTES    32

#ifdef __cplusplus
extern "C" {
#endif

// ---- low-level: indcpa enc + dec ----

// Write precomputed ct to EEPROM (for testing dec standalone)
void k512_ct_to_eeprom(const uint8_t *ct);

// indcpa encryption: pk_pgm (800B PROGMEM), msg (32B RAM), coins (32B RAM)
// Writes 768B ciphertext to EEPROM[0..767].
void k512_stream_enc(const uint8_t *pk_pgm,
                     const uint8_t msg[K512_MSG_BYTES],
                     const uint8_t coins[K512_SYMBYTES]);

// indcpa decryption: sk_pgm (768B PROGMEM)
// Reads ct from EEPROM, writes 32B message to m_out.
void k512_stream_dec(const uint8_t *sk_pgm, uint8_t m_out[K512_MSG_BYTES]);

// ---- key generation on the chip (FIPS 203) ----
// d (32B RAM) is the SECRET seed. It is not changed or stored.
// Writes the public key: EEPROM[0..799] = ek, EEPROM[800..831] = SHA3-256(ek).
#define K512_EE_EK    0
#define K512_EE_H   800
void k512_keygen(const uint8_t d[K512_SYMBYTES]);

// ---- decapsulation from the seed (no stored sk or pk) ----
// d_pgm, z_pgm: the two 32B secret seeds, in flash.
// EEPROM[0..767] = ciphertext.
// EEPROM[768..799] = rho, [800..831] = H(ek): both left there by keygen.
// Writes nothing to EEPROM. Returns 0 if the ciphertext is valid, else 1.
uint8_t k512_seed_dec(const uint8_t *d_pgm, const uint8_t *z_pgm,
                      uint8_t K_out[K512_SYMBYTES]);

// ---- full KEM (CCA-secure via FO transform) ----

// KEM enc:
//   m (32B RAM) — random seed (use hardware RNG in production)
//   Computes K || r = SHA3-512(m || H(pk)), runs indcpa_enc(pk, m, r).
//   Writes ct to EEPROM. Outputs K (32B shared secret).
void k512_kem_enc(const uint8_t *pk_pgm,
                  const uint8_t *H_pk_pgm,
                  const uint8_t m[K512_SYMBYTES],
                  uint8_t K_out[K512_SYMBYTES]);

// KEM dec:
//   Reads ct from EEPROM. Runs indcpa_dec → m'.
//   Re-derives K' || r' = SHA3-512(m' || H(pk)).
//   Re-encrypts m' with r' — compares with EEPROM ct byte-by-byte.
//   If ct matches: outputs K'.
//   If ct tampered: outputs SHA3-256(z) — implicit rejection key.
//   Returns 0 on success, 1 if ct was tampered.
uint8_t k512_kem_dec(const uint8_t *sk_pgm,
                     const uint8_t *pk_pgm,
                     const uint8_t *H_pk_pgm,
                     const uint8_t *z_pgm,
                     uint8_t K_out[K512_SYMBYTES]);

#ifdef __cplusplus
}
#endif

#endif
