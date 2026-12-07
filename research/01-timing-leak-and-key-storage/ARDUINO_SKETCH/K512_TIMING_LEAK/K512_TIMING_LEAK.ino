// K512_TIMING_LEAK.ino — Arduino UNO R3 hardware proof of two real findings:
//
//  (1) The original k512_kem_dec() (copied from Phase 1 Method 5) is NOT
//      constant-time: it only calls rejection_key() (an extra SHA3-256,
//      i.e. at least one extra keccak_f1600 call) when the ciphertext was
//      TAMPERED. On this AVR, keccak_f1600 is slow enough (SLH-DSA hardware
//      measurement: ~11.58ms per SHA-256-class compression; Kyber's SHA3
//      permutation is a bigger 25xuint64 state so it costs MORE per call,
//      not less) that the accept/reject branches should be trivially
//      distinguishable BY EYE on the Serial Monitor, no oscilloscope needed.
//      k512_kem_dec_ct() is the constant-time fix — same work every call.
//
//  (2) poly_tomsg() had a latent bug (same family as the already-documented
//      "Problem Phase2-E" in ML-KEM-768/1024): casting a NEGATIVE
//      Barrett-reduced coefficient straight to uint16_t corrupts the
//      decoded message bit. This build has the FIX already applied in
//      k512_kem.c. It is included here only so the two timing runs below
//      decrypt correctly and their comparison is meaningful.
//
// NO WRAPPER FUNCTIONS with their own locals here (deliberately) — an
// earlier version used a reencrypt() helper with its own local m[32], and
// on this exact board that pushed stack usage just over the edge (documented
// as Problem NW-6 in problem_faced.txt): stack overflow on AVR doesn't
// error, it silently corrupts data, giving a consistent-looking but WRONG
// ret=1/FAIL every time. Same flat, no-wrapper style as the proven Method 5
// .ino: g_K2 doubles as scratch for the plaintext message before each dec
// call overwrites it anyway (same trick Method 5 itself uses).
//
// WHAT TO DO: upload this sketch, open Serial Monitor at 9600 baud, and
// copy back everything it prints.
//
// WHAT WE EXPECT TO SEE:
//   - both "K match" lines (tests 1 and 3) should say PASS this time
//   - "branchy dec, ct VALID" time   << "branchy dec, ct TAMPERED" time
//     (the gap in ms IS the timing oracle, measured on real hardware)
//   - "const-time dec, ct VALID" time  ~=  "const-time dec, ct TAMPERED" time
//     (the two times should be close -- within normal jitter -- confirming
//     the fix removed the leak)

#include <avr/eeprom.h>
#include "k512_kem.h"
#include "k512_m5_testdata.h"

uint8_t g_K[32];
uint8_t g_K2[32];

void phex(const __FlashStringHelper *lbl, const uint8_t *d, uint8_t n) {
    Serial.print(lbl);
    for (uint8_t i = 0; i < n; i++) {
        if (d[i] < 0x10) Serial.print('0');
        Serial.print(d[i], HEX);
    }
    Serial.println();
}

void setup() {
    Serial.begin(9600);
    delay(200);
    Serial.println(F("=== K512 timing-leak hardware proof ==="));
    Serial.println();

    // ---- 1. branchy dec, VALID ct ----
    memcpy_P(g_K2, m_kem, 32);   // g_K2 = m (scratch; k512_kem_dec overwrites it below anyway)
    k512_kem_enc(pk_pgm, H_pk_pgm, g_K2, g_K);
    Serial.print(F("branchy dec, ct VALID...    "));
    unsigned long t0 = millis();
    uint8_t r0 = k512_kem_dec(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, g_K2);
    unsigned long t_valid_branchy = millis() - t0;
    Serial.print(t_valid_branchy); Serial.print(F(" ms   ret=")); Serial.print(r0);
    Serial.print(F("  K match=")); Serial.println(memcmp(g_K, g_K2, 32) == 0 ? F("PASS") : F("FAIL"));

    // ---- 2. branchy dec, TAMPERED ct ----
    memcpy_P(g_K2, m_kem, 32);
    k512_kem_enc(pk_pgm, H_pk_pgm, g_K2, g_K);
    eeprom_update_byte((uint8_t *)0, eeprom_read_byte((uint8_t *)0) ^ 0x01);
    Serial.print(F("branchy dec, ct TAMPERED... "));
    t0 = millis();
    uint8_t r1 = k512_kem_dec(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, g_K2);
    unsigned long t_tampered_branchy = millis() - t0;
    Serial.print(t_tampered_branchy); Serial.print(F(" ms   ret=")); Serial.print(r1);
    Serial.print(F("  K differs=")); Serial.println(memcmp(g_K, g_K2, 32) != 0 ? F("PASS") : F("FAIL"));

    Serial.print(F(">>> branchy leak gap: "));
    long gap1 = (long)t_tampered_branchy - (long)t_valid_branchy;
    Serial.print(gap1); Serial.println(F(" ms (this is the timing oracle)"));
    Serial.println();

    // ---- 3. constant-time dec, VALID ct ----
    memcpy_P(g_K2, m_kem, 32);
    k512_kem_enc(pk_pgm, H_pk_pgm, g_K2, g_K);
    Serial.print(F("const-time dec, ct VALID... "));
    t0 = millis();
    uint8_t r2 = k512_kem_dec_ct(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, g_K2);
    unsigned long t_valid_ct = millis() - t0;
    Serial.print(t_valid_ct); Serial.print(F(" ms   ret=")); Serial.print(r2);
    Serial.print(F("  K match=")); Serial.println(memcmp(g_K, g_K2, 32) == 0 ? F("PASS") : F("FAIL"));

    // ---- 4. constant-time dec, TAMPERED ct ----
    memcpy_P(g_K2, m_kem, 32);
    k512_kem_enc(pk_pgm, H_pk_pgm, g_K2, g_K);
    eeprom_update_byte((uint8_t *)0, eeprom_read_byte((uint8_t *)0) ^ 0x01);
    Serial.print(F("const-time dec, ct TAMPERED... "));
    t0 = millis();
    uint8_t r3 = k512_kem_dec_ct(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, g_K2);
    unsigned long t_tampered_ct = millis() - t0;
    Serial.print(t_tampered_ct); Serial.print(F(" ms   ret=")); Serial.print(r3);
    Serial.print(F("  K differs=")); Serial.println(memcmp(g_K, g_K2, 32) != 0 ? F("PASS") : F("FAIL"));

    Serial.print(F(">>> const-time gap: "));
    long gap2 = (long)t_tampered_ct - (long)t_valid_ct;
    Serial.print(gap2); Serial.println(F(" ms (should be small vs the branchy gap above)"));
    Serial.println();

    Serial.println(F("=== done ==="));
}

void loop() { delay(10000); }
