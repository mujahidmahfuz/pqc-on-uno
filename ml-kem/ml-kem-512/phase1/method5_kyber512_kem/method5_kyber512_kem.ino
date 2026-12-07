// Method 5: Full CCA-secure Kyber-512 KEM on Arduino UNO R3
//
// Tests:
//   1. kem_enc  → K_a (shared secret, enc side)
//   2. kem_dec  → K_b (shared secret, dec side)
//   3. K_a == K_b?  → PASS: correct KEM
//   4. Tamper EEPROM[0] bit
//   5. kem_dec  → K_a (reuse buffer, tampered key)
//   6. K_b != K_a?  → PASS: CCA protection detects tampering
//
// RAM: only 2 key buffers (g_Ka + g_Kb = 64B) plus framework.
//      All string literals use F() to keep them in flash.

#include <avr/eeprom.h>
#include "k512_kem.h"
#include "k512_m5_testdata.h"

// Only 2 key buffers — reused across tests.
uint8_t g_Ka[32];
uint8_t g_Kb[32];

int freeRam() {
    extern int __heap_start, *__brkval;
    int v;
    return (int)&v - (__brkval == 0 ? (int)&__heap_start : (int)__brkval);
}

// Print label (from flash) then n hex bytes.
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
    Serial.println(F("=== Method 5: Kyber-512 KEM (CCA) on UNO ==="));
    Serial.print(F("Free RAM: ")); Serial.print(freeRam()); Serial.println(F(" B"));
    Serial.println();

    // Copy KEM seed from PROGMEM (use g_Kb as temp; it gets overwritten by dec anyway)
    memcpy_P(g_Kb, m_kem, 32);
    phex(F("seed: "), g_Kb, 32);
    Serial.println();

    // ---- Test 1: KEM enc ----
    Serial.print(F("KEM enc... "));
    unsigned long t0 = millis();
    k512_kem_enc(pk_pgm, H_pk_pgm, g_Kb, g_Ka);  // g_Kb = m, g_Ka = K_enc
    unsigned long t_enc = millis() - t0;
    Serial.print(t_enc); Serial.println(F(" ms"));
    phex(F("K_enc: "), g_Ka, 32);
    Serial.print(F("Free RAM: ")); Serial.print(freeRam()); Serial.println(F(" B"));
    Serial.println();

    // ---- Test 2: KEM dec ----
    Serial.print(F("KEM dec... "));
    t0 = millis();
    uint8_t r = k512_kem_dec(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, g_Kb);  // g_Kb = K_dec
    unsigned long t_dec = millis() - t0;
    Serial.print(t_dec); Serial.println(F(" ms"));
    phex(F("K_dec: "), g_Kb, 32);
    Serial.print(F("FO:  ct ")); Serial.println(r == 0 ? F("valid") : F("TAMPERED"));
    Serial.println();

    // ---- Test 3: keys match? ----
    bool ok = (memcmp(g_Ka, g_Kb, 32) == 0);
    Serial.print(F("K match: "));
    Serial.println(ok ? F("PASS") : F("FAIL"));
    Serial.println();

    // ---- Test 4: tamper EEPROM[0] ----
    Serial.println(F("--- Tamper test ---"));
    eeprom_update_byte((uint8_t *)0,
                       eeprom_read_byte((uint8_t *)0) ^ 0x01);
    Serial.println(F("Flipped EEPROM[0] bit 0."));

    // ---- Test 5: dec with tampered ct ----
    Serial.print(F("KEM dec (tampered)... "));
    t0 = millis();
    uint8_t r2 = k512_kem_dec(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, g_Ka);  // overwrites g_Ka
    t_dec = millis() - t0;
    Serial.print(t_dec); Serial.println(F(" ms"));
    phex(F("K_bad: "), g_Ka, 32);
    Serial.print(F("FO:  ct ")); Serial.println(r2 == 1 ? F("tampered — PASS") : F("valid?? FAIL"));
    Serial.println();

    // ---- Test 6: keys differ? ----
    bool diff = (memcmp(g_Kb, g_Ka, 32) != 0);
    Serial.print(F("K changed: "));
    Serial.println(diff ? F("PASS") : F("FAIL"));

    // ---- Final ----
    Serial.println();
    bool all = ok && diff && (r == 0) && (r2 == 1);
    Serial.println(all ? F("ALL PASS — CCA-secure KEM on 2KB UNO!")
                       : F("SOME TESTS FAILED"));
    Serial.print(F("Enc time: ")); Serial.print(t_enc); Serial.println(F(" ms"));
}

void loop() { delay(10000); }
