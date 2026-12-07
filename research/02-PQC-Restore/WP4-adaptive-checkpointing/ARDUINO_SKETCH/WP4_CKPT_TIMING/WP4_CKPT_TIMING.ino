// WP4_CKPT_TIMING.ino — PQC-Restore WP4: measure ckpt_save/ckpt_load's
// REAL execution time and keccak_f1600 call count on real hardware.
//
// WP3 measured this mechanism's STACK cost on real hardware but never its
// TIME cost -- and WP4 (deciding WHEN to checkpoint) cannot make that
// decision against WP1's real per-phase costs without a real number here
// too. This project's own established rule (Problem Phase2-J): measure,
// don't estimate.
//
// Runs ckpt_save() several times in a row (each on top of whatever the
// previous save left in EEPROM, so both the "first ever save" case and
// the "steady state, alternating slots" case get measured) and ckpt_load()
// once, timing each and counting keccak_f1600 calls exactly like WP1 did.

#include <avr/eeprom.h>
#include "k512_kem_body.h"
#include "checkpoint_body.h"
#include "k512_m5_testdata.h"

unsigned long g_t0, g_k0;
static void phaseStart() { g_t0 = micros(); g_k0 = g_f1600_calls; }
static void phaseEnd(const __FlashStringHelper *label) {
    unsigned long dt = micros() - g_t0;
    unsigned long dk = g_f1600_calls - g_k0;
    Serial.print(label);
    Serial.print(F("\t")); Serial.print(dt);
    Serial.print(F(" us\tkeccak+=")); Serial.println(dk);
}

void setup() {
    Serial.begin(9600);
    delay(200);
    Serial.println(F("=== WP4: ckpt_save/ckpt_load timing on real hardware ==="));
    Serial.println();

    uint8_t m[32]; memcpy_P(m, m_kem, 32);

    // Clear both slots first so "save 1" is a clean first-ever save
    // (EEPROM likely already zero/garbage from prior tests either way --
    // this just makes the starting condition explicit and repeatable).
    ckpt_clear();

    phaseStart();
    ckpt_save(z_pgm, 3, 0x01, m);
    phaseEnd(F("ckpt_save #1 (first-ever, targets slot A)"));

    phaseStart();
    ckpt_save(z_pgm, 5, 0x02, m);
    phaseEnd(F("ckpt_save #2 (targets slot B, slot A untouched)"));

    phaseStart();
    ckpt_save(z_pgm, 7, 0x03, m);
    phaseEnd(F("ckpt_save #3 (targets slot A again, steady state)"));

    phaseStart();
    ckpt_save(z_pgm, 9, 0x04, m);
    phaseEnd(F("ckpt_save #4 (targets slot B again, steady state)"));

    uint16_t seq; uint8_t phase, loop, m_out[32];
    phaseStart();
    uint8_t ok = ckpt_load(z_pgm, &seq, &phase, &loop, m_out);
    phaseEnd(F("ckpt_load (finds the newest, verifies it)"));
    Serial.print(F("load ok=")); Serial.print(ok);
    Serial.print(F(" phase=")); Serial.print(phase);
    Serial.print(F(" m match=")); Serial.println(memcmp(m, m_out, 32) == 0 ? F("PASS") : F("FAIL"));

    ckpt_clear();
    Serial.println();
    Serial.println(F("=== done ==="));
}

void loop() { delay(10000); }
