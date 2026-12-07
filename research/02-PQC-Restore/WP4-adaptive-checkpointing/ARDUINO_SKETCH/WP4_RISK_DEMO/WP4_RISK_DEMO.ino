// WP4_RISK_DEMO.ino — PQC-Restore WP4 extension: the self-learned
// on-device failure-rate estimator (risk.c/.h), running on real hardware.
//
// This demonstrates the BOOKKEEPING mechanism itself (real EEPROM
// integer arithmetic, on real hardware) using a SIMULATED operating
// history, built by calling the same recording functions a real
// integration would call, just without needing dozens of real physical
// resets to build up that history. EEPROM persistence across a REAL
// reset was already proven separately and conclusively by WP3's own
// demo (WP3_CKPT_DEMO.ino) -- this sketch is about the arithmetic and
// the decision function, not re-proving that persistence works.
//
// WHAT TO CHECK: copy back everything. In particular:
//   - "Scenario 1" (a realistic ~15% simulated interruption rate) and
//     "Scenario 2" (a worst-case 100% simulated interruption rate)
//     should BOTH report "worth it: NO" for ML-KEM-512's two real
//     checkpoints -- this is the paper finding (WP4_ENERGY_AND_RISK_
//     EXTENSION.md Section B.4), now confirmed running on the real chip,
//     not just in a PC test.
//   - "Scenario 3" (a stand-in for a long operation like SLH-DSA
//     signing, using a tiny break-even constant) should report
//     "worth it: YES" after only a couple of simulated interruptions.

#include <avr/eeprom.h>
#include "risk.h"

// Break-even constants precomputed offline -- see
// WP4_ENERGY_AND_RISK_EXTENSION.md Section B.3 for the derivation.
#define K_MILLI_ROW1       1583   // ML-KEM-512, row-1 checkpoint
#define K_MILLI_ROW2       1296   // ML-KEM-512, row-2 checkpoint
#define K_MILLI_LONG_OP       1   // stand-in for a long operation (e.g. SLH-DSA-128s)

void report(const __FlashStringHelper *label) {
    Serial.println(label);
    uint16_t est = risk_estimate_permille();
    Serial.print(F("  observed interruption rate: "));
    if (est == 0xFFFF) Serial.println(F("not enough data yet"));
    else { Serial.print(est / 10); Serial.print('.'); Serial.print(est % 10); Serial.println(F("%")); }

    Serial.print(F("  row1 (k=1583) worth it: "));
    Serial.println(risk_worth_checkpointing(K_MILLI_ROW1) ? F("YES") : F("NO"));
    Serial.print(F("  row2 (k=1296) worth it: "));
    Serial.println(risk_worth_checkpointing(K_MILLI_ROW2) ? F("YES") : F("NO"));
    Serial.print(F("  long-op stand-in (k=1) worth it: "));
    Serial.println(risk_worth_checkpointing(K_MILLI_LONG_OP) ? F("YES") : F("NO"));
    Serial.println();
}

void setup() {
    Serial.begin(9600);
    delay(200);
    Serial.println(F("=== WP4 extension: self-learned failure-rate estimator (real hardware) ==="));
    Serial.println();

    // ---- Scenario 1: a realistic-ish simulated history: 20 attempts, 3 interrupted (~15%) ----
    risk_reset();
    for (int i = 0; i < 20; i++) {
        risk_record_attempt();
        if (i == 3 || i == 9 || i == 15) risk_record_interruption();
    }
    report(F("Scenario 1: 20 simulated attempts, 3 interrupted (~15%)"));

    // ---- Scenario 2: worst case -- every single attempt interrupted ----
    risk_reset();
    for (int i = 0; i < 20; i++) { risk_record_attempt(); risk_record_interruption(); }
    report(F("Scenario 2: 20 simulated attempts, ALL interrupted (100%, worst case)"));

    // ---- Scenario 3: same 100% rate, but judged against a long-operation k ----
    Serial.println(F("Scenario 3: SAME 100% history as Scenario 2, but note the"));
    Serial.println(F("long-op stand-in line above already said YES even back in"));
    Serial.println(F("Scenario 1's much milder ~15% history -- that's the point:"));
    Serial.println(F("for a long enough operation, almost any observed failure"));
    Serial.println(F("rate clears the bar, per Section B.5's ~49.5-year-MTBF finding."));
    Serial.println();

    risk_reset();
    Serial.println(F("=== done ==="));
}

void loop() { delay(10000); }
