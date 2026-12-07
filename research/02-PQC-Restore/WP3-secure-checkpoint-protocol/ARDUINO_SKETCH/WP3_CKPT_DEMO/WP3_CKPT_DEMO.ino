// WP3_CKPT_DEMO.ino — PQC-Restore WP3: real-hardware, real-power-cycle
// demonstration of the secure checkpoint protocol.
//
// This is a TWO-RUN demo, deliberately spanning an ACTUAL board reset
// (not simulated in software) -- the most faithful test of "the device
// forgets its RAM, keeps its EEPROM, and can still resume correctly."
//
// RUN 1 (first boot after upload):
//   - Computes a REFERENCE shared secret K_ref via a normal, uninterrupted
//     encapsulation, and stores it in a spare EEPROM region (past the
//     ciphertext and the two checkpoint slots) so it survives a reset.
//   - Saves a checkpoint (phase=1, loop=0, the random input m) -- standing
//     in for "the device was interrupted partway through encapsulation."
//   - Prints instructions and stops.
//
// RUN 2 (after you press the physical RESET button):
//   - Detects the reference marker from Run 1 in EEPROM.
//   - Loads the checkpoint (proves the security properties: it only
//     succeeds if the stored record's integrity tag verifies).
//   - "Resumes" by re-running encapsulation from the recovered m.
//   - Compares the resumed shared secret against Run 1's reference.
//   - Clears both the checkpoint and the reference marker, so a THIRD
//     reset starts the whole demo over from Run 1 again.
//
// WHAT TO DO: upload, open Serial Monitor @ 9600, copy back Run 1's
// output, then press the UNO's physical RESET button (do not re-upload),
// and copy back Run 2's output too.

#include <avr/eeprom.h>
#include "k512_kem_body.h"
#include "checkpoint_body.h"
#include "k512_m5_testdata.h"

#define KREF_MARKER_OFFSET 872
#define KREF_OFFSET        873   // 32 bytes: [873, 905)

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
    Serial.println(F("=== WP3 checkpoint demo (real power-cycle test) ==="));

    uint8_t marker = eeprom_read_byte((uint8_t *)(uintptr_t)KREF_MARKER_OFFSET);

    if (marker != 0xA5) {
        // ---------------- RUN 1 ----------------
        Serial.println(F("RUN 1: computing reference, saving checkpoint..."));

        uint8_t m[32];
        memcpy_P(m, m_kem, 32);

        uint8_t K_ref[32];
        unsigned long t0 = millis();
        k512_kem_enc(pk_pgm, H_pk_pgm, m, K_ref);
        unsigned long t_enc = millis() - t0;
        phex(F("reference K: "), K_ref, 32);
        Serial.print(F("enc time: ")); Serial.print(t_enc); Serial.println(F(" ms"));

        eeprom_update_byte((uint8_t *)(uintptr_t)KREF_MARKER_OFFSET, 0xA5);
        for (int i = 0; i < 32; i++)
            eeprom_update_byte((uint8_t *)(uintptr_t)(KREF_OFFSET + i), K_ref[i]);

        ckpt_save(z_pgm, 1, 0, m);
        Serial.println(F("checkpoint saved (phase=1, loop=0)."));

        Serial.println();
        Serial.println(F(">>> Now press the UNO's RESET button (do NOT re-upload) <<<"));
        Serial.println(F(">>> and copy back what prints next.                     <<<"));
    } else {
        // ---------------- RUN 2 ----------------
        Serial.println(F("RUN 2: loading checkpoint, resuming..."));

        uint16_t seq; uint8_t phase, loop, m_recovered[32];
        uint8_t ok = ckpt_load(z_pgm, &seq, &phase, &loop, m_recovered);
        Serial.print(F("checkpoint load: "));
        Serial.println(ok ? F("FOUND, integrity verified") : F("NOT FOUND"));

        if (ok) {
            Serial.print(F("recovered phase=")); Serial.print(phase);
            Serial.print(F(" loop=")); Serial.print(loop);
            Serial.print(F(" seq=")); Serial.println(seq);

            uint8_t K_resumed[32];
            unsigned long t0 = millis();
            k512_kem_enc(pk_pgm, H_pk_pgm, m_recovered, K_resumed);
            unsigned long t_enc = millis() - t0;
            phex(F("resumed  K: "), K_resumed, 32);
            Serial.print(F("enc time: ")); Serial.print(t_enc); Serial.println(F(" ms"));

            uint8_t K_ref[32];
            for (int i = 0; i < 32; i++)
                K_ref[i] = eeprom_read_byte((uint8_t *)(uintptr_t)(KREF_OFFSET + i));
            phex(F("reference K: "), K_ref, 32);

            Serial.print(F(">>> K match (resume == reference): "));
            Serial.println(memcmp(K_ref, K_resumed, 32) == 0 ? F("PASS") : F("FAIL"));
        }

        eeprom_update_byte((uint8_t *)(uintptr_t)KREF_MARKER_OFFSET, 0);
        ckpt_clear();
        Serial.println();
        Serial.println(F("Demo complete. Markers cleared. Reset again to rerun from Run 1."));
    }

    Serial.println(F("=== done ==="));
}

void loop() { delay(10000); }
