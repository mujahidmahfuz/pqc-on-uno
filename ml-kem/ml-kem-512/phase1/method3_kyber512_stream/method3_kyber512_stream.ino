// Method 3: Streaming Kyber-512 Decryption on Arduino UNO R3
//
// What this proves:
//   Real Kyber-512 polynomial math (n=256, q=3329, K=2) runs on a 2KB device.
//   This is the SAME algorithm as the NIST standard, not a scaled-down version.
//
// How it fits in 2KB:
//   - Secret key (768B) lives in FLASH — no RAM cost
//   - Ciphertext (768B) lives in EEPROM — no RAM cost
//   - Only 3 polynomials (512B each) in RAM at a time = 1536B
//   - Zeta table (256B) in FLASH instead of RAM
//   - Peak RAM: ~1800B out of 2048B
//
// BEFORE RUNNING:
//   1. Fill in k512_testdata.h with real test data from keygen_tool.c
//   2. Without real data, decryption runs but shows FAIL (expected — zeros ≠ real output)
//
// This is indcpa_dec only (CPA-secure). Not the full CCA-secure KEM dec.
// See problem_faced.txt Problem 10 for why full CCA dec is not yet possible.

#include "k512_core.h"
#include "k512_testdata.h"

// Output buffer for the decrypted message (32 bytes in RAM)
uint8_t g_msg_out[K512_MSG_BYTES];

// Helper: show free RAM right now
int freeRam() {
    extern int __heap_start, *__brkval;
    int v;
    return (int)&v - (__brkval == 0 ? (int)&__heap_start : (int)__brkval);
}

// Helper: print a byte array as hex
void printHex(const char *label, const uint8_t *data, int len) {
    Serial.print(label);
    for (int i = 0; i < len; i++) {
        if (data[i] < 0x10) Serial.print('0');
        Serial.print(data[i], HEX);
    }
    Serial.println();
}

void setup() {
    Serial.begin(9600);

    Serial.println(F("=== Method 3: Streaming Kyber-512 on UNO ==="));
    Serial.println();
    Serial.println(F("Algorithm: Kyber-512 indcpa_dec (CPA-secure)"));
    Serial.println(F("n=256, q=3329, K=2 — real NIST parameters"));
    Serial.println();

    // Memory stats
    Serial.print(F("sk size:  ")); Serial.print(K512_SK_BYTES);  Serial.println(F(" B in PROGMEM (free)"));
    Serial.print(F("ct size:  ")); Serial.print(K512_CT_BYTES);  Serial.println(F(" B in EEPROM  (free)"));
    Serial.print(F("msg size: ")); Serial.print(K512_MSG_BYTES); Serial.println(F(" B in RAM"));
    Serial.print(F("Free RAM at start: ")); Serial.print(freeRam()); Serial.println(F(" bytes"));
    Serial.println();

    // --- Step 1: Load ciphertext from PROGMEM into EEPROM ---
    // The streaming dec reads ct byte-by-byte from EEPROM during computation.
    // eeprom_update_byte only writes if value changed, so this is idempotent.
    // WARNING: First-time write takes ~2.5 seconds (768 bytes × 3.3ms/byte).
    Serial.print(F("Writing ct to EEPROM... "));
    unsigned long t0 = millis();
    {
        // Read ct from PROGMEM one byte at a time and write to EEPROM
        uint8_t buf[16];
        for (int chunk = 0; chunk < K512_CT_BYTES; chunk += 16) {
            int n = (K512_CT_BYTES - chunk < 16) ? K512_CT_BYTES - chunk : 16;
            memcpy_P(buf, ct_pgm + chunk, n);
            for (int j = 0; j < n; j++)
                eeprom_update_byte((uint8_t *)(uintptr_t)(chunk + j), buf[j]);
        }
    }
    Serial.print(millis() - t0); Serial.println(F(" ms"));
    Serial.print(F("Free RAM after EEPROM write: ")); Serial.print(freeRam()); Serial.println(F(" bytes"));
    Serial.println();

    // --- Step 2: Run streaming Kyber-512 decryption ---
    Serial.print(F("Running streaming indcpa_dec... "));
    t0 = millis();
    k512_stream_dec(sk_pgm, g_msg_out);
    unsigned long t_dec = millis() - t0;
    Serial.print(t_dec); Serial.println(F(" ms"));
    Serial.print(F("Free RAM after dec: ")); Serial.print(freeRam()); Serial.println(F(" bytes"));
    Serial.println();

    // --- Step 3: Show results ---
    printHex("Decrypted msg:  ", g_msg_out, K512_MSG_BYTES);

    // Compare with expected (read from PROGMEM)
    uint8_t expected[K512_MSG_BYTES];
    memcpy_P(expected, m_expected, K512_MSG_BYTES);
    printHex("Expected msg:   ", expected, K512_MSG_BYTES);

    Serial.println();
    bool match = (memcmp(g_msg_out, expected, K512_MSG_BYTES) == 0);
    Serial.print(F("Result: "));
    if (match) {
        Serial.println(F("PASS — Kyber-512 decryption correct!"));
    } else {
        Serial.println(F("FAIL — mismatch (fill k512_testdata.h with real test data)"));
    }

    Serial.println();
    Serial.println(F("--- Summary ---"));
    Serial.print(F("  Dec time: ")); Serial.print(t_dec); Serial.println(F(" ms"));
    Serial.println(F("  Keys in PROGMEM: 0 RAM bytes used for sk"));
    Serial.println(F("  ct in EEPROM:    0 RAM bytes used during dec"));
    Serial.println(F("  Peak poly RAM:   3 x 512B = 1536B (BSS)"));
}

void loop() {
    delay(10000);
}
