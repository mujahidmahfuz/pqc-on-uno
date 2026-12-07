// Method 4: Streaming Kyber-512 enc + dec on Arduino UNO R3
//
// What this proves:
//   The Arduino can both ENCRYPT and DECRYPT using real Kyber-512.
//   No PC needed at crypto time. Both operations run on 2KB RAM.
//
// Test:
//   1. Encrypt m_in with pk → ciphertext stored in EEPROM
//   2. Decrypt ciphertext with sk → m_out
//   3. Verify m_out == m_in
//
// If PASS: Arduino runs full Kyber-512 indcpa enc AND dec on-chip.

#include <avr/eeprom.h>
#include "k512_enc.h"
#include "k512_m4_testdata.h"

// Fixed coins (randomness for enc) — in production, use a hardware RNG.
// For testing, fixed coins make the result deterministic and repeatable.
static const uint8_t test_coins[32] = {
    0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
    0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,0x10,
    0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,
    0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F,0x20
};

uint8_t g_msg_in[32];    // message to encrypt (copied from PROGMEM)
uint8_t g_msg_out[32];   // decrypted result

int freeRam() {
    extern int __heap_start, *__brkval;
    int v;
    return (int)&v - (__brkval == 0 ? (int)&__heap_start : (int)__brkval);
}

void printHex(const char *label, const uint8_t *d, int n) {
    Serial.print(label);
    for (int i = 0; i < n; i++) {
        if (d[i] < 0x10) Serial.print('0');
        Serial.print(d[i], HEX);
    }
    Serial.println();
}

void setup() {
    Serial.begin(9600);
    Serial.println(F("=== Method 4: Kyber-512 enc + dec on UNO ==="));
    Serial.println();
    Serial.print(F("Free RAM at start: ")); Serial.print(freeRam()); Serial.println(F(" B"));
    Serial.println();

    // Copy message from PROGMEM to RAM
    memcpy_P(g_msg_in, m_in, 32);

    printHex("Message in:  ", g_msg_in, 32);
    Serial.println();

    // --- Step 1: Encrypt ---
    Serial.print(F("Encrypting (enc)... "));
    unsigned long t0 = millis();
    k512_stream_enc(pk_pgm, g_msg_in, test_coins);
    unsigned long t_enc = millis() - t0;
    Serial.print(t_enc); Serial.println(F(" ms"));
    Serial.print(F("Free RAM after enc: ")); Serial.print(freeRam()); Serial.println(F(" B"));
    Serial.println();

    // --- Debug: print first 16 bytes of EEPROM (ct[0..15]) ---
    {
        uint8_t tmp[16];
        for (int ii = 0; ii < 16; ii++)
            tmp[ii] = eeprom_read_byte((uint8_t *)(uintptr_t)ii);
        printHex("ct[0..15]:   ", tmp, 16);
        Serial.println();
    }

    // --- Step 2: Decrypt (reads ct from EEPROM, written by enc above) ---
    Serial.print(F("Decrypting (dec)... "));
    t0 = millis();
    k512_stream_dec(sk_pgm, g_msg_out);
    unsigned long t_dec = millis() - t0;
    Serial.print(t_dec); Serial.println(F(" ms"));
    Serial.print(F("Free RAM after dec: ")); Serial.print(freeRam()); Serial.println(F(" B"));
    Serial.println();

    // --- Step 3: Verify ---
    printHex("Message out: ", g_msg_out, 32);
    Serial.println();

    bool pass = (memcmp(g_msg_in, g_msg_out, 32) == 0);
    Serial.print(F("Result: "));
    if (pass) {
        Serial.println(F("PASS — enc→dec round trip correct!"));
    } else {
        Serial.println(F("FAIL — mismatch"));
    }

    Serial.println();
    Serial.println(F("--- Summary ---"));
    Serial.print(F("  Enc time: ")); Serial.print(t_enc); Serial.println(F(" ms"));
    Serial.print(F("  Dec time: ")); Serial.print(t_dec); Serial.println(F(" ms"));
    Serial.print(F("  Total:    ")); Serial.print(t_enc + t_dec); Serial.println(F(" ms"));
    Serial.println(F("  pk in PROGMEM:  0 RAM bytes"));
    Serial.println(F("  sk in PROGMEM:  0 RAM bytes"));
    Serial.println(F("  ct in EEPROM:   0 RAM bytes"));
    Serial.println(F("  3 poly buffers: 1536 B (BSS)"));
}

void loop() { delay(10000); }
