// K512_CPA_DIAG.ino — isolate the CPA-only encrypt/decrypt round trip on
// real hardware (bypasses the KEM/FO wrapper entirely).
//
// Context: K512_ARITH_DIAG proved mont_red/fqmul/barr_red/to_pos/ntt_fwd are
// bit-exact on this chip vs the PC reference -- the arithmetic core is
// solid. But K512_TIMING_LEAK still gets ret=1/FAIL for a genuinely valid
// ciphertext. This sketch tests the parts NOT yet covered: compress/
// decompress (EEPROM round trip), CBD noise sampling, and basemul_acc --
// using k512_stream_enc/k512_stream_dec directly with a FIXED message and
// FIXED coins (same test as new-work/pc_test/debug8.c), so the printed "m2"
// can be compared byte-for-byte against the known-correct PC result.
//
// WHAT TO CHECK: copy back everything. "m match" should say PASS and m2
// should equa l the expect line exactly. If it does NOT match, that
// pinpoints the bug to compress/decompress, CBD, or basemul_acc (not the
// arithmetic primitives, which are already proven correct on this board).

#include <avr/eeprom.h>
#include "k512_kem_body.h"
#include "k512_m5_testdata.h"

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
    Serial.println(F("=== K512 CPA-only round-trip diagnostic ==="));
    Serial.println();

    uint8_t coins[32];
    memset(coins, 0x11, 32);
    uint8_t m[32];
    memcpy_P(m, m_kem, 32);

    k512_stream_enc(pk_pgm, m, coins);
    uint8_t m2[32];
    k512_stream_dec(sk_pgm, m2);

    phex(F("m : "), m, 32);
    phex(F("m2: "), m2, 32);
    Serial.println(F("expect m2 == 421337FF00112233445566778899AABBCCDDEEFF102030405060708090A0B0C0"));
    Serial.print(F("m match: "));
    Serial.println(memcmp(m, m2, 32) == 0 ? F("PASS") : F("FAIL"));

    int agree = 0;
    for (int i = 0; i < 32; i++) {
        uint8_t x = m[i] ^ m2[i];
        for (int b = 0; b < 8; b++) if (!((x >> b) & 1)) agree++;
    }
    Serial.print(F("bit agreement: ")); Serial.print(agree); Serial.println(F("/256"));

    Serial.println();
    Serial.println(F("=== done ==="));
}

void loop() { delay(10000); }
