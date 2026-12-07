// K512_ARITH_DIAG.ino — print core modular-arithmetic function outputs on
// REAL AVR hardware, for known test inputs, so they can be diffed against
// the already-verified-correct PC values (new-work pc_test/debug5.c).
//
// Why: the K512_TIMING_LEAK sketch (same k512_kem.c, both known fixes
// applied) still gets ret=1/FAIL for a genuinely valid ciphertext on real
// hardware, even though the identical source round-trips 256/256 bits on
// PC. Something differs between PC and AVR beyond the two bugs already
// found and fixed (barr_red's (1<<25) width bug, poly_tomsg's negative-cast
// bug). This sketch isolates WHICH primitive (if any) diverges, by
// printing runtime-computed values for direct comparison -- a PC
// simulation can't catch an AVR-only miscompile; only the real chip can.
//
// WHAT TO CHECK: copy back everything printed. Compare each line's value
// against the "expect" comment above it. Any mismatch pinpoints the bug.

#include "k512_kem_body.h"   // pulls in mont_red/fqmul/barr_red/to_pos as statics

void setup() {
    Serial.begin(9600);
    delay(200);
    Serial.println(F("=== K512 arithmetic diagnostic ==="));

    // expect: 255 -1132 1132 -1333 1333 -255 255 621 -621
    int16_t a_vals[] = {1,100,-100,1000,-1000,3328,-3328,32000,-32000};
    Serial.println(F("mont_red((int32_t)a*100) for a in {1,100,-100,1000,-1000,3328,-3328,32000,-32000}:"));
    Serial.println(F("expect: 255 -1132 1132 -1333 1333 -255 255 621 -621"));
    Serial.print(F("got:    "));
    for (uint8_t i = 0; i < 9; i++) {
        int16_t r = mont_red((int32_t)a_vals[i] * 100);
        Serial.print(r); Serial.print(' ');
    }
    Serial.println();
    Serial.println();

    Serial.println(F("fqmul(2,3) expect 1014, fqmul(100,200) expect 1065:"));
    Serial.print(F("got: "));
    Serial.print(fqmul(2,3)); Serial.print(' ');
    Serial.println(fqmul(100,200));
    Serial.println();

    Serial.println(F("barr_red(5000) expect -1658, barr_red(-5000) expect 1658, barr_red(1) expect 1:"));
    Serial.print(F("got: "));
    Serial.print(barr_red(5000)); Serial.print(' ');
    Serial.print(barr_red(-5000)); Serial.print(' ');
    Serial.println(barr_red(1));
    Serial.println();

    // to_pos: expect to_pos(-1)=3328, to_pos(1665)=1665, to_pos(-1664)=1665, to_pos(0)=0
    Serial.println(F("to_pos(-1) expect 3328, to_pos(1665) expect 1665, to_pos(-1664) expect 1665, to_pos(0) expect 0:"));
    Serial.print(F("got: "));
    Serial.print(to_pos(-1)); Serial.print(' ');
    Serial.print(to_pos(1665)); Serial.print(' ');
    Serial.print(to_pos(-1664)); Serial.print(' ');
    Serial.println(to_pos(0));
    Serial.println();

    // NTT forward on a known small poly, print first 8 coeffs.
    // expect (computed on PC with this exact ntt_fwd, orig[i]=(i*37)%3329, only fwd, poly_reduce after):
    Serial.println(F("ntt_fwd+reduce of r[i]=(i*37)%3329, first 8 coeffs:"));
    Serial.println(F("expect: -10 -1263 -920 -546 -904 237 -215 1147"));
    for (int i = 0; i < 256; i++) g_a[i] = (int16_t)((i * 37) % K512_Q);
    ntt_fwd(g_a); poly_reduce(g_a);
    Serial.print(F("got:    "));
    for (int i = 0; i < 8; i++) { Serial.print(g_a[i]); Serial.print(' '); }
    Serial.println();

    Serial.println();
    Serial.println(F("=== done ==="));
}

void loop() { delay(10000); }
