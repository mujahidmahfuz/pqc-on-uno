// K512_KEM_DIAG.ino — manually replicate k512_kem_enc/k512_kem_dec step by
// step, printing EVERY intermediate value, to find exactly where the KEM
// layer diverges from the CPA layer (which K512_CPA_DIAG already proved
// correct on this exact board).
//
// Calls the file-static g_hash() and k512_stream_enc_verify() directly --
// this only works because k512_kem_body.h is #included textually into this
// .ino, same trick as K512_CPA_DIAG.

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
    Serial.println(F("=== K512 KEM internal-state diagnostic ==="));
    Serial.println();

    uint8_t m[32];
    memcpy_P(m, m_kem, 32);
    phex(F("m:       "), m, 32);

    // ---- ENC side (manually replicates k512_kem_enc) ----
    uint8_t r[32], K_enc[32];
    g_hash(m, H_pk_pgm, K_enc, r);
    phex(F("K_enc:   "), K_enc, 32);
    phex(F("r:       "), r, 32);
    k512_stream_enc(pk_pgm, m, r);   // writes ct to EEPROM
    Serial.println(F("ct written to EEPROM."));
    Serial.println();

    // ---- DEC side (manually replicates k512_kem_dec) ----
    uint8_t m_prime[32];
    k512_stream_dec(sk_pgm, m_prime);
    phex(F("m_prime: "), m_prime, 32);
    Serial.print(F("m_prime == m: "));
    Serial.println(memcmp(m, m_prime, 32) == 0 ? F("YES") : F("NO"));
    Serial.println();

    uint8_t r_prime[32], K_prime[32];
    g_hash(m_prime, H_pk_pgm, K_prime, r_prime);
    phex(F("K_prime: "), K_prime, 32);
    phex(F("r_prime: "), r_prime, 32);
    Serial.print(F("r_prime == r: "));
    Serial.println(memcmp(r, r_prime, 32) == 0 ? F("YES") : F("NO"));
    Serial.print(F("K_prime == K_enc: "));
    Serial.println(memcmp(K_enc, K_prime, 32) == 0 ? F("YES") : F("NO"));
    Serial.println();

    uint8_t diff = k512_stream_enc_verify(pk_pgm, m_prime, r_prime);
    Serial.print(F("enc_verify diff (0 = ct matches): "));
    Serial.println(diff);
    Serial.println();

    // ---- Now call the REAL public functions on the SAME ct, for direct
    // comparison. Only structural difference from the manual replication
    // above: k512_kem_dec() stores its intermediate key in the global
    // g_kem_tmp instead of a local variable. Testing whether THAT matters.
    Serial.println(F("--- now calling the REAL k512_kem_dec() on the same ct ---"));
    uint8_t K_real[32];
    uint8_t r_real = k512_kem_dec(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, K_real);
    phex(F("K_real:  "), K_real, 32);
    Serial.print(F("k512_kem_dec ret: ")); Serial.println(r_real);
    Serial.print(F("K_real == K_enc: "));
    Serial.println(memcmp(K_enc, K_real, 32) == 0 ? F("YES") : F("NO"));
    phex(F("g_kem_tmp (global, post-call): "), g_kem_tmp, 32);
    Serial.println();

    Serial.println(F("--- and the REAL k512_kem_dec_ct() on the same ct ---"));
    uint8_t K_real2[32];
    uint8_t r_real2 = k512_kem_dec_ct(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, K_real2);
    phex(F("K_real2: "), K_real2, 32);
    Serial.print(F("k512_kem_dec_ct ret: ")); Serial.println(r_real2);
    Serial.print(F("K_real2 == K_enc: "));
    Serial.println(memcmp(K_enc, K_real2, 32) == 0 ? F("YES") : F("NO"));

    Serial.println();
    Serial.println(F("=== done ==="));
}

void loop() { delay(10000); }
