// WP5 check: does a resumed encapsulation give the same K and ciphertext
// as an uninterrupted one? Build with the files of ../../src next to it.
// "Interrupted" = we run the first rows, then stop calling and resume.
#include <avr/pgmspace.h>
#include <avr/eeprom.h>
#include "k512_kem_body.h"
#include "checkpoint_body.h"
#include "resumable_enc_body.h"
#include "k512_m5_testdata.h"

// as few globals as possible, so the stack measurement is about WP5 itself
static uint8_t m[32], r[32], K[32];
static uint16_t refK;

static uint16_t sumK(void) {
    uint16_t s = 0;
    for (uint8_t i = 0; i < 32; i++) s = (uint16_t)(s * 31 + K[i]);
    return s;
}

static uint16_t ctSum(void) {                  // order-sensitive checksum of ct
    uint16_t s = 0;
    for (uint16_t i = 0; i < K512_CT_BYTES; i++)
        s = (uint16_t)(s * 31 + eeprom_read_byte((uint8_t *)(uintptr_t)i));
    return s;
}

static void check(uint8_t rowsBeforeStop, uint16_t refSum) {
    for (uint16_t i = 0; i < K512_CT_BYTES; i++) eeprom_update_byte((uint8_t *)(uintptr_t)i, 0);
    ckpt_clear();
    g_hash(m, H_pk_pgm, K, r);
    for (uint8_t i = 0; i < rowsBeforeStop; i++) k512_row_enc(pk_pgm, z_pgm, m, r, i);
    uint8_t startRow = 99;
    k512_kem_enc_resumable(pk_pgm, H_pk_pgm, z_pgm, rowsBeforeStop ? r : m,   // r is a wrong message on purpose
                           K, &startRow);
    bool ok = startRow == rowsBeforeStop && sumK() == refK && ctSum() == refSum;
    Serial.print(F("stop after rows=")); Serial.print(rowsBeforeStop);
    Serial.print(F(" resumed at row=")); Serial.print(startRow);
    Serial.println(ok ? F("  PASS") : F("  FAIL"));
}

void setup() {
    Serial.begin(9600);
    for (uint8_t i = 0; i < 32; i++) m[i] = (uint8_t)(i * 7 + 1);
    k512_kem_enc(pk_pgm, H_pk_pgm, m, K);
    refK = sumK();
    uint16_t refSum = ctSum();
    for (uint8_t rows = 0; rows <= 2; rows++) check(rows, refSum);
    Serial.println(F("=== done ==="));
}

void loop() {}
