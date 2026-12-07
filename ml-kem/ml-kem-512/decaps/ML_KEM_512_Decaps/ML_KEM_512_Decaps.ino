// ML-KEM-512 on an Arduino UNO R3: make a key, then open a ciphertext.
//
//   1. keygen    - the chip builds its public key from the seed
//   2. receive   - the ciphertext is written into EEPROM
//   3. decaps    - the chip gets the shared key, using only the seed
//   4. tamper    - one bit is flipped; the chip must give the "reject" key
//
// WARNING: the seeds are public test values (the UNO has no random generator).

#include <avr/eeprom.h>
#include "k512_kem.h"
#include "k512_dec_testdata.h"

uint8_t g_K[32];

// ---- stack measurement: paint free RAM, later see how much stayed painted ----
extern uint8_t _end;
#define PAINT 0xC5

void paintStack() {
  uint8_t here;
  for (uint8_t *p = &_end; p < &here; p++) *p = PAINT;
}

uint16_t untouchedRam() {
  const uint8_t *p = &_end;
  while (p < (const uint8_t *)RAMEND && *p == PAINT) p++;
  return p - &_end;
}

__attribute__((noinline)) void makeKey() {
  uint8_t d[32];
  memcpy_P(d, d_pgm, 32);
  k512_keygen(d);
}

// Decapsulate, show the time and K, compare K with the expected one.
__attribute__((noinline)) bool openIt(const uint8_t *expect_pgm, uint8_t wantBad) {
  Serial.flush();
  unsigned long t0 = millis();
  uint8_t bad = k512_seed_dec(d_pgm, z_pgm, g_K);
  unsigned long ms = millis() - t0;

  Serial.print(ms);
  Serial.println(F(" ms"));
  Serial.print(F("K: "));
  for (uint8_t i = 0; i < 32; i++) {
    if (g_K[i] < 0x10) Serial.print('0');
    Serial.print(g_K[i], HEX);
  }
  Serial.println();
  bool ok = (bad == wantBad) && (memcmp_P(g_K, expect_pgm, 32) == 0);
  Serial.println(ok ? F("PASS") : F("FAIL"));
  return ok;
}

void setup() {
  paintStack();
  Serial.begin(9600);
  Serial.println(F("=== ML-KEM-512 seed decaps on UNO ==="));

  Serial.println(F("keygen..."));
  Serial.flush();
  makeKey();

  // the sender's ciphertext overwrites the public key (we no longer need it)
  for (uint16_t i = 0; i < K512_CT_BYTES; i++)
    eeprom_update_byte((uint8_t *)(uintptr_t)i, pgm_read_byte(ct_pgm + i));

  Serial.print(F("decaps... "));
  bool good = openIt(K_expect_pgm, 0);

  eeprom_update_byte((uint8_t *)0, eeprom_read_byte((uint8_t *)0) ^ 1);
  Serial.print(F("tampered decaps... "));
  bool rejected = openIt(K_reject_pgm, 1);

  Serial.print(F("Untouched RAM: "));
  Serial.print(untouchedRam());
  Serial.println(F(" B"));
  Serial.println(good && rejected ? F("ALL PASS") : F("SOME TESTS FAILED"));
}

void loop() {}
