// ML-KEM-512 key generation, fully on an Arduino UNO R3.
//
// The chip turns a 32-byte secret seed into the public key.
// Public key (800 B) and its hash (32 B) go to EEPROM.
// The answer is checked against NIST's official test vector.
//
// WARNING: the seed here is a public test value. The UNO has no hardware
// random number generator, so these keys are NOT secret.

#include <avr/eeprom.h>
#include "k512_kem.h"
#include "k512_kg_testdata.h"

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

uint8_t eeByte(uint16_t at) { return eeprom_read_byte((const uint8_t *)(uintptr_t)at); }

void phex(uint8_t b) {
  if (b < 0x10) Serial.print('0');
  Serial.print(b, HEX);
}

void setup() {
  paintStack();
  Serial.begin(9600);
  Serial.println(F("=== ML-KEM-512 KeyGen on UNO ==="));

  uint8_t d[32];
  memcpy_P(d, d_test_pgm, 32);

  Serial.print(F("keygen... "));
  Serial.flush();
  unsigned long t0 = millis();
  k512_keygen(d);
  unsigned long ms = millis() - t0;
  Serial.print(ms);
  Serial.println(F(" ms"));

  Serial.print(F("ek[0..7]: "));
  for (uint8_t i = 0; i < 8; i++) phex(eeByte(K512_EE_EK + i));
  Serial.println();

  // H = hash of the whole 800-byte key, so one match proves every byte.
  uint8_t diff = 0;
  Serial.print(F("H(ek): "));
  for (uint8_t i = 0; i < 32; i++) {
    uint8_t b = eeByte(K512_EE_H + i);
    diff |= b ^ pgm_read_byte(h_expect_pgm + i);
    phex(b);
  }
  Serial.println();

  Serial.print(F("Untouched RAM: "));
  Serial.print(untouchedRam());
  Serial.println(F(" B"));
  Serial.println(diff == 0 ? F("NIST MATCH: PASS") : F("NIST MATCH: FAIL"));
}

void loop() {}
