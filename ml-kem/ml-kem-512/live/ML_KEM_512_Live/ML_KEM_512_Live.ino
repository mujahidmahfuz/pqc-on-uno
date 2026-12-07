// ML-KEM-512 live key exchange: Arduino UNO R3 <-> PC.
//
//   UNO: makes its key pair, sends the public key         "EK <hex>"
//   PC : makes a shared key K, sends the ciphertext       (768 raw bytes)
//   UNO: opens it, sends back the shared key              "K <hex>"
//
// The UNO asks for 32 bytes at a time with '?', so nothing gets lost
// while it writes EEPROM.
//
// DEMO ONLY: the seed is a public test value, and a real device must
// NEVER send the shared key over the wire.

#include <avr/eeprom.h>
#include "k512_kem.h"
#include "k512_seed.h"

#define CHUNK 32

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

void phex(uint8_t b) {
  if (b < 0x10) Serial.print('0');
  Serial.print(b, HEX);
}

__attribute__((noinline)) void makeKey() {
  uint8_t d[32];
  memcpy_P(d, d_pgm, 32);
  k512_keygen(d);
}

void sendPublicKey() {
  Serial.print(F("EK "));
  for (uint16_t i = 0; i < K512_PK_BYTES; i++)
    phex(eeprom_read_byte((const uint8_t *)(uintptr_t)(K512_EE_EK + i)));
  Serial.println();
}

// ciphertext goes straight into EEPROM[0..767]
void receiveCiphertext() {
  for (uint16_t i = 0; i < K512_CT_BYTES; i++) {
    if (i % CHUNK == 0) Serial.print('?');
    while (!Serial.available()) {}
    eeprom_update_byte((uint8_t *)(uintptr_t)i, Serial.read());
  }
  Serial.println();
}

void setup() {
  paintStack();
  Serial.begin(115200);
  Serial.println(F("=== ML-KEM-512 live exchange ==="));
  makeKey();
  sendPublicKey();
}

void loop() {
  receiveCiphertext();
  Serial.flush();                       // quiet line while we compute

  unsigned long t0 = millis();
  uint8_t bad = k512_seed_dec(d_pgm, z_pgm, g_K);
  unsigned long ms = millis() - t0;

  Serial.print(F("K "));
  for (uint8_t i = 0; i < 32; i++) phex(g_K[i]);
  Serial.println();
  Serial.print(F("BAD ")); Serial.println(bad);
  Serial.print(F("MS ")); Serial.println(ms);
  Serial.print(F("RAM ")); Serial.println(untouchedRam());
}
