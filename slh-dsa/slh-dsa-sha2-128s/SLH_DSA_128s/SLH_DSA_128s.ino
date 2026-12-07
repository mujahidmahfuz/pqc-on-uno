// SLH_DSA_128s.ino — SLH-DSA-SHA2-128s (SPHINCS+, FIPS 205) on Arduino UNO R3
//
// Runs the WHOLE loop on-chip, fully self-contained (no PC at run time):
//   VERIFY: a known-good 7856-byte signature lives in flash (PROGMEM); the
//           streaming verifier pulls it in small chunks and checks the root.
//   SIGN:   the signer streams the 7856 bytes it produces into a rolling
//           SHA-256; the digest must equal the expected digest baked in flash.
//           (The signature is never stored — it doesn't fit anywhere on-chip.)
//
// The signature is 7856B (> EEPROM 1024, > RAM 2048), so nothing here ever
// holds it whole. Keys are tiny (pk 32B, sk 64B) and live in PROGMEM.
//
// Signing is SLOW (128s = "small signature, slow sign"): expect MINUTES.
// Serial: 115200 baud.

#include <avr/pgmspace.h>
#include <string.h>

extern "C" {
#include "slh_stream.h"     // streaming sign/verify (+ slh_dsa.h: slh_dsa_sha2_128s)
#include "sha2_api.h"       // SHA-256 for the rolling sign check
}
#include "slh_testdata.h"    // PROGMEM: pk_pgm, sk_pgm, msg_pgm, sig_sha256_pgm, sig_pgm

// ---- SIGN sink: fold every emitted signature byte into a rolling SHA-256 ----
static sha2_256_t g_sink;
static void sink_sha(void *ctx, const uint8_t *buf, size_t n) {
  (void)ctx;
  sha2_256_update(&g_sink, buf, n);
}

// ---- VERIFY source: read n signature bytes at offset off from flash ----
static void src_pgm(void *ctx, size_t off, uint8_t *buf, size_t n) {
  (void)ctx;
  memcpy_P(buf, sig_pgm + off, n);
}

static void printHex(const uint8_t *p, uint8_t n) {
  for (uint8_t i = 0; i < n; i++) {
    if (p[i] < 16) Serial.print('0');
    Serial.print(p[i], HEX);
  }
  Serial.println();
}

// ---- stack watermark: paint free RAM, later count how much stayed painted ----
// Tells us how close we really are to the 2048B ceiling instead of guessing.
extern uint8_t _end;            // end of globals; free RAM starts here
#define PAINT 0xC5

static void paintStack() {
  uint8_t *p = &_end;
  uint8_t here;                 // our own frame marks the top of what we paint
  while (p < &here) *p++ = PAINT;
}

// Lowest address the stack ever reached = first byte still wearing the paint.
static uint8_t *lowWater() {
  uint8_t *p = &_end;
  while (p < (uint8_t *)RAMEND && *p == PAINT) p++;
  return p;
}

static void report(const __FlashStringHelper *tag) {
  uint8_t *p = lowWater();
  Serial.print(tag);
  Serial.print(F(" peak stack=")); Serial.print((uint16_t)(RAMEND - (uint16_t)p));
  Serial.print(F("B  untouched margin=")); Serial.print((uint16_t)(p - &_end));
  Serial.println(F("B"));
  Serial.flush();
}

// verify and sign are kept in their own frames (noinline) so their locals never
// pile up together — with -flto the compiler would otherwise merge both into
// setup() and hold every buffer live at once.
static bool __attribute__((noinline)) doVerify(const uint8_t *pk, const uint8_t *msg) {
  Serial.println(F("[VERIFY] checking the signature in flash..."));
  Serial.flush();
  uint32_t t0 = millis();
  int v = slh_stream_verify_lo(pk, msg, SLH_MSG_SZ, src_pgm, NULL,
                               &slh_dsa_sha2_128s);
  uint32_t vms = millis() - t0;
  Serial.print(F("[VERIFY] ret=")); Serial.print(v);
  Serial.print(F(" (1=ok)  ms=")); Serial.println(vms);
  Serial.println(v == 1 ? F("[VERIFY] PASS") : F("[VERIFY] FAIL"));
  report(F("[VERIFY]"));
  return v == 1;
}

static bool __attribute__((noinline)) doSign(const uint8_t *sk, const uint8_t *msg) {
  uint8_t expdg[32], dg[32];
  memcpy_P(expdg, sig_sha256_pgm, 32);

  Serial.println(F("[SIGN] signing (streams sig -> rolling SHA-256)..."));
  Serial.println(F("[SIGN] this takes minutes, please wait."));
  Serial.flush();
  sha2_256_init(&g_sink);
  uint32_t t1 = millis();
  size_t slen = slh_stream_sign_lo(sk, msg, SLH_MSG_SZ, sink_sha, NULL,
                                   &slh_dsa_sha2_128s);
  uint32_t sms = millis() - t1;
  sha2_256_final(&g_sink, dg);

  Serial.print(F("[SIGN] emitted ")); Serial.print((unsigned)slen);
  Serial.print(F("B  ms=")); Serial.println(sms);
  bool sgood = (slen == SLH_SIG_SZ) && (memcmp(dg, expdg, 32) == 0);
  Serial.print(F("[SIGN] got dg: ")); printHex(dg, 32);
  Serial.print(F("[SIGN] exp dg: ")); printHex(expdg, 32);
  Serial.println(sgood ? F("[SIGN] PASS (signature digest matches)")
                       : F("[SIGN] FAIL (digest mismatch)"));
  report(F("[SIGN]"));
  return sgood;
}

void setup() {
  paintStack();
  Serial.begin(115200);
  while (!Serial) {}
  Serial.println(F("=== SLH-DSA-SHA2-128s (SPHINCS+, FIPS 205) on UNO R3 ==="));
  Serial.print(F("pk=")); Serial.print(SLH_PK_SZ);
  Serial.print(F("B sk=")); Serial.print(SLH_SK_SZ);
  Serial.print(F("B sig=")); Serial.print(SLH_SIG_SZ); Serial.println(F("B"));
  Serial.flush();

  // Crypto reads keys/msg via ordinary pointers, so copy them out of PROGMEM.
  // pk and sk are scoped to the call that needs them, not both at once.
  uint8_t msg[SLH_MSG_SZ];
  memcpy_P(msg, msg_pgm, SLH_MSG_SZ);

  bool vgood, sgood;
  { uint8_t pk[SLH_PK_SZ]; memcpy_P(pk, pk_pgm, SLH_PK_SZ); vgood = doVerify(pk, msg); }
  { uint8_t sk[SLH_SK_SZ]; memcpy_P(sk, sk_pgm, SLH_SK_SZ); sgood = doSign(sk, msg); }

  Serial.println((vgood && sgood) ? F("=== ALL PASS ===") : F("=== FAIL ==="));
  Serial.flush();
}

void loop() {}
