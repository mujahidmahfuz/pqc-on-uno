// SLH_DSA_128f.ino — SLH-DSA-SHA2-128f (SPHINCS+, FIPS 205) on Arduino UNO R3
//
// SIGN, fully on-chip. No PC helps with the math.
//
// The chip produces all 17088 signature bytes and pushes each one into a
// rolling SHA-256. At the end that digest must equal the 32 bytes baked into
// flash. Match = the chip produced the exact right signature. The signature
// itself is thrown away as it is made — it is never stored anywhere.
//
// Why sign only (this is a real finding, not a shortcut):
//   The signature is 17088B. The sketch's code is ~20KB. The UNO has 32256B of
//   flash. 20KB + 17088 > 32256, so a known-good 128f signature CANNOT be
//   carried on-chip to verify against — the chip can make a signature it has no
//   room to hold. Verifying would need the signature fed in from outside.
//   Signing needs nothing but a 32-byte digest, and it is the expensive half.
//
// Compare with 128s (7856B sig, sign ~12.8 HOURS): 128f is ~20x faster to sign
// because its FORS trees are shallow (a=6 vs 12) and its hypertree is 22 layers
// of tiny 8-leaf subtrees (hp=3 vs 9). That is the whole "f" vs "s" trade.
//
// Expect roughly 38 MINUTES. Serial: 115200 baud.

#include <avr/pgmspace.h>
#include <string.h>

extern "C" {
#include "slh_stream.h"     // streaming sign (+ slh_dsa.h: slh_dsa_sha2_128f)
#include "sha2_api.h"       // SHA-256 for the rolling digest
}
#include "slh_testdata.h"    // PROGMEM: pk_pgm, sk_pgm, msg_pgm, sig_sha256_pgm

// ---- SIGN sink: fold every emitted signature byte into a rolling SHA-256 ----
static sha2_256_t g_sink;
static uint32_t   g_emitted;
static void sink_sha(void *ctx, const uint8_t *buf, size_t n) {
  (void)ctx;
  sha2_256_update(&g_sink, buf, n);
  g_emitted += n;
  // one dot per 1KB produced, so a 38-minute run visibly progresses
  static uint32_t next = 1024;
  if (g_emitted >= next) { Serial.print('.'); next += 1024; }
}

static void printHex(const uint8_t *p, uint8_t n) {
  for (uint8_t i = 0; i < n; i++) {
    if (p[i] < 16) Serial.print('0');
    Serial.print(p[i], HEX);
  }
  Serial.println();
}

// ---- stack watermark: paint free RAM, then count how much stayed painted ----
extern uint8_t _end;            // end of globals; free RAM starts here
#define PAINT 0xC5

static void paintStack() {
  uint8_t *p = &_end;
  uint8_t here;                 // our own frame is the ceiling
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

// Kept in its own frame (noinline) so its locals never pile up with setup()'s —
// with -flto the compiler would otherwise merge them and hold everything live.
static bool __attribute__((noinline)) doSign(const uint8_t *sk, const uint8_t *msg) {
  uint8_t expdg[32], dg[32];
  memcpy_P(expdg, sig_sha256_pgm, 32);

  Serial.println(F("[SIGN] signing (streams 17088B -> rolling SHA-256)..."));
  Serial.println(F("[SIGN] expect ~38 minutes. One dot per 1KB produced."));
  Serial.flush();

  sha2_256_init(&g_sink);
  g_emitted = 0;
  uint32_t t0 = millis();
  size_t slen = slh_stream_sign_lo(sk, msg, SLH_MSG_SZ, sink_sha, NULL,
                                   &slh_dsa_sha2_128f);
  uint32_t ms = millis() - t0;
  sha2_256_final(&g_sink, dg);
  Serial.println();

  Serial.print(F("[SIGN] emitted ")); Serial.print((unsigned long)g_emitted);
  Serial.print(F("B (expect ")); Serial.print((unsigned long)SLH_SIG_SZ);
  Serial.print(F(")  ms=")); Serial.println(ms);
  Serial.print(F("[SIGN] seconds=")); Serial.println(ms / 1000UL);

  bool good = (slen == SLH_SIG_SZ) && (g_emitted == SLH_SIG_SZ) &&
              (memcmp(dg, expdg, 32) == 0);
  Serial.print(F("[SIGN] got dg: ")); printHex(dg, 32);
  Serial.print(F("[SIGN] exp dg: ")); printHex(expdg, 32);
  Serial.println(good ? F("[SIGN] PASS (signature digest matches)")
                      : F("[SIGN] FAIL (digest mismatch)"));
  report(F("[SIGN]"));
  return good;
}

void setup() {
  paintStack();
  Serial.begin(115200);
  while (!Serial) {}
  Serial.println(F("=== SLH-DSA-SHA2-128f (SPHINCS+, FIPS 205) on UNO R3 ==="));
  Serial.print(F("pk=")); Serial.print(SLH_PK_SZ);
  Serial.print(F("B sk=")); Serial.print(SLH_SK_SZ);
  Serial.print(F("B sig=")); Serial.print(SLH_SIG_SZ); Serial.println(F("B"));
  Serial.println(F("SIGN only: a 17088B sig cannot be stored on-chip to verify."));
  Serial.flush();

  uint8_t msg[SLH_MSG_SZ];
  memcpy_P(msg, msg_pgm, SLH_MSG_SZ);

  bool sgood;
  { uint8_t sk[SLH_SK_SZ]; memcpy_P(sk, sk_pgm, SLH_SK_SZ); sgood = doSign(sk, msg); }

  Serial.println(sgood ? F("=== ALL PASS ===") : F("=== FAIL ==="));
  Serial.flush();
}

void loop() {}
