// BENCH_NTT - ML-DSA-44 feasibility: measure the 3 constants on a real UNO.
//   1. one Dilithium Montgomery multiply (32x32 -> 32, mod q)
//   2. one full 256-coeff NTT and one inverse NTT
//   3. one Keccak-f[1600] permutation
// No crypto is checked here. We only measure TIME and RAM.
#include <avr/pgmspace.h>
#include "fips202.h"
#include "zetas.h"

#define Q    8380417L
#define QINV 58728449L          // q^-1 mod 2^32

static int32_t  a[256];         // one polynomial = 1024 B of RAM
static uint64_t g_b[64];        // 512 B Keccak buffer (see fips202.h)
static uint8_t  out[SHAKE128_RATE];

// (a * 2^-32) mod q, the standard Dilithium reduction
static int32_t mred(int64_t x) {
  int32_t t = (int32_t)x * (int32_t)QINV;
  return (int32_t)((x - (int64_t)t * Q) >> 32);
}

static void ntt() {             // forward NTT, in place
  unsigned k = 0;
  for (unsigned len = 128; len > 0; len >>= 1)
    for (unsigned s = 0, j; s < 256; s = j + len) {
      int32_t z = (int32_t)pgm_read_dword(&ZETAS[++k]);
      for (j = s; j < s + len; j++) {
        int32_t t = mred((int64_t)z * a[j + len]);
        a[j + len] = a[j] - t;
        a[j]       = a[j] + t;
      }
    }
}

static void invntt() {          // inverse NTT (no final scaling)
  unsigned k = 256;
  for (unsigned len = 1; len < 256; len <<= 1)
    for (unsigned s = 0, j; s < 256; s = j + len) {
      int32_t z = -(int32_t)pgm_read_dword(&ZETAS[--k]);
      for (j = s; j < s + len; j++) {
        int32_t t = a[j];
        a[j]       = t + a[j + len];
        a[j + len] = mred((int64_t)z * (t - a[j + len]));
      }
    }
}

static int freeRam() {          // gap between heap top and stack
  extern int __heap_start, *__brkval; int v;
  return (int)&v - (__brkval == 0 ? (int)&__heap_start : (int)__brkval);
}

void setup() {
  Serial.begin(115200);
  while (!Serial) {}
  for (int i = 0; i < 256; i++) a[i] = (int32_t)i * 12345L % Q;

  Serial.println(F("=== BENCH_NTT (ML-DSA-44 feasibility) ==="));
  Serial.print(F("free RAM at start: ")); Serial.println(freeRam());

  // 1. Montgomery multiply, 1000 times
  volatile int32_t sink = 0; int32_t x = 1234567;
  unsigned long t0 = micros();
  for (int i = 0; i < 1000; i++) { x = mred((int64_t)x * 7654321L); sink += x; }
  unsigned long tm = micros() - t0;
  Serial.print(F("[MUL ] 1000 montmul us=")); Serial.println(tm);

  // 2. NTT and inverse NTT, 3 times each
  t0 = micros(); for (int i = 0; i < 3; i++) ntt();    unsigned long tn = micros() - t0;
  t0 = micros(); for (int i = 0; i < 3; i++) invntt(); unsigned long ti = micros() - t0;
  Serial.print(F("[NTT ] 3 ntt us="));    Serial.println(tn);
  Serial.print(F("[INTT] 3 invntt us=")); Serial.println(ti);

  // 3. Keccak-f[1600]: one squeeze call = one permutation, 20 times
  keccak_absorb_raw(g_b, SHAKE128_RATE, (const uint8_t *)"x", 1, 0x1F);
  t0 = micros();
  for (int i = 0; i < 20; i++) keccak_squeeze_raw(out, 1, g_b, SHAKE128_RATE);
  unsigned long tk = micros() - t0;
  Serial.print(F("[KECC] 20 permutations us=")); Serial.println(tk);

  Serial.print(F("free RAM at end: ")); Serial.println(freeRam());
  Serial.println(F("=== DONE ==="));
}

void loop() {}
