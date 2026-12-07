// RAM_PROBE - can ML-DSA-44 VERIFY's matrix-row loop live in 2 KB of RAM?
//
// Holds the REAL memory layout of the planned verify (all globals below) and
// runs the REAL call chains from mld.c, then reads the stack high-water mark
// (paint + count, as in avr_stack_measurement). Speed is measured too.
// It does NOT check signatures - pc_test.c already proved the maths.
//
// No Serial object: raw UART registers, so no 128 B of HardwareSerial buffers.
#include <Arduino.h>
#include <string.h>
#include <avr/io.h>
#include <avr/pgmspace.h>
#include "mld.h"
#include "fips202.h"
#include "testdata.h"

// ---- the verify layout: every byte that must live in RAM ------------------
static uint8_t  acc[MLD_PACK];   // 768  row accumulator, packed 3 B/coef
static int32_t  half[128];       // 512  NTT scratch, one half polynomial
static uint64_t ks[25];          // 200  SHAKE128 matrix stream state
static uint64_t hs[25];          // 200  SHAKE256 running hash of mu||w1 (all rows)
static uint8_t  csp[48];         //  48  sparse challenge c (39 pos + signs)
static uint8_t  pos;             //   1  read position inside the stream block
//   + 48 B shared Keccak scratch inside fips202.c  = 1777 B of globals

// ---- raw UART (115200 8N1 @16 MHz, U2X) ------------------------------------
static void tx(char c) { while (!(UCSR0A & (1 << UDRE0))) {} UDR0 = c; }
static void pp(const char *p) { char c; while ((c = pgm_read_byte(p++))) tx(c); }
#define PS(s) pp(PSTR(s))
static void pu(uint32_t v) {
  char b[10]; uint8_t n = 0;
  do { b[n++] = '0' + v % 10; v /= 10; } while (v);
  while (n) tx(b[--n]);
}

// ---- stack paint / read (ground truth) --------------------------------------
extern uint8_t _end;                         // end of globals
#define PAINT 0xC5
static void paint() { uint8_t *p = &_end, here; while (p < &here) *p++ = PAINT; }
static uint8_t *lowWater() { uint8_t *p = &_end; while (p < (uint8_t *)RAMEND && *p == PAINT) p++; return p; }

// ---- the chains under test (noinline so frames are not merged by LTO) -----
__attribute__((noinline)) static void c_keccak() {
  mld_stream_init(ks, &pos, RHO, 0, 0); keccak_permute_raw(ks);
}
__attribute__((noinline)) static void c_ntt() {          // z in flash -> NTT, both halves
  mld_ntt_z_half(half, ZTEST, 0); mld_ntt_z_half(half, ZTEST, 1);
}
__attribute__((noinline)) static void c_mulacc() {       // deepest: sample->Keccak->mul->pack
  mld_stream_init(ks, &pos, RHO, 1, 2); mld_mul_acc_half(acc, half, ks, &pos, 0);
}
__attribute__((noinline)) static void c_invntt() { mld_invntt_packed(acc); }
__attribute__((noinline)) static void c_row() {          // one full matrix row of verify
  memset(acc, 0, sizeof acc);
  for (uint8_t j = 0; j < 4; j++) {
    mld_stream_init(ks, &pos, RHO, j, 0);
    for (uint8_t h = 0; h < 2; h++) {
      mld_ntt_z_half(half, ZTEST, h);
      mld_mul_acc_half(acc, half, ks, &pos, h);
    }
  }
  mld_invntt_packed(acc);
  uint8_t x = 0;                                         // read csp so it stays allocated
  for (uint8_t i = 0; i < sizeof csp; i++) x ^= csp[i];
  ((uint8_t *)hs)[1] ^= x;
  keccak_permute_raw(hs);                                // stands in for absorbing w1
}

struct Res { uint16_t peak, margin; uint32_t ms; };
static Res res[5];
static const char N0[] PROGMEM = "KECCAK  ", N1[] PROGMEM = "NTT 2xhf", N2[] PROGMEM = "MULACC  ",
                  N3[] PROGMEM = "INVNTT  ", N4[] PROGMEM = "FULL ROW";
static const char *const NAMES[5] PROGMEM = { N0, N1, N2, N3, N4 };

__attribute__((noinline)) static void measure(uint8_t id, void (*f)()) {
  paint();
  uint32_t t0 = millis();
  f();
  uint32_t ms = millis() - t0;
  uint8_t *lo = lowWater();
  res[id].peak = RAMEND - (uint16_t)lo;
  res[id].margin = (uint16_t)(lo - &_end);
  res[id].ms = ms;
}

static void report() {
  PS("\r\n=== RAM_PROBE (ML-DSA-44 verify row) ===\r\n");
  PS("globals = "); pu((uint16_t)&_end - 0x100); PS(" B   room above globals = ");
  pu(RAMEND + 1 - (uint16_t)&_end); PS(" B\r\n");
  PS("chain     stack_peak  margin  ms\r\n");
  uint16_t worst = 0xFFFF;
  for (uint8_t i = 0; i < 5; i++) {
    pp((const char *)pgm_read_word(&NAMES[i])); PS("  ");
    pu(res[i].peak); PS("        "); pu(res[i].margin); PS("     "); pu(res[i].ms); PS("\r\n");
    if (res[i].margin < worst) worst = res[i].margin;
  }
  PS("worst margin = "); pu(worst); PS(" B  -> ");
  if (worst >= 100) PS("COMFORTABLE");
  else if (worst >= 50) PS("TIGHT");
  else if (worst > 0) PS("TOO CLOSE");
  else PS("OVERFLOW");
  PS("\r\n=== DONE ===\r\n");
}

void setup() {
  UBRR0 = 16; UCSR0A = (1 << U2X0); UCSR0B = (1 << TXEN0); UCSR0C = (3 << UCSZ00);
  for (uint8_t i = 0; i < sizeof csp; i++) csp[i] = i;     // keep csp/hs live
  hs[0] = 1;
  measure(0, c_keccak);
  measure(1, c_ntt);
  measure(2, c_mulacc);
  measure(3, c_invntt);
  measure(4, c_row);
  report();
}

void loop() {                       // re-print so a late-opened monitor still sees it
  delay(5000);
  report();
}
