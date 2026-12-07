// pc_test.c - proves mld.c (the code the UNO runs) is mathematically right.
//   T1  half-NTT fed from packed z in "flash"  ==  plain full NTT   (exact)
//   T2  streamed sample + multiply + packed accumulate  ==  array reference
//   T3  packed inverse NTT  ==  256 * x   (round trip)
// NOT checked here: that ExpandA matches FIPS 204 byte for byte (next step).
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "mld.h"
#include "fips202.h"
#include "zetas.h"

static int fails = 0;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL: %s\n", msg); fails++; } } while (0)

static uint32_t rs = 12345;
static uint32_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 17; rs ^= rs << 5; return rs; }

// slow independent 18-bit unpack (bit by bit) -> signed z coefficient
static int32_t z_ref(const uint8_t *z, int i) {
  int32_t r = 0;
  for (int b = 0; b < 18; b++) { int bit = i * 18 + b; r |= ((z[bit >> 3] >> (bit & 7)) & 1) << b; }
  return (1L << 17) - r;
}

static void ntt_ref(int32_t *a) {
  unsigned k = 0;
  for (unsigned len = 128; len > 0; len >>= 1)
    for (unsigned s = 0, j; s < 256; s = j + len) {
      int32_t z = ZETAS[++k];
      for (j = s; j < s + len; j++) {
        int32_t t = mld_mred((int64_t)z * a[j + len]);
        a[j + len] = a[j] - t; a[j] = a[j] + t;
      }
    }
}

static int32_t md(int64_t v) { v %= MLD_Q; return (int32_t)(v < 0 ? v + MLD_Q : v); }

// pad so z_get can read 4 bytes at the end of the 576-byte blob
static uint8_t zA[576 + 4], zB[576 + 4];

int main(void) {
  for (int i = 0; i < 576; i++) { zA[i] = (uint8_t)rnd(); zB[i] = (uint8_t)rnd(); }
  uint8_t rho[32]; for (int i = 0; i < 32; i++) rho[i] = (uint8_t)rnd();

  // ---- T1: half NTT from packed z ----------------------------------------
  int32_t full[256], h[128];
  for (int i = 0; i < 256; i++) full[i] = z_ref(zA, i);
  ntt_ref(full);
  int t1ok = 1;
  for (int half = 0; half < 2; half++) {
    mld_ntt_z_half(h, zA, (uint8_t)half);
    for (int j = 0; j < 128; j++) if (h[j] != full[half * 128 + j]) t1ok = 0;
  }
  CHECK(t1ok, "T1 half-NTT != full NTT");

  // ---- T2: stream + multiply + packed accumulate -------------------------
  static uint8_t acc[MLD_PACK]; memset(acc, 0, sizeof acc);
  static uint64_t ks[32];
  uint8_t pos;
  const uint8_t *zs[2] = { zA, zB };
  int32_t accref[256]; memset(accref, 0, sizeof accref);
  for (int j = 0; j < 2; j++) {
    // reference: whole SHAKE128 stream into a buffer, plain rejection sampling
    uint64_t rs_[32]; uint8_t in[34], blk[168 * 6];
    memcpy(in, rho, 32); in[32] = (uint8_t)j; in[33] = 7;
    keccak_absorb_raw(rs_, 168, in, 34, 0x1F);
    keccak_squeeze_raw(blk, 6, rs_, 168);
    int32_t zh[256], a[256]; int n = 0;
    for (int i = 0; i < 256; i++) zh[i] = z_ref(zs[j], i);
    ntt_ref(zh);
    for (int p = 0; n < 256; p += 3) {
      int32_t t = blk[p] | (blk[p + 1] << 8) | ((blk[p + 2] & 0x7F) << 16);
      if (t < MLD_Q) a[n++] = t;
    }
    for (int i = 0; i < 256; i++) accref[i] = md(accref[i] + mld_mred((int64_t)a[i] * zh[i]));
    // under test: the two-half streaming path
    mld_stream_init(ks, &pos, rho, (uint8_t)j, 7);
    for (int half = 0; half < 2; half++) {
      mld_ntt_z_half(h, zs[j], (uint8_t)half);
      mld_mul_acc_half(acc, h, ks, &pos, (uint8_t)half);
    }
  }
  int t2ok = 1;
  for (int i = 0; i < 256; i++) if (mld_pk_get(acc, (uint16_t)i) != accref[i]) t2ok = 0;
  CHECK(t2ok, "T2 streamed accumulate != reference");

  // ---- T3: packed inverse NTT round trip ---------------------------------
  int32_t x[256], y[256]; static uint8_t pk[MLD_PACK];
  for (int i = 0; i < 256; i++) { x[i] = (int32_t)(rnd() % MLD_Q); y[i] = x[i]; }
  ntt_ref(y);
  for (int i = 0; i < 256; i++) mld_pk_set(pk, (uint16_t)i, md(y[i]));
  mld_invntt_packed(pk);
  int t3ok = 1;
  for (int i = 0; i < 256; i++) if (mld_pk_get(pk, (uint16_t)i) != md(256LL * x[i])) t3ok = 0;
  CHECK(t3ok, "T3 invNTT(NTT(x)) != 256*x");

  printf("T1 half-NTT==full NTT        : %s\n", t1ok ? "PASS" : "FAIL");
  printf("T2 stream+mul+acc==reference : %s\n", t2ok ? "PASS" : "FAIL");
  printf("T3 packed invNTT round trip  : %s\n", t3ok ? "PASS" : "FAIL");
  printf(fails ? "=== FAILED ===\n" : "=== ALL PASS ===\n");
  return fails != 0;
}
