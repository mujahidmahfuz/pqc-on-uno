// mld.c - see mld.h
#include <string.h>
#include "mld.h"
#include "fips202.h"
#include "zetas.h"

#define QINV   58728449L    // q^-1 mod 2^32
#define RATE   168          // SHAKE128 block

int32_t mld_mred(int64_t x) {
  int32_t t = (int32_t)x * (int32_t)QINV;
  return (int32_t)((x - (int64_t)t * MLD_Q) >> 32);
}

static int32_t zeta(uint16_t k) { return (int32_t)pgm_read_dword(&ZETAS[k]); }

int32_t mld_pk_get(const uint8_t *p, uint16_t i) {
  p += i * 3;
  return (int32_t)p[0] | ((int32_t)p[1] << 8) | ((int32_t)p[2] << 16);
}

void mld_pk_set(uint8_t *p, uint16_t i, int32_t v) {
  p += i * 3;
  p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16);
}

// 18-bit field i of the packed z, turned into the signed coefficient
static int32_t z_get(const uint8_t *zp, uint16_t i) {
  uint16_t bit = i * 18, b = bit >> 3;
  uint32_t v = (uint32_t)pgm_read_byte(zp + b)
             | ((uint32_t)pgm_read_byte(zp + b + 1) << 8)
             | ((uint32_t)pgm_read_byte(zp + b + 2) << 16)
             | ((uint32_t)pgm_read_byte(zp + b + 3) << 24);
  return (1L << 17) - (int32_t)((v >> (bit & 7)) & 0x3FFFF);
}

void mld_ntt_half(int32_t *h, uint8_t half) {
  for (uint8_t len = 64; len > 0; len >>= 1)
    for (uint8_t s = 0; s < 128; s += 2 * len) {
      uint16_t abs = (uint16_t)half * 128 + s;          // position in full poly
      int32_t z = zeta((uint16_t)(128 / len) + abs / (2 * len));
      for (uint8_t j = s; j < s + len; j++) {
        int32_t t = mld_mred((int64_t)z * h[j + len]);
        h[j + len] = h[j] - t;
        h[j]       = h[j] + t;
      }
    }
}

void mld_ntt_z_half(int32_t *h, const uint8_t *z_flash, uint8_t half) {
  int32_t z1 = zeta(1);
  for (uint8_t j = 0; j < 128; j++) {                   // layer 1, one half only
    int32_t a = z_get(z_flash, j);
    int32_t t = mld_mred((int64_t)z1 * z_get(z_flash, j + 128));
    h[j] = half ? a - t : a + t;
  }
  mld_ntt_half(h, half);
}

void mld_stream_init(uint64_t *ks, uint8_t *pos, const uint8_t *rho,
                     uint8_t j, uint8_t i) {
  uint8_t in[34];
  for (uint8_t k = 0; k < 32; k++) in[k] = pgm_read_byte(rho + k);   // rho lives in flash
  in[32] = j; in[33] = i;
  keccak_absorb_raw(ks, RATE, in, 34, 0x1F);
  *pos = RATE;                                          // forces a permute first
}

static int32_t next_coef(uint64_t *ks, uint8_t *pos) {
  for (;;) {                                            // rejection sampling
    if (*pos == RATE) { keccak_permute_raw(ks); *pos = 0; }
    const uint8_t *b = (const uint8_t *)ks + *pos;
    *pos += 3;
    int32_t t = (int32_t)b[0] | ((int32_t)b[1] << 8) | ((int32_t)(b[2] & 0x7F) << 16);
    if (t < MLD_Q) return t;
  }
}

void mld_mul_acc_half(uint8_t *acc, const int32_t *h, uint64_t *ks,
                      uint8_t *pos, uint8_t half) {
  for (uint8_t k = 0; k < 128; k++) {
    uint16_t idx = (uint16_t)half * 128 + k;
    int32_t a = next_coef(ks, pos);
    int32_t v = mld_pk_get(acc, idx) + mld_mred((int64_t)a * h[k]);
    if (v < 0) v += MLD_Q; else if (v >= MLD_Q) v -= MLD_Q;
    mld_pk_set(acc, idx, v);
  }
}

void mld_invntt_packed(uint8_t *acc) {
  uint16_t k = 256;
  for (uint16_t len = 1; len < 256; len <<= 1)
    for (uint16_t s = 0, j; s < 256; s = j + len) {
      int32_t z = -zeta(--k);
      for (j = s; j < s + len; j++) {
        int32_t t = mld_pk_get(acc, j), u = mld_pk_get(acc, j + len);
        int32_t sum = t + u;
        if (sum >= MLD_Q) sum -= MLD_Q;
        int32_t d = mld_mred((int64_t)z * (t - u));     // in (-q, q)
        if (d < 0) d += MLD_Q;
        mld_pk_set(acc, j, sum);
        mld_pk_set(acc, j + len, d);
      }
    }
}
