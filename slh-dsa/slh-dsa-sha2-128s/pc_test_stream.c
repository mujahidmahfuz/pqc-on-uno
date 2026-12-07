/* pc_test_stream.c — validate the streaming SLH-DSA-SHA2-128s core on PC.
 *
 * 1. reference: keygen(fixed seeds) + slh_sign_internal + slh_verify_internal.
 * 2. streaming sign -> rolling SHA-256 of emitted bytes; must equal SHA-256 of
 *    the reference signature (proves byte-identical output without storing it).
 * 3. streaming verify over the reference signature -> must be 1.
 * 4. tamper one byte -> streaming verify must be 0.
 *
 * This is the AVR logic exercised on a PC (sink = hash, src = memcpy) BEFORE
 * porting to the UNO with pgmspace/EEPROM.
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "slh_dsa.h"
#include "sha2_api.h"
#include "slh_stream.h"

/* ---- sink: rolling SHA-256 of the streamed signature ---- */
typedef struct { sha2_256_t sha; size_t count; } sink_ctx_t;
static void sink_hash(void *c, const uint8_t *buf, size_t n) {
  sink_ctx_t *s = (sink_ctx_t *)c;
  sha2_256_update(&s->sha, buf, n);
  s->count += n;
}

/* ---- src: read from an in-RAM signature buffer (PC stand-in for PROGMEM) ---- */
typedef struct { const uint8_t *sig; size_t len; } src_ctx_t;
static void src_ram(void *c, size_t off, uint8_t *buf, size_t n) {
  src_ctx_t *s = (src_ctx_t *)c;
  memcpy(buf, s->sig + off, n);   /* AVR: memcpy_P(buf, sig_pgm+off, n) */
}

static void hex(const char *label, const uint8_t *p, size_t n) {
  printf("%s", label);
  for (size_t i = 0; i < n; i++) printf("%02X", p[i]);
  printf("\n");
}

int main(void) {
  const slh_param_t *prm = &slh_dsa_sha2_128s;
  size_t sig_sz = slh_sig_sz(prm);

  uint8_t sk_seed[16], sk_prf[16], pk_seed[16];
  for (int i = 0; i < 16; i++) { sk_seed[i]=0x10+i; sk_prf[i]=0x20+i; pk_seed[i]=0x30+i; }
  uint8_t sk[64], pk[32];
  slh_keygen_internal(sk, pk, sk_seed, sk_prf, pk_seed, prm);

  uint8_t msg[32];
  for (int i = 0; i < 32; i++) msg[i] = (uint8_t)(0x41 + (i % 26));

  /* reference signature + its SHA-256 */
  static uint8_t sig[8000];
  size_t got = slh_sign_internal(sig, msg, sizeof msg, sk, NULL, prm);
  int refok = slh_verify_internal(msg, sizeof msg, sig, sig_sz, pk, prm);
  uint8_t ref_dg[32]; sha2_256(ref_dg, sig, sig_sz);
  printf("reference: sign=%zu verify=%d\n", got, refok);
  hex("ref sig SHA-256   : ", ref_dg, 32);

  /* (2) streaming sign digest */
  sink_ctx_t sc; sha2_256_init(&sc.sha); sc.count = 0;
  size_t slen = slh_stream_sign(sk, msg, sizeof msg, sink_hash, &sc, prm);
  uint8_t str_dg[32]; sha2_256_final(&sc.sha, str_dg);
  printf("stream sign len   : %zu (emitted %zu)\n", slen, sc.count);
  hex("stream sig SHA-256: ", str_dg, 32);
  int sign_ok = (slen == sig_sz) && (sc.count == sig_sz) &&
                (memcmp(str_dg, ref_dg, 32) == 0);
  printf("SIGN match        : %s\n", sign_ok ? "PASS" : "FAIL");

  /* (3) streaming verify over the reference signature */
  src_ctx_t vc = { sig, sig_sz };
  int v_ok = slh_stream_verify(pk, msg, sizeof msg, src_ram, &vc, prm);
  printf("VERIFY (good sig) : %s (ret=%d)\n", v_ok == 1 ? "PASS" : "FAIL", v_ok);

  /* (4) tamper */
  sig[100] ^= 0x01;
  int v_bad = slh_stream_verify(pk, msg, sizeof msg, src_ram, &vc, prm);
  printf("VERIFY (tampered) : %s (ret=%d)\n", v_bad == 0 ? "PASS" : "FAIL", v_bad);
  sig[100] ^= 0x01;

  /* ---- RAM-lean variants (what the UNO actually runs) ---- */
  sink_ctx_t sc2; sha2_256_init(&sc2.sha); sc2.count = 0;
  size_t slen2 = slh_stream_sign_lo(sk, msg, sizeof msg, sink_hash, &sc2, prm);
  uint8_t lo_dg[32]; sha2_256_final(&sc2.sha, lo_dg);
  int sign_lo_ok = (slen2 == sig_sz) && (sc2.count == sig_sz) &&
                   (memcmp(lo_dg, ref_dg, 32) == 0);
  printf("LEAN SIGN match   : %s\n", sign_lo_ok ? "PASS" : "FAIL");

  int v_lo = slh_stream_verify_lo(pk, msg, sizeof msg, src_ram, &vc, prm);
  printf("LEAN VERIFY good  : %s (ret=%d)\n", v_lo == 1 ? "PASS" : "FAIL", v_lo);
  sig[200] ^= 0x02;
  int v_lo_bad = slh_stream_verify_lo(pk, msg, sizeof msg, src_ram, &vc, prm);
  printf("LEAN VERIFY tamper: %s (ret=%d)\n", v_lo_bad == 0 ? "PASS" : "FAIL", v_lo_bad);
  sig[200] ^= 0x02;

  int all = sign_ok && (v_ok == 1) && (v_bad == 0) && refok &&
            sign_lo_ok && (v_lo == 1) && (v_lo_bad == 0);
  printf("\n==== %s ====\n", all ? "ALL PASS" : "FAILURE");
  return all ? 0 : 1;
}
