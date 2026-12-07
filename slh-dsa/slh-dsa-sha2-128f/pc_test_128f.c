/* pc_test_128f.c — validate the SLH-DSA-SHA2-128f lean core on PC before flashing.
 *
 * Checks, against the official slhdsa-c reference:
 *   1. reference keygen + sign + verify work for 128f.
 *   2. LEAN SIGN (what the UNO runs) emits 17088 bytes whose SHA-256 equals the
 *      SHA-256 of the reference signature -> byte-identical without storing it.
 *   3. The digest matches the one baked into the sketch's slh_testdata.h.
 *   4. LEAN VERIFY still works for 128f (the UNO cannot run it — no room for the
 *      signature — but proving the param set is sound on PC is free).
 *   5. Tamper anywhere -> lean verify rejects.
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "slh_dsa.h"
#include "sha2_api.h"
#include "slh_stream.h"
#include "slh_param.h"

/* the digest the sketch expects, from SLH_DSA_128f/slh_testdata.h */
static const uint8_t sketch_dg[32] = {
  0xA4,0xEF,0xB5,0x16,0x86,0x66,0xB5,0xA3,0x1E,0x70,0x27,0x0B,0xBC,0x97,0x6E,0xF1,
  0x65,0x4E,0xE9,0x83,0x8E,0x84,0x83,0xC4,0xF6,0xDA,0xA9,0x53,0x13,0x69,0x43,0x40
};

typedef struct { sha2_256_t sha; size_t count; } sink_ctx_t;
static void sink_hash(void *c, const uint8_t *b, size_t n) {
  sink_ctx_t *s = (sink_ctx_t *)c;
  sha2_256_update(&s->sha, b, n);
  s->count += n;
}
typedef struct { const uint8_t *sig; } src_ctx_t;
static void src_ram(void *c, size_t off, uint8_t *buf, size_t n) {
  memcpy(buf, ((src_ctx_t *)c)->sig + off, n);
}
static void hex(const char *label, const uint8_t *p, size_t n) {
  printf("%s", label);
  for (size_t i = 0; i < n; i++) printf("%02X", p[i]);
  printf("\n");
}

int main(void) {
  const slh_param_t *prm = &slh_dsa_sha2_128f;
  size_t sig_sz = slh_sig_sz(prm);
  printf("alg=%s pk=%zu sk=%zu sig=%zu\n\n", slh_alg_id(prm),
         slh_pk_sz(prm), slh_sk_sz(prm), sig_sz);

  uint8_t sk_seed[16], sk_prf[16], pk_seed[16];
  for (int i = 0; i < 16; i++) { sk_seed[i]=0x10+i; sk_prf[i]=0x20+i; pk_seed[i]=0x30+i; }
  uint8_t sk[64], pk[32];
  slh_keygen_internal(sk, pk, sk_seed, sk_prf, pk_seed, prm);
  uint8_t msg[32];
  for (int i = 0; i < 32; i++) msg[i] = (uint8_t)(0x41 + (i % 26));

  static uint8_t sig[20000];
  size_t got = slh_sign_internal(sig, msg, sizeof msg, sk, NULL, prm);
  int refok = slh_verify_internal(msg, sizeof msg, sig, sig_sz, pk, prm);
  uint8_t ref_dg[32]; sha2_256(ref_dg, sig, sig_sz);
  printf("reference: sign=%zu verify=%d\n", got, refok);
  hex("ref sig SHA-256    : ", ref_dg, 32);

  /* (2) lean sign — exactly what the UNO runs */
  sink_ctx_t sc; sha2_256_init(&sc.sha); sc.count = 0;
  size_t slen = slh_stream_sign_lo(sk, msg, sizeof msg, sink_hash, &sc, prm);
  uint8_t lo_dg[32]; sha2_256_final(&sc.sha, lo_dg);
  hex("lean sig SHA-256   : ", lo_dg, 32);
  int sign_ok = (slen == sig_sz) && (sc.count == sig_sz) &&
                (memcmp(lo_dg, ref_dg, 32) == 0);
  printf("LEAN SIGN match    : %s (emitted %zu)\n", sign_ok ? "PASS" : "FAIL", sc.count);

  /* (3) does the sketch's baked-in digest agree? */
  int dg_ok = (memcmp(ref_dg, sketch_dg, 32) == 0);
  printf("sketch digest      : %s\n", dg_ok ? "PASS (matches slh_testdata.h)" : "FAIL");

  /* (4) lean verify (PC only — will not fit on the UNO) */
  src_ctx_t vc = { sig };
  int v = slh_stream_verify_lo(pk, msg, sizeof msg, src_ram, &vc, prm);
  printf("LEAN VERIFY good   : %s (ret=%d)\n", v == 1 ? "PASS" : "FAIL", v);

  /* (5) tamper across every region: R | FORS | hypertree */
  size_t spots[] = { 0, 15, 16, 1000, 3000, 3432, 3433, 6000, 10000, 14000, 17087 };
  int nspots = (int)(sizeof spots / sizeof spots[0]), tamper_ok = 1;
  for (int i = 0; i < nspots; i++) {
    size_t o = spots[i];
    sig[o] ^= 0x01;
    int r = slh_stream_verify_lo(pk, msg, sizeof msg, src_ram, &vc, prm);
    sig[o] ^= 0x01;
    if (r != 0) { tamper_ok = 0; printf("  tamper @%zu NOT detected!\n", o); }
  }
  printf("LEAN VERIFY tamper : %s (%d offsets across R/FORS/hypertree)\n",
         tamper_ok ? "PASS" : "FAIL", nspots);

  /* wrong message / wrong pk */
  uint8_t bad[32]; memcpy(bad, msg, 32); bad[7] ^= 0x80;
  int wm = slh_stream_verify_lo(pk, bad, sizeof bad, src_ram, &vc, prm);
  uint8_t bpk[32]; memcpy(bpk, pk, 32); bpk[20] ^= 0x40;
  int wk = slh_stream_verify_lo(bpk, msg, sizeof msg, src_ram, &vc, prm);
  printf("wrong message      : %s\nwrong pk           : %s\n",
         wm == 0 ? "PASS" : "FAIL", wk == 0 ? "PASS" : "FAIL");

  int all = refok && sign_ok && dg_ok && (v == 1) && tamper_ok && (wm == 0) && (wk == 0);
  printf("\n==== %s ====\n", all ? "ALL PASS" : "FAILURE");
  return all ? 0 : 1;
}
