/* gen_slh_testdata.c — generate SLH-DSA-SHA2-128s test vectors for the UNO.
 *
 * Uses the official slhdsa-c reference (from liboqs) to:
 *   1. make a DETERMINISTIC keypair from fixed seeds,
 *   2. sign a fixed message DETERMINISTICALLY (addrnd = NULL),
 *   3. verify it (sanity),
 *   4. SHA-256 the 7856-byte signature.
 *
 * It prints ready-to-paste PROGMEM C arrays for slh_testdata.h:
 *   pk[32], sk[64], msg, sig[7856] (the known-good sig the UNO VERIFIES),
 *   sig_sha256[32] (the digest the UNO's SIGN test must reproduce).
 *
 * Determinism note: slh_sign_internal with addrnd = NULL uses opt_rand =
 * pk_seed (FIPS 205 deterministic variant), so the UNO signer — given the same
 * sk and message — produces the EXACT same 7856 bytes, hence the same digest.
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "slh_dsa.h"
#include "sha2_api.h"

static void emit_array(const char *type, const char *name,
                       const uint8_t *p, size_t n, int progmem) {
    printf("const %s %s[%zu]%s = {\n  ", type, name, n,
           progmem ? " PROGMEM" : "");
    for (size_t i = 0; i < n; i++) {
        printf("0x%02X,", p[i]);
        if ((i & 15) == 15) printf("\n  ");
    }
    printf("\n};\n\n");
}

int main(void) {
    const slh_param_t *prm = &slh_dsa_sha2_128s;

    size_t pk_sz  = slh_pk_sz(prm);   /* 32   */
    size_t sk_sz  = slh_sk_sz(prm);   /* 64   */
    size_t sig_sz = slh_sig_sz(prm);  /* 7856 */

    fprintf(stderr, "alg=%s pk=%zu sk=%zu sig=%zu\n",
            slh_alg_id(prm), pk_sz, sk_sz, sig_sz);

    /* fixed seeds (n=16 each) -> deterministic keypair */
    uint8_t sk_seed[16], sk_prf[16], pk_seed[16];
    for (int i = 0; i < 16; i++) { sk_seed[i]=0x10+i; sk_prf[i]=0x20+i; pk_seed[i]=0x30+i; }

    uint8_t sk[64], pk[32];
    if (slh_keygen_internal(sk, pk, sk_seed, sk_prf, pk_seed, prm) != 0) {
        fprintf(stderr, "keygen FAILED\n"); return 1;
    }

    /* fixed 32-byte message */
    uint8_t msg[32];
    for (int i = 0; i < 32; i++) msg[i] = (uint8_t)(0x41 + (i % 26));

    static uint8_t sig[8000];
    size_t got = slh_sign_internal(sig, msg, sizeof msg, sk, NULL /*deterministic*/, prm);
    if (got != sig_sz) { fprintf(stderr, "sign returned %zu != %zu\n", got, sig_sz); return 1; }

    int ok = slh_verify_internal(msg, sizeof msg, sig, sig_sz, pk, prm);
    fprintf(stderr, "verify(sig) = %d (want 1)\n", ok);
    if (ok != 1) return 1;

    uint8_t dg[32];
    sha2_256(dg, sig, sig_sz);

    /* ---- emit the header ---- */
    printf("// slh_testdata.h — SLH-DSA-SHA2-128s vectors (generated, deterministic)\n");
    printf("// alg=%s  pk=%zu sk=%zu sig=%zu\n", slh_alg_id(prm), pk_sz, sk_sz, sig_sz);
    printf("#include <avr/pgmspace.h>\n\n");
    printf("#define SLH_N 16\n#define SLH_PK_SZ %zu\n#define SLH_SK_SZ %zu\n#define SLH_SIG_SZ %zu\n#define SLH_MSG_SZ 32\n\n",
           pk_sz, sk_sz, sig_sz);
    emit_array("uint8_t", "pk_pgm",  pk,  pk_sz, 1);
    emit_array("uint8_t", "sk_pgm",  sk,  sk_sz, 1);
    emit_array("uint8_t", "msg_pgm", msg, sizeof msg, 1);
    emit_array("uint8_t", "sig_sha256_pgm", dg, 32, 1);
    emit_array("uint8_t", "sig_pgm", sig, sig_sz, 1);  /* 7856B known-good sig */

    fprintf(stderr, "sig_sha256 = ");
    for (int i = 0; i < 32; i++) fprintf(stderr, "%02X", dg[i]);
    fprintf(stderr, "\nOK\n");
    return 0;
}
