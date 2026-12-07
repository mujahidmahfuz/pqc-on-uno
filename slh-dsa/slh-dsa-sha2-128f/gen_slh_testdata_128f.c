/* gen_slh_testdata_128f.c — generate SLH-DSA-SHA2-128f test vectors for the UNO.
 *
 * Same idea as the 128s generator, with ONE big difference:
 *   we do NOT emit the signature.
 *
 * Why: 128f's signature is 17088 bytes. The sketch's code is already 19930
 * bytes, and the UNO has 32256 bytes of flash. 19930 + 17088 = 37018 -> it does
 * not fit, and cannot be made to fit. So the chip cannot carry a known-good
 * 128f signature to verify against.
 *
 * What still works, and is the harder half anyway: SIGN. The chip produces all
 * 17088 bytes, hashes them on the fly, and compares the digest to the 32 bytes
 * we emit here. If the digest matches, the chip produced the exact right
 * signature — proven with 32 bytes instead of 17088.
 *
 * Determinism: slh_sign_internal with addrnd = NULL uses opt_rand = pk_seed
 * (FIPS 205 deterministic variant), so the UNO, given the same sk and message,
 * MUST produce the identical 17088 bytes and therefore the identical digest.
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "slh_dsa.h"
#include "sha2_api.h"
#include "slh_param.h"

static void emit_array(const char *type, const char *name,
                       const uint8_t *p, size_t n) {
    printf("const %s %s[%zu] PROGMEM = {\n  ", type, name, n);
    for (size_t i = 0; i < n; i++) {
        printf("0x%02X,", p[i]);
        if ((i & 15) == 15) printf("\n  ");
    }
    printf("\n};\n\n");
}

int main(void) {
    const slh_param_t *prm = &slh_dsa_sha2_128f;

    size_t pk_sz  = slh_pk_sz(prm);   /* 32    */
    size_t sk_sz  = slh_sk_sz(prm);   /* 64    */
    size_t sig_sz = slh_sig_sz(prm);  /* 17088 */

    fprintf(stderr, "alg=%s pk=%zu sk=%zu sig=%zu\n",
            slh_alg_id(prm), pk_sz, sk_sz, sig_sz);

    /* same fixed seeds as the 128s vectors, so the two are easy to compare */
    uint8_t sk_seed[16], sk_prf[16], pk_seed[16];
    for (int i = 0; i < 16; i++) { sk_seed[i]=0x10+i; sk_prf[i]=0x20+i; pk_seed[i]=0x30+i; }

    uint8_t sk[64], pk[32];
    if (slh_keygen_internal(sk, pk, sk_seed, sk_prf, pk_seed, prm) != 0) {
        fprintf(stderr, "keygen FAILED\n"); return 1;
    }

    uint8_t msg[32];
    for (int i = 0; i < 32; i++) msg[i] = (uint8_t)(0x41 + (i % 26));

    static uint8_t sig[20000];
    size_t got = slh_sign_internal(sig, msg, sizeof msg, sk, NULL, prm);
    if (got != sig_sz) { fprintf(stderr, "sign returned %zu != %zu\n", got, sig_sz); return 1; }
    if (slh_verify_internal(msg, sizeof msg, sig, sig_sz, pk, prm) != 1) {
        fprintf(stderr, "self-verify FAILED\n"); return 1;
    }

    uint8_t dg[32];
    sha2_256(dg, sig, sig_sz);

    fprintf(stderr, "sig SHA-256 = ");
    for (int i = 0; i < 32; i++) fprintf(stderr, "%02X", dg[i]);
    fprintf(stderr, "\n");

    printf("/* SLH-DSA-SHA2-128f test vectors — GENERATED, do not hand-edit.\n"
           " * Source: gen_slh_testdata_128f.c against the liboqs slhdsa-c reference.\n"
           " * Deterministic: fixed seeds, addrnd=NULL.\n"
           " * NOTE: no sig[] here on purpose — 17088B does not fit in UNO flash\n"
           " * alongside the code. The chip proves SIGN via the digest below. */\n\n");
    printf("#include <avr/pgmspace.h>\n\n");
    printf("#define SLH_N       %u\n", prm->n);
    printf("#define SLH_PK_SZ   %zu\n", pk_sz);
    printf("#define SLH_SK_SZ   %zu\n", sk_sz);
    printf("#define SLH_SIG_SZ  %zu\n", sig_sz);
    printf("#define SLH_MSG_SZ  %zu\n\n", sizeof msg);

    emit_array("uint8_t", "pk_pgm",  pk,  pk_sz);
    emit_array("uint8_t", "sk_pgm",  sk,  sk_sz);
    emit_array("uint8_t", "msg_pgm", msg, sizeof msg);
    emit_array("uint8_t", "sig_sha256_pgm", dg, 32);
    return 0;
}
