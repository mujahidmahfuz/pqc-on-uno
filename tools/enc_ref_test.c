// enc_ref_test.c — Generate reference ct for method4 test inputs (PC side).
//
// Runs reference indcpa_enc with the EXACT same pk, msg, and coins as
// the method4 Arduino sketch. Prints the first 32 bytes of the resulting ct.
// This lets us compare with what the Arduino's enc produces.
//
// COMPILE — run compile_enc_ref.py (see below) OR manually:
//   PATH: C:\msys64\ucrt64\bin;C:\msys64\usr\bin;<rest>
//   gcc enc_ref_test.c
//       ../../claude\ work/method1_kyber512_test/fips202.c
//       ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref/ntt.c
//       ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref/reduce.c
//       ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref/poly.c
//       ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref/polyvec.c
//       ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref/cbd.c
//       ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref/verify.c
//       ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref/symmetric-shake.c
//       ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref/indcpa.c
//   -I ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref
//   -I ../../claude\ work/method1_kyber512_test
//   -DKYBER_K=2
//   -o enc_ref_test.exe

#include <stdio.h>
#include <string.h>
#include <stdint.h>

// ---- avr/pgmspace.h is stubbed via tools/avr/pgmspace.h (-I tools/ in compile cmd) ----
// ---- include the testdata directly (pk_pgm, sk_pgm, m_in are plain arrays on PC) ----
#include "../method4_kyber512_enc/k512_m4_testdata.h"

#define KYBER_K 2
#include "params.h"
#include "indcpa.h"

// randombytes stub (not called by indcpa_enc/dec)
void randombytes(uint8_t *x, size_t n) { (void)x; (void)n; }

// Fixed test coins — same as method4_kyber512_enc.ino
static const uint8_t test_coins[32] = {
    0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
    0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,0x10,
    0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,
    0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F,0x20
};

static void print_hex(const char *label, const uint8_t *d, int n) {
    printf("%s", label);
    for (int i = 0; i < n; i++) printf("%02X", d[i]);
    printf("\n");
}

int main(void) {
    uint8_t ct[KYBER_INDCPA_BYTES];   // 768 bytes
    uint8_t m_out[32];

    printf("=== Reference enc test for method4 inputs ===\n\n");
    print_hex("msg (m_in):  ", m_in, 32);
    print_hex("coins:       ", test_coins, 32);
    printf("\n");

    // Run reference indcpa_enc
    indcpa_enc(ct, m_in, pk_pgm, test_coins);
    print_hex("ct[0..15]:   ", ct, 16);
    print_hex("ct[0..31]:   ", ct, 32);
    printf("\n");

    // Verify with reference dec
    indcpa_dec(m_out, ct, sk_pgm);
    print_hex("dec(ct):     ", m_out, 32);
    print_hex("expected:    ", m_in, 32);
    printf("Match: %s\n\n", memcmp(m_out, m_in, 32) == 0 ? "YES (reference round-trip OK)" : "NO (sk mismatch?)");

    return 0;
}
