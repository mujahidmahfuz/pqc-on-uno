// timing_harness.c — PC proof for the ML-KEM-512 implicit-rejection timing leak.
//
// Compiles the SAME sketch source (../src/*.c) that will be uploaded to the
// UNO, with a host pgmspace.h/eeprom.h shim so it runs unmodified on a PC
// first (same discipline as every prior algorithm in this project: PC
// round-trip harness before hardware — see problem_faced.txt "Phase2-E").
//
// What it measures: not wall-clock (PC and AVR speeds don't compare), but
// the COUNT of keccak_f1600 permutation calls each code path makes. That
// count is architecture-independent and directly convertible to AVR
// milliseconds using the constant measured on real UNO hardware for
// SLH-DSA (Phase2-J): 11.58 ms per keccak_f1600-class compression call.
// (SLH-DSA's constant is for SHA-256 compressions; Keccak-f[1600] is a
// bigger permutation — 25 x uint64 state vs SHA-256's 8 x uint32 — so the
// real AVR cost per call is expected to be HIGHER, not lower. We report the
// SLH-DSA constant as a conservative lower-bound estimate and flag it as
// such; the accompanying Arduino sketch measures the true number.)
//
// Build (msys2 gcc, see README.txt):
//   gcc -I ../src -I ../hostshim -DK512_COUNT_F1600 -o timing_harness.exe \
//       timing_harness.c ../src/k512_kem.c ../src/fips202.c

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "k512_kem.h"
#include "fips202.h"
#include <avr/eeprom.h>   // host shim -> host_eeprom[]

uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "k512_m5_testdata.h"

#define AVR_MS_PER_F1600_LOWER_BOUND 11.58  /* conservative, see header note */

static void run_case(const char *label, uint8_t use_ct_variant, int tamper) {
    uint8_t K_enc[32], K_dec[32];
    uint8_t m[32];
    memcpy(m, m_kem, 32);

    memset(host_eeprom, 0, sizeof(host_eeprom));
    g_f1600_calls = 0;
    k512_kem_enc(pk_pgm, H_pk_pgm, m, K_enc);
    unsigned long enc_calls = g_f1600_calls;

    if (tamper) host_eeprom[0] ^= 0x01;

    g_f1600_calls = 0;
    uint8_t ret = use_ct_variant
        ? k512_kem_dec_ct(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, K_dec)
        : k512_kem_dec(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, K_dec);
    unsigned long dec_calls = g_f1600_calls;

    int match = (memcmp(K_enc, K_dec, 32) == 0);
    printf("%-32s ret=%u match=%d  f1600(enc)=%3lu  f1600(dec)=%3lu  ~AVR ms(dec, lower bound)=%.0f\n",
           label, ret, match, enc_calls, dec_calls,
           dec_calls * AVR_MS_PER_F1600_LOWER_BOUND);
}

int main(void) {
    printf("=== ML-KEM-512 implicit-rejection timing-leak proof (PC harness) ===\n\n");

    printf("-- original k512_kem_dec (branchy) --\n");
    run_case("dec, ct VALID",     0, 0);
    run_case("dec, ct TAMPERED",  0, 1);

    printf("\n-- k512_kem_dec_ct (constant-time fix) --\n");
    run_case("dec_ct, ct VALID",    1, 0);
    run_case("dec_ct, ct TAMPERED", 1, 1);

    printf("\nExpected result: the branchy version's f1600(dec) count DIFFERS between\n");
    printf("VALID and TAMPERED (tampered pays extra for rejection_key's SHA3-256 call)\n");
    printf("-- that per-call gap is the timing oracle. The _ct version's f1600(dec)\n");
    printf("count must be IDENTICAL between VALID and TAMPERED -- that is the fix,\n");
    printf("proven by call count, not by trusting PC wall-clock.\n");
    return 0;
}
