// PC test harness for WP5's resumable_enc_body.h -- proves TWO things
// before any hardware time is spent (this project's established
// discipline):
//   1. CORRECTNESS: a resumed run (skipping already-completed rows)
//      produces the exact same shared secret K and ciphertext as an
//      uninterrupted reference run.
//   2. REAL SAVINGS: a resumed run performs STRICTLY FEWER keccak_f1600
//      calls than a fresh run -- i.e. it actually skips work, not just
//      "looks correct while secretly redoing everything" (WP3's demo
//      only proved point 1; this is the check WP3 never did).
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "k512_kem_body.h"
#include "checkpoint_body.h"
#include "resumable_enc_body.h"
#include "k512_m5_testdata.h"

static int g_pass = 0, g_fail = 0;
#define CHECK(name, cond) do { \
    if (cond) { printf("[PASS] %s\n", name); g_pass++; } \
    else      { printf("[FAIL] %s\n", name); g_fail++; } \
} while (0)

int main(void) {
    uint8_t m[32]; memcpy(m, m_kem, 32);

    // ---- Reference: uninterrupted encapsulation (ground truth) ----
    memset(host_eeprom, 0, sizeof(host_eeprom));
    uint8_t K_ref[32];
    k512_kem_enc(pk_pgm, H_pk_pgm, m, K_ref);
    uint8_t ct_ref[K512_CT_BYTES];
    memcpy(ct_ref, host_eeprom, K512_CT_BYTES);

    // ---- Test A: a completely fresh call to the resumable entry point
    //      (no checkpoint present) must match the reference exactly,
    //      and must start at row 0 (nothing to skip). ----
    {
        memset(host_eeprom, 0, sizeof(host_eeprom));
        uint8_t K_out[32]; uint8_t start_row;
        k512_kem_enc_resumable(pk_pgm, H_pk_pgm, z_pgm, m, K_out, &start_row);
        CHECK("A1 fresh resumable run starts at row 0", start_row == 0);
        CHECK("A2 fresh resumable run matches reference K", memcmp(K_ref, K_out, 32) == 0);
        CHECK("A3 fresh resumable run matches reference ct", memcmp(ct_ref, host_eeprom, K512_CT_BYTES) == 0);
    }

    // ---- Test B: interrupt after row 0 -- checkpoint mid-flight by hand
    //      (simulating what would happen if power died right after
    //      k512_row_enc(i=0) called ckpt_save), then resume. ----
    unsigned long calls_row1_plus_v_alone;
    {
        memset(host_eeprom, 0, sizeof(host_eeprom));
        uint8_t r[32], K_tmp[32];
        g_hash(m, H_pk_pgm, K_tmp, r);
        k512_row_enc(pk_pgm, z_pgm, m, r, 0);   // completes row 0 AND checkpoints (phase=1)

        // confirm the checkpoint really is sitting there before resuming
        uint16_t seq; uint8_t phase, loop, m_chk[32];
        uint8_t found = ckpt_load(z_pgm, &seq, &phase, &loop, m_chk);
        CHECK("B1 checkpoint present after row 0", found == 1 && phase == 1 && memcmp(m, m_chk, 32) == 0);
        // ckpt_load is non-destructive (only ckpt_clear() removes a
        // checkpoint) -- it's still there for the resumable call below.

        g_f1600_calls = 0;
        uint8_t K_out[32]; uint8_t start_row;
        k512_kem_enc_resumable(pk_pgm, H_pk_pgm, z_pgm, m /*ignored, resuming*/, K_out, &start_row);
        calls_row1_plus_v_alone = g_f1600_calls;

        CHECK("B2 resumed run (interrupted after row0) starts at row 1", start_row == 1);
        CHECK("B3 resumed run (interrupted after row0) matches reference K", memcmp(K_ref, K_out, 32) == 0);
        CHECK("B4 resumed run (interrupted after row0) matches reference ct", memcmp(ct_ref, host_eeprom, K512_CT_BYTES) == 0);
    }

    // ---- Test C: interrupt after row 1 (both rows done, only v left) ----
    {
        memset(host_eeprom, 0, sizeof(host_eeprom));
        uint8_t r[32], K_tmp[32];
        g_hash(m, H_pk_pgm, K_tmp, r);
        k512_row_enc(pk_pgm, z_pgm, m, r, 0);
        k512_row_enc(pk_pgm, z_pgm, m, r, 1);   // completes row 1 AND checkpoints (phase=2)

        uint16_t seq; uint8_t phase, loop, m_chk[32];
        uint8_t found = ckpt_load(z_pgm, &seq, &phase, &loop, m_chk);
        CHECK("C0 checkpoint present after row 1", found == 1 && phase == 2);

        g_f1600_calls = 0;
        uint8_t K_out[32]; uint8_t start_row;
        k512_kem_enc_resumable(pk_pgm, H_pk_pgm, z_pgm, m /*ignored, resuming*/, K_out, &start_row);
        unsigned long calls_v_alone = g_f1600_calls;

        CHECK("C1 resumed run (interrupted after row1) starts at row 2 (skip both rows)", start_row == 2);
        CHECK("C2 resumed run (interrupted after row1) matches reference K", memcmp(K_ref, K_out, 32) == 0);
        CHECK("C3 resumed run (interrupted after row1) matches reference ct", memcmp(ct_ref, host_eeprom, K512_CT_BYTES) == 0);
        CHECK("C4 v-only resume costs strictly fewer keccak calls than row1+v resume",
              calls_v_alone < calls_row1_plus_v_alone);
        printf("    (for reference: row1+v resume = %lu keccak calls, v-only resume = %lu keccak calls)\n",
               calls_row1_plus_v_alone, calls_v_alone);
    }

    // ---- Test D: the real point of WP5 -- a FRESH (unresumed) run must
    //      cost STRICTLY MORE keccak calls than a resumed run that skips
    //      real work. This is the check WP3's demo never did: it proved
    //      "same answer", not "actually less work". ----
    {
        memset(host_eeprom, 0, sizeof(host_eeprom));
        g_f1600_calls = 0;
        uint8_t K_out[32]; uint8_t start_row;
        k512_kem_enc_resumable(pk_pgm, H_pk_pgm, z_pgm, m, K_out, &start_row);
        unsigned long calls_fresh = g_f1600_calls;

        CHECK("D1 fresh run costs strictly more keccak calls than resuming after row0",
              calls_fresh > calls_row1_plus_v_alone);
        printf("    (for reference: fresh run = %lu keccak calls)\n", calls_fresh);
    }

    printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
