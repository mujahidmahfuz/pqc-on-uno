// PC test harness for WP3's checkpoint protocol -- proves the security
// properties (integrity/tamper detection, rollback preference, atomicity
// under a torn write) AND end-to-end correctness (a checkpoint-and-resume
// run produces the exact same shared secret as an uninterrupted run)
// BEFORE any hardware time is spent, per this project's established
// discipline.
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "k512_kem_body.h"
#include "checkpoint_body.h"
#include "k512_m5_testdata.h"

static int g_pass = 0, g_fail = 0;
#define CHECK(name, cond) do { \
    if (cond) { printf("[PASS] %s\n", name); g_pass++; } \
    else      { printf("[FAIL] %s\n", name); g_fail++; } \
} while (0)

int main(void) {
    memset(host_eeprom, 0, sizeof(host_eeprom));

    // ---- Test 1: basic save/load round trip ----
    {
        uint8_t m[32]; memcpy(m, m_kem, 32);
        ckpt_save(z_pgm, 5 /*phase*/, 0x12 /*loop*/, m);

        uint16_t seq; uint8_t phase, loop, m_out[32];
        uint8_t ok = ckpt_load(z_pgm, &seq, &phase, &loop, m_out);
        CHECK("T1a load succeeds after save", ok == 1);
        CHECK("T1b phase round-trips", phase == 5);
        CHECK("T1c loop round-trips", loop == 0x12);
        CHECK("T1d m round-trips exactly", memcmp(m, m_out, 32) == 0);
        CHECK("T1e seq starts at 1", seq == 1);
    }

    // ---- Test 2: m is NOT stored in the clear in EEPROM (confidentiality) ----
    {
        uint8_t m[32]; memcpy(m, m_kem, 32);
        int found_plain = 0;
        for (int off = 0; off <= CKPT_RECORD_SIZE - 32; off++) {
            if (memcmp(&host_eeprom[CKPT_SLOT_A_BASE + off], m, 32) == 0) found_plain = 1;
            if (memcmp(&host_eeprom[CKPT_SLOT_B_BASE + off], m, 32) == 0) found_plain = 1;
        }
        CHECK("T2 m does not appear in plaintext in either EEPROM slot", found_plain == 0);
    }

    // ---- Test 3: second save increments seq and ping-pongs slots ----
    {
        uint8_t m[32]; memcpy(m, m_kem, 32); m[0] ^= 0xFF;
        ckpt_save(z_pgm, 9, 0x00, m);
        uint16_t seq; uint8_t phase, loop, m_out[32];
        ckpt_load(z_pgm, &seq, &phase, &loop, m_out);
        CHECK("T3a seq increments", seq == 2);
        CHECK("T3b newest phase wins", phase == 9);
        CHECK("T3c newest m wins", memcmp(m, m_out, 32) == 0);
        // slot B should now hold seq=2 (slot A had seq=1 from Test 1)
        uint16_t sA, sB; uint8_t pA, pB, lA, lB;
        uint8_t vA = ckpt_slot_check(z_pgm, CKPT_SLOT_A_BASE, &sA, &pA, &lA);
        uint8_t vB = ckpt_slot_check(z_pgm, CKPT_SLOT_B_BASE, &sB, &pB, &lB);
        CHECK("T3d slot A still structurally valid (old, untouched)", vA == 1 && sA == 1);
        CHECK("T3e slot B now holds the new checkpoint", vB == 1 && sB == 2);
    }

    // ---- Test 4: tamper detection (corrupt the current winner, expect fallback) ----
    {
        // corrupt one byte inside slot B's tag (the current winner, seq=2)
        host_eeprom[CKPT_SLOT_B_BASE + 40] ^= 0x01;
        uint16_t seq; uint8_t phase, loop, m_out[32];
        uint8_t ok = ckpt_load(z_pgm, &seq, &phase, &loop, m_out);
        CHECK("T4a corrupted slot is rejected, falls back to older valid slot", ok == 1 && seq == 1 && phase == 5);
    }

    // ---- Test 5: both slots corrupted -> load reports "nothing valid" ----
    {
        host_eeprom[CKPT_SLOT_A_BASE + 40] ^= 0x01;   // also corrupt slot A now
        uint16_t seq; uint8_t phase, loop, m_out[32];
        uint8_t ok = ckpt_load(z_pgm, &seq, &phase, &loop, m_out);
        CHECK("T5 both slots corrupted -> load correctly reports none found", ok == 0);
    }

    // ---- Test 6: simulated torn write (power loss mid-write) ----
    {
        memset(host_eeprom, 0, sizeof(host_eeprom));
        uint8_t m[32]; memcpy(m, m_kem, 32);
        ckpt_save(z_pgm, 3, 0x01, m);   // valid checkpoint in slot A, seq=1

        // Start a second save (would target slot B) but simulate power loss
        // partway through the EEPROM write -- corrupt slot B's bytes AFTER
        // ckpt_save would have started writing them, leaving a torn record.
        // (We can't literally interleave with ckpt_save's own byte loop
        // from outside, so we approximate the effect directly: write a
        // plausible-looking but incomplete/inconsistent record into slot B.)
        host_eeprom[CKPT_SLOT_B_BASE + 0] = 2;    // seq lo
        host_eeprom[CKPT_SLOT_B_BASE + 1] = 0;    // seq hi
        host_eeprom[CKPT_SLOT_B_BASE + 2] = 7;    // phase (garbage, not really committed)
        // ... rest of slot B left as zeros / never finished writing ...

        uint16_t seq; uint8_t phase, loop, m_out[32];
        uint8_t ok = ckpt_load(z_pgm, &seq, &phase, &loop, m_out);
        CHECK("T6 torn write in slot B is rejected, slot A (untouched) wins",
              ok == 1 && seq == 1 && phase == 3 && memcmp(m, m_out, 32) == 0);
    }

    // ---- Test 7: end-to-end -- checkpoint-and-resume gives the SAME K as an uninterrupted run ----
    {
        memset(host_eeprom, 0, sizeof(host_eeprom));
        uint8_t m[32]; memcpy(m, m_kem, 32);

        // Reference: uninterrupted encapsulation.
        uint8_t K_ref[32];
        k512_kem_enc(pk_pgm, H_pk_pgm, m, K_ref);
        uint8_t ct_ref[K512_CT_BYTES];
        memcpy(ct_ref, host_eeprom, K512_CT_BYTES);

        // "Interrupted" run: only checkpoint (phase/loop don't drive real
        // resumption logic yet -- that is WP4/integration's job; this test
        // proves the piece WP3 owns: that m survives an interruption via
        // ckpt_save/ckpt_load, byte-for-byte, and that re-running the whole
        // deterministic operation from the recovered m reproduces the exact
        // same ciphertext and shared secret).
        memset(host_eeprom, 0, K512_CT_BYTES);   // simulate: ciphertext lost/incomplete
        ckpt_save(z_pgm, 1, 0x00, m);            // the "before interruption" checkpoint

        uint16_t seq; uint8_t phase, loop, m_recovered[32];
        uint8_t ok = ckpt_load(z_pgm, &seq, &phase, &loop, m_recovered);
        CHECK("T7a recovery finds the checkpoint", ok == 1);

        uint8_t K_resumed[32];
        k512_kem_enc(pk_pgm, H_pk_pgm, m_recovered, K_resumed);   // "resume" = redo from recovered m

        CHECK("T7b resumed run reproduces the identical shared secret", memcmp(K_ref, K_resumed, 32) == 0);
        CHECK("T7c resumed run reproduces the identical ciphertext", memcmp(ct_ref, host_eeprom, K512_CT_BYTES) == 0);
    }

    printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
