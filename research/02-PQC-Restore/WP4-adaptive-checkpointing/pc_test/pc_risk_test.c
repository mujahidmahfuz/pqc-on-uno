// PC test harness for the WP4 self-learned failure-rate estimator
// (risk.c/.h). Proves the bookkeeping is correct AND, more importantly,
// proves in actual code the paper finding from
// WP4_ENERGY_AND_RISK_EXTENSION.md Section B.4: for a checkpoint whose
// k_milli > 1000 (true for both of ML-KEM-512's row checkpoints -- 1583
// and 1296), risk_worth_checkpointing() can NEVER return "worth it," even
// at a 100% observed interruption rate, because the underlying math says
// so -- this is not a bug, it is the finding, now verified in code.
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "risk.h"

static int g_pass = 0, g_fail = 0;
#define CHECK(name, cond) do { \
    if (cond) { printf("[PASS] %s\n", name); g_pass++; } \
    else      { printf("[FAIL] %s\n", name); g_fail++; } \
} while (0)

int main(void) {
    memset(host_eeprom, 0, sizeof(host_eeprom));

    // ---- T1: basic bookkeeping ----
    risk_reset();
    for (int i = 0; i < 10; i++) risk_record_attempt();
    for (int i = 0; i < 3; i++) risk_record_interruption();
    CHECK("T1 estimate == 300 permille (3/10)", risk_estimate_permille() == 300);

    // ---- T2: not enough samples yet -> 0xFFFF and safe-default "yes" ----
    risk_reset();
    for (int i = 0; i < RISK_MIN_SAMPLES - 1; i++) risk_record_attempt();
    CHECK("T2a estimate == 0xFFFF below min samples", risk_estimate_permille() == 0xFFFF);
    CHECK("T2b worth_checkpointing defaults to YES below min samples", risk_worth_checkpointing(1) == 1);

    // ---- T3: ML-KEM-512-like k_milli (row1 = 1583), even 100% interruption never says "worth it" ----
    risk_reset();
    for (int i = 0; i < 50; i++) { risk_record_attempt(); risk_record_interruption(); }
    CHECK("T3a estimate == 1000 permille (100% interrupted)", risk_estimate_permille() == 1000);
    CHECK("T3b row1 (k_milli=1583) still says NOT worth it, even at 100%", risk_worth_checkpointing(1583) == 0);
    CHECK("T3c row2 (k_milli=1296) still says NOT worth it, even at 100%", risk_worth_checkpointing(1296) == 0);

    // ---- T4: a long-operation-like (SLH-DSA-scale) tiny k_milli DOES say "worth it" ----
    // once even a modest interruption rate is observed (matching Section B.5's
    // ~49.5-year-MTBF finding: almost any nonzero rate clears such a tiny bar).
    risk_reset();
    for (int i = 0; i < RISK_MIN_SAMPLES; i++) risk_record_attempt();
    risk_record_interruption();   // just 1 interruption out of RISK_MIN_SAMPLES attempts
    CHECK("T4 tiny k_milli=1 says worth it after just one observed interruption",
          risk_worth_checkpointing(1) == 1);

    // ---- T5: zero interruptions ever observed -> never worth it, any k_milli ----
    risk_reset();
    for (int i = 0; i < 100; i++) risk_record_attempt();
    CHECK("T5a estimate == 0 permille (never interrupted)", risk_estimate_permille() == 0);
    CHECK("T5b not worth it even for a tiny k_milli, with zero observed interruptions",
          risk_worth_checkpointing(1) == 0);

    // ---- T6: saturation doesn't wrap ----
    risk_reset();
    // write near-max directly to keep the test fast, then increment past it
    for (int base_offset = 0; base_offset < 2; base_offset++) {
        int base = RISK_TOTAL_OFFSET + base_offset * (RISK_INTERRUPT_OFFSET - RISK_TOTAL_OFFSET);
        host_eeprom[base] = 0xFE; host_eeprom[base + 1] = 0xFF;   // 0xFFFE
    }
    risk_record_attempt();       // 0xFFFE -> 0xFFFF
    risk_record_attempt();       // 0xFFFF -> stays 0xFFFF (must not wrap to 0)
    risk_record_interruption();
    risk_record_interruption();
    uint16_t total_hi = host_eeprom[RISK_TOTAL_OFFSET] | (host_eeprom[RISK_TOTAL_OFFSET+1] << 8);
    CHECK("T6 saturates at 0xFFFF instead of wrapping", total_hi == 0xFFFF);

    // ---- T7: reset zeroes both counters ----
    risk_reset();
    CHECK("T7 reset -> estimate reports 0xFFFF (0 samples, below minimum)", risk_estimate_permille() == 0xFFFF);

    printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
