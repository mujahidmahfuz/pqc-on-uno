// risk.h — WP4 extension: a self-learned, on-device interruption-rate
// estimator. See WP4_ENERGY_AND_RISK_EXTENSION.md Section B for the full
// design and the math behind risk_worth_checkpointing()'s comparison.
//
// Needs NO field deployment or external telemetry: the device learns its
// own real interruption rate purely from its own operating history --
// every checkpoint found valid at boot is direct evidence the previous
// attempt was interrupted; every clean completion (ckpt_clear() called)
// is evidence it wasn't.
//
// EEPROM layout: this module owns bytes [905, 909) -- chosen to sit right
// after the WP3 checkpoint slots [768,872) and the WP3_CKPT_DEMO
// reference-K storage [872,905), with no overlap.
//
// Ordinary standalone module (no dependency on k512_kem.c's internals,
// unlike checkpoint_body.h) -- include normally, compile risk.c normally.

#ifndef WP4_RISK_H
#define WP4_RISK_H

#include <stdint.h>

#define RISK_TOTAL_OFFSET      905   // uint16: operations begun
#define RISK_INTERRUPT_OFFSET  907   // uint16: operations found interrupted at boot

// Below this many observed operations, there isn't enough data to trust
// an empirical rate over the safe default -- risk_worth_checkpointing()
// falls back to "yes, checkpoint" (matching WP4's original worst-case
// rule) rather than acting on a noisy small-sample estimate.
#define RISK_MIN_SAMPLES 8

#ifdef __cplusplus
extern "C" {
#endif

// Call once at the START of every attempt at the operation being
// tracked (before checking for a resumable checkpoint). Saturates at
// 0xFFFF instead of wrapping, so a long-lived device's statistics never
// silently corrupt themselves by overflowing.
void risk_record_attempt(void);

// Call once, ONLY when ckpt_load() finds and verifies a valid checkpoint
// at boot -- i.e. this run is resuming, which is direct evidence the
// previous attempt was interrupted.
void risk_record_interruption(void);

// Empirical interruption probability per operation, as parts-per-1000
// (e.g. 250 = 25.0% of observed operations were interrupted). Returns
// 0xFFFF if fewer than RISK_MIN_SAMPLES operations have been observed.
uint16_t risk_estimate_permille(void);

// The core decision: is checkpointing at a given boundary expected-value
// worthwhile given everything observed SO FAR, not just worst-case-safe?
//
// k_milli is the boundary's own break-even constant, PRECOMPUTED OFFLINE
// (see WP4_ENERGY_AND_RISK_EXTENSION.md Section B.3) as
// round(1000 * lambda_breakeven * operation_duration_seconds) for the
// SPECIFIC checkpoint being asked about -- different checkpoints (and
// different algorithms/operations) have different k_milli values; this
// function does not assume any particular one.
//
// Returns 1 (checkpoint) if:
//   - fewer than RISK_MIN_SAMPLES observations exist (not enough data --
//     fall back to the safe default), OR
//   - the empirically observed interruption rate exceeds this boundary's
//     break-even rate.
// Returns 0 (skip -- not expected-value worthwhile) otherwise.
//
// Pure integer arithmetic throughout (no floating point), matching this
// project's established practice on hardware with no FPU.
uint8_t risk_worth_checkpointing(uint16_t k_milli);

// Resets both counters to zero -- e.g. if deployment conditions are
// known to have changed and old history would bias the new estimate, or
// for testing.
void risk_reset(void);

#ifdef __cplusplus
}
#endif

#endif
