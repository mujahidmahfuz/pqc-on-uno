WP3 — Secure Checkpoint Protocol
==================================
Goal (proposal.doc, WP3): design and implement the actual checkpoint
mechanism for WP2's ~34-byte SAVE set (m + phase + loop position),
satisfying integrity, authenticity, freshness, anti-rollback, atomicity,
and confidentiality.

Status: COMPLETE and HARDWARE-CONFIRMED (2026-08-31). Implementation
done, security properties PC-verified (17/17 tests), real AVR stack cost
measured and brought down from an unusable ~460B to a deployable ~190B
across three redesign cycles, and the two-run real-power-cycle demo
(ARDUINO_SKETCH/WP3_CKPT_DEMO/) PASSED on the real UNO R3 across an
actual physical board reset: "K match (resume == reference): PASS".
298B free for locals on real hardware (compiler report), comfortably
above the design's own worst-case estimate.

Files:
  WP3_DESIGN.md      Full design: threat model, key derivation, why the
                      confidentiality mask must be per-checkpoint not
                      fixed, why a plain prefix-MAC is safe here
                      (SHA3-specific), the A/B slot atomicity scheme, the
                      honest limit on rollback resistance (detection, not
                      prevention, against a full-EEPROM clone).
  WP3_FINDINGS.md     Security-property test results (17/17 PASS) and the
                      real story of getting the stack cost from ~460B
                      down to ~190B -- kept in detail because the wrong
                      turns are as instructive as the fix.
  src/                checkpoint_body.h (the implementation) + a copy of
                      the WP0 baseline it's included alongside.
  pc_test/            pc_ckpt_test.c -- the 17-test PC harness.
  ARDUINO_SKETCH/WP3_CKPT_DEMO/   Real hardware demo, deliberately split
                      across an actual board reset. See its own
                      NOTE_FOR_USER.txt.

A correctness note worth restating: reviewing WP2's own conclusion while
designing this Work Package found a real gap -- WP2 treated `m` as an
ordinary SAVE item, but K = SHA3-512(m || H(pk))[0:32] is a PUBLIC
function, so a plaintext checkpointed `m` is exactly as sensitive as K
itself. WP3_DESIGN.md Section 0 documents the correction; the
implementation encrypts `m` before it ever touches EEPROM.

Next: WP4 -- adaptive checkpointing (decide WHEN to checkpoint, not just
how). WP3 built the mechanism; WP4 decides when to invoke it, using
WP1's real per-phase cost data and WP3's own real checkpoint-cost numbers.
