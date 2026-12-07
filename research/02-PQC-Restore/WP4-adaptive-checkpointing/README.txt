WP4 — Adaptive Checkpointing
==============================
Goal (proposal.doc, WP4): decide WHEN to checkpoint, not just how --
using real cost data instead of a fixed interval, quantified with the
proposal's own Wasted Computation Ratio (WCR) metric.

Status: COMPLETE (2026-08-31). Analysis-only Work Package (like WP2),
built on WP1's real per-phase costs plus a new real hardware measurement
of WP3's own checkpoint cost. See WP4_ANALYSIS.md for the full writeup.

Headline results:
  1. Real checkpoint cost measured on hardware (ARDUINO_SKETCH/
     WP4_CKPT_TIMING/): ~250ms first-ever save, ~338.5ms steady-state
     save (COUNTER-INTUITIVELY more expensive than the first save --
     verifying an existing checkpoint before overwriting costs real
     keccak calls), ~133ms load.
  2. A greedy/myopic decision rule (checkpoint if the work it protects
     exceeds its own cost) applied to WP1's real phase data selects
     exactly the two row-completion boundaries WP2 already flagged as
     structurally meaningful -- confirms WP2's intuition with a number,
     doesn't just assume it.
  3. A real, worked Wasted Computation Ratio table across 3 strategies
     (none / single-checkpoint / two-checkpoint) and 6 interruption
     points shows the two-checkpoint policy cutting wasted work from
     ~44.9% down to ~10.9% for a late interruption -- a genuine,
     data-grounded demonstration of the proposal's Hypothesis A.
  4. Honest scope: energy-adaptive and reboot-probability-adaptive
     refinements are designed for conceptually but not implementable on
     this hardware (no current sensor, no field failure-rate data) --
     stated plainly rather than faked.

A correction made while starting this WP: recomputing WP1's cumulative
costs surfaced a transcription error in the original WP1 ENC total
(reported 1.84s, actually 1.72s, re-verified twice). WP1_FINDINGS.md, the
WP1 report .docx, and the project's living log have all been corrected
and the corrected report re-sent to the user.

A paper-only extension (WP4_ENERGY_AND_RISK_EXTENSION.md) works out, in
concrete numeric detail, the two refinements Section 5 of WP4_ANALYSIS.md
flagged as out of scope for lack of hardware/data:
  - Energy-adaptive: a real, zero-added-parts path using the ATmega328P's
    internal bandgap-vs-Vcc voltage sensing, a physically grounded
    E=0.5*C*(V^2-Vmin^2) remaining-energy model, and a decision rule --
    with every current/energy figure explicitly labeled as a datasheet
    ESTIMATE, never claimed as measured.
  - Reboot-probability-adaptive: derives a break-even failure-rate formula
    (lambda_breakeven = C/(T1*T2)) from first principles and applies it to
    WP4's own REAL, measured checkpoint costs. Finds something genuinely
    worth knowing: for ML-KEM-512's ~1.7s encapsulation, EITHER checkpoint
    only pays off in true expected value if failures happen faster than
    roughly once per second -- an unrealistic rate for almost any real
    deployment. WP4's original rule is a worst-case-safe default, not an
    expected-cost-optimal one, for an operation this short. The SAME
    formula applied to SLH-DSA-128s's real ~12.8h signing time (from the
    timing-leak track's own history) gives a break-even MTBF of ~49.5
    YEARS -- checkpointing is worth it there at essentially any realistic
    failure rate, a sharp, numeric contrast that explains why the
    proposal is right to treat long signing operations as the flagship
    case. Also proposes a real, implementable (not just theoretical)
    self-learned on-device failure-rate estimator using two small EEPROM
    counters, needing no field deployment to start improving over time.

**The self-learned failure-rate estimator (Part B.1 of the extension) has
now been IMPLEMENTED, not just designed** -- src/risk.c + risk.h, a small
standalone module (no dependency on k512_kem.c's internals): two EEPROM
counters, pure integer arithmetic, zero floating point. 11/11 PC tests
pass (pc_test/pc_risk_test.c), including proving the paper's finding
directly in code -- risk_worth_checkpointing() correctly returns "not
worth it" for ML-KEM-512's two real checkpoints even at a 100% simulated
interruption rate, and correctly returns "worth it" almost immediately
for a tiny long-operation-style break-even constant. AVR footprint is
negligible: max 10B stack frame, 0 BSS, 330B flash for the module alone.

**HARDWARE-CONFIRMED (2026-08-31).** ARDUINO_SKETCH/WP4_RISK_DEMO/ run on
the real UNO R3: Scenario 1 (~15% simulated interruption rate) and
Scenario 2 (100%, worst case) BOTH report row1/row2 "worth it: NO" and
the long-op stand-in "worth it: YES" -- exactly matching the PC test
predictions and the paper derivation, now confirmed on real silicon, not
just in a host-side test. The self-learned estimator's arithmetic is
correct on the actual chip.

Next: WP5 -- fault and power-interruption evaluation. WP4 predicts WHICH
boundaries matter and WHAT the WCR should be; WP5's job is to actually,
physically interrupt the device at those points and confirm the real
numbers match.
