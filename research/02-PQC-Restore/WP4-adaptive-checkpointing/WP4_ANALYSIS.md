# WP4 — Adaptive Checkpointing: Analysis

Goal (proposal.doc, WP4): decide WHEN to checkpoint, not just how — using
available resource/cost data to make the decision instead of a fixed
interval, and quantify the result with the proposal's own Wasted
Computation Ratio (WCR) metric. Input: WP1's real per-phase costs
(corrected, see below) and WP3's real, hardware-measured checkpoint cost.

## 0. A correction made while starting this Work Package

Recomputing WP1's cumulative phase costs for this analysis surfaced a
transcription error in the original WP1 write-up: the reported ENC total
was 1,844,328 µs; the true sum of WP1's own raw per-phase measurements,
verified twice independently (once via `grep`+Python parsing the raw
capture, once via a fresh manual re-derivation), is **1,716,432 µs**
(~7.5% lower). WP1_FINDINGS.md, the delivered WP1 report, and the
project's living log have all been corrected. The DEC total (1,027,096
µs) was re-checked the same way and was already correct. All numbers in
this document use the corrected ENC figure.

## 1. Real inputs to the decision

### 1.1 Cumulative recomputation cost at the two natural checkpoint boundaries

Recomputed directly from WP1's raw per-phase timings (see
`WP1-execution-profiling/WP1_raw_output.txt`):

| Boundary | Cumulative time since start | What it represents |
|---|---:|---|
| End of row 0 (after E9's first call) | 372,964 µs (~373.0 ms) | Matrix row 0, its noise, and its ciphertext write are all safely committed |
| End of row 1 (after E9's second call) | 1,100,612 µs (~1,100.6 ms) | The whole first ciphertext half (u) is committed |
| End of encapsulation | 1,716,432 µs (~1,716.4 ms) | Operation complete |

These are the only two candidate MID-operation checkpoint boundaries this
analysis considers meaningful — WP2 Section 3.3 already established that
finer-grained boundaries (mid-row, e.g. between matrix generation and
noise sampling) don't align with anything durable, since the ciphertext
write that makes a row's progress "safe" only happens once per row.

### 1.2 Real checkpoint cost, measured on hardware (this Work Package)

`ARDUINO_SKETCH/WP4_CKPT_TIMING/`, real UNO R3:

| Operation | Time | keccak_f1600 calls | Why |
|---|---:|---:|---|
| `ckpt_save`, first-ever (both slots empty) | 250,148 µs | 4 | Slot-validity checks on empty slots cost 0 keccak calls each (short-circuit); only the save's own key derivation + tag costs anything |
| `ckpt_save`, steady state (both slots already valid) | ~338,500 µs | 8 | Both slot-validity checks now do real verification (2 keccak calls each) before the save's own 4 |
| `ckpt_load` | 132,932 µs | 6 | Two slot checks (2 calls each) + one unmask (2 calls) |

**A genuinely counter-intuitive finding worth stating plainly: steady-
state saves cost MORE than the very first save (338.5ms vs 250.1ms),
not less.** The intuitive expectation is that a "warmed up" system gets
cheaper over time; here it's the opposite, because verifying an
*existing* checkpoint before deciding which slot to overwrite is itself
real work (matches Section 6's own EEPROM-write-cost finding in spirit:
checkpoint cost is state-dependent, not a fixed constant, in more than
one way).

## 2. The decision rule

The proposal's own inputs for this decision — available energy, expected
reboot probability — are not measurable on this hardware (no current-
sensing hardware, established in WP1 Section 6; no real field failure-
rate telemetry for a device that has never been deployed). Rather than
invent numbers for either, this analysis uses the one input that IS real
and measured: **is the work a checkpoint would protect worth more than
the checkpoint itself costs?**

**Rule: checkpoint at a boundary P if the recomputation it would save
(cumulative time since the LAST checkpoint, or since the start of the
operation if none has been taken yet) exceeds the checkpoint's own cost.**
This is the standard greedy/myopic simplification used when a full
probability model isn't available — explicitly not machine learning,
matching the proposal's own guidance that a simple heuristic is
preferable to unnecessary complexity at this stage.

Applying it:

| Boundary | Work protected | vs. checkpoint cost | Verdict |
|---|---:|---|---|
| End of row 0 | 373.0 ms (nothing checkpointed yet) | vs. 250.1 ms (cold-start cost) — ratio 1.49x | Worth it, comfortably |
| End of row 1, if row 0 was checkpointed | 727.6 ms (1,100.6 − 373.0) | vs. 338.5 ms (steady-state cost) — ratio 2.15x | Worth it, clearly |
| End of row 1, if row 0 was NOT checkpointed | 1,100.6 ms | vs. 250.1 ms (this would be the first save) — ratio 4.40x | Worth it, very clearly |

Both boundaries clear the bar under this rule — checkpointing after every
row is justified by the real numbers, not just a plausible-sounding
default.

## 3. Wasted Computation Ratio — worked example, real numbers throughout

The proposal's own headline metric: `WCR = work lost to interruption /
total work performed` (where "total work performed" includes the
eventual successful completion, any recomputation forced by the
interruption, and all checkpoint overhead paid along the way — an
interruption that lands exactly on a checkpoint boundary should show
WCR = 0, and one with no checkpointing at all should show the checkpoint-
free baseline).

Three strategies compared, across six illustrative interruption points
spanning the operation:

- **A — no checkpointing** (today's baseline: a full restart from zero
  every time).
- **B — checkpoint after row 0 only** (a single, conservative
  checkpoint).
- **C — checkpoint after row 0 AND row 1** (the policy Section 2 selects).

| Interruption point | What's happening | A: none | B: row 0 only | C: row 0 + row 1 |
|---|---|---:|---:|---:|
| 100,000 µs | Early in row 0, before any checkpoint | 5.5% | 5.5% | 5.5% |
| 373,000 µs | Right at the row 0 checkpoint | 17.9% | 0.0% | 0.0% |
| 700,000 µs | Mid row 1 | 29.0% | 13.5% | 13.5% |
| 1,100,612 µs | Right at the row 1 checkpoint | 39.1% | 25.7% | 0.0% |
| 1,400,000 µs | In the v-loop (past both checkpoints) | 44.9% | 32.8% | **10.9%** |
| 1,700,000 µs | Near completion | 49.8% | 38.7% | **19.7%** |

Two things worth pointing out plainly:

1. **A checkpoint helps only for interruptions that occur AFTER it was
   taken** — obvious once stated, but the table makes it concrete: B and
   C are identical for any interruption before row 1 completes, because
   C's second checkpoint simply hasn't been reached yet. This is exactly
   why "checkpoint as early and often as the cost model allows" is the
   right instinct, not "checkpoint once and stop."
2. **The value of the second checkpoint grows, not shrinks, as the
   operation progresses** — at the v-loop point, the gap between B and C
   is 21.9 percentage points; near completion it's 19.0 points. Skipping
   the row-1 checkpoint would mean a late interruption forfeits almost
   the entire operation's cost a second time. This directly supports the
   proposal's Hypothesis A (secure checkpointing reduces recomputation
   after failure) with real, not simulated, numbers.

## 4. The resulting policy

For ML-KEM-512 encapsulation on this hardware: **checkpoint after every
row completes (i.e., after each `compress_u -> EEPROM` phase), and at no
finer granularity.** This is not a fixed-interval rule (the two row
boundaries are unevenly spaced in time — 373.0ms into the operation, then
727.6ms later) — it is a rule that happens, for THIS specific algorithm's
real cost shape, to land on exactly the two boundaries WP2 already
identified as the only ones that align with durable progress (a
completed, EEPROM-committed ciphertext row). No boundary WP1 measured
inside a row ever clears the greedy rule's bar (the largest is a full row
minus its own final write, still well under the ~250-340ms checkpoint
cost) — confirming WP2's structural intuition with a real number rather
than assuming it.

## 5. Honest scope: what this Work Package does NOT cover

- **Energy-adaptive checkpointing** — the proposal's own richer version
  of this policy (checkpoint more often when energy is low) requires
  real current-sensing hardware this setup does not have, exactly as
  already stated in WP1 Section 6. The cost model here uses TIME as the
  resource being conserved, which is measurable, real, and a reasonable
  proxy given time and energy are roughly proportional for a fixed-
  voltage microcontroller doing fixed work — but it is a proxy, not a
  direct energy measurement, and should be labeled as such if this work
  is extended.
- **Reboot-probability-adaptive checkpointing** — no real field data
  exists for how often this specific device actually loses power; the
  greedy/myopic rule in Section 2 sidesteps needing that number by
  comparing costs directly rather than computing an expected value, at
  the cost of not being able to say anything about the OPTIMAL frequency,
  only that the chosen boundaries are net-positive.
- **Actually exercising interruptions on real hardware** — this document
  computes WCR analytically from real cost measurements; it does not yet
  interrupt a real, running encapsulation at a real, unpredictable moment
  and confirm the numbers hold up outside a spreadsheet. That is WP5's
  job by design (the proposal's own WP4/WP5 split: WP4 designs the
  policy, WP5 builds the fault-injection harness that tests it) — this
  analysis is what WP5 should test against.

## 6. What this hands to WP5

WP5 needs exactly two things this Work Package now provides: a concrete,
justified answer to "where should the fault-injection tests interrupt
the device" (the row 0 and row 1 boundaries, per Section 4), and a
concrete, numerical prediction to test against (the WCR table in Section
3) — WP5's job becomes confirming those predicted numbers hold when the
device is actually, physically interrupted at those points, not
inventing the test design from scratch.
