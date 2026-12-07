# WP4 Extension — Energy-Adaptive and Reboot-Probability-Adaptive Checkpointing

**Status: PAPER DESIGN ONLY.** Nothing in this document is implemented,
compiled, or tested. It exists because WP4_ANALYSIS.md's Section 5
stated plainly that these two refinements were out of scope for lack of
real hardware (a current sensor) and real data (field failure rates) —
this document works out, on paper, what each refinement would actually
look like, so the gap is a documented design rather than a shrug. Every
number that CAN be grounded in this project's real measurements (WP1's
phase costs, WP3/WP4's real checkpoint costs) is; every number that
can't (a current draw, a failure rate) is explicitly labeled as an
estimate, a datasheet figure, or a hypothetical, never presented as
measured.

---

## Part A — Energy-Adaptive Checkpointing

### A.1 The missing ingredient, and a real way to get most of it for free

The proposal's version of this policy needs "available energy" and
"energy required for the remaining work." This setup has no current
sensor (no INA219/shunt+multimeter/USB power meter — WP1 Section 6).
But the ATmega328P this project has used throughout has one relevant
capability already built in, needing no new hardware: it can measure
its OWN supply voltage by comparing the chip's internal 1.1V bandgap
reference against Vcc through the ADC — the well-documented "read Vcc"
technique used throughout the Arduino community for battery-level
sensing. This gives voltage, not current, but for a battery- or
supercapacitor-powered device, voltage sag under load IS the standard,
practical proxy for remaining charge — it is how most battery-powered
gadgets already estimate their own state of charge, and needs zero
added components on a stock UNO.

### A.2 A physically grounded energy-remaining model

For an energy-harvesting or supercapacitor-buffered device — exactly
the deployment target the proposal itself names (Section 36 of
proposal.doc: "environmental sensors, energy-harvesting sensors...") —
the energy stored in a capacitor of known capacitance `C_store` at
voltage `V` is `E = 0.5 * C_store * V^2`. Remaining USABLE energy above
the chip's minimum operating voltage `V_min` (per the ATmega328P
datasheet, running at 16MHz needs a materially higher Vcc than running
at a lower clock — this project has always run at 16MHz, so `V_min`
here should be read from the datasheet's speed-vs-voltage curve for that
clock, not assumed to be the absolute lowest voltage the chip can ever
run at) is:

```
E_remaining = 0.5 * C_store * (V_measured^2 - V_min^2)
```

`C_store` is a hardware bill-of-materials constant (known at design
time, whatever supercapacitor or battery-buffer the deployment actually
uses); `V_measured` comes from the zero-added-parts bandgap trick in
A.1. This is a real, standard formula from the energy-harvesting
literature the proposal itself cites — not invented for this document —
applied to this specific chip's known constraints.

### A.3 Converting WP1's real timings into an energy cost (clearly an ESTIMATE)

WP1 measured real TIME per phase, not energy. Converting requires a
typical active-mode current draw, which this setup cannot measure and
must instead take from the ATmega328P datasheet's typical figures
(commonly cited as roughly 12–15 mA in active mode at 16 MHz / 5 V,
depending on the specific datasheet revision and temperature — this
number should be confirmed against the exact datasheet on hand before
being trusted for anything beyond illustration). Using 15 mA at 5 V as
an explicitly-labeled estimate:

```
E_phase ≈ I_typical * V_supply * t_phase   (I_typical, V_supply: DATASHEET ESTIMATES, not measured)
```

Applying this to WP1's real row-boundary times (Section 1 of
WP4_ANALYSIS.md) purely to illustrate the SHAPE of the result, not to
claim a real energy figure:

| Boundary | Real time (WP1) | Estimated energy (15 mA @ 5V) |
|---|---:|---:|
| End of row 1 | 373.0 ms | ≈ 28.0 mJ (estimate) |
| End of row 2 | 1,100.6 ms | ≈ 82.5 mJ (estimate) |
| Checkpoint save (steady state) | 338.5 ms | ≈ 25.4 mJ (estimate) |

### A.4 The energy-adaptive decision rule

Replace WP4's time-based greedy rule with the same shape, in energy
units: checkpoint NOW if the energy available will not reliably cover
reaching the next natural opportunity, with a safety reserve equal to
at least one checkpoint's own energy cost (so the device is never caught
unable to afford the very checkpoint meant to save it):

```
checkpoint now  if  E_remaining(now)  <  E_required(to next boundary or completion) + E_reserve
where E_reserve >= E_checkpoint_cost
```

This is strictly MORE conservative than WP4's original time-based rule
whenever energy is scarce (it can trigger an EXTRA checkpoint the
time-only rule would never take, e.g. mid-row, if voltage is visibly
sagging) and REVERTS to a rule very close to WP4's original whenever
energy is abundant (E_remaining always comfortably exceeds E_required,
so the decision collapses back to "checkpoint at the structurally
meaningful row boundaries," matching Section 4 of WP4_ANALYSIS.md).
This is the correct behavior for an adaptive policy: it should not
diverge from the simpler rule when there is no reason to, only when
there is.

### A.5 What would be needed to move this from paper to real

1. Confirm `V_min` for 16MHz operation against the exact ATmega328P
   datasheet revision in use (not assumed).
2. Implement and hardware-verify the bandgap-vs-Vcc reading routine on
   this specific board (a well-known technique, but "well-known" is not
   "measured on this board," and this project's own history has burned
   trust in unverified assumptions more than once).
3. Either measure `I_typical` directly (the current-sensing hardware
   this project has never had) or accept the datasheet estimate with
   its stated uncertainty carried through every downstream number.
4. Decide `C_store` against a real target deployment's actual energy
   buffer, since it is a hardware choice this project has not made.

---

## Part B — Reboot-Probability-Adaptive Checkpointing

### B.1 A real, implementable way to get SOME failure-rate data without field deployment

There is no field data for a device that has never been deployed. But
the device can start building its OWN empirical record from the moment
it ships, at essentially zero cost: every time `ckpt_load` finds a
valid checkpoint at boot, that IS direct evidence the previous operation
was interrupted; every time an operation completes cleanly and calls
`ckpt_clear()`, that is evidence it was not. Two small EEPROM counters
(a handful of bytes, comfortably inside the ~150B of spare EEPROM this
project's own layout already sets aside — see the timing-leak track's
key-storage work for the established EEPROM map) let the device
maintain a running, self-learned estimate of its own interruption rate
over its real deployment lifetime, with no external telemetry, no
network, and no assumption about what environment it will end up in.
This is a genuinely implementable, low-cost design — not paper-only in
the sense that it could be built today — kept in this "paper" document
because it has not been.

### B.2 What the proposal's own literature already provides: an optimal-interval formula

Intermittent-computing and fault-tolerant-computing research has a
long-established closed-form answer to "how often should I checkpoint
given a failure rate and a checkpoint cost" (Young's approximation,
1974, and its many descendants) — this project did not derive it, but
deriving the specific two-segment version used below from first
principles (rather than quoting the continuous-time formula unmodified)
is worth doing explicitly, since WP4's actual situation is not
"checkpoint every T seconds" but "should I take THIS ONE specific,
already-fixed checkpoint or not."

**Derivation.** Model interruptions as a low-rate Poisson process with
rate `λ` (failures per second). For an operation of total duration `L`
with no checkpoint, and assuming at most one interruption occurs during
any single attempt (valid exactly when `λL` is small, which it is for
every case considered here), the expected wasted work is
`λ * L² / 2` (an interruption landing uniformly at any point `x` in
`[0, L]` wastes `x`; integrate and multiply by the interruption density
`λ`). Splitting `L` into `T1 + T2` with a checkpoint of cost `C` at the
`T1` boundary gives expected cost `λ*(T1² + T2²)/2 + C` (the checkpoint
caps how far back a post-`T1` interruption can send you). The
checkpoint reduces expected cost exactly when:

```
λ * T1 * T2  >  C          i.e.      λ_breakeven = C / (T1 * T2)
```

(Full algebra: `λL²/2 - [λ(T1²+T2²)/2 + C] = λT1T2 - C`, since
`L² = T1² + 2T1T2 + T2²`; positive exactly when `λ > C/(T1T2)`.)

### B.3 Applying it to ML-KEM-512's real checkpoint costs

Using WP1's real cumulative boundary times and WP4's real, measured
checkpoint costs (not estimates — these are the only two numbers in
this whole extension that are fully grounded in hardware measurement):

| Checkpoint | C (measured) | T1 | T2 | λ_breakeven | Implied MTBF |
|---|---:|---:|---:|---:|---:|
| Row 1 (cold-start cost) | 0.2501 s | 0.3730 s | 0.7276 s | 0.922 / s | **~1.08 seconds** |
| Row 2 (steady-state cost) | 0.3385 s | 0.7276 s | 0.6158 s | 0.755 / s | **~1.32 seconds** |

### B.4 The honest, slightly uncomfortable conclusion

For EITHER checkpoint to reduce EXPECTED wasted work — not just protect
against a worst case, but actually pay off on average — this specific
~1.7-second operation would need to be interrupted, on average, faster
than roughly once per second. That is not a realistic failure rate for
almost any real deployment (even a genuinely harsh energy-harvesting
environment with frequent brownouts is very unlikely to fail multiple
times per second). **Under a full expected-value model with any
realistic failure rate, WP4's original policy (checkpoint at both row
boundaries) is NOT expected-cost-optimal for ML-KEM-512 encapsulation —
it is a worst-case-safe policy, not an average-case-efficient one.**

This is worth stating plainly rather than glossing over, because it
directly refines the proposal's own Hypothesis C ("adaptive checkpoint
placement can provide a better memory-energy-recovery trade-off than
fixed checkpoint intervals"): the TRUE adaptive answer, once a real or
self-learned failure rate is available (Section B.1), may well be to
checkpoint LESS than WP4's original conservative default for an
operation this short — not more. WP4's rule remains a reasonable
default in the ABSENCE of any failure-rate estimate (a legitimate
worst-case fallback), but should be treated as a ceiling on checkpoint
frequency, not a proven-optimal target, once B.1's self-learned rate
becomes available.

### B.5 Why this conclusion does NOT extend to this project's longer operations

The `T1 * T2` term in the denominator of `λ_breakeven` means the
break-even failure rate falls off roughly with the SQUARE of the
operation's duration. Applying the identical formula to a hypothetical
checkpoint at the midpoint of SLH-DSA-128s signing — a real operation
this project has already measured at ~12.8 hours (Problem Phase2-J in
the timing-leak track's problem log) — using the same ~0.34s checkpoint
cost as a stand-in (the actual mechanism would need its own porting and
measurement, out of scope for an ML-KEM-512-only track per this
session's own instruction, but useful for illustrating the scaling):

```
T1 = T2 = 6.4 hours = 23,040 seconds
λ_breakeven = 0.34 / (23,040 * 23,040) ≈ 6.4e-10 per second
implied MTBF ≈ 49.5 YEARS
```

For an operation this long, checkpointing is worth it at essentially
ANY realistic failure rate — a device would need to run for decades
between failures before checkpointing this specific 13-hour signing
operation stopped being worthwhile in expectation. This sharply
contrasts with ML-KEM-512's ~1-second break-even and gives a concrete,
numeric reason (not just intuition) for why the proposal is right to
treat the long hash-based signing operations, not the sub-two-second
key exchange, as the centerpiece case for this whole research
direction — checkpointing genuinely matters there in a way it may not
for ML-KEM-512 at all, once failure rate is honestly accounted for.

### B.6 What this means for the eventual policy

1. Implement Section B.1's self-learned interruption counters (cheap,
   real, deployable now).
2. Compute the device's own empirical `λ` from that history once enough
   operations have run to make the estimate meaningful.
3. Compare the empirical `λ` against Section B.3's break-even values
   PER OPERATION TYPE (they differ by algorithm and by boundary) to
   decide, per operation, whether checkpointing that specific operation
   is expected-cost-positive at all — not just whether to checkpoint,
   but whether checkpointing this particular short operation is worth
   doing in the first place.
4. WP4's original worst-case rule remains the safe fallback before
   enough self-learned data exists, or for any operation long enough
   (per B.5's scaling) that the answer is obviously "yes" regardless.

---

## Summary

Both extensions are designed to the point of concrete, numeric,
falsifiable predictions — a specific voltage-based formula and decision
threshold for energy, a specific break-even failure rate for each real
checkpoint this project has actually built and measured — using this
project's own real data everywhere that data exists, and labeling
every estimate as an estimate everywhere it doesn't. Neither is
implemented. Building either into working code, and testing it against
WP5's fault-injection results, is future work beyond this session's
ML-KEM-512-only scope.
