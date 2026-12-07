# WP1 — ML-KEM-512 Execution Profile: Findings

Real Arduino UNO R3 hardware run, 2026-08-31. Full Serial output archived in
`WP1_raw_output.txt` (this folder). Source: `ARDUINO_SKETCH/WP1_PROFILE/`.

## Headline result

**Correctness held**: `K match: PASS`. The WP0 baseline runs correctly
under this instrumentation.

## 1. Per-phase timing and keccak-call table

All times are the phase's OWN measured duration (captured before any
Serial output for that phase, so these numbers do NOT include the
profiling instrumentation's own print overhead — see Section 3).

| Phase | What | Time (µs, ~) | keccak_f1600 calls |
|---|---|---:|---:|
| E1 | `g_hash(m,H(pk)) -> K,r` | 21,968 | 1 |
| E2 | `gen_matrix_poly` (×4, one per row/col) | ~67,960 each | 3 each |
| E3 | `gen_sp_poly` (×6: 4 for u, 2 for v) | ~48,233 each | 2 each |
| E4 | `ntt_fwd+reduce(sp)` (×6) | ~15,721 each | 0 |
| E5 | `basemul_acc` u-loop (×4) | ~6,069 each | 0 |
| E6 | `reduce+ntt_inv(u_i)` (×2) | ~32,706 each | 0 |
| E7 | `gen_ep_poly(ep_i)` (×2) | 25,372 each | 1 each |
| E8 | add ep + reduce (×2) | ~4,460 each | 0 |
| E9 | `compress_u -> EEPROM` (×2) | **12,508 / 389,128** | 0 |
| E10 | `poly_from_pgm(pk_j)` (×2) | ~568 each | 0 |
| E11 | `gen_sp_poly` v-loop (×2, same fn as E3) | 48,232 each | 2 each |
| E12 | `ntt_fwd+reduce` v-loop (×2) | ~15,718 each | 0 |
| E13 | `basemul_acc` v-loop (×2) | ~6,070 each | 0 |
| E14 | `reduce+ntt_inv(v)` | 32,704 | 0 |
| E15 | `gen_ep_poly(epp)` | 25,368 | 1 |
| E16 | add epp | 504 | 0 |
| E17 | `frommsg(m) + add + reduce` | 5,096 | 0 |
| E18 | `compress_v -> EEPROM` | **410,972** | 0 |
| D1 | `decomp_u_eeprom` (×2) | ~2,766 each | 0 |
| D2 | `ntt_fwd+reduce(u_i)` (×2) | ~15,666 each | 0 |
| D3 | `poly_from_pgm(sk_i)` (×2) | ~562 each | 0 |
| D4 | `basemul_acc(sk_i.u_i)` (×2) | 6,072 each | 0 |
| D5 | `reduce+ntt_inv` | 32,700 | 0 |
| D6 | `decomp_v_eeprom` | 1,076 | 0 |
| D7 | `v - sk.u + reduce` | 4,440 | 0 |
| D8 | `poly_tomsg -> m'` | 5,024 | 0 |
| D9 | `g_hash(m',H(pk)) -> K',r'` | 21,964 | 1 |
| D10 | `k512_stream_enc_verify` (mirrors E2..E18, read-only) | 911,736 | 27 |
| D11 | constant-time output select | 24 | 0 |

**True compute totals (sum of phase times, print-overhead-free):**
- ENC: 1,716,432 µs (~1.72 s), 28 keccak_f1600 calls
- DEC: 1,027,096 µs (~1.03 s), 28 keccak_f1600 calls
- Combined: ~2.74 s, 56 keccak calls

*(CORRECTION, 2026-08-31, made while building WP4: this session's first
pass at the ENC sum contained a transcription error and reported
1,844,328 µs. Re-verified twice independently — once via a direct
`grep`+`awk` sum over the raw capture, once via a fresh Python script
parsing the same file — both agree on 1,716,432 µs, ~7.5% lower than
originally stated. The DEC sum (1,027,096 µs) was re-checked the same way
and is correct as originally reported. The WP1 report .docx sent earlier
carries the old, incorrect ENC figure; treat this file as the corrected
source of truth, and see the project's living log for the correction
note. This kind of error is exactly why every number in this project gets
re-derivable from raw data rather than trusted from memory — worth
following the same discipline here as everywhere else in this project.)*

(The sketch's own printed "ENC total" / "DEC total" — 3.03s / 1.78s — are
LARGER than these corrected sums; see Section 3, that gap is fully
explained by the instrumentation's own Serial output cost, not extra
crypto work.)

## 2. Finding: EEPROM write cost is DATA-DEPENDENT, and large

`compress_u_to_eeprom`/`compress_v_to_eeprom` use `eeprom_update_byte()`,
which — as already documented in this project (`problem_faced.txt` Problem
11) — only performs the actual ~3.3ms EEPROM write when the byte value
actually changes. E9's two calls show this starkly: **12,508 µs vs.
389,128 µs** — a 31x difference between writing u_0 and writing u_1 to the
same-sized (320B) region, and E18 (writing v, 128B) cost 410,972 µs, the
single most expensive phase in the entire run. Roughly 813,000 µs
(~47% of ENC's true compute time) is EEPROM writing.

**Why this matters for WP3 (secure checkpoint protocol):** if checkpoints
are written to EEPROM, checkpoint cost is NOT a constant you can budget
once — it depends on how much the new checkpoint bytes differ from
whatever is already sitting in EEPROM. This cuts both ways:
- A genuine engineering opportunity: an incremental/diff-aware checkpoint
  write could be far cheaper than a naive full overwrite.
- A genuine risk for WP4's adaptive checkpoint-cost model: any fixed
  "checkpoint costs X ms" assumption is wrong by up to ~30x depending on
  prior EEPROM contents, which the adaptive policy would need to either
  measure at runtime or budget for pessimistically.
- Also explains D10 (911,736 µs) being cheaper than ENC's phases 2-18
  minus writes (~1,031,720 µs) despite doing the "same" 27 keccak calls —
  `k512_stream_enc_verify` only READS EEPROM to compare (no write-skip
  variability), so it isn't subject to this at all.

## 3. Finding: the profiling instrumentation itself is not free — ~69-73ms per printed line

Comparing the sketch's own "ENC total"/"DEC total" (measured by wrapping
`micros()` around the whole `run_enc()`/`run_dec()` call, which therefore
includes every `Serial.print()` call made along the way) against the sum
of the individual phase times (measured BEFORE each phase's print
statements run) shows a gap of 1,317,292 µs over ENC's 18 printed lines
(≈73,183 µs/line) and 756,196 µs over DEC's 11 printed lines
(≈68,745 µs/line) — **~69,000-73,000 µs (69-73ms) per line, the same
order of magnitude independently from both**, consistent with what
9600-baud serial output of a ~50-70 character line costs. This is not
crypto work; it is the cost of watching the crypto work. Real (non-
instrumented) enc/dec time is better approximated by the phase-time sums
in Section 1 than by the sketch's own printed totals.

## 4. Finding (important for every later WP): the profiling build has ZERO measured stack margin

`stack_hwm` reads 177B at E1, then jumps to **183B — the ENTIRE painted
region, i.e. 100% of the 183B that was free above BSS at boot — starting
at E3 (`gen_sp_poly`'s first call) and stays pinned there for literally
every remaining phase, through the rest of ENC and all of DEC.**

This means: somewhere inside `gen_sp_poly`'s call chain (Keccak
absorb/squeeze, CBD sampling), the deepest point of the ENTIRE program's
execution occurs, and it consumes stack all the way down to the edge of
— or, since the paint method (see the project's `avr_stack_measurement`
notes) cannot see past the painted window, *possibly into* — the global
variables. The run completed correctly and every subsequent number looks
clean and consistent with expectations, which is reassuring, but it is
NOT proof that a byte or two of BSS wasn't silently touched; the paint
method's blind spot is exactly that it cannot measure deeper than where
painting started.

**This is not a WP0 baseline problem** — the timing-leak track measured
this same library at 130-230B of margin in earlier configurations without
this instrumentation. It is the profiling harness's OWN added stack cost
(the `noinline` wrapper functions, the extra locals inside
`phaseStart`/`phaseEnd`, the `__FlashStringHelper*` arguments) that erased
the margin. **Lesson directly reusable for WP2 onward: instrumentation and
checkpoint code compete for the exact same tight stack budget as the
cryptography itself — this project already learned that once, the hard
way, for a test harness (Problem NW-6 in the timing-leak track), and this
is the same lesson recurring for a measurement tool instead of a test.**
Any code WP3 adds to the production path (checkpoint writes, integrity
checks) needs its own stack-cost budget checked the same way, not assumed
free because "it's just a few extra lines."

## 5. Static facts (compile-time, not runtime-measured)

| Resource | Size |
|---|---:|
| Public key (PROGMEM) | 800 B |
| Secret key (PROGMEM) | 768 B |
| Ciphertext (EEPROM) | 768 B |
| K, r, m, H(pk) | 32 B each |
| g_a + g_b + g_c working set (BSS, always resident) | 1,536 B |
| Flash used by this profiling build | 13,930 B (43%) |
| Globals used by this profiling build | 1,864 B (91%) |
| Free RAM for locals/stack at boot | 184 B (IDE) / 183 B (measured) |

## 6. Energy — not measured

No current-sensing hardware is confirmed available on this setup (no
INA219/shunt+multimeter/USB power meter). Energy is NOT reported here as a
number — doing so from time alone would be an unlabeled guess, which this
project's own history (Problem Phase2-J: "expect MINUTES" turned out to be
13 hours) already showed is exactly the kind of mistake to avoid. If a way
to measure real current becomes available, a follow-up pass can convert
Section 1's timings into real energy figures per phase.

## What this hands to WP2

WP2 needs to classify every live piece of state as SAVE / REGENERATE /
RECOMPUTE / DISCARD at each phase boundary. Section 1's phase list IS that
boundary list — every row is a candidate checkpoint location, with real
time and keccak-cost numbers attached, and the state live at each boundary
is exactly `g_a`, `g_b`, `g_c`, `g_kem_tmp`, and the small `K`/`r`/`m`/`m'`/`r'`
buffers, all already enumerated in the source. Section 2's EEPROM finding
and Section 4's stack finding are both direct inputs to WP3's design
constraints, not just WP1 trivia.
