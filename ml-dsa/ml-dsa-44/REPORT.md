# ML-DSA-44 on the Arduino UNO R3 — Feasibility Report

| | |
|---|---|
| **Standard** | NIST FIPS 204, ML-DSA-44 (CRYSTALS-Dilithium, security category 2) |
| **Target** | Arduino UNO R3 — ATmega328P, 8-bit AVR, 16 MHz, 2 048 B RAM, 32 256 B flash, 1 024 B EEPROM, no FPU |
| **Report date** | 2026-12-07 |
| **Status** | Verify: memory feasibility **proven on hardware**; full verify not yet built. Sign: analysed, not built. |

---

## 1. Summary

ML-DSA-44 was the first lattice *signature* scheme in the project and the largest unknown: its working data is far bigger than the chip's RAM. This study established, with two hardware experiments, the following.

| Question | Answer | Evidence |
|---|---|---|
| Is flash a limit? | **No.** The signature (2 420 B) fits in flash next to the code. | Computed + linked image: 8 730 B (27 %) |
| Is RAM a limit? | **Yes, it is the central constraint — but the verify matrix-row loop fits with 135 B of stack to spare.** | RAM_PROBE, measured on hardware |
| Is time a limit? | **No.** A matrix row takes 946 ms; whole verify is estimated at 5.5–6.5 s. | RAM_PROBE (measured) + estimate for the remainder |
| Does it match FIPS 204? | **Not yet established.** The arithmetic building blocks are proven self-consistent on a PC; byte-exact agreement with the standard is the next step. | `pc_test.c` |
| Can it sign? | **Possible but risky.** Needs a three-pass design; estimated ≈ 1 minute, with high variance. | Analysis only |

**Bottom line.** Verification of ML-DSA-44 on a 2 KB microcontroller is realistic. The remaining risk is *correctness against the standard*, not memory or speed. Signing is plausible but unproven.

---

## 2. Scope and method

The project follows one rule at every step: **predict, then measure.** Each hardware run is preceded by a written prediction in its upload note, and the result is compared with it. This practice came out of the SLH-DSA work, where a timing model built from a single measured constant predicted a 38-minute run to within 3 seconds.

Evidence is tagged throughout this report:

| Tag | Meaning |
|---|---|
| **Exact** | Derived from the standard's parameters; cannot be wrong |
| **Measured** | Observed on the real board or from the real linked image |
| **Estimate** | Reasoned from measured constants; not yet observed |

---

## 3. ML-DSA-44 parameters and sizes (exact)

| Parameter | Value |
|---|---|
| modulus *q* | 8 380 417 (23 bit) |
| degree *n* | 256 |
| matrix *k × l* | 4 × 4 |
| η | 2 |
| τ (challenge weight) | 39 |
| γ₁ | 2¹⁷ |
| γ₂ | (q − 1) / 88 |
| ω (max hints) | 80 |

| Object | Size |
|---|---|
| public key | 1 312 B |
| secret key | 2 560 B |
| signature | 2 420 B |
| one polynomial, int32 | 1 024 B |
| one polynomial, packed 3 B per coefficient | 768 B |

Signature layout: 32 (c̃) + 4 × 576 (z) + 84 (hint) = 2 420 B. Secret key: 128 + 4 × 96 (s₁) + 4 × 96 (s₂) + 4 × 416 (t₀) = 2 560 B.

The core difficulty is immediate: **one polynomial is half the chip's RAM**, and the reference algorithm keeps more than ten alive at once.

---

## 4. Experiment 1 — BENCH_NTT: what does the arithmetic cost?

**Purpose.** Obtain the cost constants needed to price the whole algorithm before writing it. No cryptography is checked.
**Artifact.** `BENCH_NTT/BENCH_NTT.ino`.

| Operation | Measured on UNO |
|---|---|
| Montgomery multiply, 32 × 32 → 32 mod *q* | 38.97 µs |
| Forward NTT, 256 coefficients | 45.95 ms |
| Inverse NTT | 45.60 ms |
| Keccak-f[1600] permutation | **26.90 ms** |

**Findings.**
- The NTT is 2–4× cheaper than first feared (prior guess 100–200 ms), so the missing 32 × 32 hardware multiplier is not the problem it appeared to be.
- Keccak is the **dominant cost**: roughly 70 % of verify and 80 % of sign time. Any future speed-up should target it first.
- With the Arduino `Serial` object linked, only 116 B of RAM was free — an early warning that the memory budget was tighter than paper analysis suggested.

---

## 5. Design of the memory-constrained verify

Verification computes `w′ = A·z − c·t₁·2¹³`, then checks that a hash of `w′` (high bits) matches the signature's challenge. The design below evaluates this **one matrix row at a time**.

### 5.1 RAM layout

| Buffer | Bytes | Role |
|---|---:|---|
| `acc` | 768 | Row accumulator, polynomial packed 3 B per coefficient |
| `half` | 512 | NTT scratch — **one 128-coefficient half** of a polynomial |
| `ks` | 200 | SHAKE128 state for the streamed matrix *A* |
| `hs` | 200 | SHAKE256 state: running hash of *μ ‖ w₁*, alive across all four rows |
| `sc` | 48 | Keccak scratch, **shared** by both states |
| `csp` | 48 | Sparse challenge *c* (39 positions + signs) |
| other | 10 | Stream position, Arduino timer variables |
| **Globals** | **≈ 1 786** | |
| **Stack room** | **≈ 262** | |

### 5.2 Techniques that make it fit

1. **Half-polynomial NTT fed directly from flash.** The first NTT layer is computed straight from the 18-bit-packed *z* stored in flash; only one 128-coefficient half is ever resident in RAM (512 B instead of 1 024 B).
2. **Streamed matrix.** Each matrix coefficient is rejection-sampled directly from the Keccak state bytes and multiplied immediately. The matrix is never stored and no sample buffer is needed.
3. **Packed accumulator.** The row accumulator holds 23-bit values in 3 bytes (768 B vs 1 024 B). Measurement showed that packing costs essentially nothing in time (§6.2).
4. **Sparse challenge product.** *c* has only 39 non-zero (±1) coefficients, so *c·t₁* is computed in the coefficient domain by shifted additions, avoiding an extra full polynomial for *NTT(c)*.
5. **Two Keccak states sharing one scratch area.** The matrix-stream state is short-lived; the running hash must persist across rows. Sharing the 48 B scratch saves 48 B.
6. **Raw UART instead of `Serial`.** Removes the HardwareSerial buffers; the Arduino core then costs only 9 B of RAM (it cost ≈ 228 B in Experiment 1).

> **Design correction recorded.** The first paper design budgeted a single Keccak state. Verify needs two simultaneously (item 5). This was caught while building the probe and is logged in `FEASIBILITY.txt` and `problem_faced.txt` (Phase 2-L).

---

## 6. Experiment 2 — RAM_PROBE: does it fit?

**Purpose.** Hold the exact planned RAM layout, run the *real* building-block code through the deepest call chains, and read the stack high-water mark by painting free RAM and counting what survives.
**Artifact.** `RAM_PROBE/RAM_PROBE/RAM_PROBE.ino` (+ `mld.c`, `fips202.c`).

### 6.1 Result (Measured, real UNO R3)

| Chain | Stack peak | Margin | Time |
|---|---:|---:|---:|
| Keccak (absorb + permute) | 63 B | 158 B | 28 ms |
| NTT, both halves, *z* from flash | 78 B | 143 B | 61 ms |
| Sample + multiply + accumulate | 83 B | 138 B | 93 ms |
| Inverse NTT, packed | 78 B | 143 B | 47 ms |
| **Full matrix row** | **86 B** | **135 B** | **946 ms** |

Globals 1 826 B; room above globals 222 B; flash 8 730 B (27 %). Output was stable on repeat; no reset loop. In the real design the probe's 40 B result table is absent, so the margin is ≈ 175 B.

### 6.2 Prediction versus reality

| Quantity | Predicted (written beforehand) | Measured |
|---|---|---|
| Stack peak | 100–150 B | 63–86 B |
| Margin | 70–120 B | 135 B |
| Full row | 900–1 100 ms | 946 ms |
| Packed inverse NTT | ≈ 75 ms | 47 ms |

The stack came in lighter than predicted because link-time optimisation merged function frames. The packed inverse NTT (47 ms) matches the plain 32-bit one from Experiment 1 (45.6 ms): packing is effectively free.

---

## 7. Correctness evidence — and its limits

`RAM_PROBE/pc_test.c` compiles the **same `mld.c` that runs on the chip** and checks:

| Test | Property | Result |
|---|---|---|
| T1 | Half-NTT fed from packed *z* equals a plain full NTT (exact) | PASS |
| T2 | Streamed sampling + multiply + packed accumulate equals an array reference | PASS |
| T3 | Packed inverse NTT: `invNTT(NTT(x)) = 256·x` | PASS |

**The tests were shown capable of failing.** Deliberately breaking the zeta indexing failed T1 and T2; deliberately breaking the modular reduction failed T2.

**What this does *not* establish.** These tests prove the arithmetic is internally consistent. They do **not** prove that matrix expansion (ExpandA), mask expansion, or SampleInBall reproduce FIPS 204 byte for byte, and they do not exercise hint handling, rounding, or hashing. A verify that is self-consistent but disagrees with real ML-DSA-44 signatures would be useless; closing this gap is the first item of remaining work.

---

## 8. Time budget

| Operation | Basis | Time |
|---|---|---|
| Matrix part of verify (4 rows) | Measured 946 ms × 4 | 3.8 s |
| Sparse *c·t₁·2¹³* | Estimate: 39 × 256 operations per row | + 1.2–1.6 s |
| Hashing (w₁, μ, SampleInBall) | Estimate: ≈ 10 Keccak permutations | + 0.3 s |
| **Whole verify** | **Estimate** | **≈ 5.5–6.5 s** |
| **Whole sign** | **Estimate**: ≈ 4.25 expected attempts, A·y evaluated twice per attempt, ≈ 1 360 Keccak permutations | **≈ 50–60 s mean; individual signatures may range from ≈ 12 s to several minutes** |

For context within this project: SLH-DSA-128s verify takes 25.5 s; SLH-DSA-128f signing takes 38 min. ML-DSA-44 is far cheaper in time than the hash-based schemes. An assembly Keccak could plausibly cut the totals several-fold (published AVR work suggests ≈ 5 ms per permutation; not verified here).

---

## 9. Obstacles and resolutions

| # | Obstacle | Cause | Resolution |
|---|---|---|---|
| 1 | Polynomials larger than available RAM | 23-bit coefficients; 256 per polynomial | Packing, half-polynomial NTT, streaming (§5.2) |
| 2 | Signature cannot be emitted early | *z* may be rejected after later checks | Three-pass sign design (analysis) |
| 3 | Verify needs two Keccak states | Matrix stream + running hash | Shared 48 B scratch (§5.1) |
| 4 | `Serial` consumed ≈ 130–220 B | HardwareSerial buffers | Raw UART registers |
| 5 | No hardware RNG | UNO has none | Deterministic signing for tests (rnd = 0³²) |
| 6 | Duplicate-declaration bug in the ML-KEM-768 `fips202.h` | Declared twice, first without `extern "C"`; breaks C++ include | Fixed in the ML-DSA copy only; original untouched |
| 7 | PC gcc exited silently with `0xC0000139` | Older Anaconda `libzstd`/`zlib1` DLLs earlier on `PATH` shadow MSYS2's | Put `C:\msys64\ucrt64\bin` first per command; works natively in the MSYS2 UCRT64 shell. System settings unchanged. |
| 8 | Arduino IDE compiles every `.c` in a sketch folder | `pc_test.c` has its own `main()` | Sketch lives in its own subfolder |
| 9 | Constant-time behaviour | Rejection loop and table lookups depend on secret data | Noted; out of scope for feasibility |

---

## 10. Remaining work

1. **Byte-exact PC verify.** Build a full ML-DSA-44 verify on the PC from `mld.c` and check it against the liboqs reference: accept a genuine signature, reject tampered ones. *This precedes any further flashing.*
2. Implement the sparse *c·t₁·2¹³* step, UseHint, *w₁* packing and incremental SHAKE256 absorption; measure on hardware.
3. Run full on-chip verify with the signature in flash; record time and stack margin against the predictions in §8.
4. Design and probe the three-pass signing path (RAM margin is the risk).
5. Optionally replace Keccak with an assembly implementation (largest single speed lever).
6. Repeat for ML-DSA-65 and ML-DSA-87, whose larger *k × l* will tighten RAM further.

---

## 11. Reproducing the results

Hardware (Arduino IDE, board *Arduino Uno*, 115 200 baud):
- `BENCH_NTT/BENCH_NTT.ino` — speed constants (§4)
- `RAM_PROBE/RAM_PROBE/RAM_PROBE.ino` — memory fit (§6)
- Each experiment's `UPLOAD_NOTE.txt` states what to expect and holds the recorded output.

PC (from `RAM_PROBE/`, in a shell with MSYS2 first on `PATH`):
```
bash build_check.sh <scratch-dir-without-spaces>
```
builds the IDE-identical image (Arduino core + `-flto`, avr-gcc 7.3.0), prints flash/RAM, per-function stack frames, and runs `pc_test.c`.

---

## 12. File inventory

All paths are under `claude work/ML-DSA-44/`.

| Path | Content |
|---|---|
| `REPORT.md` | This document |
| `FEASIBILITY.txt` | Chronological working log, including the corrected design and both hardware results |
| `UPLOAD_NOTE.txt` | Experiment 1 instructions and recorded output |
| `BENCH_NTT/` | Experiment 1 sketch, `fips202`, zeta table |
| `RAM_PROBE/RAM_PROBE/` | Experiment 2 sketch and shared building blocks: `mld.c/h`, `fips202.c/h`, `zetas.h`, `testdata.h` |
| `RAM_PROBE/pc_test.c`, `RAM_PROBE/build_check.sh` | PC correctness test and IDE-identical build check |
| `RAM_PROBE/UPLOAD_NOTE.txt` | Experiment 2 prediction and recorded output |

Project-level logs updated: `GitLab/docs/problem_faced.txt` (Phase 2-L), `llm-wiki2.txt`.

---

## 13. Limitations of this report

- Verify and sign are **not** implemented end to end; §8 totals include estimates and are labelled as such.
- Standard conformance (FIPS 204 byte-exactness) is **unverified**.
- No security evaluation of side channels has been performed.
- All hardware numbers come from a single board and a single run each; repeat-print stability was observed, but run-to-run variance was not characterised.
