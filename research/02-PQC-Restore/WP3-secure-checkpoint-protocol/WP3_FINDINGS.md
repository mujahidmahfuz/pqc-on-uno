# WP3 — Secure Checkpoint Protocol: Findings

## 1. Security properties — all verified on PC, 17/17 tests pass

`pc_test/pc_ckpt_test.c` proves every property WP3_DESIGN.md set out to
provide, against the real implementation (`src/checkpoint_body.h`):

| # | Property tested | Result |
|---|---|---|
| T1 | Basic save/load round trip (seq, phase, loop, m all exact) | PASS |
| T2 | `m` never appears in plaintext anywhere in EEPROM | PASS |
| T3 | Second save increments `seq`, correctly ping-pongs to the other slot | PASS |
| T4 | Corrupting the current winning slot's tag causes fallback to the older valid slot | PASS |
| T5 | Corrupting BOTH slots causes `ckpt_load` to correctly report "nothing found" | PASS |
| T6 | A simulated torn write (power loss mid-write) in the target slot is rejected; the untouched slot wins | PASS |
| T7 | End-to-end: a checkpoint-and-resume run reproduces the EXACT same shared secret and ciphertext as an uninterrupted run | PASS |

## 2. A genuine correctness subtlety caught before it shipped

While writing this Work Package, re-examining WP2's own conclusion
turned up a real gap: WP2 said the shared secret `K` needs DISCARD-level
confidentiality but treated `m` as an ordinary SAVE item. Since
`K = SHA3-512(m || H(pk))[0:32]` and both `SHA3-512` and `H(pk)` are
public, **anyone who reads a plaintext `m` from a checkpoint can compute
`K` themselves** — storing `m` unencrypted is cryptographically
equivalent to storing `K` unencrypted. WP3_DESIGN.md Section 0 documents
this correction; the implementation encrypts `m` (via a per-checkpoint
keystream, not a fixed mask — see Section 3 of the design doc for why a
fixed mask would be a two-time-pad weakness) before it ever reaches
EEPROM. Test T2 exists specifically to keep this true going forward.

## 3. The real story: three revisions to fit the stack budget

This is the first Work Package to add code to the actual production call
path (not a diagnostic/profiling tool, thrown away afterward) — so
getting its memory cost right matters more than it did for WP1's
profiling sketch. It took three real measurement-and-fix cycles using
this project's established `avr-gcc -fstack-usage` + linked-ELF
call-graph recipe:

| Revision | Design | Worst-case measured chain depth | Verdict |
|---|---|---:|---|
| 1 | `ckpt_save`/`ckpt_load` each held both EEPROM slots' full 32B payloads simultaneously just to compare them | **~460 B** | Unusable — more than double the whole chip's spare stack |
| 2 | Slot checks return only small scalar fields; a redundant "recomputed tag" local was removed by comparing directly against the live SHA-3 output | ~330–410 B | Still too high |
| 3 (final) | Every 32B value (derived keys, keystream, masked payload) moved to two BSS scratch regions (`g_a`, `g_c` — proven dead at every checkpoint boundary per WP2/WP3's own design) instead of stack locals; only small scalars and one 16B tag buffer remain on the stack | **~190 B** (excluding the caller) | Comparable to the existing, already-hardware-proven crypto's own 233B peak |

The full per-function numbers for the final revision:
`ckpt_save` 24B, `ckpt_load` 26B, `ckpt_slot_check` 38B,
`ckpt_kdf_scratch`/`ckpt_mask_scratch` 3B each — the entire remaining
cost above that is the fixed, already-proven-safe cost of one SHA-3
absorb+squeeze call (`keccak_absorb_raw` 32B + `keccak_squeeze_raw` 33B +
`keccak_f1600` 92B = 157B), which every other function in this codebase
(`g_hash`, `gen_matrix_poly`, ...) already pays.

**Why this recurred a third time**: WP1's own profiling code already hit
this exact failure mode once (100% of spare stack consumed by
measurement code, Problem NW-6's lesson recurring). This Work Package
hit it again, twice, before landing on a fix — which is itself the
finding worth recording: on a 2KB chip, "a few extra 32-byte buffers"
is not a small decision, it is very possibly the whole remaining budget,
and the ONLY way to know is to measure the real linked binary, not to
estimate from the source. Two design mistakes (not the good kind) are
kept in `checkpoint_body.h`'s own header comment and in this file rather
than quietly fixed and forgotten, on the same principle the timing-leak
track already established: the wrong turns are as instructive as the
right answer.

## 4. Status — HARDWARE-CONFIRMED (2026-08-31), across a REAL power cycle

`WP3_CKPT_DEMO.ino`, run on the real UNO R3, split across an ACTUAL
physical reset (not simulated — the board's SRAM was genuinely wiped
between Run 1 and Run 2, exactly the failure mode this Work Package
exists to survive):

```
Run 1: reference K computed, checkpoint saved, board reset by hand.
Run 2: checkpoint load: FOUND, integrity verified
       recovered phase=1 loop=0 seq=1
       resumed  K: 33D572DE5A85243416A82093D131486101293F74C2F7BD9C408555DD9034F533
       reference K: 33D572DE5A85243416A82093D131486101293F74C2F7BD9C408555DD9034F533
       >>> K match (resume == reference): PASS
```

The checkpoint's integrity tag verified correctly after surviving a real
reset, and the resumed encapsulation reproduced the EXACT same shared
secret as the original, uninterrupted run — the core claim of WP3, now
proven on real silicon, not just PC-simulated. Compiler report: flash
11,534 B (35%), globals 1,750 B (85%), 298 B free for locals — comfortably
above the design's own worst-case estimate (~190-265B), on real hardware.

WP3 is complete: designed, implemented, PC-verified (17/17 security/
correctness tests), and now hardware-confirmed across a genuine power
interruption.
