# WP2 — ML-KEM-512 State Decomposition

Goal (proposal.doc, WP2): classify every piece of live state into
**SAVE** (must persist as-is), **REGENERATE** (deterministically re-derived
from a small seed), **RECOMPUTE** (deterministically re-derived from other
already-available values), or **DISCARD** (must never be written to
persistent storage), producing a "PQC State Persistence Map." Input: WP1's
phase table (`WP1-execution-profiling/WP1_FINDINGS.md`), with real,
measured, hardware-confirmed costs for every phase.

## 0. The one governing fact

ML-KEM-512 encapsulation and decapsulation are **pure functions**: every
byte either scheme ever produces is a deterministic function of a small
number of inputs (the public key, the secret key, and one 32-byte random
value). Nothing in the algorithm branches on anything unpredictable except
the final tamper check. That single fact is what makes almost the entire
1,536+ byte working set fall into REGENERATE or RECOMPUTE rather than SAVE
— there is no reason to persist an intermediate value if it can be
deterministically reproduced from something much smaller that is already
being kept anyway.

## 1. Long-lived, already-durable inputs (not part of this analysis)

These are not "state" in the checkpointing sense — they are already
sitting in non-volatile storage before an operation even starts, so they
survive a power interruption automatically, with zero extra design work:

| Item | Size | Where | Sensitivity |
|---|---:|---|---|
| Public key (pk) | 800 B | Flash (PROGMEM) | Public |
| Secret key (sk) | 768 B | Flash (PROGMEM) | **Secret, long-term** |
| H(pk) | 32 B | Flash (PROGMEM) | Public |
| Rejection seed (z) | 32 B | Flash (PROGMEM) | **Secret, long-term** |
| Ciphertext (ct), once written | 768 B | EEPROM | Public (this is the KEM's public output) |

Nothing here needs a new persistence mechanism. This is worth stating
explicitly because it directly produces the first real finding below.

## 2. Finding: decapsulation needs ZERO new persistent state

Look at what decapsulation actually depends on: `sk` (flash) and `ct`
(EEPROM) — both already durable. Every one of WP1's D1–D11 phases is
a pure recomputation from those two inputs. **If power is lost at any
point during decapsulation, the correct and simplest recovery is to
restart decapsulation from D1 with no data loss whatsoever** — the
inputs it needs were never at risk.

This means WP3 (secure checkpoint protocol) does not need to protect
decapsulation's intermediate state at all. The entire checkpointing
problem for ML-KEM-512, on this design, is really an **encapsulation**
problem — which matches the proposal's own instinct to treat SLH-DSA
signing (an even longer operation, ~13 hours for -128s) as the
centerpiece case later, since signing has exactly the encapsulation-like
property of depending on freshly-generated randomness rather than only on
already-durable inputs.

(Restarting decapsulation from scratch after every interruption does cost
real time — D1–D9 sum to ~115,360 µs and D10 alone costs 911,736 µs per
WP1 — so a future refinement could still checkpoint decapsulation's
progress purely as a PERFORMANCE optimization. But it is never a
CORRECTNESS or SECURITY requirement, which is a materially different, much
easier design problem than encapsulation's.)

## 3. Encapsulation: the state persistence map

### 3.1 Category 1 — SAVE (must persist as literal bytes)

| Item | Size | Why it can't be regenerated or recomputed |
|---|---:|---|
| **m** (the KEM random input) | 32 B | This is the ONE genuinely unpredictable value in the whole computation — it must come from an RNG (or, in this test harness, a fixed test vector) and cannot be re-derived from anything else. Every other value in encapsulation is a deterministic function of `m` (plus the already-durable `pk`). |
| Phase/operation ID | ~1 B | Which of E1–E18 was last completed. |
| Loop indices (i, j) | ~1 B (packed) | Which matrix row / noise-polynomial index was in progress. |

**Total minimum SAVE set: ~34 bytes.** That is the entire answer to "what
must a checkpoint contain to make encapsulation resumable" — roughly 2%
of the 1,536-byte working set that is live at any given moment during
encapsulation.

Note what is deliberately absent from this list: `K` (the shared secret)
and `r` (the derived encryption randomness) are NOT saved, even though
they are used throughout encapsulation — see Category 4 below for why,
and note that `r` is REGENERATE, not SAVE, since `r = G(m || H(pk))` and
both inputs are already available (`m` is saved, `H(pk)` is already in
flash).

### 3.2 Category 2 — REGENERATE (deterministic, from a seed)

Each of these expands a small already-available value into something
much larger, using the SHA-3/SHAKE primitives WP1 already measured the
real cost of:

| Item | Regenerated from | Real cost (WP1) |
|---|---|---:|
| K, r | `m`, `H(pk)` (both available) | 21,968 µs (E1) |
| A^T\[i\]\[j\] (matrix row) | public seed (part of pk) + i, j | ~67,960 µs each |
| sp_j (noise, u-side) | `r` + nonce j | ~48,233 µs each |
| ep_i (error, u-side) | `r` + nonce K+i | 25,372 µs each |
| epp (error, v-side) | `r` + nonce 2K | 25,368 µs |

None of these are public keys or secrets in the traditional sense — they
are ephemeral values used once per operation and thrown away — but they
ARE sensitive while they exist (the noise/error terms in particular are
part of Kyber's security argument) and none of them need to survive a
power interruption as raw bytes, because `r` (itself REGENERATE, not
SAVE) reproduces all of them identically.

### 3.3 Category 3 — RECOMPUTE (deterministic, from other available values)

Everything downstream of a REGENERATE step that is pure arithmetic on
already-in-hand polynomials:

| Item | Recomputed from | Real cost (WP1) |
|---|---|---:|
| NTT-transformed noise (E4/E12) | the just-regenerated sp | ~15,721 µs each |
| Partial ciphertext accumulator u_i / v (E5/E6/E13/E14) | matrix row + transformed noise, accumulated | ~6,069–32,706 µs per step |
| Compressed ciphertext bytes (E9/E18) | the finished u_i / v polynomial | 12,508–410,972 µs (see WP1 Finding 1 — highly data-dependent) |
| Encoded message polynomial (E17) | `m` (already saved) | part of 5,096 µs |

The compressed-ciphertext-write step deserves a callout: it is not just
"recompute," it is **recompute directly into the algorithm's own normal,
already-durable output** (EEPROM). A resumed encapsulation that reaches
E9/E18 again simply re-produces bytes that either already match what is
in EEPROM (fast, per WP1 Finding 1) or legitimately need to be corrected
(the slow case) — there is no separate "ciphertext checkpoint" concept
needed at all; the ciphertext EEPROM region already doubles as one.

### 3.4 Category 4 — DISCARD (must never persist raw, regardless of cost)

| Item | Why |
|---|---|
| **K (the shared secret output)** | This is the entire point of the KEM. If a checkpoint ever wrote `K` to EEPROM in the clear, an attacker who reads that EEPROM (already established as trivially possible on a stock UNO, see the timing-leak track's NW-5 finding) gets the session key directly — worse than reading `sk`, since `sk` is long-term and `K` is the actual thing being protected for THIS session. `K` must be handed to the application and/or transmitted, then dropped from RAM — never written to non-volatile storage, checkpoint or otherwise. |
| `K'`, `r'` (decapsulation's re-derived versions) | Same reasoning, decapsulation side. |
| The FO-transform's `diff`/accept-reject outcome, unauthenticated | Not sensitive by itself, but Section 4 below explains why it must never be trusted on resume without integrity protection — this is exactly the rollback/replay concern the proposal's threat model (and WP3) exists to address. |

## 4. The persistence map (proposal's requested diagram)

```
ML-KEM-512 encapsulation state
│
├── SAVE (~34 B total)
│     ├── m (32 B) — the one truly unpredictable input
│     └── phase + loop indices (i, j) (~2 B)
│
├── REGENERATE (from m / pk, via SHA-3)
│     ├── K, r
│     ├── A^T[i][j] (matrix rows)
│     ├── sp_j, ep_i, epp (noise/error terms)
│
├── RECOMPUTE (pure arithmetic on regenerated values)
│     ├── NTT-transformed noise
│     ├── partial ciphertext accumulators (u_i, v)
│     └── compressed ciphertext bytes (u, v) — written directly into
│           the ciphertext's own EEPROM region, not a separate checkpoint
│
└── DISCARD — never written to persistent storage under any circumstance
      ├── K (final shared secret)
      └── K', r' (decapsulation side)

ML-KEM-512 decapsulation state
│
└── Needs NO new SAVE category at all — sk (flash) and ct (EEPROM) are
      already durable; every phase is RECOMPUTE from those two inputs.
      (K', r' still fall under DISCARD, as above.)
```

## 5. What this hands to WP3

1. **The checkpoint record only needs to protect ~34 bytes**, not the
   full 1.5+ KB working set — `m` plus a phase/index marker. This is a
   small enough record that WP3's integrity/freshness/anti-rollback
   metadata (sequence number, authentication tag, etc.) will very likely
   cost more bytes than the payload it protects, which is worth knowing
   up front rather than discovering during implementation.
2. **`m` is exactly the value a rollback attack would want to replay or
   corrupt** — it is the one thing that, if an attacker can force a
   REUSE of a specific `m` with a specific `r` against a specific
   ciphertext state, could matter for the security argument. WP3's
   anti-rollback and integrity requirements should be scoped around
   protecting this ~34-byte record specifically, not the whole working
   set.
3. **Decapsulation needs no security-critical checkpoint mechanism at
   all** — WP3's effort should concentrate entirely on encapsulation
   (and, when this track eventually extends beyond ML-KEM-512, on
   signing operations with the same "depends on fresh randomness"
   shape, per the proposal's own SLH-DSA-128f centerpiece plan).
4. **The ciphertext EEPROM region already functions as a partial,
   free checkpoint of encapsulation's RECOMPUTE-category progress** —
   WP1's Finding 1 (EEPROM writes are data-dependent, ~31x variance)
   means resuming and re-running E9/E18 against already-correct bytes is
   cheap; WP3 does not need to invent a separate mechanism to avoid
   re-writing unchanged ciphertext bytes, the hardware already does that.
