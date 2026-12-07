WP2 — ML-KEM-512 State Decomposition
======================================
Goal (proposal.doc, WP2): classify every piece of live state into
SAVE / REGENERATE / RECOMPUTE / DISCARD, producing a PQC State
Persistence Map. Input: WP1's phase table and real, measured costs.

Status: COMPLETE (2026-08-31). Pure analysis/design work, no hardware
run needed for this WP (it classifies state that WP1 already measured).
See WP2_STATE_DECOMPOSITION.md for the full analysis.

Headline results:
  1. Decapsulation needs ZERO new persistent state -- sk (flash) and ct
     (EEPROM) are already durable, so every decapsulation phase is a pure
     RECOMPUTE from already-safe inputs. The entire checkpointing problem
     for ML-KEM-512 is an ENCAPSULATION problem.
  2. Encapsulation's minimum SAVE set is ~34 bytes: the 32-byte random
     input `m` plus a ~2-byte phase/loop-index marker. Everything else in
     the ~1.5KB working set is REGENERATE (from m + the public key) or
     RECOMPUTE (pure arithmetic on regenerated values) -- roughly 2% of
     the working set actually needs protecting.
  3. K (the final shared secret) and K'/r' (decapsulation's versions) are
     DISCARD -- must never be written to persistent storage under any
     circumstance, checkpoint or otherwise, regardless of interruption.
  4. The ciphertext's own EEPROM region already functions as a partial,
     free checkpoint of encapsulation's RECOMPUTE-category progress, for
     free, because of WP1's own EEPROM-write-cost finding.

Feeds directly into WP3 (secure checkpoint protocol): the checkpoint
record only needs to protect ~34 bytes, and only for encapsulation.

Next: WP3 -- design the actual checkpoint record (integrity, freshness,
anti-rollback, atomicity) for that ~34-byte SAVE set.
