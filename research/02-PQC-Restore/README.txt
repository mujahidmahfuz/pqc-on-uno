PQC-Restore
============
"A Secure and Adaptive Framework for Interruptible Post-Quantum Cryptography
on Ultra-Constrained Microcontrollers" — the research proposal in
proposal.doc (one level up), broken into its five Work Packages. Each WP
gets its own folder and is worked to completion before moving to the next.
Per user instruction (2026-08-31): ML-KEM-512 ONLY for now — no other
algorithm until this one is fully worked through.

Folders (in order):
  WP0-baseline/                  The starting point (see below) — NOT a
                                   work package from the proposal itself,
                                   added here because the proposal explicitly
                                   calls the existing implementation "WP0:
                                   Preliminary Research / Baseline System."
  WP1-execution-profiling/       Measure exactly what ML-KEM-512 does on the
                                   UNO: SRAM, stack, flash, EEPROM, timing
                                   per phase, operation counts, state size.
  WP2-state-decomposition/       Classify every piece of live state into
                                   SAVE / REGENERATE / RECOMPUTE / DISCARD.
  WP3-secure-checkpoint-protocol/ Design + implement the actual checkpoint
                                   record: integrity, freshness, anti-
                                   rollback, atomicity.
  WP4-adaptive-checkpointing/    Energy/memory-aware checkpoint-frequency
                                   policy instead of a fixed interval.
  WP5-fault-interruption-evaluation/ Controlled power-interruption testing;
                                   baseline (restart) vs. framework (resume).

WP0 — baseline
--------------
Copied from `new-work(8-29-2026 onward)/01-timing-leak-and-key-storage/src/`
— the ML-KEM-512 implementation with NW-1 (constant-time decapsulation),
NW-2 (poly_tomsg fix), NW-3 (barr_red AVR-width fix), and NW-4 (CBD
alias-safe fix) all applied and hardware-confirmed correct. This is the
most-verified version of ML-KEM-512 in the whole project and is the correct
starting point for a project about making PQC *reliable* — building
reliability features on top of a version with known, proven bugs would
undermine the whole premise. See that folder's own problem_faced.txt
entries (NW-1..NW-6) for the full verification trail.

Status: WP1 in progress.

Update 2026-12-05
-----------------
The ML-KEM-512 core in every folder here was replaced by the fixed one
(NW-1..NW-11; see problem_faced.txt, entry NW-12). Emulator-tested only.
WP1 and WP4 timing/memory numbers were measured on the OLD core and need
re-measuring before they are used. WP5 resume logic: PASS in emulator;
power-interruption evaluation on real hardware still to be done.
