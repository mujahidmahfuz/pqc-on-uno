WP1 — ML-KEM-512 Execution Profiling
======================================
Goal (proposal.doc, WP1): understand exactly what the algorithm is doing on
the UNO -- SRAM, stack, flash, EEPROM, timing, operation counts, state size
-- BEFORE designing any checkpointing (WP2 onward). "Where are the
expensive and vulnerable points?"

Status: COMPLETE (2026-08-31). Hardware run done, correct (K match: PASS).
See WP1_FINDINGS.md for the analysis and WP1_raw_output.txt for the raw
Serial capture. Two real findings came out beyond the raw numbers: EEPROM
checkpoint-relevant write costs are data-dependent (up to ~31x variance),
and the profiling harness itself ate 100% of the chip's spare stack margin
-- both are direct inputs to WP2/WP3's design constraints, not just WP1
trivia. Ready to move to WP2.

What this measures
-------------------
The sketch (ARDUINO_SKETCH/WP1_PROFILE/) calls the WP0 baseline's own
internal functions directly (gen_matrix_poly, gen_sp_poly, ntt_fwd,
basemul_acc, gen_ep_poly, compress/decompress, g_hash, poly_tomsg, and the
FO re-encryption check) in the exact same order the production code does,
with a timing+keccak-count checkpoint inserted between each one. For each
of the ~29 phases (18 in encapsulation, 11 in decapsulation) it reports:

  - wall-clock time (microseconds, real hardware timer)
  - how many keccak_f1600 permutation calls that phase cost (the dominant
    cost on this chip, per the earlier timing-leak track's findings)
  - the RUNNING peak stack high-water-mark (paint-the-RAM method, the same
    "ground truth" technique already validated elsewhere in this project --
    see the project's avr_stack_measurement notes -- not the IDE's
    "N% RAM used" line, which counts only globals and has already been
    shown to hide real overflows)

Static facts (flash/RAM/EEPROM sizes) are documented directly, not
"measured" at runtime -- they come straight from the compiler's own report
and the known, fixed sizes of pk/sk/ct/K/r/m.

Why this file layout
---------------------
run_enc()/run_dec() are separate noinline functions, not one flat setup(),
and every 32-byte buffer is a reused GLOBAL rather than a per-call local --
this is a direct, deliberate application of Problem NW-6's lesson from the
timing-leak track (a test sketch's own stack usage broke a previous test on
this exact board). fips202.c/h in this sketch folder always count
keccak_f1600 calls unconditionally (the production copy gates this behind
a build flag the Arduino IDE GUI can't pass) -- this is a profiling-only
copy, never the production library.

Verification so far
--------------------
  - PC logic check (pc_check/pc_sanity.c): the exact same call sequence as
    the .ino, run on a PC via the hostshim -- K match: PASS.
  - AVR compile check (FakeArduino.h stub, offline avr-g++, no arduino-cli
    on this machine): compiles clean, text 11184B (34%), bss 1676B
    (real Arduino Serial framework overhead will add roughly 150-250B more
    on top of this -- the real IDE compile is the number that actually
    matters and needs checking before/while flashing).

What WP1's numbers feed into
-----------------------------
The per-phase breakdown here IS the state-boundary map WP2 needs: each
phase boundary is a candidate checkpoint location, and knowing which
buffers are live (g_a/g_b/g_c/g_kem_tmp/g_buf1/g_buf2/g_Kenc) and how
expensive each phase is in time and keccak calls is exactly the profiling
data WP2's "SAVE / REGENERATE / RECOMPUTE / DISCARD" classification needs
as input.

Energy — not directly measurable with what's on hand
-------------------------------------------------------
The proposal also asks for energy per operation. This machine has no
current-sensing hardware (no INA219/shunt+multimeter/USB power meter
confirmed available) -- ask the user before assuming one exists. Until
then, energy is reported here only as an ESTIMATE (measured time x a
datasheet-typical ATmega328P active-mode current figure), clearly labeled
as an estimate, not a measurement, in the results write-up once hardware
numbers are back.
