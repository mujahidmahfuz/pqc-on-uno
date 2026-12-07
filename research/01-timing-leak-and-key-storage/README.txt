01-timing-leak-and-key-storage
================================
Started 2026-08-29, closed out 2026-08-30. Full writeup: problem_faced.txt
(repo root), Problems NW-1 through NW-6. Short version: llm-wiki2.txt,
session "2026-08-29" (updated 2026-08-30).

Folders:
  src/            Fixed ML-KEM-512 KEM source (copy of Phase 1's Method 5,
                   with the NW-1/NW-2/NW-3/NW-4 fixes applied). This is what
                   pc_test/ and ARDUINO_SKETCH/ both build from.
  pc_test/        PC-side proofs (plain gcc, via hostshim/). See "Which
                   debug*.c files to trust" below before reusing any of them.
  hostshim/       Fake avr/pgmspace.h + avr/eeprom.h so the AVR-flavored
                   source compiles and runs on a PC (same trick used
                   elsewhere in this project, e.g. claude work/tools/avr/).
  ARDUINO_SKETCH/ Four sketches:
    K512_TIMING_LEAK/  The main one -- proves NW-1 on real hardware.
    K512_ARITH_DIAG/   mont_red/fqmul/barr_red/to_pos/ntt_fwd vs PC reference.
    K512_CPA_DIAG/     Full stream_enc/stream_dec round trip on hardware.
    K512_KEM_DIAG/     Manual KEM internals trace (m'/r'/K' at each step).
    See NOTE_FOR_USER.txt in K512_TIMING_LEAK/ for what to check.

To rebuild the main PC proof:
  gcc -I hostshim -I src -DK512_COUNT_F1600 -o timing_harness.exe \
      pc_test/timing_harness.c src/k512_kem.c src/fips202.c

Which debug*.c files to trust
------------------------------
KEEP / TRUSTWORTHY: timing_harness.c (NW-1), debug8/14/17/28/34/42.c (NW-4
final verification -- clean cbd reference match, no g_c corruption, full
round trip, 8-message reliability), debug5/16/30.c (arithmetic/aliasing
sanity checks), k512_kem_OLDCBD.c + .h (a REAL, standalone reverted copy
used for a trustworthy old-vs-new comparison).

MISLEADING, KEPT ONLY AS A CAUTIONARY EXAMPLE: debug20 through debug27,
debug29, debug31.c all used a broken test trick --
`#define gen_sp_poly gen_sp_poly_ORIG` before `#include "../src/k512_kem.c"`
-- intending to install a "clean" replacement for comparison. This is
broken: the #define is TEXTUAL and renames every reference INSIDE the
included file too, including k512_stream_enc's own internal call sites, so
the "clean" replacement defined after #undef was dead code and these tests
silently kept exercising the real (buggy-at-the-time) implementation the
whole way through. One of them (debug20) appeared to show a "fully
non-aliased golden CBD" also failing, which briefly looked like proof the
real bug was elsewhere -- it wasn't; the golden version was never actually
called. See Problem NW-4's "costly detour" section in problem_faced.txt for
the full story. Do not trust conclusions drawn from these files; they are
kept only so the mistake is visible and doesn't get repeated.

Original Phase 1 files (claude work/method5_kyber512_kem/) have the
NW-2 (poly_tomsg) and NW-3 (barr_red) fixes backported (2026-08-30,
PC-verified against that exact file). NW-1 (constant-time dec) and NW-4
(cbd relocate fix) were deliberately NOT backported -- Method 5's original
branchy k512_kem_dec is the intentional timing-leak baseline this whole
track measured against, and NW-4 was found+fixed entirely after the
backport happened.
