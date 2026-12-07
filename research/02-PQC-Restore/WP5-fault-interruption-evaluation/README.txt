WP5 — Fault and Power-Interruption Evaluation
================================================
Goal (proposal.doc, WP5): actually, physically interrupt the device at
the boundaries WP4 identified as meaningful, and confirm the real
Wasted-Computation-Ratio numbers match WP4's predictions.

STATUS: PAUSED (2026-08-31) — blocked on a broken PC gcc toolchain,
not on any code problem. Resume by following "How to resume" below.

--------------------------------------------------------------------
Work done so far (code written, NOT yet PC-verified)
--------------------------------------------------------------------
Before WP5's fault-injection tests can mean anything, a real gap had to
be closed first: WP3's own demo (WP3_CKPT_DEMO.ino) only proved
CORRECTNESS of resuming (recovered m reproduces the identical shared
secret) — it always re-ran the ENTIRE encapsulation from scratch using
the recovered seed. It never actually skipped already-completed rows.
WP4's whole Wasted-Computation-Ratio analysis assumes a resume that DOES
skip finished work; that mechanism did not exist in code until now.

  src/resumable_enc_body.h
    k512_row_enc(pk_pgm, z_pgm, m, r, i)   — runs row i, checkpoints after
    k512_v_enc(pk_pgm, m, r)               — runs v (uncheckpointed, final phase)
    k512_kem_enc_resumable(...)            — top-level: ckpt_load first; if a
      checkpoint is found, SKIPS already-completed rows (starts at
      phase, not row 0); reports which row it actually started at via
      start_row_out so a test/caller can confirm what was skipped
      instead of just trusting it happened.

  pc_test/pc_resume_test.c
    Proves two things once it can run:
      1. Correctness at 3 interruption points (fresh / after-row0 /
         after-row1): resumed K and ct match an uninterrupted reference.
      2. REAL savings: a resumed run costs strictly fewer keccak_f1600
         calls than a fresh run — the check WP3's demo never did. Also
         confirms row1+v resume costs more keccak calls than v-only
         resume (later interruption = less lost work = fewer calls
         needed on resume), which is the mechanism WP4's WCR table
         assumes but never verified against actual call counts.

Both files were written carefully against k512_kem_body.h's actual
function names/signatures (gen_matrix_poly, gen_sp_poly, gen_ep_poly,
ntt_fwd/inv, basemul_acc, compress_u/v_to_eeprom, poly_from_pgm,
poly_frommsg, g_hash) and checkpoint_body.h's real API (ckpt_save,
ckpt_load — confirmed non-destructive, ckpt_clear), but have NOT been
compiled or run. Per this project's own discipline (PC test before
hardware, always), no correctness or savings claim is made until they
actually run.

--------------------------------------------------------------------
Why it's blocked
--------------------------------------------------------------------
Attempting to compile pc_resume_test.c (and even a trivial
`int main(void){return 0;}` with zero includes) fails on this machine's
MSYS2 UCRT64 gcc 15.2.0 with exit code 1 and NO error text at all — not
a compile error, a silent failure of the compiler itself.

Diagnosed step by step (both in my sandboxed tool environment AND
independently confirmed on the user's own live PowerShell terminal, so
this is a real machine-level problem, not a tooling artifact):
  - `gcc -v -c t.c -o t.o` shows gcc successfully launches cc1.exe, but
    cc1.exe produces ZERO output — not even its own `-version` banner,
    which it should print immediately on launch — then the process dies.
  - Calling cc1.exe directly confirmed it: exit code -1073741511, which
    is Windows status 0xC0000139 = STATUS_ENTRYPOINT_NOT_FOUND.
  - Meaning: cc1.exe is loading a DLL dependency (most likely libisl,
    libgmp, libmpfr, libmpc, or a zstd/zlib runtime DLL shipped with
    MSYS2) whose installed version is missing a function cc1.exe expects
    — the classic signature of a PARTIAL/MISMATCHED MSYS2 package
    update, not a problem with this project's code.

--------------------------------------------------------------------
How to resume
--------------------------------------------------------------------
1. Open the MSYS2 UCRT64 shell (Start Menu -> "MSYS2 UCRT64", or run
   C:\msys64\ucrt64.exe directly — NOT PowerShell/cmd, pacman only
   exists inside that shell).
2. Run `pacman -Syu`. If it asks you to close and reopen the terminal
   partway through (common on the first pass), do so, then run
   `pacman -Syu` again. Repeat until it reports nothing left to update.
3. Run `pacman -S --needed mingw-w64-ucrt-x86_64-gcc` to make sure gcc
   itself is fully reinstalled/consistent.
4. Verify from PowerShell:
     & "C:\msys64\ucrt64\lib\gcc\x86_64-w64-mingw32\15.2.0\cc1.exe" --version
   This should print a real version banner and exit 0 (not the silent
   -1073741511 crash).
5. Once confirmed, resume WP5 by compiling and running
   pc_test/pc_resume_test.c (build command: gcc -std=c11 -O0 -Wall
   -I "../01-timing-leak-and-key-storage/hostshim" -I src
   pc_test/pc_resume_test.c src/fips202.c -o pc_test/pc_resume_test.exe)
   and reporting the real PASS/FAIL output here before touching any
   hardware.

Next after that (not started): design and build the actual hardware
fault-injection demo (WP5_FAULT_TEST.ino) that physically interrupts
the UNO at the row0/row1 checkpoint boundaries and compares measured
resume timings against WP4's predicted savings.
