FIPS 203 and side-channel work - ML-KEM-512 on the Arduino UNO
==============================================================
Started 2026-12-05. Everything marked DONE was tested in the emulator only.

Files
  k512_fips203_body.h  input checks + secret wiping (include after the KEM)
  test_fips203.js      node test_fips203.js

How to use
  before encapsulating:  if (!k512_ek_ok(pk_pgm)) stop;   (also hash pk for H)
  before decapsulating:  if (!k512_dk_ok(pk_pgm, H_pk_pgm)) stop;
  after either:          k512_wipe();   and wipe your own message buffer

FIPS 203 checklist
  [DONE]  encaps / decaps match NIST vectors (25/25 and 10/10)
  [DONE]  encapsulation key check   NIST 10/10
  [DONE]  decapsulation key check   NIST 10/10
  [DONE]  wiping of RAM after use (test: no message/coins/key left)
  [PART]  length checks: fixed by array sizes at compile time
  [TODO]  key generation on the chip. dk (1632 B) does not fit EEPROM;
          storing the 64-byte seed and recomputing is the likely route.
  [TODO]  random numbers. The UNO has no hardware random generator.
          FIPS 203 needs an approved one, so a bare UNO CANNOT comply.
          Needs extra hardware or a secure element.
  [TODO]  call the checks and the wipe from the example sketches
  [TODO]  768 and 1024
  [TODO]  the WP3 checkpoint leaves the masked message in EEPROM after
          ckpt_clear(); decide whether to erase it
  Passing vectors in an emulator is NOT certification (CAVP/FIPS 140-3).

Side-channel checklist
  [DONE]  timing, decapsulation: no instruction depends on secrets
  [DONE]  timing, encapsulation: only EEPROM "write if changed" varies,
          and that depends on the ciphertext, which is public
  [TODO]  power / electromagnetic analysis: NO protection at all.
          Needs masking (secrets split in two random shares), which costs
          RAM and time and has not been designed or sized yet. It also
          needs random numbers (see above) and a measurement setup to
          prove it works.
  [TODO]  fault injection (glitching the accept/reject decision): none
