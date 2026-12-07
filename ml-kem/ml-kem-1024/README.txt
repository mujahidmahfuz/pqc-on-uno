ML-KEM-1024 (FIPS 203, K=4) on Arduino UNO R3
=============================================

WHAT MAKES 1024 DIFFERENT
  The ciphertext is 1568 bytes. EEPROM is 1024 bytes and only ~250 bytes of RAM
  is free (after the 3 poly buffers). So the ct fits in NEITHER, and it cannot be
  stored on the board at all (Problem Phase2-D). ML-KEM-768's 64-byte overflow
  trick does not scale to 1024's 544-byte overflow.

THE SOLUTION: STREAM THE CIPHERTEXT OVER SERIAL
  In a real KEM the ciphertext travels over a wire from the encapsulator to the
  decapsulator. Here the same UNO is both ends, and the serial-connected PC is
  just the "wire" / buffer that carries the ct. The PC does NO crypto.
    ENC: UNO computes ct one poly at a time and streams the bytes out as hex.
    DEC: PC replays the ct back (twice: once to decrypt, once for the FO
         re-encryption compare). UNO pulls it in 16-byte flow-controlled chunks.
  Only 8 coefficients (11 or 5 bytes) are ever packed in RAM at once.

FILES
  ML_KEM_1024/
    fips202.h / .c        raw Keccak (buffer trick), copied unchanged from 768
    k1024_kem.h / .c      streaming CCA KEM: K=4, du=11 / dv=5, serial I/O hooks
    ML_KEM_1024.ino       Arduino sketch (millis timing, serial ct protocol)
    k1024_testdata.h      real pk/sk/H(pk)/z/m from keygen_tool_1024 (PROGMEM)
  host_ct_relay.py        PC-side dumb ct relay (needs: pip install pyserial)
  keygen_tool_1024.c      PC tool that generated k1024_testdata.h
  compile_keygen_1024.py  builds keygen_tool_1024 (MSYS2 gcc)

STATUS
  VALIDATED ON PC against the liboqs kyber1024 reference:
    - indcpa enc/dec round-trip recovers m
    - K_enc == K_dec (FO transform)
    - tamper detection works
  A tomsg bug (Problem Phase2-E) was found and fixed during this bring-up.
  NOT yet run on hardware — awaiting an Arduino test with host_ct_relay.py.

HOW TO RUN THE HARDWARE TEST
  1. Upload ML_KEM_1024/ML_KEM_1024.ino to the UNO (Arduino IDE).
  2. CLOSE the Serial Monitor (the Python script needs the port).
  3. On the PC:  python host_ct_relay.py COM3   (use your port)
  4. The script drives the whole run and prints the UNO's output, ending with
     "RESULT ALL PASS: K_enc == K_dec" (or a FAIL line).

REGENERATE TEST DATA (optional)
  python compile_keygen_1024.py --run > output.txt
  then copy the arrays from output.txt into ML_KEM_1024/k1024_testdata.h
