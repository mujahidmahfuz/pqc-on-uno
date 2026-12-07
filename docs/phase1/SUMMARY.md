# PQC on Arduino UNO — What We Tried, What Worked, What Failed

**Goal:** Run full NIST Kyber-512 post-quantum crypto on an Arduino UNO (2KB RAM, 16MHz).

---

## Methods Tried

### Method 1 — Direct Port of Kyber-512 Reference Code
**What:** Compiled the official Kyber-512 C code straight onto the UNO.
**Result: FAILED**
**Why it failed:** The public key (800B) + secret key (1632B) = 2,432B. The UNO has only 2,048B RAM total. The data does not fit — period. This is a hard physical limit, not a software bug.
**What we learned:** The code is fine (14KB flash, only 44% used). The problem is the DATA, not the algorithm.

---

### Method 2 — Micro-RLWE (Shrink the Algorithm)
**What:** Built a custom Ring-LWE KEM with smaller math: n=64 (Kyber uses 256), q=769, 8-byte shared secret.
**Result: PASS — but weak security**
**How it worked:** Smaller polynomials = smaller keys. pk+sk+ct all fit in 2KB RAM.
- Keygen: 30ms, Enc: 57ms, Dec: 18ms. Key match: YES.
**Why it is limited:** ~40 quantum bits of security. Real Kyber gives 128. Not safe for production — proof of concept only.
**Bug hit:** Stack overflow in enc() — fixed by temporarily storing one polynomial in the ciphertext output buffer (saved 128B of stack).

---

### Method 3 — Streaming Kyber-512 Decryption Only
**What:** Run REAL Kyber-512 (full n=256, q=3329 standard) but only the decryption half. Keypair generated on PC, embedded in flash (PROGMEM). Ciphertext stored in EEPROM.
**Result: PASS**
**How it worked:** Process one polynomial at a time (streaming). Only 3 polynomial buffers (3 × 512B = 1536B) ever in RAM simultaneously. Keys live in flash, ciphertext in EEPROM — both are read-only at runtime.
- Flash: 22%, RAM: 87%, Dec time: 92ms. Real NIST Kyber-512 on 2KB. ✓
**What we gave up:** Encryption and tamper detection (CPA-only, not CCA).

---

### Method 4 — Streaming Kyber-512 Enc + Dec
**What:** Added streaming encryption on top of Method 3. Same 3-buffer RAM trick; regenerate matrix and noise polynomials from seed each time instead of storing them.
**Result: PASS — after 4 bugs**
**How it worked:** Enc time 911ms, Dec 92ms. Full enc+dec on 2KB. ✓
**Bugs that caused failures:**
- Keccak round constants not marked PROGMEM → wasted 288B RAM, compile failed.
- One round constant typo (RC_LO[7]: 0x80000009 instead of 0x00008009) → every hash output was silently wrong. No crash, just wrong ciphertext.
- Compress rounding used +512 and +832 instead of +1664 (= q/2) → systematically wrong coefficients.
- Matrix index swapped: gen_matrix_poly(j,i) should be (i,j) → off-diagonal matrix entries were wrong.
**Why these bugs are hard:** No crash, no error. The code runs normally and produces output — just the wrong output. Only caught by checking if enc+dec round-trip gives the original message back.

---

### Method 5 — Full CCA-Secure KEM (Fujisaki-Okamoto Transform)
**What:** Added the FO transform on top of Method 4. KEM dec now re-encrypts the decrypted message and compares against the stored ciphertext. Any tampered bit → completely different output key.
**Result: PASS — ALL 6 TESTS PASS ✓**
**How it worked:** enc 934ms, dec ~133ms, tamper detection confirmed.
**Bug hit:** Only 74B of RAM left for stack; kem_dec needed ~215B peak. Crash.
**Fix:** Reused existing global buffers as scratch (moved 34B and 33B arrays off the stack into BSS buffers that were going to be overwritten anyway). Also moved string literals to F() macro (freed ~61B BSS).

---

## Final Results

| Method | Status | Security | Enc Time | Dec Time |
|--------|--------|----------|----------|----------|
| 1 — Direct port | FAILED | N/A | N/A | N/A |
| 2 — Micro-RLWE n=64 | PASS | ~40 qbits | 57ms | 18ms |
| 3 — Streaming dec only | PASS | 128 qbits (CPA) | PC only | 92ms |
| 4 — Streaming enc+dec | PASS | 128 qbits (CPA) | 911ms | 92ms |
| 5 — Full KEM (CCA) | PASS | 128 qbits (CCA) | 934ms | ~133ms |

---

## Key Insight (One Paragraph)

The UNO cannot hold Kyber's keys in RAM. The solution: put keys in flash (PROGMEM, 32KB), put the ciphertext in EEPROM (1KB), and keep only 3 polynomial buffers (1536B) in RAM at once. Reuse one of those buffers as the Keccak hash state too (saves 200B of stack). Process the math one polynomial at a time, regenerating values from seeds on the fly. This streaming approach is what makes real NIST Kyber-512 fit on 2KB.

## Remaining Limitations

- Keygen cannot run on UNO (needs ~6KB stack for the matrix). Keys must be provisioned offline.
- No hardware RNG — fixed test values used. A chip like ATECC608A needed for production.
- Enc takes ~1 second (EEPROM write of 768 bytes at 3.3ms/byte dominates).

---

*2026-06-27 | Arduino UNO R3 (ATmega328P) | NIST Kyber-512 (ML-KEM-512)*
