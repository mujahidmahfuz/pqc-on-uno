# Post-Quantum Cryptography on the Arduino UNO R3: Status Report

| | |
|---|---|
| **Goal** | Run every NIST-standard post-quantum algorithm on an Arduino UNO R3 and establish, with evidence, which work, which do not, and exactly why |
| **Report date** | 2026-12-07 |
| **Hardware** | ATmega328P, 8-bit AVR, 16 MHz · 2 048 B RAM · 32 256 B flash · 1 024 B EEPROM · no FPU, no hardware RNG |
| **Scope** | 10 parameter sets across FIPS 203, 204, 205, 206 |
| **Status of the code** | Research code. Not for production use. See [Limitations](#7-limitations). |

---

## 1. Executive summary

The project asks a deliberately hard question: *can the NIST post-quantum suite run on a device with 2 KB of RAM?* The answer so far is **"mostly yes, and the exceptions are instructive."**

- All three **ML-KEM** (FIPS 203) parameter sets run end to end on the board. ML-KEM-512 and -768 are checked against NIST ACVP test vectors in an AVR emulator and run on the real chip after the fixes described in §4. ML-KEM-512 also has on-chip key generation, a seed-only decapsulation, and a live exchange with a PC library.
- **SLH-DSA** (FIPS 205) runs on the board in both variants, but each is complete in only one direction: signing is impractical for 128s (about 13 hours, projected), and verification is impossible for 128f (the signature does not fit beside the code).
- **ML-DSA-44** (FIPS 204) has its dominant obstacle, RAM, cleared on hardware for verification. The full algorithm is not yet built.
- **FN-DSA / Falcon** (FIPS 206) *signing* is ruled out by analysis (floating-point FFT sampler, tens of kilobytes of RAM). Verification is not started.
- Three parameter sets (ML-DSA-65, ML-DSA-87, FN-DSA-1024) are not started.

The limiting resource differs by family: **lattice KEMs are limited by data size, lattice signatures by RAM for polynomial vectors, hash-based signatures by signature size and hashing time, and Falcon by arithmetic type.**

---

## 2. Status of all ten algorithms

Evidence level: **HW** = demonstrated on the board · **EMU** = checked against NIST vectors in an AVR emulator · **PC** = PC only · **Analysis** = reasoned, not run · **—** = not started.

| # | Algorithm | Standard | Status | Evidence | Key result |
|---|---|---|---|:---:|---|
| 1 | ML-KEM-512 | FIPS 203 | **Complete.** Encapsulate, decapsulate, on-chip key generation, seed-only decapsulation | HW + EMU | enc ≈ 1.0 s, dec ≈ 1.3 s (after fixes). KeyGen 982 ms. Seed decaps 2 565 ms |
| 2 | ML-KEM-768 | FIPS 203 | **Complete.** Ciphertext (1 088 B) exceeds EEPROM by 64 B; overflow held in a 64 B RAM buffer | HW + EMU | dec 2 011 ms, peak stack 80 B |
| 3 | ML-KEM-1024 | FIPS 203 | **Complete, with a host relay.** Ciphertext (1 568 B) fits no on-board storage, so it is streamed out and back through a PC relay | HW + EMU | enc 3 010 ms, dec 4 402 ms (wall clock, includes serial) |
| 4 | FN-DSA-512 | FIPS 206 | **Sign ruled out; verify not started.** Signing needs a double-precision FFT sampler and about 40 KB RAM | Analysis | Problem Phase2-G |
| 5 | FN-DSA-1024 | FIPS 206 | Not started (same constraints, larger) | — | |
| 6 | ML-DSA-44 | FIPS 204 | **In progress.** Verify matrix-row loop fits (135 B stack margin). Full verify and sign not built | HW (partial) | Row = 946 ms. Verify estimated 5.5–6.5 s. Sign estimated about 1 min |
| 7 | ML-DSA-65 | FIPS 204 | Not started | — | |
| 8 | ML-DSA-87 | FIPS 204 | Not started | — | |
| 9 | SLH-DSA-SHA2-128s | FIPS 205 | **Verify complete; sign impractical.** 7 856 B signature streamed from flash | HW (verify) | Verify 25.5 s, 142 B stack margin. Sign projected 12.8 h |
| 10 | SLH-DSA-SHA2-128f | FIPS 205 | **Sign complete; verify impossible on-chip.** 17 088 B signature does not fit beside the code | HW (sign) | Sign 2 278 s (38 min), byte-exact digest |

Reading the table:

- **ML-KEM timings** are the figures recorded in `docs/HARDWARE_CHECK_mlkem_fixes.txt`, `ml-kem/ml-kem-512/*/HARDWARE_CHECK.txt` and `docs/problem_faced.txt`. Later constant-time fixes (NW-7 to NW-10) added roughly 0.1–0.3 s to decapsulation; the emulator re-checks of those fixes are recorded, but a full hardware re-run of every sketch after the very last fix is not recorded in the files reviewed, so treat the latest decapsulation times as ±0.3 s.
- **ML-KEM-1024 relies on a PC relay** to carry the ciphertext. The PC does no cryptography. This departs from the "fully self-contained" ideal and is recorded as complete-with-a-caveat.
- **SLH-DSA-128s signing time (≈ 12.8 h)** is a projection: counted SHA-256 compressions on a PC times the measured 11.58 ms per compression. The same model predicted the 128f sign time to within 0.13 %. A completed hardware sign run for 128s is not recorded.
- **ML-DSA-44 numbers** other than the matrix-row loop are predictions and are labelled as such in `ml-dsa/ml-dsa-44/REPORT.md`.

---

## 3. Techniques that made the chip capable

| Technique | What it solves | Used by |
|---|---|---|
| **Keys in flash (PROGMEM)** | Key material larger than RAM | All |
| **Ciphertext in EEPROM or streamed** | Ciphertext larger than RAM | ML-KEM |
| **Few polynomial buffers, regenerate from seed** | Matrices and noise too big to store | ML-KEM, ML-DSA |
| **Reuse a polynomial buffer as the Keccak state** | Saves about 200 B of RAM | ML-KEM |
| **Signature streamed, never stored** (rolling hash digest) | Signature larger than RAM and EEPROM | SLH-DSA |
| **Half-polynomial NTT fed from flash; packed accumulator** | Polynomials half the size of RAM | ML-DSA |
| **Shared Keccak scratch across states** | Two hash states in little RAM | ML-DSA |
| **Raw UART instead of `Serial`** | Frees about 130–220 B | ML-DSA |
| **Measure the stack, do not trust the IDE** (paint and count) | The IDE's "free RAM" ignores the stack | All |
| **Predict, then measure** | Wasted flashing, bad estimates | SLH-DSA, ML-DSA |
| **Run NIST vectors in an AVR emulator** | "Passes on the chip" can mean only self-consistent | ML-KEM |

---

## 4. Validation, and what it corrected

Early ML-KEM "PASS" results only showed that encapsulation and decapsulation agreed with *each other*. That cannot detect a wrong ciphertext. The project therefore added an AVR emulator (`tools/mlkem_nist_test`) that runs the real compiled firmware against NIST ACVP vectors. Doing so found real defects in earlier, apparently passing code:

| ID | Defect | Effect |
|---|---|---|
| NW-1 | Branching in the Fujisaki–Okamoto re-encryption check | Timing oracle: 25 ms difference between valid and tampered ciphertext. Fixed: 2 ms |
| NW-2 | Negative coefficient cast without mapping to [0, q) | Data-dependent message decode error |
| NW-3 | `(1<<25)` becomes 0 on AVR's 16-bit `int` | Silent arithmetic error that exists only on the target |
| NW-4 | In-place noise sampling overwrote its own input, plus an 8-byte buffer overflow | About 25 % of noise coefficients wrong |
| NW-11 | Stack overflow in ML-KEM-512 after the fixes | Wrong output on the real chip |

Current evidence: ML-KEM encapsulation (25/25), decapsulation (10/10), key generation (25/25) and the FIPS 203 key checks (10/10) match the NIST vectors **in the emulator**. This is **not** certification (CAVP / FIPS 140-3).

---

## 5. Key findings by family

**Lattice KEM (ML-KEM).** Real FIPS 203 parameter sets run on 2 KB when keys live in flash and only three polynomial buffers are resident. Larger parameter sets are blocked by ciphertext size, not computation (512: fits, 768: 1 088 B, 1024: 1 568 B, against 1 024 B of EEPROM).

**Lattice signature (ML-DSA).** The decisive limit is RAM: one polynomial is 1 024 B (768 B packed). Time is not the limit; Keccak at 26.9 ms per permutation dominates.

**Hash-based signature (SLH-DSA).** No floating point and no matrices, but signatures of 7.9–17 KB exceed every writable store, and signing builds whole hash trees (about 4 million hashes for 128s). The chip can produce a 17 088-byte signature that it has no room to store.

**NTRU-lattice signature (FN-DSA).** Signing depends on floating-point arithmetic and large working memory. Verification is integer-only and small and remains the viable path.

---

## 6. Related research tracks

| Track | Folder | State |
|---|---|---|
| ML-KEM-512 timing leak and AVR `int` bug audit | `research/01-timing-leak-and-key-storage` | Complete. NW-1 to NW-4 fixed and hardware-confirmed. NW-5 (secret key in plain flash) is a documented hardware ceiling |
| PQC-Restore: resumable PQC across power loss | `research/02-PQC-Restore` | WP1–WP4 done and hardware-confirmed. **WP5 is unverified**: code written, not yet compiled and run |
| FIPS 203 gap analysis and side channels | `research/03-FIPS203-and-side-channel` | Input checks and secret wiping pass in the emulator. See below |
| Randomness on a UNO | `research/randomness` | Measured. Only watchdog jitter is usable (≤ 5.2 bits per sample) |

Standing gaps for ML-KEM, stated plainly: the UNO has **no approved random number generator**, so a bare UNO cannot meet FIPS 203's RNG requirement; there is **no power or EM side-channel protection**; and there is no fault-injection protection.

---

## 7. Limitations

- **Single board, single run** for most hardware figures. Variance was not characterised.
- **No hardware RNG.** Tests use fixed or deterministic values. Real use would need an external entropy source or secure element.
- **Side-channel resistance is limited to timing.** Power, electromagnetic and fault attacks are not addressed.
- **ML-KEM-512 secret key sits in plaintext flash** (NW-5). No fix is possible on a stock UNO.
- **Emulator conformance is not certification.**
- **ML-DSA arithmetic is self-consistent on a PC but not yet shown to match FIPS 204 byte for byte.**
- **Not production software.** This is a feasibility study.

---

## 8. Open items

| Priority | Item |
|---|---|
| 1 | ML-DSA-44: byte-exact PC verify against liboqs, then full on-chip verify |
| 2 | ML-DSA-44 sign (three-pass design), then ML-DSA-65 and ML-DSA-87 |
| 3 | FN-DSA-512 / 1024: verify on the UNO with PC-side signing |
| 4 | Assembly Keccak and SHA-256 (the largest speed levers across families) |
| 5 | Compile and run PQC-Restore WP5 (previously blocked by a PC toolchain fault, now diagnosed) |
| 6 | Seed-only decapsulation for 768 and 1024; re-run all sketches on hardware after the final constant-time fixes |
| 7 | Complete the ten-row comparison table with measured RAM, flash and time per algorithm |

---

## 9. Document map

| Document | Purpose |
|---|---|
| `docs/STATUS_REPORT.md` | This report |
| `ml-dsa/ml-dsa-44/REPORT.md` | ML-DSA-44 feasibility study |
| `docs/problem_faced.txt` | Every obstacle, with causes and fixes |
| `docs/notes/llm-wiki2.txt` | Per-algorithm technical notes |
| `docs/phase1/` | ML-KEM-512 methods 1–5 (Phase 1) |
| `docs/FUTURE_IMPROVEMENTS.md` | Ideas not yet attempted |
| `research/*/README*` | Each research track |
