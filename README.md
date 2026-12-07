# PQC on the Arduino UNO

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24938804.svg)](https://doi.org/10.5281/zenodo.24938804) **v0.1.0**: Post-Quantum Cryptography on the Arduino UNO R3 (2 KB RAM)

**Can the NIST post-quantum standards run on a chip with 2 KB of RAM?**
This repository records an attempt to run every NIST PQC parameter set on an Arduino UNO R3 (ATmega328P, 8-bit, 16 MHz, 2 048 B RAM, 32 KB flash, 1 KB EEPROM, no FPU, no hardware RNG), and says honestly which ones work, which do not, and why.

> **Research code. Not for production use.** There is no approved random number generator on this board, no power/EM side-channel protection, and the ML-KEM-512 secret key sits in plain flash. See [docs/STATUS_REPORT.md](docs/STATUS_REPORT.md#7-limitations).

## Results at a glance

| Algorithm | Standard | Result on a real UNO |
|---|---|---|
| ML-KEM-512 | FIPS 203 | Encapsulate + decapsulate, on-chip key generation, seed-only decapsulation |
| ML-KEM-768 | FIPS 203 | Full encapsulate + decapsulate (64 B ciphertext overflow held in RAM) |
| ML-KEM-1024 | FIPS 203 | Full round trip, ciphertext streamed through a PC relay (the PC does no crypto) |
| SLH-DSA-SHA2-128s | FIPS 205 | Verify 25.5 s. Sign works but is projected at about 13 hours |
| SLH-DSA-SHA2-128f | FIPS 205 | Sign 38 min, byte-exact. Verify impossible: signature does not fit beside the code |
| ML-DSA-44 | FIPS 204 | In progress. The RAM-critical verify step fits (135 B stack margin) |
| ML-DSA-65 / 87 | FIPS 204 | Not started |
| FN-DSA-512 | FIPS 206 | Signing ruled out by analysis (floating point, ~40 KB RAM). Verify not started |
| FN-DSA-1024 | FIPS 206 | Not started |

Full table with evidence levels: [docs/STATUS_REPORT.md](docs/STATUS_REPORT.md).

## What is new here

- **Streaming designs** that fit large objects through small RAM: signature never stored (SLH-DSA), half-polynomial NTT fed from flash (ML-DSA), keys in flash, ciphertext in EEPROM.
- **An AVR emulator test harness** that runs the real compiled firmware against NIST ACVP vectors. It found defects that self-consistency tests had hidden (a timing oracle, an AVR 16-bit `int` bug, a noise-sampling overlap). Details in [docs/problem_faced.txt](docs/problem_faced.txt).
- **A predict-then-measure method.** One measured constant (11.58 ms per SHA-256 compression) predicted a 38-minute hardware run to within 3 seconds.
- **A catalogue of obstacles** with the reason each exists.

## Layout

```
ml-kem/      ML-KEM-512 (phase 1 methods, keygen, decaps, live exchange), 768, 1024
slh-dsa/     SLH-DSA-SHA2-128s and 128f
ml-dsa/      ML-DSA-44 feasibility (BENCH_NTT, RAM_PROBE)
research/    timing-leak audit, PQC-Restore (resumable PQC), FIPS 203 gap analysis, randomness study
tools/       AVR emulator + NIST-vector harness, build helpers
docs/        status report, problem log, notes, final report
make_it_alive.md   how to publish and where to submit this work
```

Each Arduino sketch lives in a folder named after its `.ino` file so the Arduino IDE opens it directly.

## Try it

You need an Arduino UNO R3 and the Arduino IDE (AVR core 1.8.x).

1. Open a sketch, for example `ml-kem/ml-kem-768/ML_KEM_768/ML_KEM_768.ino`.
2. Select *Arduino Uno*, upload, open Serial Monitor at the baud rate stated in the sketch (9600 or 115200).
3. Compare with the expected output in the folder's `HARDWARE_CHECK*.txt` or `UPLOAD_NOTE.txt`.

ML-KEM-1024 needs the PC relay: close Serial Monitor and run `python host_ct_relay.py <PORT>` (needs `pyserial`).

### Without hardware

```bash
# NIST-vector run in the AVR emulator (needs Node.js and the Arduino AVR toolchain)
cd tools/mlkem_nist_test && node run.js 5

# ML-DSA-44 building blocks: compile for AVR, report sizes and stack, run PC tests
bash ml-dsa/ml-dsa-44/RAM_PROBE/build_check.sh
```

Scripts that compare against a reference implementation expect a [liboqs](https://github.com/open-quantum-safe/liboqs) checkout next to this repo, or set `LIBOQS_DIR`. Set `ARDUINO15` if your Arduino data folder is not the Windows default.

## Documentation

- [Status report](docs/STATUS_REPORT.md): what works, with evidence levels
- [ML-DSA-44 feasibility](ml-dsa/ml-dsa-44/REPORT.md)
- [Problem log](docs/problem_faced.txt): every obstacle and its cause
- [Future improvements](docs/FUTURE_IMPROVEMENTS.md)
- [Publishing guide](make_it_alive.md)

## Licence and attribution

Original code and documents: MIT, see [LICENSE](LICENSE). Parts derive from third-party projects under their own licences: see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). To cite, see [CITATION.cff](CITATION.cff).
