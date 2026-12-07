# Third-party notices

This repository's original work is MIT-licensed (see `LICENSE`). It also contains or derives from the projects below. **Before publishing, confirm each licence text against the upstream repository** and keep any licence header that is still present in a source file. The entries below are what the file headers and project history indicate; they are not legal advice.

| Component | Where used | Upstream | Licence (per upstream) |
|---|---|---|---|
| slhdsa-c (SLH-DSA reference, via liboqs) | `slh-dsa/*/SLH_DSA_128*/` (`slh_*.c/h`, `sha2_*`) | liboqs `src/sig/slh_dsa/slh_dsa_c` | Apache-2.0 OR ISC OR MIT (SPDX header in the files). Modified: rolled SHA-256, streaming sign/verify, RAM and flash trimming |
| pq-crystals Kyber reference (via liboqs) | `ml-kem/ml-kem-512/phase1/method1_kyber512_test/` and the code the ML-KEM sketches were reduced from | https://github.com/pq-crystals/kyber | CC0 / Apache-2.0 per upstream. Verify |
| mlkem-native | Reference for checks only, if referenced in notes | https://github.com/pq-code-package/mlkem-native | Apache-2.0 OR ISC OR MIT. Verify |
| tiny_sha3 (Keccak) | `fips202.c` in the ML-KEM and ML-DSA sketches, if derived | https://github.com/mjosaarinen/tiny_sha3 | MIT. Verify against the file header; this project's copies have been heavily modified for AVR |
| liboqs | Used as an external reference for test vectors. **Not included in this repo** | https://github.com/open-quantum-safe/liboqs | MIT (with bundled components under their own licences) |
| kyber-py | Used by `ml-kem/ml-kem-512/live/live_exchange.py` as a PC-side counterpart. **Not included** | https://github.com/GiacomoPope/kyber-py | MIT |
| NIST ACVP test vectors | `tools/mlkem_nist_test/dl/acvp.json` | https://github.com/usnistgov/ACVP-Server | US Government work, public. Confirm terms before redistribution |
| Arduino AVR core, avr-gcc | Used to build. **Not included** | https://github.com/arduino/ArduinoCore-avr | LGPL-2.1 / GPL |

## To do before the first push

1. Open the header of `fips202.c`, `kem.c`, `ntt.c` and `indcpa.c` and note any licence text. Several files carry no header. If a file is derived from an upstream file, say so here and keep the upstream licence.
2. Add the upstream licence texts (or links) for anything redistributed above.
3. Confirm the ACVP file may be redistributed; if unsure, replace it with a download step.
