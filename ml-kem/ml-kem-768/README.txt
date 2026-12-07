ML-KEM-768 on Arduino UNO R3
==============================
NIST standard: FIPS 203 (ML-KEM, formerly Kyber)
Security level: 3 (192-bit quantum security)
Based on: Module-LWE over Rq, K=3 modules

SIZES
-----
  Public key (pk):   1184 bytes
  Secret key (sk):   1152 bytes (indcpa_sk, NTT domain)
  Ciphertext (ct):   1088 bytes  ← problem: exceeds EEPROM (1024B)
  Shared secret:       32 bytes

vs ML-KEM-512 (done):
  pk: 800B → 1184B  (+384B)
  sk: 768B → 1152B  (+384B)
  ct: 768B → 1088B  (+320B)  ← 64B over EEPROM limit

DIFFERENCE FROM ML-KEM-512
---------------------------
  K=3 instead of K=2.
  ETA1=2 (CBD2 sampling for sp) instead of ETA1=3 (CBD3).
  ct is 1088B — 64B larger than EEPROM.
  3 matrix columns instead of 2 (more Keccak calls).

THE 64B OVERFLOW PROBLEM
-------------------------
EEPROM on UNO: 1024 bytes exactly.
ML-KEM-768 ct: 1088 bytes.
Overflow: 64 bytes.

Solution: split ct storage.
  ct layout: u[0..2] (960B) + v (128B)
  EEPROM[0..959]:   u[0], u[1], u[2]  (all 3 u polynomials, 320B each)
  EEPROM[960..1023]: v[0..63]          (first 64B of v)
  g_ct_ovf[0..63]:   v[64..127]        (last 64B of v, global BSS)

  v has 256 coefficients at 4 bits each = 128B.
  Coefficients 0..127 → EEPROM[960..1023]
  Coefficients 128..255 → g_ct_ovf[0..63]

STACK TRICK (new in ML-KEM-768)
---------------------------------
keccak_f1600 normally allocates:
  uint64_t bc[5]        = 40B on stack
  uint64_t b0..b4 (chi) = 40B on stack
  uint64_t t            = 8B on stack
  Total: 88B

Fix: the state buffer s is always 512B (g_b).
  Only s[0..24] (200B) is the keccak state.
  s[25..29] = spare 40B → used for bc[] and b0..b4 in chi
  s[30]     = spare 8B  → used for t

  Savings: 88B from peak stack, 0B from BSS.
  Net: peak stack ~76B vs method5's ~164B.

RAM BUDGET
----------
  g_a[256]   = 512B  (poly buffer)
  g_b[256]   = 512B  (poly buffer / keccak workspace)
  g_c[256]   = 512B  (accumulator)
  g_ct_ovf[64]= 64B  (NEW: ct overflow — last 64B of v)
  g_Ka[32]   =  32B  (K_enc)
  g_Kb[32]   =  32B  (K_dec)
  g_kem_tmp[32]= 32B  (K_prime during FO check)
  Arduino ~250B
  TOTAL: ~1946B  → freeRam ~102B  → margin after stack trick: ~26B

WORKFLOW
--------
  Step 1: Run keygen_tool_768.c on PC.
          Generates real pk, indcpa_sk, H(pk), z, m_kem.
          Paste output into k768_testdata.h.

  Step 2: Compile and upload ML_KEM_768.ino to Arduino UNO R3.

  Step 3: Read Serial Monitor (9600 baud).
          Expected:
            KEM enc: ~XXX ms
            KEM dec: ~XXX ms
            K match: PASS
            Tamper: PASS
            ALL PASS

EXPECTED TIMING (estimate, unconfirmed)
-----------------------------------------
  KEM enc: ~1400-1600 ms  (K=3: 3x3=9 matrix polys, 3+3+1=7 CBD2 calls)
  KEM dec: ~130-150 ms    (K=3: 3 dot product iterations)
  Total: ~1600 ms
  (vs ML-KEM-512: enc 934ms, dec 92ms)

FILES
-----
  README.txt           — this file
  fips202.h/c          — Keccak (modified: bc/t in buffer, saves 88B stack)
  k768_kem.h           — API
  k768_kem.c           — streaming KEM (K=3)
  k768_testdata.h      — PROGMEM test data (fill in after running keygen tool)
  ML_KEM_768.ino       — Arduino test sketch
  keygen_tool_768.c    — PC key generation tool
  compile_keygen_768.py — compile helper script
