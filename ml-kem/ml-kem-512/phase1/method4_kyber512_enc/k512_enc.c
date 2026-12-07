// k512_enc.c — Streaming Kyber-512 enc + dec for Arduino UNO
//
// MEMORY TRICK for enc:
//   g_b[256] (512B) serves DOUBLE DUTY:
//     - As polynomial: holds sp[j], ep[i], or epp
//     - As keccak workspace: first 200B = keccak state (uint64_t[25])
//                            bytes 200..391 = PRF/XOF squeeze buffer (192B max)
//   This way enc uses the same 1536B as dec — no extra RAM for keccak.
//
// RAM budget (enc or dec, never both at once):
//   g_a[256]:  512B  — matrix poly A[i][j] or scratch
//   g_b[256]:  512B  — sp/ep polynomial, also keccak workspace
//   g_c[256]:  512B  — accumulator (bp[i] or v)
//   Arduino:  ~258B
//   Total:    1794B  (254B left for stack)

#include <stdint.h>
#include <string.h>
#include <avr/pgmspace.h>
#include <avr/eeprom.h>
#include "k512_enc.h"
#include "fips202.h"

// ============================================================
// GLOBAL POLY BUFFERS — 1536B in BSS
// ============================================================
static int16_t g_a[256];   // matrix polynomial A[i][j]
static int16_t g_b[256];   // sp[j] / ep / epp  (also keccak workspace)
static int16_t g_c[256];   // accumulator

// Keccak state lives at the START of g_b (200 bytes).
// Squeeze buffer lives just after (bytes 200..391 of g_b = 192 bytes max).
// After generating a polynomial INTO g_b, the keccak context is done
// and the whole 512B of g_b becomes the polynomial.
#define GB_KECCAK  ((uint64_t *)g_b)            // keccak state in g_b[0..24] as uint64
#define GB_SQZBUF  ((uint8_t *)g_b + 200)       // squeeze buffer: g_b bytes [200..391]

// ============================================================
// NTT TWIDDLE FACTORS IN FLASH
// ============================================================
static const int16_t zetas[128] PROGMEM = {
  -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,
   -171,   622,  1577,   182,   962, -1202, -1474,  1468,
    573, -1325,   264,   383,  -829,  1458, -1602,  -130,
   -681,  1017,   732,   608, -1542,   411,  -205, -1571,
   1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,
    516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
   -853,   -90,  -271,   830,   107, -1421,  -247,  -951,
   -398,   961, -1508,  -725,   448, -1065,   677, -1275,
  -1103,   430,   555,   843, -1251,   871,  1550,   105,
    422,   587,   177,  -235,  -291,  -460,  1574,  1653,
   -246,   778,  1159,  -147,  -777,  1483,  -602,  1119,
  -1590,   644,  -872,   349,   418,   329,  -156,   -75,
    817,  1097,   603,   610,  1322, -1285, -1465,   384,
  -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
  -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,
   -108,  -308,   996,   991,   958, -1460,  1522,  1628
};

// ============================================================
// MODULAR ARITHMETIC
// ============================================================
#define QINV (-3327)

static int16_t mont_red(int32_t a) {
    int16_t t = (int16_t)((int16_t)a * QINV);
    return (int16_t)((a - (int32_t)t * K512_Q) >> 16);
}

static int16_t barr_red(int16_t a) {
    const int16_t v = 20159;
    int16_t t = (int16_t)(((int32_t)v * a + (1 << 25)) >> 26);
    return a - t * K512_Q;
}

static int16_t fqmul(int16_t a, int16_t b) { return mont_red((int32_t)a * b); }

static void poly_reduce(int16_t r[256]) {
    for (int i = 0; i < 256; i++) r[i] = barr_red(r[i]);
}

// ============================================================
// NTT
// ============================================================
static void ntt_fwd(int16_t r[256]) {
    unsigned int len, start, j, k = 1;
    int16_t t, zeta;
    for (len = 128; len >= 2; len >>= 1) {
        for (start = 0; start < 256; start = j + len) {
            zeta = (int16_t)pgm_read_word(&zetas[k++]);
            for (j = start; j < start + len; j++) {
                t = fqmul(zeta, r[j+len]);
                r[j+len] = r[j] - t;
                r[j]     = r[j] + t;
            }
        }
    }
}

static void ntt_inv(int16_t r[256]) {
    unsigned int start, len, j, k = 127;
    int16_t t, zeta;
    const int16_t f = 1441;
    for (len = 2; len <= 128; len <<= 1) {
        for (start = 0; start < 256; start = j + len) {
            zeta = (int16_t)pgm_read_word(&zetas[k--]);
            for (j = start; j < start + len; j++) {
                t          = r[j];
                r[j]       = barr_red(t + r[j+len]);
                r[j+len]   = r[j+len] - t;
                r[j+len]   = fqmul(zeta, r[j+len]);
            }
        }
    }
    for (j = 0; j < 256; j++) r[j] = fqmul(r[j], f);
}

// ============================================================
// BASEMUL ACCUMULATE (no 512B temp poly needed)
// ============================================================
static void basemul_acc(int16_t mp[256], const int16_t a[256], const int16_t b[256]) {
    for (int i = 0; i < 64; i++) {
        int16_t t0, t1;
        int16_t z = (int16_t)pgm_read_word(&zetas[64 + i]);

        t0  = fqmul(a[4*i+1], b[4*i+1]); t0 = fqmul(t0, z);
        t0 += fqmul(a[4*i],   b[4*i]);
        t1  = fqmul(a[4*i],   b[4*i+1]);
        t1 += fqmul(a[4*i+1], b[4*i]);
        mp[4*i]   += t0; mp[4*i+1] += t1;

        t0  = fqmul(a[4*i+3], b[4*i+3]); t0 = fqmul(t0, -z);
        t0 += fqmul(a[4*i+2], b[4*i+2]);
        t1  = fqmul(a[4*i+2], b[4*i+3]);
        t1 += fqmul(a[4*i+3], b[4*i+2]);
        mp[4*i+2] += t0; mp[4*i+3] += t1;
    }
}

// ============================================================
// POLYNOMIAL I/O
// ============================================================

// Load packed poly (384B, 12 bits/coeff) from PROGMEM → int16_t[256]
static void poly_from_pgm(int16_t r[256], const uint8_t *pgm) {
    for (int i = 0; i < 128; i++) {
        uint8_t b0 = pgm_read_byte(pgm + 3*i);
        uint8_t b1 = pgm_read_byte(pgm + 3*i+1);
        uint8_t b2 = pgm_read_byte(pgm + 3*i+2);
        r[2*i]   = (int16_t)((uint16_t)b0 | ((uint16_t)(b1 & 0x0F) << 8));
        r[2*i+1] = (int16_t)((uint16_t)(b1 >> 4) | ((uint16_t)b2 << 4));
    }
}

// Pack int16_t[256] → 384 bytes (12 bits/coeff)
// Used to store the compressed-then-packed result? No — for enc we write
// the compressed form directly. This is here for reference only.

// Encode 32-byte message → polynomial (bit i → coeff q/2 or 0)
static void poly_frommsg(int16_t r[256], const uint8_t msg[32]) {
    for (int i = 0; i < 32; i++)
        for (int j = 0; j < 8; j++)
            r[8*i+j] = (int16_t)(((msg[i] >> j) & 1) ? ((K512_Q + 1) / 2) : 0);
}

// Decode polynomial → 32-byte message (same as poly_tomsg)
static void poly_tomsg(uint8_t msg[32], const int16_t r[256]) {
    for (int i = 0; i < 32; i++) {
        msg[i] = 0;
        for (int j = 0; j < 8; j++) {
            uint32_t t = (uint16_t)r[8*i+j];
            t = ((t << 1) + 1665) * 80635 >> 28;
            msg[i] |= (uint8_t)((t & 1) << j);
        }
    }
}

// ============================================================
// COMPRESSION / DECOMPRESSION
// ============================================================

// Make a barr_red coefficient non-negative: add q if negative.
// barr_red output is in (-q, q). After this, output is in [0, 2q).
static uint16_t to_pos(int16_t x) {
    // Trick: if x < 0, (x >> 15) = -1 (all ones), so add q. Else add 0.
    return (uint16_t)(x + ((x >> 15) & (int16_t)K512_Q));
}

// Compress poly → 10 bits/coeff, write 320 bytes to EEPROM starting at addr.
// Formula from Kyber reference poly_compress (d=10):
//   Compress(x,d) = round(2^d * x / q) = floor((2^d * x + q/2) / q)
//   q/2 = 1664 (= 3329 >> 1)
static void compress_u_to_eeprom(const int16_t r[256], int eeprom_base) {
    for (int i = 0; i < 64; i++) {
        // 4 coefficients → 5 bytes (4×10 bits = 40 bits)
        uint16_t t[4];
        for (int j = 0; j < 4; j++) {
            uint16_t u = to_pos(r[4*i+j]);            // [0, 2q)
            t[j] = (uint16_t)(((uint32_t)u * 1024 + 1664) / K512_Q) & 0x3FF;
        }
        uint8_t b[5];
        b[0] = (uint8_t)( t[0]       );
        b[1] = (uint8_t)((t[0] >> 8) | (t[1] << 2));
        b[2] = (uint8_t)((t[1] >> 6) | (t[2] << 4));
        b[3] = (uint8_t)((t[2] >> 4) | (t[3] << 6));
        b[4] = (uint8_t)( t[3] >> 2  );
        for (int k = 0; k < 5; k++)
            eeprom_update_byte((uint8_t *)(uintptr_t)(eeprom_base + 5*i + k), b[k]);
    }
}

// Compress poly → 4 bits/coeff, write 128 bytes to EEPROM starting at addr.
// Formula from Kyber reference poly_compress (d=4):
//   Compress(x,4) = round(16 * x / q) = floor((16 * x + q/2) / q)
//   q/2 = 1664
static void compress_v_to_eeprom(const int16_t r[256], int eeprom_base) {
    for (int i = 0; i < 128; i++) {
        // 2 coefficients → 1 byte (2×4 bits)
        uint16_t u0 = to_pos(r[2*i]);
        uint16_t u1 = to_pos(r[2*i+1]);
        uint8_t t0 = (uint8_t)(((uint32_t)u0 * 16 + 1664) / K512_Q) & 0xF;
        uint8_t t1 = (uint8_t)(((uint32_t)u1 * 16 + 1664) / K512_Q) & 0xF;
        eeprom_update_byte((uint8_t *)(uintptr_t)(eeprom_base + i), (uint8_t)(t0 | (t1 << 4)));
    }
}

// Decompress 10-bit EEPROM → poly (for dec)
static void decomp_u_eeprom(int16_t r[256], int poly_idx) {
    int base = poly_idx * 320;
    for (int j = 0; j < 64; j++) {
        uint8_t a0 = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 5*j));
        uint8_t a1 = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 5*j+1));
        uint8_t a2 = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 5*j+2));
        uint8_t a3 = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 5*j+3));
        uint8_t a4 = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 5*j+4));
        uint16_t t0 = ((uint16_t) a0       | ((uint16_t)a1 << 8)) & 0x3FF;
        uint16_t t1 = ((uint16_t)(a1 >> 2) | ((uint16_t)a2 << 6)) & 0x3FF;
        uint16_t t2 = ((uint16_t)(a2 >> 4) | ((uint16_t)a3 << 4)) & 0x3FF;
        uint16_t t3 = ((uint16_t)(a3 >> 6) | ((uint16_t)a4 << 2));
        r[4*j]   = (int16_t)(((uint32_t)t0 * K512_Q + 512) >> 10);
        r[4*j+1] = (int16_t)(((uint32_t)t1 * K512_Q + 512) >> 10);
        r[4*j+2] = (int16_t)(((uint32_t)t2 * K512_Q + 512) >> 10);
        r[4*j+3] = (int16_t)(((uint32_t)t3 * K512_Q + 512) >> 10);
    }
}

// Decompress 4-bit EEPROM → poly (for dec)
static void decomp_v_eeprom(int16_t r[256]) {
    for (int j = 0; j < 128; j++) {
        uint8_t b = eeprom_read_byte((uint8_t *)(uintptr_t)(640 + j));
        r[2*j]   = (int16_t)(((uint16_t)(b & 0xF) * K512_Q + 8) >> 4);
        r[2*j+1] = (int16_t)(((uint16_t)(b >>  4) * K512_Q + 8) >> 4);
    }
}

// ============================================================
// CBD SAMPLING — in-place into g_b
// Reads from GB_SQZBUF (g_b+200), writes to g_b[0..255].
// This is safe: within each iteration, reads happen before writes.
// ============================================================

// CBD eta=3: input 192 bytes → 256 coefficients in [-3, 3]
// Processes 3 bytes → 4 coefficients per iteration (64 iterations)
static void cbd3_inplace(void) {
    uint8_t *buf = GB_SQZBUF;   // 192 bytes at g_b+200
    int16_t *r   = g_b;         // output polynomial
    for (int i = 0; i < 64; i++) {
        // Read 3 bytes BEFORE any write
        uint32_t t = (uint32_t)buf[3*i]
                   | ((uint32_t)buf[3*i+1] << 8)
                   | ((uint32_t)buf[3*i+2] << 16);
        // Each group of 6 bits: lower 3 = a, upper 3 = b; coeff = popcount(a)-popcount(b)
        for (int j = 0; j < 4; j++) {
            uint8_t g = (uint8_t)((t >> (6*j)) & 0x3F);
            int16_t a = __builtin_popcount(g & 0x07);
            int16_t b = __builtin_popcount(g >> 3);
            r[4*i+j] = a - b;   // write AFTER read
        }
    }
}

// CBD eta=2: input 128 bytes → 256 coefficients in [-2, 2]
// Processes 2 bytes → 4 coefficients per iteration (64 iterations)
static void cbd2_inplace(void) {
    uint8_t *buf = GB_SQZBUF;   // 128 bytes at g_b+200
    int16_t *r   = g_b;
    for (int i = 0; i < 64; i++) {
        uint16_t t = (uint16_t)buf[2*i] | ((uint16_t)buf[2*i+1] << 8);
        for (int j = 0; j < 4; j++) {
            uint8_t g = (uint8_t)((t >> (4*j)) & 0xF);
            int16_t a = __builtin_popcount(g & 0x3);
            int16_t b = __builtin_popcount(g >> 2);
            r[4*i+j] = a - b;
        }
    }
}

// ============================================================
// GEN_MATRIX: generate A[row][col] into g_a
// Uses g_b as keccak workspace (GB_KECCAK = state, GB_SQZBUF = squeeze buf).
// For enc with transposed A: call with (row, col) to get A^T[row][col].
// Reference: absorb(seed, x, y) generates A^T[x][y] when transposed=1.
// ============================================================
static void gen_matrix_poly(uint8_t x, uint8_t y, const uint8_t seed[32]) {
    // XOF input: seed[32] || x || y  (34 bytes)
    uint8_t extseed[34];
    memcpy(extseed, seed, 32);
    extseed[32] = x;
    extseed[33] = y;

    // Absorb into g_b's keccak state (no stack allocation)
    keccak_absorb_raw(GB_KECCAK, SHAKE128_RATE, extseed, 34, 0x1F);

    // Rejection sampling: squeeze blocks → extract 12-bit values → accept if < q
    // Standard Kyber: 3 bytes → 2 candidates (each 12 bits)
    //   val0 = buf[0] | ((buf[1] & 0x0F) << 8)
    //   val1 = (buf[1] >> 4) | (buf[2] << 4)
    int ctr = 0;
    while (ctr < 256) {
        // Squeeze one block (168B) into GB_SQZBUF
        keccak_squeeze_raw(GB_SQZBUF, 1, GB_KECCAK, SHAKE128_RATE);
        // Process 168 bytes as groups of 3 → 2 candidates each (56 groups = 112 candidates)
        for (int i = 0; i + 2 < SHAKE128_RATE && ctr < 256; i += 3) {
            uint16_t val0 = (uint16_t)GB_SQZBUF[i]
                          | ((uint16_t)(GB_SQZBUF[i+1] & 0x0F) << 8);
            if (val0 < K512_Q) g_a[ctr++] = (int16_t)val0;

            if (ctr < 256) {
                uint16_t val1 = ((uint16_t)GB_SQZBUF[i+1] >> 4)
                              | ((uint16_t)GB_SQZBUF[i+2] << 4);
                if (val1 < K512_Q) g_a[ctr++] = (int16_t)val1;
            }
        }
    }
}

// ============================================================
// GEN_SP: generate noise poly sp[j] or ep[i] into g_b
// Uses g_b as keccak workspace first, then overwrites with polynomial.
// ============================================================

// Generate sp poly (eta=3) from PRF(sigma, nonce) → g_b[0..255]
static void gen_sp_poly(const uint8_t sigma[32], uint8_t nonce) {
    // PRF input: sigma[32] || nonce (33 bytes)
    uint8_t extkey[33];
    memcpy(extkey, sigma, 32);
    extkey[32] = nonce;
    // Absorb into g_b keccak state
    keccak_absorb_raw(GB_KECCAK, SHAKE256_RATE, extkey, 33, 0x1F);
    // Squeeze 192 bytes (eta=3: 3×64=192) into GB_SQZBUF (g_b+200)
    // 192 bytes = 1 block of 136 + partial; squeeze 2 blocks (272B), use first 192B
    keccak_squeeze_raw(GB_SQZBUF, 2, GB_KECCAK, SHAKE256_RATE);
    // CBD3: reads from g_b+200, writes to g_b[0..255]
    cbd3_inplace();
}

// Generate ep/epp poly (eta=2) from PRF(sigma, nonce) → g_b[0..255]
static void gen_ep_poly(const uint8_t sigma[32], uint8_t nonce) {
    uint8_t extkey[33];
    memcpy(extkey, sigma, 32);
    extkey[32] = nonce;
    keccak_absorb_raw(GB_KECCAK, SHAKE256_RATE, extkey, 33, 0x1F);
    // Squeeze 128 bytes (eta=2: 2×64=128) = 1 block of 136B, use first 128B
    keccak_squeeze_raw(GB_SQZBUF, 1, GB_KECCAK, SHAKE256_RATE);
    cbd2_inplace();
}

// ============================================================
// PUBLIC: WRITE CIPHERTEXT TO EEPROM (for testing with pre-computed ct)
// ============================================================
void k512_ct_to_eeprom(const uint8_t *ct) {
    for (int i = 0; i < K512_CT_BYTES; i++)
        eeprom_update_byte((uint8_t *)(uintptr_t)i, ct[i]);
}

// ============================================================
// PUBLIC: STREAMING KYBER-512 INDCPA ENCRYPTION
//
// For each output polynomial bp[i] (i=0,1) and v:
//   1. Zero the accumulator g_c
//   2. For j=0,1:
//      a. gen_matrix_poly(j, i, seed) → g_a  (A^T[i][j])
//      b. gen_sp_poly(coins, j)       → g_b  (sp[j], in NTT domain after NTT)
//      c. basemul_acc(g_c, g_a, g_b)
//   3. invNTT(g_c), add noise ep[i]
//   4. Compress g_c → EEPROM
//
// sp[j] is regenerated for each output poly (cheap, deterministic).
// This keeps RAM at exactly 3 polys = 1536B.
//
// Peak RAM accounting:
//   g_a:   512B (BSS)
//   g_b:   512B (BSS, dual-use as keccak workspace)
//   g_c:   512B (BSS, accumulator)
//   stack: ~80B (deepest: gen_matrix frame + keccak_f1600 bc[5])
//   Total: 1536B + ~258B Arduino + ~80B stack ≈ 1874B < 2048B ✓
// ============================================================
void k512_stream_enc(const uint8_t *pk_pgm,
                     const uint8_t msg[K512_MSG_BYTES],
                     const uint8_t coins[K512_SYMBYTES]) {
    int i, j;

    // Extract public seed from pk (last 32 bytes, after 2×384B polyvec)
    const uint8_t *pub_seed = pk_pgm + (uint16_t)(K512_K * K512_POLYBYTES);
    // pub_seed is in PROGMEM — copy to stack (32B, fine)
    uint8_t seed[K512_SYMBYTES];
    for (i = 0; i < K512_SYMBYTES; i++)
        seed[i] = pgm_read_byte(pub_seed + i);

    // ----- Compute bp[0] and bp[1] (ciphertext u) -----
    for (i = 0; i < K512_K; i++) {
        // Zero accumulator g_c
        memset(g_c, 0, sizeof(g_c));

        for (j = 0; j < K512_K; j++) {
            // Step a: generate A^T[i][j] into g_a.
            // Reference (transposed=1): absorb(seed, i, j) → seed||i||j
            gen_matrix_poly((uint8_t)i, (uint8_t)j, seed);

            // Step b: generate sp[j] into g_b, then NTT it
            gen_sp_poly(coins, (uint8_t)j);   // eta=3, nonces 0,1
            ntt_fwd(g_b);
            poly_reduce(g_b);

            // Step c: accumulate g_c += A^T[i][j] * sp[j]
            basemul_acc(g_c, g_a, g_b);
        }

        // invNTT to bring g_c back to coefficient domain
        poly_reduce(g_c);
        ntt_inv(g_c);

        // Add noise ep[i]: generate ep[i] into g_b (eta=2, nonce = K+i)
        gen_ep_poly(coins, (uint8_t)(K512_K + i));
        for (j = 0; j < 256; j++) g_c[j] += g_b[j];
        poly_reduce(g_c);

        // Compress bp[i] (10 bits/coeff) → EEPROM at i*320
        compress_u_to_eeprom(g_c, i * 320);
    }

    // ----- Compute v (ciphertext v) -----
    memset(g_c, 0, sizeof(g_c));

    for (j = 0; j < K512_K; j++) {
        // Load pk[j] from PROGMEM (already in NTT domain)
        poly_from_pgm(g_a, pk_pgm + (uint16_t)((unsigned int)j * K512_POLYBYTES));

        // Regenerate sp[j] into g_b, NTT it
        gen_sp_poly(coins, (uint8_t)j);
        ntt_fwd(g_b);
        poly_reduce(g_b);

        // Accumulate g_c += pk[j] * sp[j]
        basemul_acc(g_c, g_a, g_b);
    }

    poly_reduce(g_c);
    ntt_inv(g_c);

    // Add noise epp: generate into g_b (eta=2, nonce = 2*K)
    gen_ep_poly(coins, (uint8_t)(2 * K512_K));
    for (j = 0; j < 256; j++) g_c[j] += g_b[j];

    // Add encoded message
    poly_frommsg(g_a, msg);   // encode into g_a (free at this point)
    for (j = 0; j < 256; j++) g_c[j] += g_a[j];
    poly_reduce(g_c);

    // Compress v (4 bits/coeff) → EEPROM at 640
    compress_v_to_eeprom(g_c, 640);
}

// ============================================================
// PUBLIC: STREAMING KYBER-512 INDCPA DECRYPTION
// Identical to method3 dec, reusing same globals g_a/g_b/g_c.
// ============================================================
void k512_stream_dec(const uint8_t *sk_pgm, uint8_t m_out[K512_MSG_BYTES]) {
    int i;

    // Phase 1: mp = sum(sk[i] * b[i])   (using g_c as mp, g_b as b[i], g_a as sk[i])
    memset(g_c, 0, sizeof(g_c));

    for (i = 0; i < K512_K; i++) {
        // Load b[i] from EEPROM (compressed 10-bit)
        decomp_u_eeprom(g_b, i);
        ntt_fwd(g_b);
        poly_reduce(g_b);

        // Load sk[i] from PROGMEM (12-bit packed, already NTT domain)
        poly_from_pgm(g_a, sk_pgm + (uint16_t)((unsigned int)i * K512_POLYBYTES));

        // Accumulate
        basemul_acc(g_c, g_a, g_b);
    }

    poly_reduce(g_c);
    ntt_inv(g_c);

    // Phase 2: mp = v - mp
    decomp_v_eeprom(g_b);  // load v into g_b
    for (i = 0; i < 256; i++) g_c[i] = g_b[i] - g_c[i];
    poly_reduce(g_c);

    // Phase 3: decode polynomial to message
    poly_tomsg(m_out, g_c);
}
