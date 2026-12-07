// k512_kem.c — Full CCA-secure Kyber-512 KEM for Arduino UNO
//
// Builds on Method 4 (streaming indcpa enc + dec) and adds:
//   1. FO re-encryption check (enc_verify — compare ct without writing to EEPROM)
//   2. G = SHA3-512(m || H(pk)) using g_b as keccak state (no stack-local 200B state)
//   3. k512_kem_enc / k512_kem_dec
//
// KEY STACK OPTIMIZATION vs Method 4:
//   gen_matrix_poly now reads pub_seed directly from PROGMEM (not a stack copy).
//   k512_stream_enc has NO seed[32] local variable → saves 32B stack.
//   This keeps peak stack in kem_dec to ~233B < 254B available.

#include <stdint.h>
#include <string.h>
#include <avr/pgmspace.h>
#include <avr/eeprom.h>
#include "k512_kem.h"
#include "fips202.h"

// ============================================================
// GLOBAL BUFFERS — 1536B poly + 32B KEM temp = 1568B BSS
// ============================================================
static int16_t g_a[256];   // matrix poly / scratch
static int16_t g_b[256];   // noise poly / keccak workspace
static int16_t g_c[256];   // accumulator

// g_b dual use:
//   bytes   0..199: keccak state (uint64_t[25])
//   bytes 200..511: squeeze output / extkey scratch (gen_sp, gen_ep)
#define GB_KECCAK  ((uint64_t *)g_b)
#define GB_SQZBUF  ((uint8_t *)g_b + 200)

// NW-4 fix: cbd writes its output into g_b while still reading random bytes
// from g_b. Reading from the END of g_b means the writes never catch up.
// keccak always writes 136 bytes, so squeeze elsewhere first, then copy up.
#define GB_CBD2_BUF ((uint8_t *)g_b + 384)   // 128 bytes: 384..511
#define GB_CBD3_BUF ((uint8_t *)g_b + 320)   // 192 bytes: 320..511

// Temporary K_prime storage during kem_dec so it doesn't sit on the stack
// while enc_verify (deep call chain) is running.
static uint8_t g_kem_tmp[32];
// NW-11 fix: m' and r' live here, not on the stack (the stack was overflowing).
static uint8_t g_m_prime[32];
static uint8_t g_r_prime[32];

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

// NW-10 fix: signed 16x16 -> 32 multiply that always takes the same time.
// avr-gcc's own helper (__mulhisi3) takes a different path for negative numbers.
// This is the standard AVR sequence (Atmel app note AVR201): no skips, no branches.
static inline int32_t mul16(int16_t a, int16_t b) {
#ifdef __AVR__
    int32_t r;
    uint8_t zero;
    __asm__ volatile(
        "clr   %1"       "\n\t"
        "muls  %B2, %B3" "\n\t"
        "movw  %C0, r0"  "\n\t"
        "mul   %A2, %A3" "\n\t"
        "movw  %A0, r0"  "\n\t"
        "mulsu %B2, %A3" "\n\t"
        "sbc   %D0, %1"  "\n\t"
        "add   %B0, r0"  "\n\t"
        "adc   %C0, r1"  "\n\t"
        "adc   %D0, %1"  "\n\t"
        "mulsu %B3, %A2" "\n\t"
        "sbc   %D0, %1"  "\n\t"
        "add   %B0, r0"  "\n\t"
        "adc   %C0, r1"  "\n\t"
        "adc   %D0, %1"  "\n\t"
        "clr   r1"
        : "=&r" (r), "=&r" (zero)
        : "a" (a), "a" (b)
        : "r0");
    return r;
#else
    return (int32_t)a * b;      // PC test builds
#endif
}

static int16_t mont_red(int32_t a) {
    int16_t t = (int16_t)((int16_t)a * QINV);
    return (int16_t)((a - mul16(t, K512_Q)) >> 16);
}

static int16_t barr_red(int16_t a) {
    const int16_t v = 20159;
    // FIX (backported from new-work, 2026-08-30, Problem NW-3): `(1 << 25)`
    // is an `int` literal. On a PC (32-bit int) that is 33554432, correct.
    // On AVR (16-bit int) a shift count >= the type width is undefined
    // behaviour, and avr-gcc silently constant-folds it to 0 (verified by
    // disassembling this exact expression compiled for atmega328p). With
    // the bias silently zeroed, this function barely reduces negative
    // inputs at all (e.g. barr_red(-1) came back as 3328 instead of -1).
    // Cast the literal to int32_t before shifting so both platforms compute
    // the same 33554432 bias.
    int16_t t = (int16_t)((mul16(v, a) + ((int32_t)1 << 25)) >> 26);
    return a - t * K512_Q;
}

static int16_t fqmul(int16_t a, int16_t b) { return mont_red(mul16(a, b)); }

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
// BASEMUL ACCUMULATE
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

static void poly_from_pgm(int16_t r[256], const uint8_t *pgm) {
    for (int i = 0; i < 128; i++) {
        uint8_t b0 = pgm_read_byte(pgm + 3*i);
        uint8_t b1 = pgm_read_byte(pgm + 3*i+1);
        uint8_t b2 = pgm_read_byte(pgm + 3*i+2);
        r[2*i]   = (int16_t)((uint16_t)b0 | ((uint16_t)(b1 & 0x0F) << 8));
        r[2*i+1] = (int16_t)((uint16_t)(b1 >> 4) | ((uint16_t)b2 << 4));
    }
}

static void poly_frommsg(int16_t r[256], const uint8_t msg[32]) {
    for (int i = 0; i < 32; i++)
        for (int j = 0; j < 8; j++) {
            // NW-9 fix: no branch on a secret bit. mask is 0x0000 or 0xFFFF.
            int16_t mask = (int16_t)(0u - ((msg[i] >> j) & 1u));
            r[8*i+j] = mask & (int16_t)((K512_Q + 1) / 2);
        }
}

// FIX (backported from new-work, 2026-08-30, Problem NW-2): the original
// cast `(uint16_t)r[8*i+j]` corrupts the decode whenever poly_reduce
// (Barrett) hands back a NEGATIVE centered representative (e.g. -1664
// instead of the equivalent +1665). This is the same latent bug already
// fixed for ML-KEM-768/1024 (Problem Phase2-E) — it was assumed not to
// affect this file because its one fixed test happened not to trigger it.
// It does trigger, data-dependently: map to [0,q) first, same fix as 768/1024.
static void poly_tomsg(uint8_t msg[32], const int16_t r[256]) {
    for (int i = 0; i < 32; i++) {
        msg[i] = 0;
        for (int j = 0; j < 8; j++) {
            int16_t c = r[8*i+j];
            uint32_t t = (uint16_t)(c + ((c >> 15) & (int16_t)K512_Q));
            t = ((t << 1) + 1665) * 80635 >> 28;
            msg[i] |= (uint8_t)((t & 1) << j);
        }
    }
}

// ============================================================
// COMPRESSION / DECOMPRESSION (same as Method 4)
// ============================================================

static uint16_t to_pos(int16_t x) {
    return (uint16_t)(x + ((x >> 15) & (int16_t)K512_Q));
}

// NW-8 fix: compression without "/ q". AVR has no divide instruction, and the
// software divide takes data-dependent time. Same result as
// round(x * 2^d / q) mod 2^d, for x in [0, q), using multiply + shift.
__attribute__((noinline)) static uint16_t compress10(uint16_t x) {
    return (uint16_t)(((((uint64_t)x << 10) + 1665) * 1290167) >> 32) & 0x3FF;
}
__attribute__((noinline)) static uint8_t compress4(uint16_t x) {
    return (uint8_t)(((((uint32_t)x << 4) + 1665) * 80635) >> 28) & 0xF;
}

// Write compressed u poly to EEPROM (enc path)
static void compress_u_to_eeprom(const int16_t r[256], int eeprom_base) {
    for (int i = 0; i < 64; i++) {
        uint16_t t[4];
        for (int j = 0; j < 4; j++) {
            uint16_t u = to_pos(r[4*i+j]);
            t[j] = compress10(u);
        }
        uint8_t b[5];
        b[0] = (uint8_t)( t[0]);
        b[1] = (uint8_t)((t[0] >> 8) | (t[1] << 2));
        b[2] = (uint8_t)((t[1] >> 6) | (t[2] << 4));
        b[3] = (uint8_t)((t[2] >> 4) | (t[3] << 6));
        b[4] = (uint8_t)( t[3] >> 2);
        for (int k = 0; k < 5; k++)
            eeprom_update_byte((uint8_t *)(uintptr_t)(eeprom_base + 5*i + k), b[k]);
    }
}

// Compare compressed u poly with EEPROM (verify path — no write)
static void compress_u_verify(const int16_t r[256], int eeprom_base, uint8_t *diff) {
    for (int i = 0; i < 64; i++) {
        uint16_t t[4];
        for (int j = 0; j < 4; j++) {
            uint16_t u = to_pos(r[4*i+j]);
            t[j] = compress10(u);
        }
        uint8_t b[5];
        b[0] = (uint8_t)( t[0]);
        b[1] = (uint8_t)((t[0] >> 8) | (t[1] << 2));
        b[2] = (uint8_t)((t[1] >> 6) | (t[2] << 4));
        b[3] = (uint8_t)((t[2] >> 4) | (t[3] << 6));
        b[4] = (uint8_t)( t[3] >> 2);
        for (int k = 0; k < 5; k++) {
            uint8_t e = eeprom_read_byte((uint8_t *)(uintptr_t)(eeprom_base + 5*i + k));
            *diff |= (e ^ b[k]);   // constant-time: accumulate all differences
        }
    }
}

// Write compressed v poly to EEPROM (enc path)
static void compress_v_to_eeprom(const int16_t r[256], int eeprom_base) {
    for (int i = 0; i < 128; i++) {
        uint16_t u0 = to_pos(r[2*i]);
        uint16_t u1 = to_pos(r[2*i+1]);
        uint8_t t0 = compress4(u0);
        uint8_t t1 = compress4(u1);
        eeprom_update_byte((uint8_t *)(uintptr_t)(eeprom_base + i), (uint8_t)(t0 | (t1 << 4)));
    }
}

// Compare compressed v poly with EEPROM (verify path — no write)
static void compress_v_verify(const int16_t r[256], int eeprom_base, uint8_t *diff) {
    for (int i = 0; i < 128; i++) {
        uint16_t u0 = to_pos(r[2*i]);
        uint16_t u1 = to_pos(r[2*i+1]);
        uint8_t t0 = compress4(u0);
        uint8_t t1 = compress4(u1);
        uint8_t e = eeprom_read_byte((uint8_t *)(uintptr_t)(eeprom_base + i));
        *diff |= (e ^ (uint8_t)(t0 | (t1 << 4)));
    }
}

// Decompress 10-bit EEPROM → poly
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

// Decompress 4-bit EEPROM → poly
static void decomp_v_eeprom(int16_t r[256]) {
    for (int j = 0; j < 128; j++) {
        uint8_t b = eeprom_read_byte((uint8_t *)(uintptr_t)(640 + j));
        r[2*j]   = (int16_t)(((uint16_t)(b & 0xF) * K512_Q + 8) >> 4);
        r[2*j+1] = (int16_t)(((uint16_t)(b >>  4) * K512_Q + 8) >> 4);
    }
}

// ============================================================
// CBD SAMPLING (in-place into g_b)
// ============================================================

static void cbd3_inplace(void) {
    uint8_t *buf = GB_CBD3_BUF;
    int16_t *r   = g_b;
    for (int i = 0; i < 64; i++) {
        uint32_t t = (uint32_t)buf[3*i]
                   | ((uint32_t)buf[3*i+1] << 8)
                   | ((uint32_t)buf[3*i+2] << 16);
        for (int j = 0; j < 4; j++) {
            uint8_t g = (uint8_t)((t >> (6*j)) & 0x3F);
            int16_t a = __builtin_popcount(g & 0x07);
            int16_t bv = __builtin_popcount(g >> 3);
            r[4*i+j] = a - bv;
        }
    }
}

static void cbd2_inplace(void) {
    uint8_t *buf = GB_CBD2_BUF;
    int16_t *r   = g_b;
    for (int i = 0; i < 64; i++) {
        uint16_t t = (uint16_t)buf[2*i] | ((uint16_t)buf[2*i+1] << 8);
        for (int j = 0; j < 4; j++) {
            uint8_t g = (uint8_t)((t >> (4*j)) & 0xF);
            int16_t a = __builtin_popcount(g & 0x3);
            int16_t bv = __builtin_popcount(g >> 2);
            r[4*i+j] = a - bv;
        }
    }
}

// ============================================================
// GEN_MATRIX: generate A^T[row][col] into g_a
// STACK: uses g_a[0..16] (as uint8_t, 34B) as extseed scratch — no stack array.
//   g_a is overwritten by the rejection loop anyway, so using it briefly
//   for extseed before filling it with poly coefficients is safe.
// ============================================================
// The caller has already put the 34-byte XOF input at the start of g_a.
static void sample_matrix_poly(void) {
    uint8_t *extseed = (uint8_t *)g_a;
    // absorb reads extseed[0..33] → writes to GB_KECCAK (g_b[0..199]). No overlap.
    keccak_absorb_raw(GB_KECCAK, SHAKE128_RATE, extseed, 34, 0x1F);
    // Rejection loop overwrites g_a[0..255] — extseed area gone, but not needed. ✓

    int ctr = 0;
    while (ctr < 256) {
        keccak_squeeze_raw(GB_SQZBUF, 1, GB_KECCAK, SHAKE128_RATE);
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

static void gen_matrix_poly(uint8_t row, uint8_t col, const uint8_t *pub_seed_pgm) {
    uint8_t *extseed = (uint8_t *)g_a;   // first 34 bytes of g_a as scratch
    for (uint8_t k = 0; k < 32; k++) extseed[k] = pgm_read_byte(pub_seed_pgm + k);
    extseed[32] = row;
    extseed[33] = col;
    sample_matrix_poly();
}

// ============================================================
// GEN NOISE POLYNOMIALS into g_b
// ============================================================

// For gen_sp/ep: extkey stored in GB_SQZBUF (g_b+200) — no stack array.
// absorb reads from g_b[200..232], writes to g_b[0..199]. No overlap.
// Squeeze then overwrites g_b[200+], which is fine (extkey no longer needed).
static void gen_sp_poly(const uint8_t sigma[32], uint8_t nonce) {
    uint8_t *extkey = GB_SQZBUF;   // 33 bytes at g_b+200 (BSS)
    memcpy(extkey, sigma, 32);
    extkey[32] = nonce;
    keccak_absorb_raw(GB_KECCAK, SHAKE256_RATE, extkey, 33, 0x1F);
    keccak_squeeze_raw(GB_CBD3_BUF, 1, GB_KECCAK, SHAKE256_RATE);   // bytes 0..135
    keccak_squeeze_raw((uint8_t *)g_b, 1, GB_KECCAK, SHAKE256_RATE);
    memcpy(GB_CBD3_BUF + 136, g_b, 56);                             // bytes 136..191
    cbd3_inplace();
}

static void gen_ep_poly(const uint8_t sigma[32], uint8_t nonce) {
    uint8_t *extkey = GB_SQZBUF;   // 33 bytes at g_b+200 (BSS)
    memcpy(extkey, sigma, 32);
    extkey[32] = nonce;
    keccak_absorb_raw(GB_KECCAK, SHAKE256_RATE, extkey, 33, 0x1F);
    keccak_squeeze_raw((uint8_t *)g_b, 1, GB_KECCAK, SHAKE256_RATE);
    memcpy(GB_CBD2_BUF, g_b, 128);
    cbd2_inplace();
}

// ============================================================
// WRITE PRECOMPUTED CIPHERTEXT TO EEPROM (test helper)
// ============================================================
void k512_ct_to_eeprom(const uint8_t *ct) {
    for (int i = 0; i < K512_CT_BYTES; i++)
        eeprom_update_byte((uint8_t *)(uintptr_t)i, ct[i]);
}

// ============================================================
// INDCPA ENCRYPTION (streaming, 1 poly at a time)
// NO seed[] on stack — reads pub_seed from PROGMEM via gen_matrix_poly.
// ============================================================
void k512_stream_enc(const uint8_t *pk_pgm,
                     const uint8_t msg[K512_MSG_BYTES],
                     const uint8_t coins[K512_SYMBYTES]) {
    int i, j;
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K512_K * K512_POLYBYTES);

    for (i = 0; i < K512_K; i++) {
        memset(g_c, 0, sizeof(g_c));
        for (j = 0; j < K512_K; j++) {
            gen_matrix_poly((uint8_t)i, (uint8_t)j, pub_seed_pgm);
            gen_sp_poly(coins, (uint8_t)j);
            ntt_fwd(g_b); poly_reduce(g_b);
            basemul_acc(g_c, g_a, g_b);
        }
        poly_reduce(g_c); ntt_inv(g_c);
        gen_ep_poly(coins, (uint8_t)(K512_K + i));
        for (j = 0; j < 256; j++) g_c[j] += g_b[j];
        poly_reduce(g_c);
        compress_u_to_eeprom(g_c, i * 320);
    }

    memset(g_c, 0, sizeof(g_c));
    for (j = 0; j < K512_K; j++) {
        poly_from_pgm(g_a, pk_pgm + (uint16_t)((unsigned int)j * K512_POLYBYTES));
        gen_sp_poly(coins, (uint8_t)j);
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    gen_ep_poly(coins, (uint8_t)(2 * K512_K));
    for (j = 0; j < 256; j++) g_c[j] += g_b[j];
    poly_frommsg(g_a, msg);
    for (j = 0; j < 256; j++) g_c[j] += g_a[j];
    poly_reduce(g_c);
    compress_v_to_eeprom(g_c, 640);
}

// ============================================================
// INDCPA DECRYPTION (streaming)
// ============================================================
void k512_stream_dec(const uint8_t *sk_pgm, uint8_t m_out[K512_MSG_BYTES]) {
    int i;
    memset(g_c, 0, sizeof(g_c));
    for (i = 0; i < K512_K; i++) {
        decomp_u_eeprom(g_b, i);
        ntt_fwd(g_b); poly_reduce(g_b);
        poly_from_pgm(g_a, sk_pgm + (uint16_t)((unsigned int)i * K512_POLYBYTES));
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    decomp_v_eeprom(g_b);
    for (i = 0; i < 256; i++) g_c[i] = g_b[i] - g_c[i];
    poly_reduce(g_c);
    poly_tomsg(m_out, g_c);
}

// ============================================================
// ENC-VERIFY: same as enc but COMPARES with EEPROM (no write).
// Used for FO re-encryption check in kem_dec.
// Returns 0 if all ct bytes match, non-zero if any byte differs.
// Constant-time: all 768 bytes are always compared.
// ============================================================
static uint8_t k512_stream_enc_verify(const uint8_t *pk_pgm,
                                      const uint8_t msg[K512_MSG_BYTES],
                                      const uint8_t coins[K512_SYMBYTES]) {
    uint8_t diff = 0;
    int i, j;
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K512_K * K512_POLYBYTES);

    for (i = 0; i < K512_K; i++) {
        memset(g_c, 0, sizeof(g_c));
        for (j = 0; j < K512_K; j++) {
            gen_matrix_poly((uint8_t)i, (uint8_t)j, pub_seed_pgm);
            gen_sp_poly(coins, (uint8_t)j);
            ntt_fwd(g_b); poly_reduce(g_b);
            basemul_acc(g_c, g_a, g_b);
        }
        poly_reduce(g_c); ntt_inv(g_c);
        gen_ep_poly(coins, (uint8_t)(K512_K + i));
        for (j = 0; j < 256; j++) g_c[j] += g_b[j];
        poly_reduce(g_c);
        compress_u_verify(g_c, i * 320, &diff);
    }

    memset(g_c, 0, sizeof(g_c));
    for (j = 0; j < K512_K; j++) {
        poly_from_pgm(g_a, pk_pgm + (uint16_t)((unsigned int)j * K512_POLYBYTES));
        gen_sp_poly(coins, (uint8_t)j);
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    gen_ep_poly(coins, (uint8_t)(2 * K512_K));
    for (j = 0; j < 256; j++) g_c[j] += g_b[j];
    poly_frommsg(g_a, msg);
    for (j = 0; j < 256; j++) g_c[j] += g_a[j];
    poly_reduce(g_c);
    compress_v_verify(g_c, 640, &diff);

    return diff;
}

// ============================================================
// G FUNCTION: SHA3-512(m || H(pk)) → K (32B) and r (32B)
// Uses g_b as keccak state, g_c as 64-byte input scratch.
// No stack-local keccak state (saves 200B of stack).
// ============================================================
static void g_hash(const uint8_t m[32], const uint8_t *H_pk_pgm,
                   uint8_t K_out[32], uint8_t r_out[32]) {
    uint8_t *inp = (uint8_t *)g_c;
    int k;
    memcpy(inp, m, 32);
    for (k = 0; k < 32; k++) inp[32 + k] = pgm_read_byte(H_pk_pgm + k);

    // SHA3-512: rate=72, domain=0x06, input 64B (< rate, one block)
    keccak_absorb_raw(GB_KECCAK, SHA3_512_RATE, inp, 64, 0x06);
    // Squeeze 1 block (72B) — first 64B = K||r
    keccak_squeeze_raw(GB_SQZBUF, 1, GB_KECCAK, SHA3_512_RATE);
    memcpy(K_out, GB_SQZBUF,      32);
    memcpy(r_out, GB_SQZBUF + 32, 32);
}

// NW-7 fix: FIPS 203 reject key = SHAKE256(z || c).
// Bytes are XORed straight into the keccak state (g_b), so no buffer is needed.
// "squeeze onto itself" is just one keccak permutation.
static void absorb_byte(uint8_t b, uint8_t *pos) {
    uint8_t *s = (uint8_t *)g_b;
    s[(*pos)++] ^= b;
    if (*pos == SHAKE256_RATE) {
        keccak_squeeze_raw(s, 1, GB_KECCAK, SHAKE256_RATE);
        *pos = 0;
    }
}
static void rejection_key(const uint8_t *z_pgm, uint8_t K_out[32]) {
    uint8_t *s = (uint8_t *)g_b;
    uint8_t pos = 0;
    memset(s, 0, 200);
    for (uint8_t i = 0; i < 32; i++) absorb_byte(pgm_read_byte(z_pgm + i), &pos);
    for (uint16_t i = 0; i < K512_CT_BYTES; i++)          // c is in EEPROM
        absorb_byte(eeprom_read_byte((uint8_t *)(uintptr_t)i), &pos);
    s[pos] ^= 0x1F;                    // SHAKE padding
    s[SHAKE256_RATE - 1] ^= 0x80;
    keccak_squeeze_raw(s, 1, GB_KECCAK, SHAKE256_RATE);
    memcpy(K_out, s, 32);
}

// ============================================================
// PUBLIC: KEM ENCRYPT
//   m (32B) — random seed (use hardware RNG in production)
//   Derives r = G(m||H(pk))[32..63], encrypts m with r.
//   Writes ct to EEPROM. Returns K = G(m||H(pk))[0..31].
// ============================================================
void k512_kem_enc(const uint8_t *pk_pgm,
                  const uint8_t *H_pk_pgm,
                  const uint8_t m[K512_SYMBYTES],
                  uint8_t K_out[K512_SYMBYTES]) {
    g_hash(m, H_pk_pgm, K_out, g_kem_tmp);      // coins -> g_kem_tmp
    k512_stream_enc(pk_pgm, m, g_kem_tmp);
    // r is no longer needed; K_out already holds the shared secret
}

// ============================================================
// PUBLIC: KEM DECRYPT (Fujisaki-Okamoto transform)
//   Reads ct from EEPROM. Decrypts → m'. Re-derives K'||r' = G(m'||H(pk)).
//   Re-encrypts m' with r' and compares byte-by-byte with EEPROM ct.
//   If ct matches: K_out = K' (correct shared secret).
//   If ct tampered: K_out = SHA3-256(z) (implicit rejection — unpredictable).
//   Returns 0 on success (ct valid), 1 if ct was tampered.
//
// STACK PEAK: ~233B (< 254B available on UNO)
// ============================================================
// Stack analysis (with all BSS optimizations):
//   m_prime[32] + r_prime[32] + diff[1] + frame ≈ 70B (kem_dec frame)
//   + enc_verify frame (7B) + gen_matrix_poly (14B) + squeeze (6B) + f1600 (76B)
//   Peak ≈ 173B — fits in the ~220B available after BSS optimizations.
uint8_t k512_kem_dec(const uint8_t *sk_pgm,
                     const uint8_t *pk_pgm,
                     const uint8_t *H_pk_pgm,
                     const uint8_t *z_pgm,
                     uint8_t K_out[K512_SYMBYTES]) {
    // K_prime goes into g_kem_tmp (BSS) — not on stack — saves 32B peak.

    // Step 1: decrypt ciphertext from EEPROM → m'
    k512_stream_dec(sk_pgm, g_m_prime);

    // Step 2: re-derive K' (→ g_kem_tmp) and r' = G(m' || H(pk))
    g_hash(g_m_prime, H_pk_pgm, g_kem_tmp, g_r_prime);

    // Step 3: re-encrypt m' with r', compare with EEPROM ct byte-by-byte
    uint8_t diff = k512_stream_enc_verify(pk_pgm, g_m_prime, g_r_prime);

    // NW-1 fix: always do the same work, then pick the key without a branch.
    rejection_key(z_pgm, g_r_prime);
    uint8_t bad = diff;                    // fold: bad = 1 if diff != 0
    bad |= (uint8_t)(bad >> 4);
    bad |= (uint8_t)(bad >> 2);
    bad |= (uint8_t)(bad >> 1);
    bad &= 1;
    uint8_t mask = (uint8_t)(0u - bad);    // 0x00 keep K', 0xFF reject
    for (uint8_t i = 0; i < 32; i++)
        K_out[i] = (uint8_t)((g_kem_tmp[i] & (uint8_t)~mask) | (g_r_prime[i] & mask));
    return bad;
}

#include "k512_keygen_body.h"
#include "k512_decaps_body.h"
