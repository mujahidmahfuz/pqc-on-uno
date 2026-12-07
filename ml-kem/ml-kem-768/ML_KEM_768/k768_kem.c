// k768_kem.c — ML-KEM-768 (FIPS 203, K=3) streaming KEM for Arduino UNO R3
//
// Architecture: same as method5 (k512_kem.c) but K=3.
// New problem: ct=1088B > EEPROM(1024B). Fix: last 64B in g_ct_ovf (BSS).
// ETA1=2 for K=3 — sp uses CBD2, NOT CBD3 like K=2.

#include <stdint.h>
#include <string.h>
#include <avr/pgmspace.h>
#include <avr/eeprom.h>
#include "k768_kem.h"
#include "fips202.h"

// ============================================================
// GLOBAL BUFFERS
// ============================================================
static int16_t g_a[256];   // matrix poly / scratch
static int16_t g_b[256];   // noise poly / keccak workspace (512B total)
static int16_t g_c[256];   // accumulator

// g_b dual-use:
//   bytes   0..199: keccak state (uint64_t[25])
//   bytes 200..511: squeeze output buffer / extkey scratch
//   bytes 200..247: also used by keccak_f1600 as bc[]/t scratch (buffer trick)
#define GB_KECCAK  ((uint64_t *)g_b)
#define GB_SQZBUF  ((uint8_t *)g_b + 200)

// NW-4 fix: cbd writes its output into g_b while still reading random bytes
// from g_b. Reading from the END of g_b means the writes never catch up.
// keccak always writes 136 bytes, so squeeze elsewhere first, then copy up.
#define GB_CBD2_BUF ((uint8_t *)g_b + 384)   // 128 bytes: 384..511

// ct overflow: last 64B of ct that don't fit in EEPROM
// EEPROM[960..1023] = v[0..63], g_ct_ovf[0..63] = v[64..127]
uint8_t g_ct_ovf[K768_CT_OVF_BYTES];

// K_prime, m', r' during kem_dec — all in BSS to avoid ~96B stack cost
static uint8_t g_kem_tmp[32];   // K'
uint8_t g_m_prime[32];          // m' (decrypted plaintext for FO check)
static uint8_t g_r_prime[32];   // r' (re-derived coins for FO re-enc)

// ============================================================
// NTT TWIDDLE FACTORS IN FLASH (same as Kyber-512, n=256 same)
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
    return (int16_t)((a - mul16(t, K768_Q)) >> 16);
}

static int16_t barr_red(int16_t a) {
    const int16_t v = 20159;
    int16_t t = (int16_t)((mul16(v, a) + ((int32_t)1 << 25)) >> 26);  // NW-3: int is 16-bit on AVR
    return a - t * K768_Q;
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
// BASEMUL ACCUMULATE (pointwise NTT multiply + add to accumulator)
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

// Read 12-bit-packed poly from PROGMEM into r[256]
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
            r[8*i+j] = mask & (int16_t)((K768_Q + 1) / 2);
        }
}

static void poly_tomsg(uint8_t msg[32], const int16_t r[256]) {
    for (int i = 0; i < 32; i++) {
        msg[i] = 0;
        for (int j = 0; j < 8; j++) {
            // poly_reduce leaves coeffs centered [-q/2, q/2]; map to [0,q) first,
            // else negatives decode to the wrong bit. (Reference does the same.)
            int16_t c = r[8*i+j];
            uint32_t t = (uint16_t)(c + ((c >> 15) & (int16_t)K768_Q));
            t = ((t << 1) + 1665) * 80635 >> 28;
            msg[i] |= (uint8_t)((t & 1) << j);
        }
    }
}

// ============================================================
// COMPRESSION (EEPROM WRITE PATH)
// ============================================================

static uint16_t to_pos(int16_t x) {
    return (uint16_t)(x + ((x >> 15) & (int16_t)K768_Q));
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

// Compress u[i] poly (10 bits/coeff, 320B) to EEPROM at eeprom_base
// Scalars (not arrays) so compiler keeps t0-t3 in registers — saves 13B of stack
static void compress_u_to_eeprom(const int16_t r[256], int eeprom_base) {
    for (int i = 0; i < 64; i++) {
        uint16_t t0 = compress10(to_pos(r[4*i+0]));
        uint16_t t1 = compress10(to_pos(r[4*i+1]));
        uint16_t t2 = compress10(to_pos(r[4*i+2]));
        uint16_t t3 = compress10(to_pos(r[4*i+3]));
        eeprom_update_byte((uint8_t *)(uintptr_t)(eeprom_base + 5*i + 0), (uint8_t)( t0));
        eeprom_update_byte((uint8_t *)(uintptr_t)(eeprom_base + 5*i + 1), (uint8_t)((t0 >> 8) | (t1 << 2)));
        eeprom_update_byte((uint8_t *)(uintptr_t)(eeprom_base + 5*i + 2), (uint8_t)((t1 >> 6) | (t2 << 4)));
        eeprom_update_byte((uint8_t *)(uintptr_t)(eeprom_base + 5*i + 3), (uint8_t)((t2 >> 4) | (t3 << 6)));
        eeprom_update_byte((uint8_t *)(uintptr_t)(eeprom_base + 5*i + 4), (uint8_t)( t3 >> 2));
    }
}

// Compress v poly (4 bits/coeff, 128B total):
//   first 64B (coeffs 0..127) → EEPROM[960..1023]
//   last  64B (coeffs 128..255) → g_ct_ovf[0..63]
static void compress_v_split(const int16_t r[256]) {
    // First half: EEPROM[960..1023]
    for (int i = 0; i < 64; i++) {
        uint16_t u0 = to_pos(r[2*i]);
        uint16_t u1 = to_pos(r[2*i+1]);
        uint8_t t0 = compress4(u0);
        uint8_t t1 = compress4(u1);
        eeprom_update_byte((uint8_t *)(uintptr_t)(960 + i), (uint8_t)(t0 | (t1 << 4)));
    }
    // Second half: g_ct_ovf[0..63]
    for (int i = 0; i < 64; i++) {
        uint16_t u0 = to_pos(r[128 + 2*i]);
        uint16_t u1 = to_pos(r[128 + 2*i + 1]);
        uint8_t t0 = compress4(u0);
        uint8_t t1 = compress4(u1);
        g_ct_ovf[i] = (uint8_t)(t0 | (t1 << 4));
    }
}

// ============================================================
// COMPRESSION (VERIFY PATH — compare, no write)
// ============================================================

// Scalars (not arrays) so compiler keeps t0-t3 in registers — saves 13B of stack
static void compress_u_verify(const int16_t r[256], int eeprom_base, uint8_t *diff) {
    for (int i = 0; i < 64; i++) {
        uint16_t t0 = compress10(to_pos(r[4*i+0]));
        uint16_t t1 = compress10(to_pos(r[4*i+1]));
        uint16_t t2 = compress10(to_pos(r[4*i+2]));
        uint16_t t3 = compress10(to_pos(r[4*i+3]));
        *diff |= eeprom_read_byte((uint8_t *)(uintptr_t)(eeprom_base + 5*i + 0)) ^ (uint8_t)( t0);
        *diff |= eeprom_read_byte((uint8_t *)(uintptr_t)(eeprom_base + 5*i + 1)) ^ (uint8_t)((t0 >> 8) | (t1 << 2));
        *diff |= eeprom_read_byte((uint8_t *)(uintptr_t)(eeprom_base + 5*i + 2)) ^ (uint8_t)((t1 >> 6) | (t2 << 4));
        *diff |= eeprom_read_byte((uint8_t *)(uintptr_t)(eeprom_base + 5*i + 3)) ^ (uint8_t)((t2 >> 4) | (t3 << 6));
        *diff |= eeprom_read_byte((uint8_t *)(uintptr_t)(eeprom_base + 5*i + 4)) ^ (uint8_t)( t3 >> 2);
    }
}

static void compress_v_verify(const int16_t r[256], uint8_t *diff) {
    // First half: compare with EEPROM[960..1023]
    for (int i = 0; i < 64; i++) {
        uint16_t u0 = to_pos(r[2*i]);
        uint16_t u1 = to_pos(r[2*i+1]);
        uint8_t t0 = compress4(u0);
        uint8_t t1 = compress4(u1);
        uint8_t e = eeprom_read_byte((uint8_t *)(uintptr_t)(960 + i));
        *diff |= (e ^ (uint8_t)(t0 | (t1 << 4)));
    }
    // Second half: compare with g_ct_ovf[0..63]
    for (int i = 0; i < 64; i++) {
        uint16_t u0 = to_pos(r[128 + 2*i]);
        uint16_t u1 = to_pos(r[128 + 2*i + 1]);
        uint8_t t0 = compress4(u0);
        uint8_t t1 = compress4(u1);
        *diff |= (g_ct_ovf[i] ^ (uint8_t)(t0 | (t1 << 4)));
    }
}

// ============================================================
// DECOMPRESSION (DEC PATH)
// ============================================================

// Decompress u[poly_idx] (10-bit EEPROM) into r[256]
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
        r[4*j]   = (int16_t)(((uint32_t)t0 * K768_Q + 512) >> 10);
        r[4*j+1] = (int16_t)(((uint32_t)t1 * K768_Q + 512) >> 10);
        r[4*j+2] = (int16_t)(((uint32_t)t2 * K768_Q + 512) >> 10);
        r[4*j+3] = (int16_t)(((uint32_t)t3 * K768_Q + 512) >> 10);
    }
}

// Decompress v (4-bit split):
//   EEPROM[960..1023] → coeffs 0..127
//   g_ct_ovf[0..63]   → coeffs 128..255
static void decomp_v_split(int16_t r[256]) {
    // First 128 coefficients from EEPROM
    for (int j = 0; j < 64; j++) {
        uint8_t b = eeprom_read_byte((uint8_t *)(uintptr_t)(960 + j));
        r[2*j]   = (int16_t)(((uint16_t)(b & 0xF) * K768_Q + 8) >> 4);
        r[2*j+1] = (int16_t)(((uint16_t)(b >>  4) * K768_Q + 8) >> 4);
    }
    // Last 128 coefficients from g_ct_ovf
    for (int j = 0; j < 64; j++) {
        uint8_t b = g_ct_ovf[j];
        r[128 + 2*j]   = (int16_t)(((uint16_t)(b & 0xF) * K768_Q + 8) >> 4);
        r[128 + 2*j+1] = (int16_t)(((uint16_t)(b >>  4) * K768_Q + 8) >> 4);
    }
}

// ============================================================
// CBD SAMPLING — both ETA1=2 and ETA2=2 use CBD2 for K=3
// ============================================================

// CBD2: reads 128B from GB_SQZBUF, writes 256 coeffs to g_b
static void cbd2_inplace(void) {
    uint8_t *buf = GB_CBD2_BUF;
    int16_t *r   = g_b;
    for (int i = 0; i < 64; i++) {
        uint16_t t = (uint16_t)buf[2*i] | ((uint16_t)buf[2*i+1] << 8);
        for (int j = 0; j < 4; j++) {
            uint8_t g = (uint8_t)((t >> (4*j)) & 0xF);
            int16_t a  = __builtin_popcount(g & 0x3);
            int16_t bv = __builtin_popcount(g >> 2);
            r[4*i+j] = a - bv;
        }
    }
}

// ============================================================
// GENERATE MATRIX POLY A^T[row][col] into g_a
// Uses g_a[0..16] as extseed scratch (same trick as method5).
// ============================================================
static void gen_matrix_poly(uint8_t row, uint8_t col, const uint8_t *pub_seed_pgm) {
    uint8_t *extseed = (uint8_t *)g_a;
    int k;
    for (k = 0; k < 32; k++) extseed[k] = pgm_read_byte(pub_seed_pgm + k);
    extseed[32] = row;
    extseed[33] = col;
    keccak_absorb_raw(GB_KECCAK, SHAKE128_RATE, extseed, 34, 0x1F);
    int ctr = 0;
    while (ctr < 256) {
        keccak_squeeze_raw(GB_SQZBUF, 1, GB_KECCAK, SHAKE128_RATE);
        for (int i = 0; i + 2 < SHAKE128_RATE && ctr < 256; i += 3) {
            uint16_t v0 = (uint16_t)GB_SQZBUF[i]
                        | ((uint16_t)(GB_SQZBUF[i+1] & 0x0F) << 8);
            if (v0 < K768_Q) g_a[ctr++] = (int16_t)v0;
            if (ctr < 256) {
                uint16_t v1 = ((uint16_t)GB_SQZBUF[i+1] >> 4)
                            | ((uint16_t)GB_SQZBUF[i+2] << 4);
                if (v1 < K768_Q) g_a[ctr++] = (int16_t)v1;
            }
        }
    }
}

// ============================================================
// GENERATE NOISE POLYNOMIALS into g_b (both use CBD2 for K=3)
// extkey stored in GB_SQZBUF — no stack array (same trick as method5).
// ============================================================

// sp[nonce] with ETA1=2 → CBD2, 1 squeeze block (128B < 136B rate)
static void gen_sp_poly(const uint8_t sigma[32], uint8_t nonce) {
    uint8_t *extkey = GB_SQZBUF;
    memcpy(extkey, sigma, 32);
    extkey[32] = nonce;
    keccak_absorb_raw(GB_KECCAK, SHAKE256_RATE, extkey, 33, 0x1F);
    keccak_squeeze_raw((uint8_t *)g_b, 1, GB_KECCAK, SHAKE256_RATE);
    memcpy(GB_CBD2_BUF, g_b, 128);
    cbd2_inplace();
}

// ep[nonce] with ETA2=2 → CBD2, 1 squeeze block (same as sp for K=3)
static void gen_ep_poly(const uint8_t sigma[32], uint8_t nonce) {
    uint8_t *extkey = GB_SQZBUF;
    memcpy(extkey, sigma, 32);
    extkey[32] = nonce;
    keccak_absorb_raw(GB_KECCAK, SHAKE256_RATE, extkey, 33, 0x1F);
    keccak_squeeze_raw((uint8_t *)g_b, 1, GB_KECCAK, SHAKE256_RATE);
    memcpy(GB_CBD2_BUF, g_b, 128);
    cbd2_inplace();
}

// ============================================================
// WRITE PRECOMPUTED CIPHERTEXT TO EEPROM + g_ct_ovf (test helper)
// ============================================================
void k768_ct_to_eeprom(const uint8_t *ct) {
    for (int i = 0; i < K768_EEPROM_BYTES; i++)
        eeprom_update_byte((uint8_t *)(uintptr_t)i, ct[i]);
    for (int i = 0; i < K768_CT_OVF_BYTES; i++)
        g_ct_ovf[i] = ct[K768_EEPROM_BYTES + i];
}

// ============================================================
// INDCPA ENCRYPTION — streaming, 1 poly at a time
// Nonce sequence for K=3:
//   sp[0..2]: nonces 0,1,2
//   ep[0..2]: nonces K,K+1,K+2 = 3,4,5
//   epp:      nonce 2K = 6
// ============================================================
void k768_stream_enc(const uint8_t *pk_pgm,
                     const uint8_t msg[K768_MSG_BYTES],
                     const uint8_t coins[K768_SYMBYTES]) {
    int i, j;
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K768_K * K768_POLYBYTES);

    // Compute bp[i] = sum_j A^T[i][j] * sp[j] + ep[i], write to EEPROM
    for (i = 0; i < K768_K; i++) {
        memset(g_c, 0, sizeof(g_c));
        for (j = 0; j < K768_K; j++) {
            gen_matrix_poly((uint8_t)i, (uint8_t)j, pub_seed_pgm);
            gen_sp_poly(coins, (uint8_t)j);
            ntt_fwd(g_b); poly_reduce(g_b);
            basemul_acc(g_c, g_a, g_b);
        }
        poly_reduce(g_c); ntt_inv(g_c);
        gen_ep_poly(coins, (uint8_t)(K768_K + i));
        for (j = 0; j < 256; j++) g_c[j] += g_b[j];
        poly_reduce(g_c);
        compress_u_to_eeprom(g_c, i * 320);
    }

    // Compute v = pk^T * sp + epp + encode(msg), write to EEPROM + g_ct_ovf
    memset(g_c, 0, sizeof(g_c));
    for (j = 0; j < K768_K; j++) {
        poly_from_pgm(g_a, pk_pgm + (uint16_t)((unsigned int)j * K768_POLYBYTES));
        gen_sp_poly(coins, (uint8_t)j);
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    gen_ep_poly(coins, (uint8_t)(2 * K768_K));  // epp
    for (j = 0; j < 256; j++) g_c[j] += g_b[j];
    poly_frommsg(g_a, msg);
    for (j = 0; j < 256; j++) g_c[j] += g_a[j];
    poly_reduce(g_c);
    compress_v_split(g_c);
}

// ============================================================
// INDCPA DECRYPTION — streaming
// ============================================================
void k768_stream_dec(const uint8_t *sk_pgm, uint8_t m_out[K768_MSG_BYTES]) {
    int i;
    memset(g_c, 0, sizeof(g_c));
    for (i = 0; i < K768_K; i++) {
        decomp_u_eeprom(g_b, i);
        ntt_fwd(g_b); poly_reduce(g_b);
        poly_from_pgm(g_a, sk_pgm + (uint16_t)((unsigned int)i * K768_POLYBYTES));
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    decomp_v_split(g_b);
    for (i = 0; i < 256; i++) g_c[i] = g_b[i] - g_c[i];
    poly_reduce(g_c);
    poly_tomsg(m_out, g_c);
}

// ============================================================
// ENC-VERIFY — same as enc but compares with stored ct, no write.
// Returns 0 if all 1088 bytes match, non-zero if any differ.
// Constant-time: always checks all bytes.
// ============================================================
static uint8_t k768_stream_enc_verify(const uint8_t *pk_pgm,
                                      const uint8_t msg[K768_MSG_BYTES],
                                      const uint8_t coins[K768_SYMBYTES]) {
    uint8_t diff = 0;
    int i, j;
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K768_K * K768_POLYBYTES);

    for (i = 0; i < K768_K; i++) {
        memset(g_c, 0, sizeof(g_c));
        for (j = 0; j < K768_K; j++) {
            gen_matrix_poly((uint8_t)i, (uint8_t)j, pub_seed_pgm);
            gen_sp_poly(coins, (uint8_t)j);
            ntt_fwd(g_b); poly_reduce(g_b);
            basemul_acc(g_c, g_a, g_b);
        }
        poly_reduce(g_c); ntt_inv(g_c);
        gen_ep_poly(coins, (uint8_t)(K768_K + i));
        for (j = 0; j < 256; j++) g_c[j] += g_b[j];
        poly_reduce(g_c);
        compress_u_verify(g_c, i * 320, &diff);
    }

    memset(g_c, 0, sizeof(g_c));
    for (j = 0; j < K768_K; j++) {
        poly_from_pgm(g_a, pk_pgm + (uint16_t)((unsigned int)j * K768_POLYBYTES));
        gen_sp_poly(coins, (uint8_t)j);
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    gen_ep_poly(coins, (uint8_t)(2 * K768_K));
    for (j = 0; j < 256; j++) g_c[j] += g_b[j];
    poly_frommsg(g_a, msg);
    for (j = 0; j < 256; j++) g_c[j] += g_a[j];
    poly_reduce(g_c);
    compress_v_verify(g_c, &diff);

    return diff;
}

// ============================================================
// G FUNCTION: SHA3-512(m || H(pk)) → K_out (32B) and r_out (32B)
// Uses g_b as keccak state, g_c as 64-byte input scratch.
// ============================================================
static void g_hash(const uint8_t m[32], const uint8_t *H_pk_pgm,
                   uint8_t K_out[32], uint8_t r_out[32]) {
    uint8_t *inp = (uint8_t *)g_c;
    int k;
    memcpy(inp, m, 32);
    for (k = 0; k < 32; k++) inp[32 + k] = pgm_read_byte(H_pk_pgm + k);
    keccak_absorb_raw(GB_KECCAK, SHA3_512_RATE, inp, 64, 0x06);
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
    for (uint16_t i = 0; i < K768_EEPROM_BYTES; i++)      // c: EEPROM part
        absorb_byte(eeprom_read_byte((uint8_t *)(uintptr_t)i), &pos);
    for (uint8_t i = 0; i < K768_CT_OVF_BYTES; i++)       // c: RAM part
        absorb_byte(g_ct_ovf[i], &pos);
    s[pos] ^= 0x1F;                    // SHAKE padding
    s[SHAKE256_RATE - 1] ^= 0x80;
    keccak_squeeze_raw(s, 1, GB_KECCAK, SHAKE256_RATE);
    memcpy(K_out, s, 32);
}

// ============================================================
// PUBLIC: KEM ENC
// ============================================================
void k768_kem_enc(const uint8_t *pk_pgm,
                  const uint8_t *H_pk_pgm,
                  const uint8_t *m_pgm,
                  uint8_t K_out[K768_SYMBYTES]) {
    // m_pgm lives in PROGMEM; copy to g_m_prime (BSS, idle during enc) — 0 RAM cost
    uint8_t k;
    for (k = 0; k < 32; k++) g_m_prime[k] = pgm_read_byte(m_pgm + k);
    // r (coins) goes in g_kem_tmp — idle during enc, saves 32B of stack
    g_hash(g_m_prime, H_pk_pgm, K_out, g_kem_tmp);
    k768_stream_enc(pk_pgm, g_m_prime, g_kem_tmp);
}

// ============================================================
// PUBLIC: KEM DEC (Fujisaki-Okamoto transform)
// Returns 0 if ct valid, 1 if tampered.
// ============================================================
uint8_t k768_kem_dec(const uint8_t *sk_pgm,
                     const uint8_t *pk_pgm,
                     const uint8_t *H_pk_pgm,
                     const uint8_t *z_pgm,
                     uint8_t K_out[K768_SYMBYTES]) {
    // m_prime and r_prime are in BSS (g_m_prime, g_r_prime) — keeps ~64B off the stack

    // Step 1: decrypt ct → g_m_prime
    k768_stream_dec(sk_pgm, g_m_prime);

    // Step 2: re-derive K' (→ g_kem_tmp) and g_r_prime
    g_hash(g_m_prime, H_pk_pgm, g_kem_tmp, g_r_prime);

    // Step 3: re-encrypt g_m_prime with g_r_prime, compare with stored ct
    uint8_t diff = k768_stream_enc_verify(pk_pgm, g_m_prime, g_r_prime);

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
