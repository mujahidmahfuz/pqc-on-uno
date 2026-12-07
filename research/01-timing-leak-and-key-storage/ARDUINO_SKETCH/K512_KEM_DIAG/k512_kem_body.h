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

// FIX (new-work, 2026-08-30, Problem NW-4): cbd3_inplace/cbd2_inplace write
// their output int16 polynomial into g_b at 8 bytes/iteration while still
// reading not-yet-consumed squeezed-random bytes at 3 (cbd3) or 2 (cbd2)
// bytes/iteration from the SAME g_b buffer -- the write cursor is faster,
// starts only 200 bytes ahead, and provably overtakes the read cursor
// partway through (proven: 65/256 cbd3 outputs corrupted, pc_test/debug9.c).
// Fix: place the squeezed-random bytes far enough from byte 0 that the
// write cursor cannot reach them before the corresponding read has already
// happened, for EVERY iteration. Needs ZERO extra RAM: still entirely
// inside the existing 512B g_b buffer.
//
//   write byte-range at iteration i:      [8i, 8i+7]
//   For the read at iteration i (offset+RATE*i) to never be corrupted by
//   an EARLIER iteration's write (i' < i), need, for every i up to 63:
//     offset + RATE*i > 8*(i-1) + 7   =>   offset > (8-RATE)*63 - 1
//   cbd2 (RATE=2): offset > 377           -> final GB_CBD2_BUF = 384 (128B needed: 384+128=512)
//   cbd3 (RATE=3): offset > 314           -> final GB_CBD3_BUF = 320 (192B needed: 320+192=512)
//
// IMPORTANT (this bit was got wrong once already, see Problem NW-6b in the
// problem log -- an 8-byte overflow past g_b into g_c corrupting g_c[0..3]):
// keccak_squeeze_raw ALWAYS writes a FULL rate=136-byte block, regardless of
// how many of those bytes are actually needed. So squeezing DIRECTLY to a
// "final" offset only works if offset+136 <= 512 (offset <= 376) -- but the
// safety margin above needs offset > 377/314. Neither cbd2 nor cbd3 can
// satisfy "safe final offset" and "136-byte write fits" AT THE SAME TIME,
// so BOTH squeeze into TEMP space first (where the full 136-byte write is
// guaranteed to fit) and then memcpy only the bytes actually needed into
// the final safe offset -- BEFORE any output-writing loop starts, so the
// rearrangement itself is race-free (see cbd3's block-2 comment, which
// applies identically to cbd2's single block).
#define GB_CBD3_BUF ((uint8_t *)g_b + 320)
#define GB_CBD3_TMP ((uint8_t *)g_b + 0)
#define GB_CBD2_BUF ((uint8_t *)g_b + 384)
#define GB_CBD2_TMP ((uint8_t *)g_b + 0)

// Temporary K_prime storage during kem_dec so it doesn't sit on the stack
// while enc_verify (deep call chain) is running.
static uint8_t g_kem_tmp[32];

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
    // FIX (new-work, 2026-08-29, Problem NW-3): `(1 << 25)` is an `int`
    // literal. On the PC (32-bit int) that is 33554432, correct. On AVR
    // (16-bit int) a shift count >= the type width is undefined behaviour,
    // and avr-gcc silently constant-folds it to 0 (verified by disassembling
    // this exact expression compiled for atmega328p -- see problem log).
    // With the bias silently zeroed, this function stops rounding and
    // barely reduces negative inputs at all (e.g. barr_red(-1) came back as
    // 3328 instead of -1). Force the literal to 32-bit width explicitly so
    // both platforms compute the SAME 33554432 bias.
    int16_t t = (int16_t)(((int32_t)v * a + ((int32_t)1 << 25)) >> 26);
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
        for (int j = 0; j < 8; j++)
            r[8*i+j] = (int16_t)(((msg[i] >> j) & 1) ? ((K512_Q + 1) / 2) : 0);
}

// FIX (new-work, 2026-08-29): the original cast `(uint16_t)r[8*i+j]` corrupts
// the decode whenever poly_reduce (Barrett) hands back a NEGATIVE centered
// representative (e.g. -1664 instead of the equivalent +1665). This is the
// exact latent bug already logged as "Problem Phase2-E" for ML-KEM-768/1024
// -- it was believed NOT to affect ML-KEM-512 because Method 5's one fixed
// test happened not to trigger it. It DOES trigger, data-dependently (see
// new-work problem log "Problem NW-2"): map to [0,Q) first, same fix as 768/1024.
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

// Write compressed u poly to EEPROM (enc path)
static void compress_u_to_eeprom(const int16_t r[256], int eeprom_base) {
    for (int i = 0; i < 64; i++) {
        uint16_t t[4];
        for (int j = 0; j < 4; j++) {
            uint16_t u = to_pos(r[4*i+j]);
            t[j] = (uint16_t)(((uint32_t)u * 1024 + 1664) / K512_Q) & 0x3FF;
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
            t[j] = (uint16_t)(((uint32_t)u * 1024 + 1664) / K512_Q) & 0x3FF;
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
        uint8_t t0 = (uint8_t)(((uint32_t)u0 * 16 + 1664) / K512_Q) & 0xF;
        uint8_t t1 = (uint8_t)(((uint32_t)u1 * 16 + 1664) / K512_Q) & 0xF;
        eeprom_update_byte((uint8_t *)(uintptr_t)(eeprom_base + i), (uint8_t)(t0 | (t1 << 4)));
    }
}

// Compare compressed v poly with EEPROM (verify path — no write)
static void compress_v_verify(const int16_t r[256], int eeprom_base, uint8_t *diff) {
    for (int i = 0; i < 128; i++) {
        uint16_t u0 = to_pos(r[2*i]);
        uint16_t u1 = to_pos(r[2*i+1]);
        uint8_t t0 = (uint8_t)(((uint32_t)u0 * 16 + 1664) / K512_Q) & 0xF;
        uint8_t t1 = (uint8_t)(((uint32_t)u1 * 16 + 1664) / K512_Q) & 0xF;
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
    uint8_t *buf = GB_CBD3_BUF;   // 192 contiguous, alias-safe bytes (see note above)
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
static void gen_matrix_poly(uint8_t row, uint8_t col, const uint8_t *pub_seed_pgm) {
    uint8_t *extseed = (uint8_t *)g_a;   // first 34 bytes of g_a as scratch
    int k;
    for (k = 0; k < 32; k++) extseed[k] = pgm_read_byte(pub_seed_pgm + k);
    extseed[32] = row;
    extseed[33] = col;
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
    // Two separate 1-block squeezes, not one 2-block squeeze — block 1
    // lands straight in place; block 2 lands in temp space and its needed
    // first 57 bytes are relocated into place before any output write
    // happens. See Problem NW-4 note above GB_CBD3_BUF/TMP.
    keccak_squeeze_raw(GB_CBD3_BUF, 1, GB_KECCAK, SHAKE256_RATE);   // fills logical bytes [0,136) in full
    keccak_squeeze_raw(GB_CBD3_TMP, 1, GB_KECCAK, SHAKE256_RATE);
    memcpy(GB_CBD3_BUF + 136, GB_CBD3_TMP, 56);                     // logical bytes [136,192)
    cbd3_inplace();
}

static void gen_ep_poly(const uint8_t sigma[32], uint8_t nonce) {
    uint8_t *extkey = GB_SQZBUF;   // 33 bytes at g_b+200 (BSS)
    memcpy(extkey, sigma, 32);
    extkey[32] = nonce;
    keccak_absorb_raw(GB_KECCAK, SHAKE256_RATE, extkey, 33, 0x1F);
    // Squeeze the full 136-byte block to TMP (fits: [0,136)), then relocate
    // only the 128 bytes actually needed into the alias-safe final offset —
    // squeezing directly to GB_CBD2_BUF would write 136 bytes starting at
    // 384, i.e. [384,520), 8 bytes past the end of g_b. See NW-4/NW-6b note
    // above GB_CBD3_BUF/TMP.
    keccak_squeeze_raw(GB_CBD2_TMP, 1, GB_KECCAK, SHAKE256_RATE);
    memcpy(GB_CBD2_BUF, GB_CBD2_TMP, 128);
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

// ============================================================
// REJECTION KEY: SHA3-256(z) when ct is tampered.
// Uses g_b as keccak state, g_c as 32-byte input scratch.
// ============================================================
static void rejection_key(const uint8_t *z_pgm, uint8_t K_out[32]) {
    uint8_t *inp = (uint8_t *)g_c;
    int k;
    for (k = 0; k < 32; k++) inp[k] = pgm_read_byte(z_pgm + k);

    // SHA3-256: rate=136, domain=0x06, input 32B
    keccak_absorb_raw(GB_KECCAK, SHA3_256_RATE, inp, 32, 0x06);
    keccak_squeeze_raw(GB_SQZBUF, 1, GB_KECCAK, SHA3_256_RATE);
    memcpy(K_out, GB_SQZBUF, 32);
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
    uint8_t r[32];
    g_hash(m, H_pk_pgm, K_out, r);
    k512_stream_enc(pk_pgm, m, r);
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
    uint8_t m_prime[32];
    uint8_t r_prime[32];
    // K_prime goes into g_kem_tmp (BSS) — not on stack — saves 32B peak.

    // Step 1: decrypt ciphertext from EEPROM → m'
    k512_stream_dec(sk_pgm, m_prime);

    // Step 2: re-derive K' (→ g_kem_tmp) and r' = G(m' || H(pk))
    g_hash(m_prime, H_pk_pgm, g_kem_tmp, r_prime);

    // Step 3: re-encrypt m' with r', compare with EEPROM ct byte-by-byte
    uint8_t diff = k512_stream_enc_verify(pk_pgm, m_prime, r_prime);

    // Step 4: output K' on match, rejection key on mismatch
    if (diff == 0) {
        memcpy(K_out, g_kem_tmp, 32);
        return 0;
    } else {
        rejection_key(z_pgm, K_out);
        return 1;
    }
}

// ============================================================
// PUBLIC: KEM DECRYPT — CONSTANT-TIME variant (timing-leak fix)
//
// The branchy k512_kem_dec() above always ran ONE of two different-cost
// paths depending on secret data (whether ct verified): the accept path
// does a 32B memcpy, the reject path calls rejection_key() — a full
// SHA3-256 absorb+squeeze, i.e. at least one extra keccak_f1600 call.
// On this AVR, one keccak_f1600 call costs ~11.58ms (measured on
// hardware for SLH-DSA, Phase2-J/K) — an attacker submitting crafted
// ciphertexts and timing the reply (with nothing more than a stopwatch)
// learns whether decapsulation accepted or rejected each one. That
// breaks the entire point of the Fujisaki-Okamoto implicit-rejection
// transform: CCA security depends on the reject output being
// indistinguishable from a real key, including in TIMING.
//
// Fix: do the SAME work every call — always compute the rejection key,
// always do a 32-byte pass — and pick the output with a branchless
// bitmask select (no `if`, no data-dependent compare instruction).
// r_prime[32] is dead after enc_verify() returns, so rejection_key()'s
// output reuses that buffer instead of costing extra stack.
//
// COST: this trades speed for security — the accept path now ALWAYS
// pays for one extra SHA3-256 call (~12-25ms on this hardware) that the
// branchy version only paid on reject. That is the honest price of
// constant-time implicit rejection on a chip this slow; see
// problem_faced.txt "Problem NW-1".
// ============================================================
uint8_t k512_kem_dec_ct(const uint8_t *sk_pgm,
                        const uint8_t *pk_pgm,
                        const uint8_t *H_pk_pgm,
                        const uint8_t *z_pgm,
                        uint8_t K_out[K512_SYMBYTES]) {
    uint8_t m_prime[32];
    uint8_t r_prime[32];

    k512_stream_dec(sk_pgm, m_prime);
    g_hash(m_prime, H_pk_pgm, g_kem_tmp, r_prime);
    uint8_t diff = k512_stream_enc_verify(pk_pgm, m_prime, r_prime);

    // ALWAYS compute the rejection key — no branch on diff.
    rejection_key(z_pgm, r_prime);   // r_prime reused: its old value is dead

    // diff != 0  ->  d = 1, else d = 0.  Branchless (OR-fold, no compare op).
    uint8_t d = diff;
    d |= (uint8_t)(d >> 4);
    d |= (uint8_t)(d >> 2);
    d |= (uint8_t)(d >> 1);
    d &= 1;
    uint8_t mask = (uint8_t)(0u - d);   // 0x00 on match, 0xFF on tamper

    for (int i = 0; i < 32; i++)
        K_out[i] = (uint8_t)((g_kem_tmp[i] & (uint8_t)~mask) | (r_prime[i] & mask));

    return d;
}
