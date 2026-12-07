// k512_core.c — Kyber-512 streaming decryption for Arduino UNO
//
// HOW WE FIT KYBER-512 IN 2KB RAM:
//
//   Problem: standard indcpa_dec needs 3072 bytes of polynomials:
//     polyvec b (1024B) + polyvec skpv (1024B) + poly v (512B) + poly mp (512B)
//
//   Solution: work on ONE polynomial at a time.
//     - sk (768B) lives in PROGMEM (flash). We load one poly at a time.
//     - ct (768B) lives in EEPROM. We decompress one poly at a time.
//     - zetas (256B) in PROGMEM instead of RAM (saves 256 bytes!)
//     - Only 3 global polys (g_mp + g_pb + g_psk = 1536B) in RAM at once.
//
//   Key insight: basemul computes pairs of 2 coefficients independently.
//     Normal code: needs a 512B temp poly for basemul result, then adds.
//     Our code: adds basemul result directly into g_mp (4 bytes of temp).

#include <stdint.h>
#include <avr/pgmspace.h>
#include <avr/eeprom.h>
#include "k512_core.h"

// ============================================================
// CONSTANTS IN FLASH (saves 256 bytes of RAM vs RAM storage)
// ============================================================

// NTT twiddle factors. Each butterfly reads one of these.
// Computed as: 17^(bitrev(k)) mod q, in Montgomery form.
// Source: pqcrystals-kyber_kyber512_ref/ntt.c (unchanged values)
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
// GLOBAL WORK POLYNOMIALS — 1536 bytes in BSS (not on stack!)
// ============================================================
static k512_poly g_mp;   // running total: sum of sk[i]*b[i]
static k512_poly g_pb;   // one decompressed b[i] at a time
static k512_poly g_psk;  // one decoded sk[i] at a time

// ============================================================
// MODULAR ARITHMETIC
// ============================================================

// QINV = q^-1 mod 2^16 = -3327
// MONT = 2^16 mod q = -1044 (same as first zeta entry, just a coincidence)
#define QINV (-3327)

// Montgomery reduction: given a * 2^16, returns a mod q (±q range)
static int16_t mont_red(int32_t a) {
    int16_t t = (int16_t)((int16_t)a * QINV);
    return (int16_t)((a - (int32_t)t * K512_Q) >> 16);
}

// Barrett reduction: given a, returns a mod q in (-(q-1)/2, (q-1)/2)
// Works correctly for inputs |a| <= 4*q = 13316.
static int16_t barr_red(int16_t a) {
    const int16_t v = 20159;  // = round(2^26 / q)
    int16_t t = (int16_t)(((int32_t)v * a + (1 << 25)) >> 26);
    return a - t * K512_Q;
}

// Multiply and Montgomery reduce: returns a*b*R^-1 mod q
static int16_t fqmul(int16_t a, int16_t b) {
    return mont_red((int32_t)a * b);
}

// Reduce all 256 coefficients of a polynomial
static void poly_reduce(k512_poly *r) {
    for (int i = 0; i < K512_N; i++)
        r->coeffs[i] = barr_red(r->coeffs[i]);
}

// Subtract: r = a - b  (caller must reduce afterward)
static void poly_sub(k512_poly *r, const k512_poly *a, const k512_poly *b) {
    for (int i = 0; i < K512_N; i++)
        r->coeffs[i] = a->coeffs[i] - b->coeffs[i];
}

// ============================================================
// NTT (Number Theoretic Transform)
// Same butterfly algorithm as Kyber reference.
// ONLY CHANGE from original: zeta table read via pgm_read_word
// instead of direct RAM array access. Saves 256 bytes of RAM.
// ============================================================

// Forward NTT: normal order input → bit-reversed order output (in-place)
static void ntt_fwd(int16_t r[256]) {
    unsigned int len, start, j, k;
    int16_t t, zeta;

    k = 1;
    for (len = 128; len >= 2; len >>= 1) {
        for (start = 0; start < 256; start = j + len) {
            zeta = (int16_t)pgm_read_word(&zetas[k++]);
            for (j = start; j < start + len; j++) {
                t          = fqmul(zeta, r[j + len]);
                r[j + len] = r[j] - t;
                r[j]       = r[j] + t;
            }
        }
    }
}

// Inverse NTT: bit-reversed input → normal order output, scaled by 2^16 (in-place)
static void ntt_inv(int16_t r[256]) {
    unsigned int start, len, j, k;
    int16_t t, zeta;
    const int16_t f = 1441;  // mont^2 / 128 mod q

    k = 127;
    for (len = 2; len <= 128; len <<= 1) {
        for (start = 0; start < 256; start = j + len) {
            zeta = (int16_t)pgm_read_word(&zetas[k--]);
            for (j = start; j < start + len; j++) {
                t          = r[j];
                r[j]       = barr_red(t + r[j + len]);
                r[j + len] = r[j + len] - t;
                r[j + len] = fqmul(zeta, r[j + len]);
            }
        }
    }
    for (j = 0; j < 256; j++)
        r[j] = fqmul(r[j], f);
}

// ============================================================
// POLYNOMIAL I/O
// ============================================================

// Read one packed polynomial (384 bytes, 12 bits per coeff) from PROGMEM.
// This is poly_frombytes() adapted for PROGMEM input.
// sk is stored as two of these back-to-back (768 bytes total).
static void poly_from_pgm(k512_poly *r, const uint8_t *pgm) {
    for (int i = 0; i < K512_N / 2; i++) {
        uint8_t b0 = pgm_read_byte(pgm + 3*i);
        uint8_t b1 = pgm_read_byte(pgm + 3*i + 1);
        uint8_t b2 = pgm_read_byte(pgm + 3*i + 2);
        // Each pair of coefficients packed in 3 bytes (12 bits each)
        r->coeffs[2*i]     = (int16_t)((uint16_t)b0 | ((uint16_t)(b1 & 0x0F) << 8));
        r->coeffs[2*i + 1] = (int16_t)((uint16_t)(b1 >> 4) | ((uint16_t)b2 << 4));
    }
}

// Read and decompress one u polynomial from EEPROM.
// Each poly of u is stored compressed at 10 bits per coefficient (320 bytes).
// poly_idx: 0 = first polynomial, 1 = second polynomial.
// Formula: coeff = (packed_10bit * q + 512) >> 10
static void decomp_u_eeprom(k512_poly *r, int poly_idx) {
    int base = poly_idx * 320;
    for (int j = 0; j < K512_N / 4; j++) {
        // Read 5 bytes from EEPROM → decode into 4 coefficients (each 10 bits)
        uint8_t a0 = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 5*j));
        uint8_t a1 = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 5*j + 1));
        uint8_t a2 = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 5*j + 2));
        uint8_t a3 = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 5*j + 3));
        uint8_t a4 = eeprom_read_byte((uint8_t *)(uintptr_t)(base + 5*j + 4));

        // Unpack 4 × 10-bit values from 5 bytes
        uint16_t t0 = ((uint16_t) a0        | ((uint16_t)a1 << 8)) & 0x3FF;
        uint16_t t1 = ((uint16_t)(a1 >> 2)  | ((uint16_t)a2 << 6)) & 0x3FF;
        uint16_t t2 = ((uint16_t)(a2 >> 4)  | ((uint16_t)a3 << 4)) & 0x3FF;
        uint16_t t3 = ((uint16_t)(a3 >> 6)  | ((uint16_t)a4 << 2));  // already ≤10 bits

        // Decompress: scale from [0, 1023] to [0, q-1]
        r->coeffs[4*j]     = (int16_t)(((uint32_t)t0 * K512_Q + 512) >> 10);
        r->coeffs[4*j + 1] = (int16_t)(((uint32_t)t1 * K512_Q + 512) >> 10);
        r->coeffs[4*j + 2] = (int16_t)(((uint32_t)t2 * K512_Q + 512) >> 10);
        r->coeffs[4*j + 3] = (int16_t)(((uint32_t)t3 * K512_Q + 512) >> 10);
    }
}

// Read and decompress the v polynomial from EEPROM.
// v starts at byte 640 (after two 320-byte u polys).
// Stored at 4 bits per coefficient (128 bytes total).
// Formula: coeff = (packed_4bit * q + 8) >> 4
static void decomp_v_eeprom(k512_poly *r) {
    int base = K512_CT_U_BYTES;  // 640
    for (int j = 0; j < K512_N / 2; j++) {
        uint8_t b = eeprom_read_byte((uint8_t *)(uintptr_t)(base + j));
        r->coeffs[2*j]     = (int16_t)(((uint16_t)(b & 0x0F) * K512_Q + 8) >> 4);
        r->coeffs[2*j + 1] = (int16_t)(((uint16_t)(b >>   4) * K512_Q + 8) >> 4);
    }
}

// Decode polynomial to 32-byte message.
// Each coefficient rounds to 0 or 1 (closer to 0 or closer to q/2).
// Same as poly_tomsg() from the Kyber reference.
static void poly_to_msg(uint8_t msg[32], const k512_poly *a) {
    for (int i = 0; i < K512_N / 8; i++) {
        msg[i] = 0;
        for (int j = 0; j < 8; j++) {
            uint32_t t = (uint16_t)a->coeffs[8*i + j];
            t <<= 1;
            t += 1665;
            t *= 80635;
            t >>= 28;
            msg[i] |= (uint8_t)((t & 1) << j);
        }
    }
}

// ============================================================
// STREAMING BASEMUL ACCUMULATE
//
// Computes: g_mp += sk * b  (both polynomials in NTT domain)
//
// Normal basemul_acc needs a 512B temp poly for the intermediate result.
// This version skips the temp poly entirely.
//
// Why it works:
//   NTT-domain multiplication is POINTWISE (group by group of 2 coefficients).
//   Each group of 2 output coefficients depends ONLY on the same group of inputs.
//   So we can compute each group and add it directly into g_mp — no temp poly needed.
//   Stack cost: just int16_t t[2] = 4 bytes.
// ============================================================
static void basemul_acc(k512_poly *mp, const k512_poly *sk, const k512_poly *b) {
    for (int i = 0; i < K512_N / 4; i++) {
        int16_t t[2];
        // Read zeta for this group from PROGMEM
        int16_t z = (int16_t)pgm_read_word(&zetas[64 + i]);

        // First pair of this group (uses +zeta)
        t[0]  = fqmul(sk->coeffs[4*i+1], b->coeffs[4*i+1]);
        t[0]  = fqmul(t[0], z);
        t[0] += fqmul(sk->coeffs[4*i],   b->coeffs[4*i]);
        t[1]  = fqmul(sk->coeffs[4*i],   b->coeffs[4*i+1]);
        t[1] += fqmul(sk->coeffs[4*i+1], b->coeffs[4*i]);
        mp->coeffs[4*i]   += t[0];
        mp->coeffs[4*i+1] += t[1];

        // Second pair of this group (uses -zeta)
        t[0]  = fqmul(sk->coeffs[4*i+3], b->coeffs[4*i+3]);
        t[0]  = fqmul(t[0], -z);
        t[0] += fqmul(sk->coeffs[4*i+2], b->coeffs[4*i+2]);
        t[1]  = fqmul(sk->coeffs[4*i+2], b->coeffs[4*i+3]);
        t[1] += fqmul(sk->coeffs[4*i+3], b->coeffs[4*i+2]);
        mp->coeffs[4*i+2] += t[0];
        mp->coeffs[4*i+3] += t[1];
    }
}

// ============================================================
// PUBLIC: WRITE CIPHERTEXT TO EEPROM
// ============================================================
void k512_ct_to_eeprom(const uint8_t *ct) {
    // eeprom_update_byte: only writes if value changed (faster + extends EEPROM life)
    for (int i = 0; i < K512_CT_BYTES; i++)
        eeprom_update_byte((uint8_t *)(uintptr_t)i, ct[i]);
}

// ============================================================
// PUBLIC: STREAMING KYBER-512 INDCPA DECRYPTION
//
// Equivalent to indcpa_dec() from the Kyber reference, but:
//   - sk is read from PROGMEM one poly at a time
//   - ct is read from EEPROM one poly at a time
//   - Only 3 global polys (1536B) in RAM at peak
//
// Peak RAM accounting:
//   g_mp:  512B  (BSS)
//   g_pb:  512B  (BSS)
//   g_psk: 512B  (BSS)
//   stack: ~20B
//   Total: 1556B + ~250B Arduino = ~1806B < 2048B ✓
// ============================================================
void k512_stream_dec(const uint8_t *sk_pgm, uint8_t m_out[K512_MSG_BYTES]) {
    int i;

    // --- Phase 1: Compute mp = sum_i(sk[i] * b[i]) ---
    // Zero the accumulator
    for (i = 0; i < K512_N; i++) g_mp.coeffs[i] = 0;

    for (i = 0; i < K512_K; i++) {
        // Load ciphertext poly b[i]: decompress from EEPROM (320B → 512B)
        decomp_u_eeprom(&g_pb, i);

        // NTT b[i] to bring it into the same domain as sk (which is pre-NTT-d)
        ntt_fwd(g_pb.coeffs);
        poly_reduce(&g_pb);

        // Load secret key poly sk[i] from PROGMEM (384B → 512B)
        // sk is already stored in NTT domain — no NTT needed here
        poly_from_pgm(&g_psk, sk_pgm + (uint16_t)((unsigned int)i * K512_POLYBYTES));

        // Accumulate: mp += sk[i] * b[i]
        // Only 4 bytes of stack used (no 512B temp poly!)
        basemul_acc(&g_mp, &g_psk, &g_pb);
    }

    // Reduce before inverse NTT (values may be up to ±4q after 2 accumulations)
    poly_reduce(&g_mp);

    // --- Phase 2: Inverse NTT ---
    // mp goes from NTT domain back to coefficient domain
    ntt_inv(g_mp.coeffs);

    // --- Phase 3: Subtract v ---
    // Load ciphertext poly v: decompress from EEPROM (128B → 512B)
    // v starts at EEPROM byte 640 (after two 320-byte u polys)
    decomp_v_eeprom(&g_pb);  // g_pb now holds v

    // mp = v - mp  (noise cancels out, leaving the encoded message)
    poly_sub(&g_mp, &g_pb, &g_mp);
    poly_reduce(&g_mp);

    // --- Phase 4: Decode to message ---
    poly_to_msg(m_out, &g_mp);
}
