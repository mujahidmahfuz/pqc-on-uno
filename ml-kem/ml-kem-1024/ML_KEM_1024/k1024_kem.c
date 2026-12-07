// k1024_kem.c — ML-KEM-1024 (FIPS 203, K=4) streaming KEM for Arduino UNO R3
//
// Same streaming architecture as k768_kem.c, with three changes for K=4:
//   1. K=4: all polyvec loops run 4 times.
//   2. Compression is du=11 (u) / dv=5 (v), not du=10 / dv=4.
//   3. The ciphertext is too big for EEPROM+RAM (Problem Phase2-D), so instead
//      of reading/writing EEPROM the ct is STREAMED over serial:
//        enc packs 8 coeffs at a time and emits the bytes with k1024_put();
//        dec pulls bytes with k1024_get() and unpacks 8 coeffs at a time;
//        the FO re-encryption compares recomputed bytes against pulled ct bytes.
//      Only 8 coefficients (11 or 5 bytes) are ever packed in RAM at once.
//
// ETA1=ETA2=2 for ML-KEM-1024 → both sp and ep use CBD2 (same as K=3).

#include <stdint.h>
#include <string.h>
#include <avr/pgmspace.h>
#include "k1024_kem.h"
#include "fips202.h"

// ============================================================
// GLOBAL BUFFERS (3 polys = 1536B; same as Phase 1)
// ============================================================
static int16_t g_a[256];   // matrix poly / scratch
static int16_t g_b[256];   // noise poly / keccak workspace
static int16_t g_c[256];   // accumulator

// g_b dual-use: bytes 0..199 keccak state, 200..511 squeeze/scratch.
#define GB_KECCAK  ((uint64_t *)g_b)
#define GB_SQZBUF  ((uint8_t *)g_b + 200)

// NW-4 fix: cbd writes its output into g_b while still reading random bytes
// from g_b. Reading from the END of g_b means the writes never catch up.
// keccak always writes 136 bytes, so squeeze elsewhere first, then copy up.
#define GB_CBD2_BUF ((uint8_t *)g_b + 384)   // 128 bytes: 384..511

// FO buffers (all in BSS to keep them off the stack)
static uint8_t g_kem_tmp[32];   // K'
uint8_t g_m_prime[32];          // m' (also holds K_dec after kem_dec, see .ino)
static uint8_t g_r_prime[32];   // r'

// ============================================================
// NTT TWIDDLE FACTORS IN FLASH (n=256, identical to Kyber-512/768)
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
// MODULAR ARITHMETIC (identical to k768)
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
    return (int16_t)((a - mul16(t, K1024_Q)) >> 16);
}
static int16_t barr_red(int16_t a) {
    const int16_t v = 20159;
    int16_t t = (int16_t)((mul16(v, a) + ((int32_t)1 << 25)) >> 26);  // NW-3: int is 16-bit on AVR
    return a - t * K1024_Q;
}
static int16_t fqmul(int16_t a, int16_t b) { return mont_red(mul16(a, b)); }
static void poly_reduce(int16_t r[256]) {
    for (int i = 0; i < 256; i++) r[i] = barr_red(r[i]);
}

// ============================================================
// NTT (identical to k768)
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
// BASEMUL ACCUMULATE (identical to k768)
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
// POLYNOMIAL I/O (identical to k768)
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
            r[8*i+j] = mask & (int16_t)((K1024_Q + 1) / 2);
        }
}
static void poly_tomsg(uint8_t msg[32], const int16_t r[256]) {
    for (int i = 0; i < 32; i++) {
        msg[i] = 0;
        for (int j = 0; j < 8; j++) {
            // poly_reduce leaves coeffs centered [-q/2, q/2]; map to [0,q) first,
            // else negatives decode to the wrong bit. (Reference does the same.)
            int16_t c = r[8*i+j];
            uint32_t t = (uint16_t)(c + ((c >> 15) & (int16_t)K1024_Q));
            t = ((t << 1) + 1665) * 80635 >> 28;
            msg[i] |= (uint8_t)((t & 1) << j);
        }
    }
}

static uint16_t to_pos(int16_t x) {
    return (uint16_t)(x + ((x >> 15) & (int16_t)K1024_Q));
}

// ============================================================
// COMPRESS / DECOMPRESS scalars for du=11 and dv=5
// ============================================================
// NW-8 fix: compression without "/ q". AVR has no divide instruction, and the
// software divide takes data-dependent time. Same result as
// round(x * 2^d / q) mod 2^d, for x in [0, q), using multiply + shift.
__attribute__((noinline)) static uint16_t compress_u11(int16_t x) {
    return (uint16_t)(((((uint64_t)to_pos(x) << 11) + 1664) * 645084) >> 31) & 0x7FF;
}
static int16_t decompress_u11(uint16_t t) {
    return (int16_t)(((uint32_t)(t & 0x7FF) * K1024_Q + 1024) >> 11);
}
__attribute__((noinline)) static uint8_t compress_v5(int16_t x) {
    return (uint8_t)(((((uint32_t)to_pos(x) << 5) + 1664) * 40318) >> 27) & 0x1F;
}
static int16_t decompress_v5(uint8_t t) {
    return (int16_t)(((uint32_t)(t & 0x1F) * K1024_Q + 16) >> 5);
}

// ============================================================
// STREAMING PACK — u poly: 8 coeffs (11 bits each) -> 11 bytes
// mode 0 = emit via k1024_put; mode 1 = compare via k1024_get, OR into *diff
// ============================================================
static void stream_u_poly(const int16_t r[256], uint8_t verify, uint8_t *diff) {
    for (int i = 0; i < 32; i++) {
        uint16_t t0 = compress_u11(r[8*i+0]);
        uint16_t t1 = compress_u11(r[8*i+1]);
        uint16_t t2 = compress_u11(r[8*i+2]);
        uint16_t t3 = compress_u11(r[8*i+3]);
        uint16_t t4 = compress_u11(r[8*i+4]);
        uint16_t t5 = compress_u11(r[8*i+5]);
        uint16_t t6 = compress_u11(r[8*i+6]);
        uint16_t t7 = compress_u11(r[8*i+7]);
        uint8_t b[11];
        b[0]  = (uint8_t)( t0);
        b[1]  = (uint8_t)((t0 >> 8) | (t1 << 3));
        b[2]  = (uint8_t)((t1 >> 5) | (t2 << 6));
        b[3]  = (uint8_t)( t2 >> 2);
        b[4]  = (uint8_t)((t2 >> 10) | (t3 << 1));
        b[5]  = (uint8_t)((t3 >> 7) | (t4 << 4));
        b[6]  = (uint8_t)((t4 >> 4) | (t5 << 7));
        b[7]  = (uint8_t)( t5 >> 1);
        b[8]  = (uint8_t)((t5 >> 9) | (t6 << 2));
        b[9]  = (uint8_t)((t6 >> 6) | (t7 << 5));
        b[10] = (uint8_t)( t7 >> 3);
        for (int k = 0; k < 11; k++) {
            if (verify) *diff |= (uint8_t)(k1024_get() ^ b[k]);
            else        k1024_put(b[k]);
        }
    }
}

// ============================================================
// STREAMING PACK — v poly: 8 coeffs (5 bits each) -> 5 bytes
// ============================================================
static void stream_v_poly(const int16_t r[256], uint8_t verify, uint8_t *diff) {
    for (int i = 0; i < 32; i++) {
        uint8_t t0 = compress_v5(r[8*i+0]);
        uint8_t t1 = compress_v5(r[8*i+1]);
        uint8_t t2 = compress_v5(r[8*i+2]);
        uint8_t t3 = compress_v5(r[8*i+3]);
        uint8_t t4 = compress_v5(r[8*i+4]);
        uint8_t t5 = compress_v5(r[8*i+5]);
        uint8_t t6 = compress_v5(r[8*i+6]);
        uint8_t t7 = compress_v5(r[8*i+7]);
        uint8_t b[5];
        b[0] = (uint8_t)( t0       | (t1 << 5));
        b[1] = (uint8_t)((t1 >> 3) | (t2 << 2) | (t3 << 7));
        b[2] = (uint8_t)((t3 >> 1) | (t4 << 4));
        b[3] = (uint8_t)((t4 >> 4) | (t5 << 1) | (t6 << 6));
        b[4] = (uint8_t)((t6 >> 2) | (t7 << 3));
        for (int k = 0; k < 5; k++) {
            if (verify) *diff |= (uint8_t)(k1024_get() ^ b[k]);
            else        k1024_put(b[k]);
        }
    }
}

// ============================================================
// STREAMING UNPACK — pull u poly (11-bit) from serial into r[256]
// ============================================================
static void fetch_u_poly(int16_t r[256]) {
    for (int i = 0; i < 32; i++) {
        uint8_t b0=k1024_get(), b1=k1024_get(), b2=k1024_get(), b3=k1024_get();
        uint8_t b4=k1024_get(), b5=k1024_get(), b6=k1024_get(), b7=k1024_get();
        uint8_t b8=k1024_get(), b9=k1024_get(), b10=k1024_get();
        uint16_t t0 = (uint16_t)b0 | ((uint16_t)(b1 & 0x07) << 8);
        uint16_t t1 = (uint16_t)(b1 >> 3) | ((uint16_t)(b2 & 0x3F) << 5);
        uint16_t t2 = (uint16_t)(b2 >> 6) | ((uint16_t)b3 << 2) | ((uint16_t)(b4 & 0x01) << 10);
        uint16_t t3 = (uint16_t)(b4 >> 1) | ((uint16_t)(b5 & 0x0F) << 7);
        uint16_t t4 = (uint16_t)(b5 >> 4) | ((uint16_t)(b6 & 0x7F) << 4);
        uint16_t t5 = (uint16_t)(b6 >> 7) | ((uint16_t)b7 << 1) | ((uint16_t)(b8 & 0x03) << 9);
        uint16_t t6 = (uint16_t)(b8 >> 2) | ((uint16_t)(b9 & 0x1F) << 6);
        uint16_t t7 = (uint16_t)(b9 >> 5) | ((uint16_t)b10 << 3);
        r[8*i+0]=decompress_u11(t0); r[8*i+1]=decompress_u11(t1);
        r[8*i+2]=decompress_u11(t2); r[8*i+3]=decompress_u11(t3);
        r[8*i+4]=decompress_u11(t4); r[8*i+5]=decompress_u11(t5);
        r[8*i+6]=decompress_u11(t6); r[8*i+7]=decompress_u11(t7);
    }
}

// ============================================================
// STREAMING UNPACK — pull v poly (5-bit) from serial into r[256]
// ============================================================
static void fetch_v_poly(int16_t r[256]) {
    for (int i = 0; i < 32; i++) {
        uint8_t b0=k1024_get(), b1=k1024_get(), b2=k1024_get(), b3=k1024_get(), b4=k1024_get();
        uint8_t t0 =  b0 & 0x1F;
        uint8_t t1 = (uint8_t)((b0 >> 5) | ((b1 & 0x03) << 3));
        uint8_t t2 = (uint8_t)((b1 >> 2) & 0x1F);
        uint8_t t3 = (uint8_t)((b1 >> 7) | ((b2 & 0x0F) << 1));
        uint8_t t4 = (uint8_t)((b2 >> 4) | ((b3 & 0x01) << 4));
        uint8_t t5 = (uint8_t)((b3 >> 1) & 0x1F);
        uint8_t t6 = (uint8_t)((b3 >> 6) | ((b4 & 0x07) << 2));
        uint8_t t7 = (uint8_t)( b4 >> 3);
        r[8*i+0]=decompress_v5(t0); r[8*i+1]=decompress_v5(t1);
        r[8*i+2]=decompress_v5(t2); r[8*i+3]=decompress_v5(t3);
        r[8*i+4]=decompress_v5(t4); r[8*i+5]=decompress_v5(t5);
        r[8*i+6]=decompress_v5(t6); r[8*i+7]=decompress_v5(t7);
    }
}

// ============================================================
// CBD2 (identical to k768)
// ============================================================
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
// GENERATE MATRIX / NOISE (identical to k768)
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
            if (v0 < K1024_Q) g_a[ctr++] = (int16_t)v0;
            if (ctr < 256) {
                uint16_t v1 = ((uint16_t)GB_SQZBUF[i+1] >> 4)
                            | ((uint16_t)GB_SQZBUF[i+2] << 4);
                if (v1 < K1024_Q) g_a[ctr++] = (int16_t)v1;
            }
        }
    }
}

// sp/ep both CBD2 for K=4, 1 squeeze block (128B needed < rate)
static void gen_noise_poly(const uint8_t sigma[32], uint8_t nonce) {
    uint8_t *extkey = GB_SQZBUF;
    memcpy(extkey, sigma, 32);
    extkey[32] = nonce;
    keccak_absorb_raw(GB_KECCAK, SHAKE256_RATE, extkey, 33, 0x1F);
    keccak_squeeze_raw((uint8_t *)g_b, 1, GB_KECCAK, SHAKE256_RATE);
    memcpy(GB_CBD2_BUF, g_b, 128);
    cbd2_inplace();
}

// ============================================================
// INDCPA ENC — streaming, one output poly at a time; ct emitted via k1024_put()
// Nonce order (K=4): sp 0..3, ep 4..7, epp 8
// ============================================================
void k1024_stream_enc(const uint8_t *pk_pgm,
                      const uint8_t msg[K1024_MSG_BYTES],
                      const uint8_t coins[K1024_SYMBYTES]) {
    int i, j;
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K1024_K * K1024_POLYBYTES);

    // u[i] = sum_j A^T[i][j] * sp[j] + ep[i]
    for (i = 0; i < K1024_K; i++) {
        memset(g_c, 0, sizeof(g_c));
        for (j = 0; j < K1024_K; j++) {
            gen_matrix_poly((uint8_t)i, (uint8_t)j, pub_seed_pgm);
            gen_noise_poly(coins, (uint8_t)j);              // sp[j]
            ntt_fwd(g_b); poly_reduce(g_b);
            basemul_acc(g_c, g_a, g_b);
        }
        poly_reduce(g_c); ntt_inv(g_c);
        gen_noise_poly(coins, (uint8_t)(K1024_K + i));      // ep[i]
        for (j = 0; j < 256; j++) g_c[j] += g_b[j];
        poly_reduce(g_c);
        stream_u_poly(g_c, 0, 0);                           // emit u[i]
    }

    // v = pk^T * sp + epp + encode(msg)
    memset(g_c, 0, sizeof(g_c));
    for (j = 0; j < K1024_K; j++) {
        poly_from_pgm(g_a, pk_pgm + (uint16_t)((unsigned int)j * K1024_POLYBYTES));
        gen_noise_poly(coins, (uint8_t)j);                  // sp[j]
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    gen_noise_poly(coins, (uint8_t)(2 * K1024_K));          // epp
    for (j = 0; j < 256; j++) g_c[j] += g_b[j];
    poly_frommsg(g_a, msg);
    for (j = 0; j < 256; j++) g_c[j] += g_a[j];
    poly_reduce(g_c);
    stream_v_poly(g_c, 0, 0);                               // emit v
}

// ============================================================
// INDCPA DEC — pulls ct via k1024_get(); m' = v - s^T u
// ============================================================
void k1024_stream_dec(const uint8_t *sk_pgm, uint8_t m_out[K1024_MSG_BYTES]) {
    int i;
    k1024_rewind();                    // PC replays ct from the start
    memset(g_c, 0, sizeof(g_c));
    for (i = 0; i < K1024_K; i++) {
        fetch_u_poly(g_b);             // pull u[i]
        ntt_fwd(g_b); poly_reduce(g_b);
        poly_from_pgm(g_a, sk_pgm + (uint16_t)((unsigned int)i * K1024_POLYBYTES));
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    fetch_v_poly(g_b);                 // pull v
    for (i = 0; i < 256; i++) g_c[i] = g_b[i] - g_c[i];
    poly_reduce(g_c);
    poly_tomsg(m_out, g_c);
}

// ============================================================
// ENC-VERIFY — recompute ct, compare byte-by-byte against pulled ct.
// Returns 0 if all 1568 bytes match. Constant-time (always checks all).
// ============================================================
static uint8_t k1024_stream_enc_verify(const uint8_t *pk_pgm,
                                       const uint8_t msg[K1024_MSG_BYTES],
                                       const uint8_t coins[K1024_SYMBYTES]) {
    uint8_t diff = 0;
    int i, j;
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K1024_K * K1024_POLYBYTES);

    k1024_rewind();                    // PC replays ct from the start again
    for (i = 0; i < K1024_K; i++) {
        memset(g_c, 0, sizeof(g_c));
        for (j = 0; j < K1024_K; j++) {
            gen_matrix_poly((uint8_t)i, (uint8_t)j, pub_seed_pgm);
            gen_noise_poly(coins, (uint8_t)j);
            ntt_fwd(g_b); poly_reduce(g_b);
            basemul_acc(g_c, g_a, g_b);
        }
        poly_reduce(g_c); ntt_inv(g_c);
        gen_noise_poly(coins, (uint8_t)(K1024_K + i));
        for (j = 0; j < 256; j++) g_c[j] += g_b[j];
        poly_reduce(g_c);
        stream_u_poly(g_c, 1, &diff);  // compare u[i] against pulled bytes
    }

    memset(g_c, 0, sizeof(g_c));
    for (j = 0; j < K1024_K; j++) {
        poly_from_pgm(g_a, pk_pgm + (uint16_t)((unsigned int)j * K1024_POLYBYTES));
        gen_noise_poly(coins, (uint8_t)j);
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    gen_noise_poly(coins, (uint8_t)(2 * K1024_K));
    for (j = 0; j < 256; j++) g_c[j] += g_b[j];
    poly_frommsg(g_a, msg);
    for (j = 0; j < 256; j++) g_c[j] += g_a[j];
    poly_reduce(g_c);
    stream_v_poly(g_c, 1, &diff);      // compare v against pulled bytes

    return diff;
}

// ============================================================
// G = SHA3-512(m || H(pk)) -> K_out, r_out ; rejection = SHA3-256(z)
// (identical to k768)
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
    k1024_rewind();                                       // PC replays c again
    for (uint16_t i = 0; i < K1024_CT_BYTES; i++)
        absorb_byte(k1024_get(), &pos);
    s[pos] ^= 0x1F;                    // SHAKE padding
    s[SHAKE256_RATE - 1] ^= 0x80;
    keccak_squeeze_raw(s, 1, GB_KECCAK, SHAKE256_RATE);
    memcpy(K_out, s, 32);
}

// ============================================================
// PUBLIC: KEM ENC
// ============================================================
void k1024_kem_enc(const uint8_t *pk_pgm,
                   const uint8_t *H_pk_pgm,
                   const uint8_t *m_pgm,
                   uint8_t K_out[K1024_SYMBYTES]) {
    uint8_t k;
    for (k = 0; k < 32; k++) g_m_prime[k] = pgm_read_byte(m_pgm + k);
    g_hash(g_m_prime, H_pk_pgm, K_out, g_kem_tmp);          // K || r
    k1024_stream_enc(pk_pgm, g_m_prime, g_kem_tmp);
}

// ============================================================
// PUBLIC: KEM DEC (Fujisaki-Okamoto). 0 = valid, 1 = tampered.
// ============================================================
uint8_t k1024_kem_dec(const uint8_t *sk_pgm,
                      const uint8_t *pk_pgm,
                      const uint8_t *H_pk_pgm,
                      const uint8_t *z_pgm,
                      uint8_t K_out[K1024_SYMBYTES]) {
    k1024_stream_dec(sk_pgm, g_m_prime);                    // ct -> m'
    g_hash(g_m_prime, H_pk_pgm, g_kem_tmp, g_r_prime);      // K' || r'
    uint8_t diff = k1024_stream_enc_verify(pk_pgm, g_m_prime, g_r_prime);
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
