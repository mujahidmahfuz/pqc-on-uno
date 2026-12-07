// fips202.c — Keccak for Method 4
// KEY CHANGE vs method1: RC, PILN, ROTC are in PROGMEM (saves 288B of RAM).
// On AVR, "static const" without PROGMEM still uses RAM — a 288B mistake.
// Also exposes keccak_absorb_raw / keccak_squeeze_raw so callers can own state.

#include <string.h>
#include <avr/pgmspace.h>
#include "fips202.h"

// ---- Keccak constants in FLASH (288B saved vs putting them in RAM) ----

// Round constants: 24 × uint64_t = 192B. Stored split as lo/hi uint32_t pairs.
static const uint32_t RC_LO[24] PROGMEM = {
    0x00000001UL, 0x00008082UL, 0x0000808AUL, 0x80008000UL,
    0x0000808BUL, 0x80000001UL, 0x80008081UL, 0x00008009UL,
    0x0000008AUL, 0x00000088UL, 0x80008009UL, 0x8000000AUL,
    0x8000808BUL, 0x0000008BUL, 0x00008089UL, 0x00008003UL,
    0x00008002UL, 0x00000080UL, 0x0000800AUL, 0x8000000AUL,
    0x80008081UL, 0x00008080UL, 0x80000001UL, 0x80008008UL
};
static const uint32_t RC_HI[24] PROGMEM = {
    0x00000000UL, 0x00000000UL, 0x80000000UL, 0x80000000UL,
    0x00000000UL, 0x00000000UL, 0x80000000UL, 0x80000000UL,
    0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL,
    0x00000000UL, 0x80000000UL, 0x80000000UL, 0x80000000UL,
    0x80000000UL, 0x80000000UL, 0x00000000UL, 0x80000000UL,
    0x80000000UL, 0x80000000UL, 0x00000000UL, 0x80000000UL
};

// Pi permutation (24 × int, but only 0..24 so uint8_t is fine): 24B in flash
static const uint8_t PILN[24] PROGMEM = {
    10, 7, 11, 17, 18,  3,  5, 16,
     8, 21, 24,  4, 15, 23, 19, 13,
    12,  2, 20, 14, 22,  9,  6,  1
};

// Rho rotation amounts (max 62, fits in uint8_t): 24B in flash
static const uint8_t ROTC[24] PROGMEM = {
     1,  3,  6, 10, 15, 21, 28, 36,
    45, 55,  2, 14, 27, 41, 56,  8,
    25, 43, 62, 18, 39, 61, 20, 44
};

// ---- Keccak helpers ----

static uint64_t rotl64(uint64_t x, uint8_t n) { return (x << n) | (x >> (64u - n)); }

static uint64_t load64(const uint8_t *x) {
    uint64_t r = 0; int i;
    for (i = 0; i < 8; i++) r |= (uint64_t)x[i] << (8*i);
    return r;
}

static void store64(uint8_t *x, uint64_t u) {
    int i;
    for (i = 0; i < 8; i++) x[i] = (uint8_t)(u >> (8*i));
}

// ---- Keccak-f[1600] permutation ----
// Optional call counter: reuses the timing-model method proven in
// SLH-DSA Phase2-J/K (count primitive calls on PC, multiply by a
// hardware-measured ms/call constant) instead of trusting PC wall-clock,
// which does not map to AVR cycles.
#ifdef K512_COUNT_F1600
unsigned long g_f1600_calls = 0;
#endif

static void keccak_f1600(uint64_t s[25]) {
    uint64_t bc[5], t;
    int i, j, round;
#ifdef K512_COUNT_F1600
    g_f1600_calls++;
#endif

    for (round = 0; round < 24; round++) {
        // Theta
        for (i = 0; i < 5; i++)
            bc[i] = s[i] ^ s[i+5] ^ s[i+10] ^ s[i+15] ^ s[i+20];
        for (i = 0; i < 5; i++) {
            t = bc[(i+4)%5] ^ rotl64(bc[(i+1)%5], 1);
            for (j = 0; j < 25; j += 5) s[j+i] ^= t;
        }

        // Rho + Pi (read PILN, ROTC from PROGMEM)
        t = s[1];
        for (i = 0; i < 24; i++) {
            j     = pgm_read_byte(&PILN[i]);
            bc[0] = s[j];
            s[j]  = rotl64(t, pgm_read_byte(&ROTC[i]));
            t     = bc[0];
        }

        // Chi
        for (j = 0; j < 25; j += 5) {
            uint64_t b0=s[j],b1=s[j+1],b2=s[j+2],b3=s[j+3],b4=s[j+4];
            s[j+0]^=(~b1)&b2; s[j+1]^=(~b2)&b3;
            s[j+2]^=(~b3)&b4; s[j+3]^=(~b4)&b0; s[j+4]^=(~b0)&b1;
        }

        // Iota: XOR round constant (read lo/hi from PROGMEM)
        {
            uint64_t rc = (uint64_t)pgm_read_dword(&RC_LO[round])
                        | ((uint64_t)pgm_read_dword(&RC_HI[round]) << 32);
            s[0] ^= rc;
        }
    }
}

// ---- RAW functions (caller owns state buffer — no stack allocation) ----

void keccak_absorb_raw(uint64_t s[25], unsigned int rate,
                       const uint8_t *in, size_t inlen, uint8_t dsep) {
    unsigned int i;
    memset(s, 0, 200);
    while (inlen >= rate) {
        for (i = 0; i < rate/8; i++) s[i] ^= load64(in + 8*i);
        keccak_f1600(s); in += rate; inlen -= rate;
    }
    for (i = 0; i < inlen; i++) ((uint8_t*)s)[i] ^= in[i];
    ((uint8_t*)s)[inlen] ^= dsep;
    ((uint8_t*)s)[rate-1] ^= 0x80;
}

void keccak_squeeze_raw(uint8_t *out, size_t nblocks,
                        uint64_t s[25], unsigned int rate) {
    unsigned int i;
    while (nblocks > 0) {
        keccak_f1600(s);
        for (i = 0; i < rate/8; i++) store64(out + 8*i, s[i]);
        for (i = (rate/8)*8; i < rate; i++) out[i] = ((uint8_t*)s)[i];
        out += rate; nblocks--;
    }
}

// ---- Standard SHAKE128 API ----

void shake128_inc_init(keccak_state *st) { memset(st, 0, sizeof(*st)); }

void shake128_absorb_once(keccak_state *st, const uint8_t *in, size_t inlen) {
    keccak_absorb_raw(st->s, SHAKE128_RATE, in, inlen, 0x1F);
    st->pos = 0;
}

void shake128_inc_ctx_release(keccak_state *st) { (void)st; }

void shake128_squeezeblocks(uint8_t *out, size_t nblocks, keccak_state *st) {
    keccak_squeeze_raw(out, nblocks, st->s, SHAKE128_RATE);
}

// ---- One-shot functions (use stack-local state — only call with headroom) ----

void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    uint64_t s[25];
    uint8_t tmp[SHAKE256_RATE];
    keccak_absorb_raw(s, SHAKE256_RATE, in, inlen, 0x1F);
    while (outlen >= SHAKE256_RATE) {
        keccak_f1600(s); unsigned int i;
        for (i = 0; i < SHAKE256_RATE/8; i++) store64(out + 8*i, s[i]);
        out += SHAKE256_RATE; outlen -= SHAKE256_RATE;
    }
    if (outlen > 0) {
        keccak_f1600(s); unsigned int i;
        for (i = 0; i < SHAKE256_RATE/8; i++) store64(tmp + 8*i, s[i]);
        for (i = 0; i < outlen; i++) out[i] = tmp[i];
    }
}

void sha3_256(uint8_t *out, const uint8_t *in, size_t inlen) {
    uint64_t s[25]; unsigned int i;
    keccak_absorb_raw(s, SHA3_256_RATE, in, inlen, 0x06);
    keccak_f1600(s);
    for (i = 0; i < 4; i++) store64(out + 8*i, s[i]);
}

void sha3_512(uint8_t *out, const uint8_t *in, size_t inlen) {
    uint64_t s[25]; unsigned int i;
    keccak_absorb_raw(s, SHA3_512_RATE, in, inlen, 0x06);
    keccak_f1600(s);
    for (i = 0; i < 8; i++) store64(out + 8*i, s[i]);
}
