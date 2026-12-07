// fips202.c — Keccak for ML-KEM-768
//
// KEY CHANGE vs method5: keccak_f1600 uses spare area of the state buffer
// for bc[], b0..b4 (chi), and t. Saves ~88B of peak stack on AVR.
//
// s[0..24]  = keccak state (uint64_t[25] = 200B)
// s[25..29] = bc[5] scratch (40B) — also used for chi temporaries
// s[30]     = t scratch (8B)
// s[31+]    = unused (part of the 512B g_b buffer)
//
// SAFE because: callers always pass g_b (512B global), never a smaller buffer.
// The sha3_* and shake_* standard functions are NOT included here — not needed.

#include <string.h>
#include <avr/pgmspace.h>
#include "fips202.h"

// Keccak round constants in PROGMEM (saves 192B RAM vs "static const")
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
static const uint8_t PILN[24] PROGMEM = {
    10, 7, 11, 17, 18,  3,  5, 16,
     8, 21, 24,  4, 15, 23, 19, 13,
    12,  2, 20, 14, 22,  9,  6,  1
};
static const uint8_t ROTC[24] PROGMEM = {
     1,  3,  6, 10, 15, 21, 28, 36,
    45, 55,  2, 14, 27, 41, 56,  8,
    25, 43, 62, 18, 39, 61, 20, 44
};

// always_inline: eliminates function-call frame overhead on AVR (no CALL/RET, no
// callee-saved spills for uint64_t args, no __ashldi3/__lshrdi3 call chains).
static inline __attribute__((always_inline))
uint64_t rotl64(uint64_t x, uint8_t n) { return (x << n) | (x >> (64u - n)); }

static inline __attribute__((always_inline))
uint64_t load64(const uint8_t *x) {
    uint64_t r = 0; uint8_t i;
    for (i = 0; i < 8; i++) r |= (uint64_t)x[i] << (8*i);
    return r;
}

static inline __attribute__((always_inline))
void store64(uint8_t *x, uint64_t u) {
    uint8_t i;
    for (i = 0; i < 8; i++) x[i] = (uint8_t)(u >> (8*i));
}

// Keccak-f[1600]: bc and chi temps live in s[25..30] (spare buffer area).
// s must point to at least 31 * 8 = 248 bytes. We always pass g_b (512B). Safe.
#ifdef K512_COUNT_F1600
unsigned long g_f1600_calls = 0;   // WP1/WP4 operation counter
#endif

static void keccak_f1600(uint64_t *s) {
#ifdef K512_COUNT_F1600
    g_f1600_calls++;
#endif
    uint64_t * const bc = s + 25;   // s[25..29]: scratch for bc[5] and chi temps
    uint64_t * const tp = s + 30;   // s[30]: scratch for t in rho+pi
    uint8_t i, j, round;  // uint8_t saves 1 callee-saved reg per var vs int on AVR

    for (round = 0; round < 24; round++) {
        // Theta: column XOR into bc[0..4], then spread
        for (i = 0; i < 5; i++)
            bc[i] = s[i] ^ s[i+5] ^ s[i+10] ^ s[i+15] ^ s[i+20];
        for (i = 0; i < 5; i++) {
            *tp = bc[(i+4)%5] ^ rotl64(bc[(i+1)%5], 1);
            for (j = 0; j < 25; j += 5) s[j+i] ^= *tp;
        }

        // Rho + Pi: rotate and permute
        *tp = s[1];
        for (i = 0; i < 24; i++) {
            j      = pgm_read_byte(&PILN[i]);
            bc[0]  = s[j];
            s[j]   = rotl64(*tp, pgm_read_byte(&ROTC[i]));
            *tp    = bc[0];
        }

        // Chi: non-linear step — bc[0..4] holds the row before modification
        for (j = 0; j < 25; j += 5) {
            bc[0]=s[j]; bc[1]=s[j+1]; bc[2]=s[j+2]; bc[3]=s[j+3]; bc[4]=s[j+4];
            s[j+0]^=(~bc[1])&bc[2]; s[j+1]^=(~bc[2])&bc[3];
            s[j+2]^=(~bc[3])&bc[4]; s[j+3]^=(~bc[4])&bc[0]; s[j+4]^=(~bc[0])&bc[1];
        }

        // Iota: XOR round constant
        {
            uint64_t rc = (uint64_t)pgm_read_dword(&RC_LO[round])
                        | ((uint64_t)pgm_read_dword(&RC_HI[round]) << 32);
            s[0] ^= rc;
        }
    }
}

void keccak_absorb_raw(uint64_t *s, unsigned int rate,
                       const uint8_t *in, size_t inlen, uint8_t dsep) {
    uint8_t i;  // uint8_t: rate/8 <= 21, fits in single register on AVR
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
                        uint64_t *s, unsigned int rate) {
    uint8_t i;  // uint8_t: rate/8 <= 21, fits in single register on AVR
    while (nblocks > 0) {
        keccak_f1600(s);
        for (i = 0; i < rate/8; i++) store64(out + 8*i, s[i]);
        for (i = (rate/8)*8; i < rate; i++) out[i] = ((uint8_t*)s)[i];
        out += rate; nblocks--;
    }
}
