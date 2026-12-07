// Standalone Keccak / SHA3 / SHAKE implementation
// Works on Arduino AVR (8-bit) - uint64_t is emulated by AVR-GCC (slow but correct)
// Based on the public-domain "tiny_sha3" by Markku-Juhani O. Saarinen

#include <string.h>
#include "fips202.h"

// --- Keccak-f[1600] round constants ---
static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808AULL, 0x8000000080008000ULL,
    0x000000000000808BULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008AULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800AULL, 0x800000008000000AULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL
};

// Pi permutation - which slot to pull from next in the chain
static const int PILN[24] = {
    10, 7, 11, 17, 18,  3,  5, 16,
     8, 21, 24,  4, 15, 23, 19, 13,
    12,  2, 20, 14, 22,  9,  6,  1
};

// Rho rotation amounts along the chain
static const int ROTC[24] = {
     1,  3,  6, 10, 15, 21, 28, 36,
    45, 55,  2, 14, 27, 41, 56,  8,
    25, 43, 62, 18, 39, 61, 20, 44
};

// Rotate left 64-bit word
static uint64_t rotl64(uint64_t x, int n) {
    return (x << n) | (x >> (64 - n));
}

// Load 8 bytes as little-endian uint64 (safe for unaligned AVR)
static uint64_t load64(const uint8_t *x) {
    uint64_t r = 0;
    int i;
    for (i = 0; i < 8; i++)
        r |= (uint64_t)x[i] << (8 * i);
    return r;
}

// Store uint64 as 8 little-endian bytes (safe for AVR)
static void store64(uint8_t *x, uint64_t u) {
    int i;
    for (i = 0; i < 8; i++)
        x[i] = (uint8_t)(u >> (8 * i));
}

// The main Keccak permutation - 24 rounds on a 5x5 state of uint64
// NOTE: on 8-bit AVR this is SLOW (each uint64 op is ~8 instructions)
// Expected: ~50-200ms per call on Arduino at 16MHz
static void keccak_f1600(uint64_t s[25]) {
    uint64_t bc[5], t;
    int i, j, round;

    for (round = 0; round < 24; round++) {

        // Theta: XOR column parities
        for (i = 0; i < 5; i++)
            bc[i] = s[i] ^ s[i+5] ^ s[i+10] ^ s[i+15] ^ s[i+20];
        for (i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (j = 0; j < 25; j += 5)
                s[j + i] ^= t;
        }

        // Rho + Pi: rotate and permute in a single chain pass
        t = s[1];
        for (i = 0; i < 24; i++) {
            j = PILN[i];
            bc[0] = s[j];
            s[j] = rotl64(t, ROTC[i]);
            t = bc[0];
        }

        // Chi: non-linear mixing within each row
        for (j = 0; j < 25; j += 5) {
            uint64_t b0 = s[j], b1 = s[j+1], b2 = s[j+2],
                     b3 = s[j+3], b4 = s[j+4];
            s[j+0] ^= (~b1) & b2;
            s[j+1] ^= (~b2) & b3;
            s[j+2] ^= (~b3) & b4;
            s[j+3] ^= (~b4) & b0;
            s[j+4] ^= (~b0) & b1;
        }

        // Iota: add round constant to first word
        s[0] ^= RC[round];
    }
}

// --- Generic absorb (does NOT apply final permutation) ---
// rate: bytes per block (168 for SHAKE128, 136 for SHAKE256/SHA3-256, 72 for SHA3-512)
// dsep: domain separation byte (0x1F for SHAKE, 0x06 for SHA3)
static void keccak_absorb_once(uint64_t *s, unsigned int rate,
                                const uint8_t *in, size_t inlen, uint8_t dsep) {
    unsigned int i;

    // Clear state
    memset(s, 0, 200);

    // Absorb complete blocks
    while (inlen >= rate) {
        for (i = 0; i < rate / 8; i++)
            s[i] ^= load64(in + 8 * i);
        keccak_f1600(s);
        in += rate;
        inlen -= rate;
    }

    // Absorb remaining bytes + padding (byte-level XOR into little-endian state)
    for (i = 0; i < inlen; i++)
        ((uint8_t *)s)[i] ^= in[i];
    ((uint8_t *)s)[inlen] ^= dsep;
    ((uint8_t *)s)[rate - 1] ^= 0x80;
    // NOTE: permutation NOT applied here - done at start of first squeeze
}

// --- Generic squeeze ---
// Applies permutation FIRST, then extracts rate bytes
static void keccak_squeezeblocks(uint8_t *out, size_t nblocks,
                                  uint64_t *s, unsigned int rate) {
    unsigned int i;
    while (nblocks > 0) {
        keccak_f1600(s);
        for (i = 0; i < rate / 8; i++)
            store64(out + 8 * i, s[i]);
        // handle leftover bytes if rate % 8 != 0
        for (i = (rate / 8) * 8; i < rate; i++)
            out[i] = ((uint8_t *)s)[i];
        out += rate;
        nblocks--;
    }
}

// --- Public SHAKE-128 API ---

void shake128_inc_init(keccak_state *state) {
    memset(state, 0, sizeof(*state));
}

void shake128_absorb_once(keccak_state *state,
                           const uint8_t *in, size_t inlen) {
    keccak_absorb_once(state->s, SHAKE128_RATE, in, inlen, 0x1F);
    state->pos = 0;
}

void shake128_inc_ctx_release(keccak_state *state) {
    (void)state; // nothing to free (stack-based)
}

void shake128_squeezeblocks(uint8_t *out, size_t nblocks,
                              keccak_state *state) {
    keccak_squeezeblocks(out, nblocks, state->s, SHAKE128_RATE);
}

// --- One-shot SHAKE-256 ---

void shake256(uint8_t *out, size_t outlen,
              const uint8_t *in, size_t inlen) {
    uint64_t s[25];
    uint8_t tmp[SHAKE256_RATE];

    keccak_absorb_once(s, SHAKE256_RATE, in, inlen, 0x1F);

    while (outlen >= SHAKE256_RATE) {
        keccak_f1600(s);
        unsigned int i;
        for (i = 0; i < SHAKE256_RATE / 8; i++)
            store64(out + 8 * i, s[i]);
        out += SHAKE256_RATE;
        outlen -= SHAKE256_RATE;
    }
    if (outlen > 0) {
        keccak_f1600(s);
        unsigned int i;
        for (i = 0; i < SHAKE256_RATE / 8; i++)
            store64(tmp + 8 * i, s[i]);
        for (i = 0; i < outlen; i++)
            out[i] = tmp[i];
    }
}

// --- One-shot SHA3-256 (32-byte hash) ---

void sha3_256(uint8_t *out, const uint8_t *in, size_t inlen) {
    uint64_t s[25];
    unsigned int i;

    keccak_absorb_once(s, SHA3_256_RATE, in, inlen, 0x06);
    keccak_f1600(s);
    for (i = 0; i < 32 / 8; i++)
        store64(out + 8 * i, s[i]);
}

// --- One-shot SHA3-512 (64-byte hash) ---

void sha3_512(uint8_t *out, const uint8_t *in, size_t inlen) {
    uint64_t s[25];
    unsigned int i;

    keccak_absorb_once(s, SHA3_512_RATE, in, inlen, 0x06);
    keccak_f1600(s);
    for (i = 0; i < 64 / 8; i++)
        store64(out + 8 * i, s[i]);
}
