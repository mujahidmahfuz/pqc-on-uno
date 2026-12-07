// Micro-RLWE implementation for Arduino UNO
// See micro_rlwe.h for full explanation

#include <Arduino.h>
#include "micro_rlwe.h"

// ============================================================
// RANDOM NUMBER GENERATOR
// Simple xorshift32 — NOT cryptographically secure.
// Used for testing only. Real deployment needs a hardware RNG.
// ============================================================

static uint32_t rng_state = 0xDEADBEEF;

// Mix in entropy from analog pins and the timer
void rlwe_seed_rng(void) {
    rng_state = 0;
    for (int i = 0; i < 32; i++) {
        rng_state ^= (uint32_t)analogRead(A0) << 0;
        rng_state ^= (uint32_t)analogRead(A1) << 8;
        rng_state ^= (uint32_t)micros()        << 16;
        // Mix the state
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 17;
        rng_state ^= rng_state << 5;
    }
    if (rng_state == 0) rng_state = 0x12345678;
}

// Returns a pseudo-random 32-bit value
static uint32_t rng32(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state;
}

// ============================================================
// POLYNOMIAL HELPERS
// A polynomial is stored as uint16_t[RLWE_N] = 128 bytes.
// All coefficients are in [0, RLWE_Q - 1].
// We work in R_q = Z_q[X] / (X^n + 1), meaning X^n = -1.
// ============================================================

// The polynomial multiplier needs a temporary 256-byte accumulator.
// Declared static (BSS) to keep it off the stack.
// This is shared — never call poly_mul from two places at once.
static int32_t mul_tmp[RLWE_N];

// r = a * b  in  Z_q[X] / (X^n + 1)
//
// Schoolbook O(n^2) multiplication.
// For n=64: 64*64 = 4096 multiply-add operations.
// At 16MHz AVR: roughly 5-10ms. Fast enough.
//
// How negacyclic reduction works:
//   Normal: a[i]*b[j] lands at result[i+j]
//   Wrap:   if i+j >= n, it lands at result[i+j-n] BUT with a sign flip
//           (because X^n = -1, so X^(n+k) = -X^k)
static void poly_mul(uint16_t *r, const uint16_t *a, const uint16_t *b) {
    int i, j;

    for (i = 0; i < RLWE_N; i++) mul_tmp[i] = 0;

    for (i = 0; i < RLWE_N; i++) {
        if (a[i] == 0) continue;             // skip zero coefficients (speed)
        for (j = 0; j < RLWE_N; j++) {
            int32_t prod = (int32_t)a[i] * (int32_t)b[j];
            if (i + j < RLWE_N) {
                mul_tmp[i + j] += prod;       // no wrap: add normally
            } else {
                mul_tmp[i + j - RLWE_N] -= prod; // wrap: subtract (X^n = -1)
            }
        }
    }

    // Reduce each accumulated value mod q into [0, q-1]
    for (i = 0; i < RLWE_N; i++) {
        int32_t t = mul_tmp[i] % (int32_t)RLWE_Q;
        if (t < 0) t += RLWE_Q;
        r[i] = (uint16_t)t;
    }
}

// r = a + b mod q
static void poly_add(uint16_t *r, const uint16_t *a, const uint16_t *b) {
    for (int i = 0; i < RLWE_N; i++) {
        uint16_t s = a[i] + b[i];
        r[i] = (s >= RLWE_Q) ? s - RLWE_Q : s;
    }
}

// ============================================================
// POLYNOMIAL GENERATION
// ============================================================

// Expand a 16-byte seed into a uniform polynomial mod q.
// Deterministic: same seed always gives same polynomial.
// Uses a local LCG — does not touch the global rng_state.
static void expand_poly(uint16_t *r, const uint8_t *seed) {
    // Mix seed into a local state using LCG
    uint32_t state = 0x1234ABCD;
    for (int i = 0; i < RLWE_SEED_BYTES; i++) {
        state ^= (uint32_t)seed[i] << ((i % 4) * 8);
        state = state * 1664525UL + 1013904223UL;
    }

    // Generate coefficients uniform in [0, q-1]
    // Rejection sampling: accept if value < q * floor(65536/q)
    // For q=769: 769 * 85 = 65365, so ~99.7% accept rate
    for (int i = 0; i < RLWE_N; i++) {
        uint16_t v;
        do {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            v = (uint16_t)(state & 0xFFFF);
        } while (v >= (uint16_t)(RLWE_Q * 85u));
        r[i] = v % RLWE_Q;
    }
}

// Generate a "small" polynomial using Centered Binomial Distribution with eta=2.
// Each coefficient is in {-2, -1, 0, 1, 2} and stored as uint16_t in [0, q-1]:
//   -2 → q-2 = 767
//   -1 → q-1 = 768
//    0 → 0
//    1 → 1
//    2 → 2
//
// CBD(eta=2): take 4 random bits, split into two pairs.
// coeff = (number of 1s in first pair) - (number of 1s in second pair)
// This gives distribution: P(-2)=1/16, P(-1)=4/16, P(0)=6/16, P(1)=4/16, P(2)=1/16
static void gen_small_poly(uint16_t *r) {
    for (int i = 0; i < RLWE_N; i++) {
        uint8_t bits = (uint8_t)rng32();
        int8_t a_sum = ((bits >> 0) & 1) + ((bits >> 1) & 1);
        int8_t b_sum = ((bits >> 2) & 1) + ((bits >> 3) & 1);
        int8_t coeff = a_sum - b_sum;           // in {-2,-1,0,1,2}
        r[i] = (coeff >= 0) ? (uint16_t)coeff  // 0, 1, or 2
                             : (uint16_t)(RLWE_Q + coeff); // 767 or 768
    }
}

// ============================================================
// KEY GENERATION
// ============================================================

void rlwe_keygen(uint8_t *pk_out, uint8_t *sk_out) {
    // pk layout: [16-byte seed | 128-byte b polynomial]
    uint8_t  *seed = pk_out;
    uint16_t *pk_b = (uint16_t *)(pk_out + RLWE_SEED_BYTES);
    uint16_t *sk   = (uint16_t *)sk_out;

    // 1. Generate random seed for the public polynomial a
    for (int i = 0; i < RLWE_SEED_BYTES; i++)
        seed[i] = (uint8_t)rng32();

    // 2. Generate secret key: small polynomial sk
    gen_small_poly(sk);

    // 3. Generate error polynomial e (stack: 128 bytes)
    uint16_t e[RLWE_N];
    gen_small_poly(e);

    // 4. Expand seed → uniform public polynomial a (stack: 128 bytes)
    uint16_t a[RLWE_N];
    expand_poly(a, seed);

    // 5. Compute pk_b = a * sk + e  (using static mul_tmp, no extra stack)
    poly_mul(pk_b, a, sk);
    poly_add(pk_b, pk_b, e);
    // a and e are freed here (scope ends)
}

// ============================================================
// ENCAPSULATION
// ============================================================

void rlwe_enc(const uint8_t *pk, uint8_t *ct_out, uint8_t *key_out) {
    const uint8_t  *seed = pk;
    const uint16_t *pk_b = (const uint16_t *)(pk + RLWE_SEED_BYTES);
    uint16_t *ct_u = (uint16_t *)ct_out;
    uint16_t *ct_v = (uint16_t *)(ct_out + RLWE_POLY_BYTES);

    // 1. Generate the 8-byte random key to share
    for (int i = 0; i < RLWE_KEY_BYTES; i++)
        key_out[i] = (uint8_t)rng32();

    // WHY THE TRICK BELOW:
    // We have 286 bytes of free RAM. enc() originally had three 128-byte
    // local arrays (a, r, e) = 384 bytes on the stack. 384 > 286 → crash.
    //
    // Fix: store r in ct_v temporarily (ct_v is a global array, zero stack cost).
    // Now the max stack at any moment is a+e = 256 bytes, same as keygen().
    // keygen() works, so 256 bytes is proven safe.
    //
    // The tricky call: poly_mul(ct_v, pk_b, ct_v)
    // ct_v appears as both the output (r) AND one input (b = r).
    // This is SAFE because poly_mul accumulates everything into the STATIC
    // mul_tmp[] array first, then writes to r[] in a separate final loop.
    // All reads of b (= ct_v) finish before any write to r (= ct_v).

    gen_small_poly(ct_v);  // ct_v temporarily holds r (128 bytes, already global)

    // 2. Compute ct_u = a*r + e1
    // Peak local stack here: a(128B) + e(128B) = 256B — same as keygen().
    {
        uint16_t a[RLWE_N];
        uint16_t e[RLWE_N];
        expand_poly(a, seed);        // deterministic public polynomial
        poly_mul(ct_u, a, ct_v);     // ct_u = a * r  (r is in ct_v)
        gen_small_poly(e);
        poly_add(ct_u, ct_u, e);     // ct_u = a*r + e1
    }   // a and e freed: 256 bytes returned to stack

    // 3. Compute ct_v = pk_b*r + e2
    // Peak local stack here: e(128B) only.
    // poly_mul reads all of b (=ct_v=r) into mul_tmp before writing output,
    // so passing ct_v as both input and output is safe.
    {
        uint16_t e[RLWE_N];
        poly_mul(ct_v, pk_b, ct_v);  // ct_v = pk_b * r (overwrites r with result, safe)
        gen_small_poly(e);
        poly_add(ct_v, ct_v, e);     // ct_v = pk_b*r + e2
    }   // e freed

    // 4. Encode key bits into ct_v
    // bit=0 → add 0 (no change)
    // bit=1 → add q/2 = 384 (pushes coefficient toward the midpoint)
    for (int i = 0; i < RLWE_KEY_BYTES; i++) {
        for (int b = 0; b < 8; b++) {
            int idx = i * 8 + b;
            if ((key_out[i] >> b) & 1) {
                uint16_t v = ct_v[idx] + (RLWE_Q / 2);
                ct_v[idx] = (v >= RLWE_Q) ? v - RLWE_Q : v;
            }
        }
    }
}

// ============================================================
// DECAPSULATION
// ============================================================

void rlwe_dec(const uint8_t *sk, const uint8_t *ct, uint8_t *key_out) {
    const uint16_t *sk_poly = (const uint16_t *)sk;
    const uint16_t *ct_u   = (const uint16_t *)ct;
    const uint16_t *ct_v   = (const uint16_t *)(ct + RLWE_POLY_BYTES);

    // Compute sk * ct_u (uses static mul_tmp, no extra stack beyond this)
    uint16_t temp[RLWE_N]; // 128 bytes: holds sk * ct_u result
    poly_mul(temp, sk_poly, ct_u);

    // For each of the 64 bit-slots:
    //   diff = ct_v[i] - temp[i]  (mod q)
    //        = v[i] - (sk*u)[i]
    //        ≈ encode(key)[i] + small_noise
    //
    // Decode: if diff is close to q/2 (= 384), bit = 1; else bit = 0
    //   Close to q/2 means: diff in [q/4, 3*q/4) = [192, 576)
    for (int i = 0; i < RLWE_KEY_BYTES; i++) {
        key_out[i] = 0;
        for (int b = 0; b < 8; b++) {
            int idx = i * 8 + b;

            // Subtraction mod q
            int32_t diff = (int32_t)ct_v[idx] - (int32_t)temp[idx];
            if (diff < 0) diff += RLWE_Q;

            // Round to nearest: is this coeff closer to 0 or to q/2?
            if (diff >= RLWE_Q / 4 && diff < (3 * RLWE_Q) / 4) {
                key_out[i] |= (1 << b); // bit = 1
            }
            // else: bit = 0 (already 0 from initialization)
        }
    }
    // temp freed here
}
