// FIPS 203 add-ons for ML-KEM-512: input checks and secret wiping.
// Include AFTER k512_kem_body.h (uses its buffers).

// Check 1 - before encapsulating (FIPS 203 section 7.2, "modulus check"):
// every 12-bit number stored in the public key must be smaller than q.
// Public data only. The length check is done by the fixed array size.
uint8_t k512_ek_ok(const uint8_t *pk_pgm) {
    for (uint16_t i = 0; i < K512_K * K512_POLYBYTES; i += 3) {
        uint8_t a = pgm_read_byte(pk_pgm + i);
        uint8_t b = pgm_read_byte(pk_pgm + i + 1);
        uint8_t c = pgm_read_byte(pk_pgm + i + 2);
        uint16_t x = (uint16_t)(a | ((uint16_t)(b & 0x0F) << 8));
        uint16_t y = (uint16_t)((b >> 4) | ((uint16_t)c << 4));
        if (x >= K512_Q || y >= K512_Q) return 0;
    }
    return 1;
}

// Check 2 - before decapsulating (section 7.3, "hash check"):
// the stored H must really be SHA3-256(public key).
// The key is hashed byte by byte, so it never needs to be in RAM.
uint8_t k512_dk_ok(const uint8_t *pk_pgm, const uint8_t *h_pgm) {
    uint8_t *s = (uint8_t *)g_b;
    uint8_t pos = 0;
    memset(s, 0, 200);
    for (uint16_t i = 0; i < K512_K * K512_POLYBYTES + 32; i++)
        absorb_byte(pgm_read_byte(pk_pgm + i), &pos);   // same rate as SHAKE256
    s[pos] ^= 0x06;                                     // SHA3 padding
    s[SHA3_256_RATE - 1] ^= 0x80;
    keccak_squeeze_raw(s, 1, GB_KECCAK, SHA3_256_RATE);
    uint8_t diff = 0;
    for (uint8_t i = 0; i < 32; i++) diff |= (uint8_t)(s[i] ^ pgm_read_byte(h_pgm + i));
    return diff == 0;
}

// Section 3.3: destroy intermediate values. Call after every enc or dec.
// "volatile" stops the compiler from removing the writes.
static void wipe(void *p, uint16_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

__attribute__((noinline)) void k512_wipe(void) {
    wipe(g_a, sizeof(g_a));
    wipe(g_b, sizeof(g_b));
    wipe(g_c, sizeof(g_c));
    wipe(g_kem_tmp, sizeof(g_kem_tmp));
    wipe(g_m_prime, sizeof(g_m_prime));
    wipe(g_r_prime, sizeof(g_r_prime));
    // also scrub the unused stack below us, where locals were left behind
    extern uint8_t __bss_end;
    volatile uint8_t marker;
    volatile uint8_t *v = &__bss_end;
    while (v < &marker - 4) *v++ = 0;
}
