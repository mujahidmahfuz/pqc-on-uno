// ML-KEM-512 key generation on the chip (FIPS 203, ML-KEM.KeyGen_internal).
// Included at the END of k512_kem.c, so it can use its buffers.
//
//   (rho, sigma) = SHA3-512(d || 2)
//   t = A * s + e          <- one row at a time
//   public key  = t || rho
//
// The secret s is made again from d whenever needed, so it is never stored.

#define EE_RHO (K512_EE_EK + K512_K * K512_POLYBYTES)   // rho sits after t

static void ee_write(uint16_t at, uint8_t b) {
    eeprom_update_byte((uint8_t *)(uintptr_t)at, b);
}

// Undo the 1/R factor that basemul leaves behind. 1353 = R*R mod q.
static void poly_tomont(int16_t r[256]) {
    for (int i = 0; i < 256; i++) r[i] = fqmul(r[i], 1353);
}

// Pack 256 numbers of 12 bits into 384 bytes of EEPROM.
static void poly_to_eeprom(const int16_t r[256], uint16_t at) {
    for (int i = 0; i < 128; i++) {
        uint16_t x = to_pos(r[2*i]);
        uint16_t y = to_pos(r[2*i+1]);
        ee_write(at++, (uint8_t)x);
        ee_write(at++, (uint8_t)((x >> 8) | (y << 4)));
        ee_write(at++, (uint8_t)(y >> 4));
    }
}

// rho = public seed, sigma = secret seed.
static void split_seed(const uint8_t d[32], uint8_t rho[32], uint8_t sigma[32]) {
    uint8_t *inp = (uint8_t *)g_c;
    memcpy(inp, d, 32);
    inp[32] = K512_K;
    keccak_absorb_raw(GB_KECCAK, SHA3_512_RATE, inp, 33, 0x06);
    keccak_squeeze_raw(GB_SQZBUF, 1, GB_KECCAK, SHA3_512_RATE);
    memcpy(rho,   GB_SQZBUF,      32);
    memcpy(sigma, GB_SQZBUF + 32, 32);
}

// g_a = SampleNTT(rho || x || y), with rho in RAM.
static void matrix_from_ram(uint8_t x, uint8_t y, const uint8_t rho[32]) {
    uint8_t *extseed = (uint8_t *)g_a;
    memcpy(extseed, rho, 32);
    extseed[32] = x;
    extseed[33] = y;
    sample_matrix_poly();
}

// One row: g_c = t[i] = sum over j of A[i][j] * s[j], plus e[i].
static void keygen_row(uint8_t i, const uint8_t rho[32], const uint8_t sigma[32]) {
    memset(g_c, 0, sizeof(g_c));
    for (uint8_t j = 0; j < K512_K; j++) {
        matrix_from_ram(j, i, rho);      // g_a = A[i][j] (column goes first)
        gen_sp_poly(sigma, j);           // g_b = s[j]
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c, g_a, g_b);
    }
    poly_tomont(g_c);
    gen_sp_poly(sigma, (uint8_t)(K512_K + i));   // g_b = e[i]
    ntt_fwd(g_b);
    for (int n = 0; n < 256; n++) g_c[n] += g_b[n];
    poly_reduce(g_c);
}

// H = SHA3-256(ek). ek is read from EEPROM byte by byte.
static void hash_ek(void) {
    uint8_t *s = (uint8_t *)g_b;
    uint8_t pos = 0;
    memset(s, 0, 200);
    for (uint16_t n = 0; n < K512_PK_BYTES; n++)
        absorb_byte(eeprom_read_byte((uint8_t *)(uintptr_t)(K512_EE_EK + n)), &pos);
    s[pos] ^= 0x06;                      // SHA3 padding
    s[SHA3_256_RATE - 1] ^= 0x80;
    keccak_squeeze_raw(s, 1, GB_KECCAK, SHA3_256_RATE);
    for (uint8_t n = 0; n < 32; n++) ee_write(K512_EE_H + n, s[n]);
}

// Erase secrets. "volatile" stops the compiler from removing the writes.
static void erase(void *p, uint16_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

__attribute__((noinline)) void k512_keygen(const uint8_t d[K512_SYMBYTES]) {
    uint8_t *rho   = g_m_prime;          // reuse the KEM's buffers: no new RAM
    uint8_t *sigma = g_r_prime;

    split_seed(d, rho, sigma);
    for (uint8_t i = 0; i < K512_K; i++) {
        keygen_row(i, rho, sigma);
        poly_to_eeprom(g_c, (uint16_t)(K512_EE_EK + i * K512_POLYBYTES));
    }
    for (uint8_t n = 0; n < 32; n++) ee_write(EE_RHO + n, rho[n]);
    hash_ek();

    erase(sigma, 32);
    erase(g_a, sizeof(g_a));
    erase(g_b, sizeof(g_b));             // held s, e and the hash state
}
