// ML-KEM-512 decapsulation from the seed (d, z) only.
// Included after k512_keygen_body.h.
//
// No secret key and no public key is stored. Both come from the seed.
//
// The trick for the public key. Encryption needs   v = t . r + e2 + msg
// and the public key is                            t = A s + e
// so                                       t . r = s . (A' r) + e . r
// Every piece on the right can be made from the seed, one at a time,
// and the answer is exactly the same.

static uint8_t g_sigma[32];   // SECRET noise seed

// g_a = A[j][i]. The public seed rho is read from EEPROM (keygen left it there).
static void matrix_from_ee(uint8_t i, uint8_t j) {
    uint8_t *extseed = (uint8_t *)g_a;
    for (uint8_t n = 0; n < 32; n++)
        extseed[n] = eeprom_read_byte((uint8_t *)(uintptr_t)(EE_RHO + n));
    extseed[32] = i;
    extseed[33] = j;
    sample_matrix_poly();
}

// g_b = NTT of the noise polynomial (seed, nonce)
static void noise_hat(const uint8_t seed[32], uint8_t nonce) {
    gen_sp_poly(seed, nonce);
    ntt_fwd(g_b);
    poly_reduce(g_b);
}

// a = a * b (NTT domain). Same maths as basemul_acc, but without a 3rd buffer.
static void pair_mul(int16_t a[2], const int16_t b[2], int16_t z) {
    int16_t t0 = fqmul(fqmul(a[1], b[1]), z) + fqmul(a[0], b[0]);
    int16_t t1 = fqmul(a[0], b[1]) + fqmul(a[1], b[0]);
    a[0] = t0;
    a[1] = t1;
}
static void basemul_into(int16_t a[256], const int16_t b[256]) {
    for (int i = 0; i < 64; i++) {
        int16_t z = (int16_t)pgm_read_word(&zetas[64 + i]);
        pair_mul(a + 4*i,     b + 4*i,     z);
        pair_mul(a + 4*i + 2, b + 4*i + 2, -z);
    }
}

// msg = v - s . u
static void seed_decrypt(uint8_t msg[32]) {
    memset(g_c, 0, sizeof(g_c));
    for (uint8_t i = 0; i < K512_K; i++) {
        noise_hat(g_sigma, i);                    // g_b = s[i]
        memcpy(g_a, g_b, sizeof(g_a));
        decomp_u_eeprom(g_b, i);
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    decomp_v_eeprom(g_b);
    for (int n = 0; n < 256; n++) g_c[n] = g_b[n] - g_c[n];
    poly_reduce(g_c);
    poly_tomsg(msg, g_c);
}

// Re-encrypt the u part and compare with EEPROM.
static void verify_u(const uint8_t coins[32], uint8_t *diff) {
    for (uint8_t i = 0; i < K512_K; i++) {
        memset(g_c, 0, sizeof(g_c));
        for (uint8_t j = 0; j < K512_K; j++) {
            matrix_from_ee(i, j);                 // g_a = A[j][i]
            noise_hat(coins, j);                  // g_b = r[j]
            basemul_acc(g_c, g_a, g_b);
        }
        poly_reduce(g_c); ntt_inv(g_c);
        gen_ep_poly(coins, (uint8_t)(K512_K + i));
        for (int n = 0; n < 256; n++) g_c[n] += g_b[n];
        poly_reduce(g_c);
        compress_u_verify(g_c, i * 320, diff);
    }
}

// Re-encrypt the v part (without any public key) and compare with EEPROM.
static void verify_v(const uint8_t msg[32], const uint8_t coins[32], uint8_t *diff) {
    memset(g_c, 0, sizeof(g_c));
    // s . (A' r)
    for (uint8_t i = 0; i < K512_K; i++)
        for (uint8_t j = 0; j < K512_K; j++) {
            matrix_from_ee(i, j);                 // g_a = A[j][i]
            noise_hat(coins, j);                  // g_b = r[j]
            basemul_into(g_a, g_b);
            noise_hat(g_sigma, i);                // g_b = s[i]
            basemul_acc(g_c, g_a, g_b);
        }
    poly_tomont(g_c);   // two multiplications left one extra 1/R: remove it
    // + e . r
    for (uint8_t j = 0; j < K512_K; j++) {
        noise_hat(g_sigma, (uint8_t)(K512_K + j));   // e[j]
        memcpy(g_a, g_b, sizeof(g_a));
        noise_hat(coins, j);                         // r[j]
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    gen_ep_poly(coins, (uint8_t)(2 * K512_K));
    for (int n = 0; n < 256; n++) g_c[n] += g_b[n];
    poly_frommsg(g_a, msg);
    for (int n = 0; n < 256; n++) g_c[n] += g_a[n];
    poly_reduce(g_c);
    compress_v_verify(g_c, 640, diff);
}

// (K', r') = SHA3-512(msg || H(ek)),  H(ek) read from EEPROM.
static void g_hash_ee(const uint8_t msg[32], uint8_t K[32], uint8_t r[32]) {
    uint8_t *inp = (uint8_t *)g_c;
    memcpy(inp, msg, 32);
    for (uint8_t n = 0; n < 32; n++)
        inp[32 + n] = eeprom_read_byte((uint8_t *)(uintptr_t)(K512_EE_H + n));
    keccak_absorb_raw(GB_KECCAK, SHA3_512_RATE, inp, 64, 0x06);
    keccak_squeeze_raw(GB_SQZBUF, 1, GB_KECCAK, SHA3_512_RATE);
    memcpy(K, GB_SQZBUF,      32);
    memcpy(r, GB_SQZBUF + 32, 32);
}

__attribute__((noinline)) uint8_t k512_seed_dec(const uint8_t *d_pgm,
                                                const uint8_t *z_pgm,
                                                uint8_t K_out[K512_SYMBYTES]) {
    memcpy_P(g_m_prime, d_pgm, 32);               // m' not needed yet
    split_seed(g_m_prime, g_m_prime, g_sigma);    // keep only sigma

    seed_decrypt(g_m_prime);
    g_hash_ee(g_m_prime, K_out, g_r_prime);      // K' waits in K_out

    uint8_t diff = 0;
    verify_u(g_r_prime, &diff);
    verify_v(g_m_prime, g_r_prime, &diff);

    // Always make the reject key, then pick without a branch.
    rejection_key(z_pgm, g_r_prime);
    uint8_t bad = diff;
    bad |= (uint8_t)(bad >> 4);
    bad |= (uint8_t)(bad >> 2);
    bad |= (uint8_t)(bad >> 1);
    bad &= 1;
    uint8_t mask = (uint8_t)(0u - bad);
    for (uint8_t i = 0; i < 32; i++)
        K_out[i] = (uint8_t)((K_out[i] & (uint8_t)~mask) | (g_r_prime[i] & mask));

    erase(g_sigma, 32);
    erase(g_m_prime, 32);
    erase(g_r_prime, 32);
    erase(g_a, sizeof(g_a));
    erase(g_b, sizeof(g_b));
    erase(g_c, sizeof(g_c));
    return bad;
}
