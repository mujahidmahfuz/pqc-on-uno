// PC sanity check for WP1_PROFILE.ino's run_enc()/run_dec() logic --
// re-implements the exact same call sequence (copy-pasted from the .ino,
// minus Serial/timing calls) and checks the result is correct BEFORE
// spending real hardware time. Not a substitute for the hardware run --
// WP1's actual deliverable is real timing/keccak-count/stack numbers,
// which only the board can produce.
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "k512_kem_body.h"
#include "k512_m5_testdata.h"

uint8_t g_buf1[32], g_buf2[32], g_Kenc[32];

static void run_enc(void) {
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K512_K * K512_POLYBYTES);
    memcpy(g_buf1, m_kem, 32);
    g_hash(g_buf1, H_pk_pgm, g_Kenc, g_buf2);

    for (int i = 0; i < K512_K; i++) {
        memset(g_c, 0, sizeof(g_c));
        for (int j = 0; j < K512_K; j++) {
            gen_matrix_poly((uint8_t)i, (uint8_t)j, pub_seed_pgm);
            gen_sp_poly(g_buf2, (uint8_t)j);
            ntt_fwd(g_b); poly_reduce(g_b);
            basemul_acc(g_c, g_a, g_b);
        }
        poly_reduce(g_c); ntt_inv(g_c);
        gen_ep_poly(g_buf2, (uint8_t)(K512_K + i));
        for (int k = 0; k < 256; k++) g_c[k] += g_b[k];
        poly_reduce(g_c);
        compress_u_to_eeprom(g_c, i * 320);
    }

    memset(g_c, 0, sizeof(g_c));
    for (int j = 0; j < K512_K; j++) {
        poly_from_pgm(g_a, pk_pgm + (uint16_t)((unsigned int)j * K512_POLYBYTES));
        gen_sp_poly(g_buf2, (uint8_t)j);
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    gen_ep_poly(g_buf2, (uint8_t)(2 * K512_K));
    for (int k = 0; k < 256; k++) g_c[k] += g_b[k];
    poly_frommsg(g_a, g_buf1);
    for (int k = 0; k < 256; k++) g_c[k] += g_a[k];
    poly_reduce(g_c);
    compress_v_to_eeprom(g_c, 640);
}

static uint8_t run_dec(void) {
    memset(g_c, 0, sizeof(g_c));
    for (int i = 0; i < K512_K; i++) {
        decomp_u_eeprom(g_b, i);
        ntt_fwd(g_b); poly_reduce(g_b);
        poly_from_pgm(g_a, sk_pgm + (uint16_t)((unsigned int)i * K512_POLYBYTES));
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    decomp_v_eeprom(g_b);
    for (int i = 0; i < 256; i++) g_c[i] = g_b[i] - g_c[i];
    poly_reduce(g_c);
    poly_tomsg(g_buf1, g_c);

    g_hash(g_buf1, H_pk_pgm, g_kem_tmp, g_buf2);
    uint8_t diff = k512_stream_enc_verify(pk_pgm, g_buf1, g_buf2);

    uint8_t d = diff;
    d |= (uint8_t)(d >> 4); d |= (uint8_t)(d >> 2); d |= (uint8_t)(d >> 1); d &= 1;
    uint8_t mask = (uint8_t)(0u - d);
    uint8_t K_dec[32];
    for (int i = 0; i < 32; i++)
        K_dec[i] = (uint8_t)((g_kem_tmp[i] & (uint8_t)~mask) | (0 & mask));

    return memcmp(g_Kenc, K_dec, 32) == 0;
}

int main(void) {
    memset(host_eeprom, 0, sizeof(host_eeprom));
    run_enc();
    int ok = run_dec();
    printf("WP1_PROFILE logic sanity check: K match = %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
