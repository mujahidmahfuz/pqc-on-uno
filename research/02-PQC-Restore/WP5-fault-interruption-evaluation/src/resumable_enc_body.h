// resumable_enc_body.h — WP5: TRUE resumable encapsulation.
//
// WP3's own demo proved CORRECTNESS of resuming (the recovered random
// input reproduces the identical shared secret) but re-ran the ENTIRE
// operation from scratch each time using the recovered seed -- it never
// actually skipped already-completed work. WP4's whole Wasted-
// Computation-Ratio analysis assumes a resume that DOES skip completed
// rows; without this file, WP4's predictions have nothing real to be
// tested against. This is that mechanism.
//
// MUST be #included after k512_kem_body.h and checkpoint_body.h (needs
// g_a/g_b/g_c, gen_matrix_poly, gen_sp_poly, gen_ep_poly, ntt_fwd,
// poly_reduce, basemul_acc, compress_u/v_to_eeprom, poly_from_pgm,
// poly_frommsg, g_hash, ckpt_save/ckpt_load/ckpt_clear).
//
// Checkpoint phase values -- WP2/WP4 established only these two
// boundaries are structurally meaningful (each is exactly where a row's
// ciphertext half is already safely committed to EEPROM):
//   CKPT_PHASE_FRESH (0, from checkpoint_body.h) = no checkpoint / fresh start
//   CKPT_PHASE_ROW0  (1) = row 0 (i=0) complete, u_0 committed
//   CKPT_PHASE_ROW1  (2) = row 1 (i=1) complete, u fully committed, v not started

#define CKPT_PHASE_ROW0 1
#define CKPT_PHASE_ROW1 2

// Runs row i's computation (matrix + noise + NTT + multiply-accumulate +
// compress) and checkpoints immediately afterward. `r` must already be
// the correct, derived encryption randomness for `m` (the caller derives
// it once via g_hash, whether starting fresh or resuming).
static void k512_row_enc(const uint8_t *pk_pgm, const uint8_t *z_pgm,
                         const uint8_t m[32], const uint8_t r[32], uint8_t i) {
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K512_K * K512_POLYBYTES);
    memset(g_c, 0, sizeof(g_c));
    for (uint8_t j = 0; j < K512_K; j++) {
        gen_matrix_poly(i, j, pub_seed_pgm);
        gen_sp_poly(r, j);
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    gen_ep_poly(r, (uint8_t)(K512_K + i));
    for (int k = 0; k < 256; k++) g_c[k] += g_b[k];
    poly_reduce(g_c);
    compress_u_to_eeprom(g_c, i * 320);

    // Checkpoint immediately after this row's ciphertext half is safely
    // committed -- exactly the boundary WP2/WP4 identified as meaningful.
    ckpt_save(z_pgm, (uint8_t)(i + 1), 0, m);
}

// Runs the v (second ciphertext half) computation. NOT checkpointed --
// WP4's analysis found no boundary inside it clears the greedy decision
// rule's bar, and it is the operation's final phase anyway (nothing left
// to protect afterward).
static void k512_v_enc(const uint8_t *pk_pgm, const uint8_t m[32], const uint8_t r[32]) {
    memset(g_c, 0, sizeof(g_c));
    for (uint8_t j = 0; j < K512_K; j++) {
        poly_from_pgm(g_a, pk_pgm + (uint16_t)((unsigned int)j * K512_POLYBYTES));
        gen_sp_poly(r, j);
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c, g_a, g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    gen_ep_poly(r, (uint8_t)(2 * K512_K));
    for (int k = 0; k < 256; k++) g_c[k] += g_b[k];
    poly_frommsg(g_a, m);
    for (int k = 0; k < 256; k++) g_c[k] += g_a[k];
    poly_reduce(g_c);
    compress_v_to_eeprom(g_c, 640);
}

// Full, TRULY resumable encapsulation: checks for a checkpoint first,
// and if one is found, SKIPS the already-completed rows entirely instead
// of redoing them -- this is the mechanism WP4's Wasted-Computation-Ratio
// numbers describe. The caller's `m` is only used if no checkpoint is found (a
// genuinely new operation); on resume, the checkpoint's own saved random
// input replaces it in `m`. `start_row_out`, if
// non-NULL, reports which row execution actually started at (0, 1, or 2
// -- 2 meaning "skipped straight to v"), so a caller/test can confirm
// what was actually skipped, not just trust it happened.
void k512_kem_enc_resumable(const uint8_t *pk_pgm, const uint8_t *H_pk_pgm,
                            const uint8_t *z_pgm, uint8_t m[32],
                            uint8_t K_out[32], uint8_t *start_row_out) {
    // No copies on the stack (the stack overflowed here). `m` is the caller's
    // buffer: on resume it is OVERWRITTEN with the saved message.
    // g_kem_tmp (idle during encapsulation) holds the coins.
    uint8_t * const r = g_kem_tmp;
    uint16_t seq; uint8_t phase, loop;
    uint8_t resumed = ckpt_load(z_pgm, &seq, &phase, &loop, m);

    uint8_t start_i;
    if (resumed) {
        start_i = phase;   // CKPT_PHASE_ROW0(1) -> skip row0, start at row1; CKPT_PHASE_ROW1(2) -> skip both rows
    } else {
        start_i = 0;
    }
    if (start_row_out) *start_row_out = start_i;

    g_hash(m, H_pk_pgm, K_out, r);   // deterministic given m -- identical whether fresh or resumed

    for (uint8_t i = start_i; i < K512_K; i++) k512_row_enc(pk_pgm, z_pgm, m, r, i);
    k512_v_enc(pk_pgm, m, r);

    ckpt_clear();
}
