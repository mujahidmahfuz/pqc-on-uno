// WP1_PROFILE.ino — PQC-Restore, Work Package 1: ML-KEM-512 execution
// profiling on the real Arduino UNO R3.
//
// Goal (from proposal.doc, WP1): understand exactly what the algorithm is
// doing before designing any checkpointing — where the expensive and
// vulnerable points are. This sketch times every distinct operation inside
// one full encapsulation + decapsulation, counts how many keccak_f1600
// permutation calls each one costs, and reports the running peak-stack
// high-water-mark (the "paint the RAM, see how much got touched" method
// already validated elsewhere in this project — see the project's own
// avr_stack_measurement notes) after each phase.
//
// This uses the WP0 baseline (all of NW-1..NW-4 fixed, hardware-confirmed)
// with the SAME body-include trick used by the earlier diagnostic sketches
// so the file-static functions (gen_matrix_poly, gen_sp_poly, ntt_fwd,
// basemul_acc, ...) can be called and timed individually, without touching
// or duplicating the production library logic itself.
//
// RAM DISCIPLINE (see problem_faced.txt Problem NW-6 in the timing-leak
// track): every 32-byte buffer here is a GLOBAL, and buffers are reused
// across enc/dec once their old contents are no longer needed, exactly
// like the production .ino sketches already do -- no stray per-function
// locals stacking on top of the crypto library's own already-tight peak.

#include <avr/eeprom.h>
#include "k512_kem_body.h"
#include "k512_m5_testdata.h"

// ---- runtime stack high-water-mark (paint technique) ----
extern uint8_t __bss_end;
#define PAINT 0xC5
static void paintStack() {
    uint8_t *p = &__bss_end;
    uint8_t here;
    while (p < &here) *p++ = PAINT;
}
static uint16_t stackHighWater() {
    uint8_t *p = &__bss_end;
    while (p < (uint8_t *)RAMEND && *p == PAINT) p++;
    return (uint16_t)RAMEND - (uint16_t)p;
}

// ---- reused global buffers (see RAM DISCIPLINE note above) ----
uint8_t g_buf1[32];   // ENC: m           -> DEC: m_prime
uint8_t g_buf2[32];   // ENC: r           -> DEC: r_prime
uint8_t g_Kenc[32];   // ENC: K_out, must survive to the final comparison

// g_kem_tmp (declared in k512_kem_body.h) already exists in the library
// for exactly this purpose -- reused here as K_prime's storage too, saving
// a fifth 32B buffer.

unsigned long g_t0;
unsigned long g_k0;

static void phaseStart() {
    g_t0 = micros();
    g_k0 = g_f1600_calls;
}
static void phaseEnd(const __FlashStringHelper *label) {
    unsigned long dt = micros() - g_t0;
    unsigned long dk = g_f1600_calls - g_k0;
    Serial.print(label);
    Serial.print(F("\t"));
    Serial.print(dt);
    Serial.print(F(" us\tkeccak+="));
    Serial.print(dk);
    Serial.print(F("\tstack_hwm="));
    Serial.println(stackHighWater());
    g_t0 = micros();
    g_k0 = g_f1600_calls;
}

// ============================================================
// ENCAPSULATION, phase by phase (mirrors k512_kem_enc / k512_stream_enc)
// ============================================================
static void __attribute__((noinline)) run_enc() {
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K512_K * K512_POLYBYTES);

    memcpy_P(g_buf1, m_kem, 32);   // g_buf1 = m

    phaseStart();
    g_hash(g_buf1, H_pk_pgm, g_Kenc, g_buf2);   // g_buf2 = r
    phaseEnd(F("E1  g_hash(m,H(pk))->K,r"));

    for (int i = 0; i < K512_K; i++) {
        memset(g_c, 0, sizeof(g_c));
        for (int j = 0; j < K512_K; j++) {
            phaseStart();
            gen_matrix_poly((uint8_t)i, (uint8_t)j, pub_seed_pgm);
            phaseEnd(F("E2  gen_matrix_poly(row i, col j)"));

            phaseStart();
            gen_sp_poly(g_buf2, (uint8_t)j);
            phaseEnd(F("E3  gen_sp_poly(sp_j)"));

            phaseStart();
            ntt_fwd(g_b); poly_reduce(g_b);
            phaseEnd(F("E4  ntt_fwd+reduce(sp_j)"));

            phaseStart();
            basemul_acc(g_c, g_a, g_b);
            phaseEnd(F("E5  basemul_acc(u_i += A.sp_j)"));
        }
        phaseStart();
        poly_reduce(g_c); ntt_inv(g_c);
        phaseEnd(F("E6  reduce+ntt_inv(u_i)"));

        phaseStart();
        gen_ep_poly(g_buf2, (uint8_t)(K512_K + i));
        phaseEnd(F("E7  gen_ep_poly(ep_i)"));

        phaseStart();
        for (int k = 0; k < 256; k++) g_c[k] += g_b[k];
        poly_reduce(g_c);
        phaseEnd(F("E8  add ep_i + reduce"));

        phaseStart();
        compress_u_to_eeprom(g_c, i * 320);
        phaseEnd(F("E9  compress_u -> EEPROM"));
    }

    memset(g_c, 0, sizeof(g_c));
    for (int j = 0; j < K512_K; j++) {
        phaseStart();
        poly_from_pgm(g_a, pk_pgm + (uint16_t)((unsigned int)j * K512_POLYBYTES));
        phaseEnd(F("E10 poly_from_pgm(pk_j)"));

        phaseStart();
        gen_sp_poly(g_buf2, (uint8_t)j);
        phaseEnd(F("E11 gen_sp_poly(sp_j, reused)"));

        phaseStart();
        ntt_fwd(g_b); poly_reduce(g_b);
        phaseEnd(F("E12 ntt_fwd+reduce(sp_j)"));

        phaseStart();
        basemul_acc(g_c, g_a, g_b);
        phaseEnd(F("E13 basemul_acc(v += pk_j.sp_j)"));
    }
    phaseStart();
    poly_reduce(g_c); ntt_inv(g_c);
    phaseEnd(F("E14 reduce+ntt_inv(v)"));

    phaseStart();
    gen_ep_poly(g_buf2, (uint8_t)(2 * K512_K));
    phaseEnd(F("E15 gen_ep_poly(epp)"));

    phaseStart();
    for (int k = 0; k < 256; k++) g_c[k] += g_b[k];
    phaseEnd(F("E16 add epp"));

    phaseStart();
    poly_frommsg(g_a, g_buf1);
    for (int k = 0; k < 256; k++) g_c[k] += g_a[k];
    poly_reduce(g_c);
    phaseEnd(F("E17 frommsg(m) + add + reduce"));

    phaseStart();
    compress_v_to_eeprom(g_c, 640);
    phaseEnd(F("E18 compress_v -> EEPROM"));
}

// ============================================================
// DECAPSULATION, phase by phase (mirrors k512_kem_dec_ct / k512_stream_dec)
// ============================================================
static void __attribute__((noinline)) run_dec() {
    // ---- indcpa decrypt: ct (EEPROM) + sk (PROGMEM) -> m' ----
    memset(g_c, 0, sizeof(g_c));
    for (int i = 0; i < K512_K; i++) {
        phaseStart();
        decomp_u_eeprom(g_b, i);
        phaseEnd(F("D1  decomp_u_eeprom(u_i)"));

        phaseStart();
        ntt_fwd(g_b); poly_reduce(g_b);
        phaseEnd(F("D2  ntt_fwd+reduce(u_i)"));

        phaseStart();
        poly_from_pgm(g_a, sk_pgm + (uint16_t)((unsigned int)i * K512_POLYBYTES));
        phaseEnd(F("D3  poly_from_pgm(sk_i)"));

        phaseStart();
        basemul_acc(g_c, g_a, g_b);
        phaseEnd(F("D4  basemul_acc(sk_i.u_i)"));
    }
    phaseStart();
    poly_reduce(g_c); ntt_inv(g_c);
    phaseEnd(F("D5  reduce+ntt_inv"));

    phaseStart();
    decomp_v_eeprom(g_b);
    phaseEnd(F("D6  decomp_v_eeprom(v)"));

    phaseStart();
    for (int i = 0; i < 256; i++) g_c[i] = g_b[i] - g_c[i];
    poly_reduce(g_c);
    phaseEnd(F("D7  v - sk.u + reduce"));

    phaseStart();
    poly_tomsg(g_buf1, g_c);   // g_buf1 = m_prime (overwrites ENC's old m -- dead by now)
    phaseEnd(F("D8  poly_tomsg -> m'"));

    // ---- re-derive K', r' ----
    phaseStart();
    g_hash(g_buf1, H_pk_pgm, g_kem_tmp, g_buf2);   // g_kem_tmp=K', g_buf2=r' (overwrites ENC's r)
    phaseEnd(F("D9  g_hash(m',H(pk)) -> K',r'"));

    // ---- FO re-encryption check (mirrors E1..E18's structure exactly,
    // just writing into a comparison instead of EEPROM -- costed as one
    // lump here since its internal shape is already measured above) ----
    phaseStart();
    uint8_t diff = k512_stream_enc_verify(pk_pgm, g_buf1, g_buf2);
    phaseEnd(F("D10 k512_stream_enc_verify (mirrors E2..E18)"));

    // ---- constant-time output select ----
    phaseStart();
    uint8_t d = diff;
    d |= (uint8_t)(d >> 4); d |= (uint8_t)(d >> 2); d |= (uint8_t)(d >> 1); d &= 1;
    uint8_t mask = (uint8_t)(0u - d);
    // (reject-key path not exercised here -- this profiling run always
    // uses a freshly-encrypted, valid ct; NW-1's dedicated sketch already
    // profiles the accept-vs-reject timing gap on its own)
    uint8_t K_dec[32];
    for (int i = 0; i < 32; i++)
        K_dec[i] = (uint8_t)((g_kem_tmp[i] & (uint8_t)~mask) | (0 & mask));
    phaseEnd(F("D11 constant-time output select"));

    Serial.print(F("K match: "));
    Serial.println(memcmp(g_Kenc, K_dec, 32) == 0 ? F("PASS") : F("FAIL"));
}

void setup() {
    Serial.begin(9600);
    delay(200);
    paintStack();

    Serial.println(F("=== WP1: ML-KEM-512 execution profile (real UNO R3) ==="));
    Serial.println(F("phase\tus\tkeccak calls\tstack high-water so far"));
    Serial.println();

    Serial.println(F("--- static sizes (compile-time facts, not measured here) ---"));
    Serial.println(F("pk 800B (PROGMEM) / sk 768B (PROGMEM) / ct 768B (EEPROM) / K,r,m,H(pk) 32B each"));
    Serial.print(F("g_a+g_b+g_c working set: "));
    Serial.print((int)(3 * 256 * 2));
    Serial.println(F(" B (BSS, always resident)"));
    Serial.println();

    unsigned long t_enc0 = micros();
    run_enc();
    unsigned long t_enc = micros() - t_enc0;

    Serial.println();
    Serial.print(F(">>> ENC total: ")); Serial.print(t_enc); Serial.println(F(" us"));
    Serial.println();

    unsigned long t_dec0 = micros();
    run_dec();
    unsigned long t_dec = micros() - t_dec0;

    Serial.println();
    Serial.print(F(">>> DEC total: ")); Serial.print(t_dec); Serial.println(F(" us"));
    Serial.println();

    Serial.print(F(">>> OVERALL peak stack high-water mark: "));
    Serial.print(stackHighWater());
    Serial.println(F(" B"));
    Serial.print(F(">>> free RAM above BSS at boot (paint start point): "));
    Serial.println((uint16_t)RAMEND - (uint16_t)&__bss_end);

    Serial.println();
    Serial.println(F("=== done ==="));
}

void loop() { delay(10000); }
