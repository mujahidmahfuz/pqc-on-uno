// ML_KEM_1024.ino — ML-KEM-1024 (FIPS 203, K=4) on Arduino UNO R3
//
// The ciphertext (1568B) is too big for EEPROM+RAM (Problem Phase2-D), so it is
// STREAMED over serial to/from a PC that acts only as a dumb ct buffer/relay.
// ALL crypto runs on the UNO. Run host_ct_relay.py on the PC during the test.
//
// Serial protocol (ASCII, line-based, 115200 baud):
//   ENC:  UNO -> "CT_BEGIN"
//         UNO -> 98 lines of 32 hex chars (16 ct bytes each) = 1568 bytes
//         UNO -> "CT_END"
//         UNO -> "KENC <64 hex>"          (shared secret from enc)
//   DEC:  UNO -> "CT_REWIND"              (PC: replay ct from byte 0)
//         UNO -> "NEXT"  ; PC -> one line of 32 hex chars (next 16 bytes)
//         ...repeated; three full passes (decrypt, FO re-encrypt compare, reject key)
//   END:  UNO -> "RESULT ..." lines
//
// Timing uses millis() (interrupts stay on for serial); it INCLUDES the serial
// transfer time, so report it as wall-clock, not pure crypto time.

#include <avr/pgmspace.h>
#include "k1024_kem.h"
#include "k1024_testdata.h"

extern "C" {
#include "fips202.h"
#include "k1024_kem.h"
}

// ---- hex helpers ----
static char hexc(uint8_t nib) { return (char)(nib < 10 ? '0' + nib : 'A' + nib - 10); }
static uint8_t hexv(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
}

// ============================================================
// CT STREAM HOOKS (called by the crypto in k1024_kem.c)
// ============================================================

// ---- OUT (enc): buffer 16 bytes, print one hex line ----
static uint8_t tx_buf[16];
static uint8_t tx_n = 0;
static void tx_flush() {
    if (tx_n == 0) return;
    char line[33];
    for (uint8_t i = 0; i < tx_n; i++) {
        line[2*i]   = hexc(tx_buf[i] >> 4);
        line[2*i+1] = hexc(tx_buf[i] & 0xF);
    }
    line[2*tx_n] = 0;
    Serial.println(line);
    Serial.flush();
    tx_n = 0;
}
void k1024_put(uint8_t b) {
    tx_buf[tx_n++] = b;
    if (tx_n == 16) tx_flush();
}

// ---- IN (dec): pull one hex line (16 bytes) per "NEXT" request ----
static uint8_t rx_buf[16];
static uint8_t rx_pos = 16, rx_have = 0;   // start empty
void k1024_rewind() {
    Serial.println(F("CT_REWIND"));
    Serial.flush();
    rx_have = 0; rx_pos = 16;               // pos>=have => empty, forces refill
}
uint8_t k1024_get() {
    if (rx_pos >= rx_have) {
        Serial.println(F("NEXT"));
        Serial.flush();
        char line[40];
        uint8_t n = Serial.readBytesUntil('\n', line, sizeof(line) - 1);
        // strip a trailing CR if present
        while (n > 0 && (line[n-1] == '\r' || line[n-1] == '\n')) n--;
        uint8_t bytes = n / 2;
        if (bytes > 16) bytes = 16;
        for (uint8_t i = 0; i < bytes; i++)
            rx_buf[i] = (uint8_t)((hexv(line[2*i]) << 4) | hexv(line[2*i+1]));
        rx_have = bytes;
        rx_pos  = 0;
    }
    return rx_buf[rx_pos++];
}

// ============================================================
static void print_hex8(const uint8_t *p) {
    for (uint8_t i = 0; i < 8; i++) {
        if (p[i] < 16) Serial.print('0');
        Serial.print(p[i], HEX); Serial.print(' ');
    }
    Serial.println();
}

void setup() {
    Serial.begin(115200);
    while (!Serial) {}
    Serial.setTimeout(8000);   // generous: PC must answer each NEXT

    Serial.println(F("=== ML-KEM-1024 (FIPS 203, K=4) — streamed ct ==="));

    // --- Step 1: KEM Enc (streams ct out to PC) ---
    static uint8_t K_enc[32];
    Serial.println(F("[ENC] Starting..."));
    Serial.println(F("CT_BEGIN"));
    uint32_t t0 = millis();
    k1024_kem_enc(pk_pgm, H_pk_pgm, m_kem, K_enc);
    tx_flush();                       // flush any partial line (1568%16==0, none)
    uint32_t enc_ms = millis() - t0;
    Serial.println(F("CT_END"));
    Serial.flush();

    Serial.print(F("[ENC] wall-clock ms: ")); Serial.println(enc_ms);
    Serial.print(F("[ENC] K[0..7]: ")); print_hex8(K_enc);
    // machine-readable line so the PC can save/verify K_enc
    Serial.print(F("KENC "));
    for (uint8_t i = 0; i < 32; i++) { Serial.print(hexc(K_enc[i]>>4)); Serial.print(hexc(K_enc[i]&0xF)); }
    Serial.println();
    Serial.flush();

    // --- Step 2: KEM Dec (pulls ct back from PC, twice) ---
    // K_dec is left in g_m_prime by kem_dec (m' no longer needed after FO). Saves 32B.
    Serial.println(F("[DEC] Starting..."));
    uint32_t t1 = millis();
    uint8_t ret = k1024_kem_dec(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, g_m_prime);
    uint32_t dec_ms = millis() - t1;

    Serial.print(F("[DEC] wall-clock ms: ")); Serial.println(dec_ms);
    Serial.print(F("[DEC] return code: ")); Serial.println(ret);  // 0=valid 1=tampered
    Serial.print(F("[DEC] K[0..7]: ")); print_hex8(g_m_prime);
    Serial.flush();

    // --- Step 3: Compare shared secrets ---
    uint8_t match = 1;
    for (uint8_t i = 0; i < 32; i++)
        if (K_enc[i] != g_m_prime[i]) { match = 0; break; }

    Serial.println(F("=== RESULT ==="));
    if (match && ret == 0) Serial.println(F("RESULT ALL PASS: K_enc == K_dec"));
    else { Serial.print(F("RESULT FAIL: match=")); Serial.print(match);
           Serial.print(F(" ret=")); Serial.println(ret); }
    Serial.flush();
}

void loop() {}
