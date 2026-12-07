// ML_KEM_768.ino — ML-KEM-768 (FIPS 203, K=3) on Arduino UNO R3
//
// Tests full CCA-secure KEM: enc + dec.
// pk, sk, H(pk), z in PROGMEM. ct in EEPROM + g_ct_ovf (64B BSS).
// RAM used: 1536B (3 poly bufs) + 64B (ct_ovf) + ~86B (peak stack) = ~1686B
//
// Timing via TIMER1 (prescaler 1024 = 64us/tick, overflow at 4.19s).
// TIMER1 counts independently of cli()/sei() so timing is accurate.

#include <avr/pgmspace.h>
#include <avr/eeprom.h>
#include <avr/io.h>
#include "k768_kem.h"
#include "k768_testdata.h"

extern "C" {
#include "fips202.h"
#include "k768_kem.h"
}

// Start TIMER1: prescaler 1024, ~64us/tick, no ISR needed.
static void timer1_start() {
    TCCR1A = 0;
    TIMSK1 = 0;                         // no TIMER1 ISR
    TCCR1B = 0;                         // stop
    TCNT1  = 0;
    TCCR1B = (1<<CS12)|(1<<CS10);      // prescaler 1024 → 64us/tick
}

// Read elapsed ms from TIMER1 (assumes < 4.19s elapsed, no overflow).
static uint32_t timer1_ms() {
    TCCR1B = 0;                         // stop
    uint16_t ticks = TCNT1;
    return (uint32_t)ticks * 64UL / 1000;
}

// watermark_fill: paint free stack area (between BSS end and current SP) with 0xAA
static void watermark_fill() {
    extern int __heap_start;
    uint8_t *base = (uint8_t *)&__heap_start;
    uint8_t *sp   = (uint8_t *)SP;   // current SP (top of stack, grows down)
    while (sp > base) { sp--; *sp = 0xAA; }
}

// watermark_peak: scan from RAMEND downward to find highest 0xAA byte.
// Stack data is NOT 0xAA; untouched fill IS 0xAA.
// Peak = bytes from (highest_0xAA + 1) to RAMEND = RAMEND - highest_0xAA.
static int watermark_peak() {
    extern int __heap_start;
    uint8_t *base = (uint8_t *)&__heap_start;
    uint8_t *top  = (uint8_t *)RAMEND;
    uint8_t *p    = top;
    // Skip non-0xAA bytes (stack data) scanning downward; stop at first 0xAA
    while (p >= base && *p != 0xAA) p--;
    if (p < base) {
        return -(int)(top - base + 1);  // all fill overwritten = overflow
    }
    // p = highest address still 0xAA; stack used (p+1)..top
    return (int)(top - p);
}

void setup() {
    Serial.begin(115200);
    while (!Serial) {}

    Serial.println(F("=== ML-KEM-768 (FIPS 203, K=3) ==="));

    // Paint free stack with 0xAA so we can measure peak later
    watermark_fill();

    // --- Step 1: KEM Enc ---
    Serial.println(F("[ENC] Starting..."));
    static uint8_t K_enc[32];   // static: BSS not stack
    Serial.flush();   // drain TX before cli() to avoid garbled output
    timer1_start();
    cli();            // disable TIMER0 ISR during enc — saves ~15B of peak stack
    k768_kem_enc(pk_pgm, H_pk_pgm, m_kem, K_enc);
    sei();
    uint32_t enc_ms = timer1_ms();

    // Measure actual peak stack used during enc
    int peak_enc = watermark_peak();
    Serial.print(F("[ENC] Done in "));
    Serial.print(enc_ms); Serial.println(F("ms"));
    Serial.print(F("[ENC] Peak stack: ")); Serial.print(peak_enc); Serial.println(F("B (negative=overflow)"));
    Serial.println(F("[ENC] Free RAM ~132B after freeing K_dec (see IDE report)"));
    Serial.flush();

    Serial.print(F("[ENC] K[0..7]: "));
    for (int i = 0; i < 8; i++) {
        if (K_enc[i] < 16) Serial.print('0');
        Serial.print(K_enc[i], HEX); Serial.print(' ');
    }
    Serial.println();
    Serial.flush();

    // --- Diagnostic: verify EEPROM u[0] was written by ENC (first 8B) ---
    Serial.print(F("[DBG] EEPROM[0..7]:  "));
    for (int i = 0; i < 8; i++) {
        uint8_t b = eeprom_read_byte((uint8_t*)(uintptr_t)i);
        if (b < 16) Serial.print('0');
        Serial.print(b, HEX); Serial.print(' ');
    }
    Serial.println();
    // --- Diagnostic: verify EEPROM v (first 8B at addr 960) ---
    Serial.print(F("[DBG] EEPROM[960..7]: "));
    for (int i = 0; i < 8; i++) {
        uint8_t b = eeprom_read_byte((uint8_t*)(uintptr_t)(960 + i));
        if (b < 16) Serial.print('0');
        Serial.print(b, HEX); Serial.print(' ');
    }
    Serial.println();

    // --- Diagnostic: verify g_ct_ovf survived ENC ---
    Serial.print(F("[DBG] g_ct_ovf[0..7]: "));
    for (int i = 0; i < 8; i++) {
        if (g_ct_ovf[i] < 16) Serial.print('0');
        Serial.print(g_ct_ovf[i], HEX); Serial.print(' ');
    }
    Serial.println();
    Serial.flush();

    // Repaint watermark for DEC measurement
    watermark_fill();

    // --- Step 2: KEM Dec ---
    // K_dec is written into g_m_prime (internal BSS): after the FO transform,
    // m' is no longer needed, so kem_dec leaves K' there. Saves a 32B buffer.
    Serial.println(F("[DEC] Starting..."));
    Serial.flush();   // drain TX before cli()
    timer1_start();
    cli();            // disable TIMER0 ISR during dec
    uint8_t ret = k768_kem_dec(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, g_m_prime);
    sei();
    uint32_t dec_ms = timer1_ms();
    int peak_dec = watermark_peak();

    Serial.print(F("[DEC] Done in "));
    Serial.print(dec_ms); Serial.println(F("ms"));
    Serial.print(F("[DEC] Peak stack: ")); Serial.print(peak_dec); Serial.println(F("B (negative=overflow)"));
    Serial.print(F("[DEC] Return code: "));
    Serial.println(ret);  // 0=OK, 1=tampered
    Serial.flush();

    // g_m_prime now holds K_dec (see note above).
    Serial.print(F("[DEC] K[0..7]: "));
    for (int i = 0; i < 8; i++) {
        if (g_m_prime[i] < 16) Serial.print('0');
        Serial.print(g_m_prime[i], HEX); Serial.print(' ');
    }
    Serial.println();
    Serial.flush();

    // --- Step 3: Compare shared secrets (K_enc vs K_dec in g_m_prime) ---
    uint8_t match = 1;
    for (int i = 0; i < 32; i++) {
        if (K_enc[i] != g_m_prime[i]) { match = 0; break; }
    }

    Serial.println(F("\n=== RESULT ==="));
    if (match && ret == 0) {
        Serial.println(F("ALL PASS: K_enc == K_dec"));
    } else {
        Serial.print(F("FAIL: match="));
        Serial.print(match); Serial.print(F(" ret="));
        Serial.println(ret);
    }
    Serial.print(F("Enc peak stack: ")); Serial.print(peak_enc); Serial.println(F("B"));
    Serial.print(F("Dec peak stack: ")); Serial.print(peak_dec); Serial.println(F("B"));
}

void loop() {}
