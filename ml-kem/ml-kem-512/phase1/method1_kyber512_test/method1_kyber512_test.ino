// ============================================================
// Method 1: Kyber-512 on Arduino
// Goal: Run the smallest NIST PQC algorithm directly on Arduino
//
// EXPECTED RESULTS (read before running):
//   UNO  (2KB RAM, 32KB flash):
//     - Flash: likely fits (~20-25KB code)
//     - RAM:   FAILS - globals alone need 3232 bytes > 2048 limit
//     - Will show: "low memory" warning, will crash at runtime
//
//   MEGA (8KB RAM, 256KB flash):
//     - Flash: easily fits
//     - RAM globals: 3232 bytes (fits in 8192)
//     - Runtime: LIKELY CRASHES during keygen (stack needs ~6KB)
//     - keygen alone allocates 5184 bytes of polyvec locals
//
//   DUE (96KB RAM, 512KB flash, 84MHz ARM):
//     - Should compile and run
//     - Keygen will be slow (Keccak on 8-bit emulated uint64 via ARM)
//
// WHAT WE LEARN:
//   - How much flash the reference implementation takes
//   - How much RAM is needed
//   - Whether the algorithm can even START on the target hardware
// ============================================================

#include "kem.h"
#include "params.h"

// Store keys as GLOBAL arrays so they are in BSS (not stack)
// This lets the compiler report them in "global variables" section
// UNO:  these 3232 bytes exceed the 2048 byte RAM limit
// MEGA: these 3232 bytes fit (leaves ~5KB for stack)
uint8_t pk[KYBER_PUBLICKEYBYTES];    //  800 bytes - public key
uint8_t sk[KYBER_SECRETKEYBYTES];    // 1632 bytes - secret key
uint8_t ct[KYBER_CIPHERTEXTBYTES];   //  768 bytes - ciphertext
uint8_t ss_enc[KYBER_SSBYTES];       //   32 bytes - shared secret (encapsulate)
uint8_t ss_dec[KYBER_SSBYTES];       //   32 bytes - shared secret (decapsulate)

// Total global RAM: 800+1632+768+32+32 = 3264 bytes

void setup() {
    Serial.begin(9600);
    while (!Serial); // wait for USB serial on Leonardo/Due

    Serial.println(F("=== Method 1: Kyber-512 on Arduino ==="));
    Serial.println(F("Algorithm: Kyber-512 (smallest NIST PQC KEM)"));
    Serial.println();

    // Print sizes so we know what we're dealing with
    Serial.print(F("Public key size:  ")); Serial.print(KYBER_PUBLICKEYBYTES);  Serial.println(F(" bytes"));
    Serial.print(F("Secret key size:  ")); Serial.print(KYBER_SECRETKEYBYTES);  Serial.println(F(" bytes"));
    Serial.print(F("Ciphertext size:  ")); Serial.print(KYBER_CIPHERTEXTBYTES); Serial.println(F(" bytes"));
    Serial.print(F("Shared secret:    ")); Serial.print(KYBER_SSBYTES);         Serial.println(F(" bytes"));
    Serial.print(F("Free RAM before:  ")); Serial.print(freeRam());             Serial.println(F(" bytes"));
    Serial.println();

    // ---- STEP 1: Key Generation ----
    // This is the most RAM-hungry operation (~6KB peak stack)
    // On Arduino Mega this may cause a silent stack overflow and crash
    Serial.println(F("Step 1: Key generation..."));
    unsigned long t0 = millis();

    int ret = crypto_kem_keypair(pk, sk);

    unsigned long keygen_ms = millis() - t0;

    if (ret != 0) {
        Serial.println(F("FAIL: keygen returned error"));
        return;
    }
    Serial.print(F("  Done in ")); Serial.print(keygen_ms); Serial.println(F(" ms"));
    Serial.print(F("  Free RAM after keygen: ")); Serial.print(freeRam()); Serial.println(F(" bytes"));
    Serial.println();

    // ---- STEP 2: Encapsulation ----
    Serial.println(F("Step 2: Encapsulation..."));
    t0 = millis();

    ret = crypto_kem_enc(ct, ss_enc, pk);

    unsigned long enc_ms = millis() - t0;

    if (ret != 0) {
        Serial.println(F("FAIL: encap returned error"));
        return;
    }
    Serial.print(F("  Done in ")); Serial.print(enc_ms); Serial.println(F(" ms"));
    Serial.println();

    // ---- STEP 3: Decapsulation ----
    Serial.println(F("Step 3: Decapsulation..."));
    t0 = millis();

    ret = crypto_kem_dec(ss_dec, ct, sk);

    unsigned long dec_ms = millis() - t0;

    if (ret != 0) {
        Serial.println(F("FAIL: decap returned error"));
        return;
    }
    Serial.print(F("  Done in ")); Serial.print(dec_ms); Serial.println(F(" ms"));
    Serial.println();

    // ---- STEP 4: Verify shared secrets match ----
    Serial.println(F("Step 4: Verify shared secrets match..."));
    int match = 1;
    for (int i = 0; i < KYBER_SSBYTES; i++) {
        if (ss_enc[i] != ss_dec[i]) { match = 0; break; }
    }

    if (match) {
        Serial.println(F("SUCCESS: Shared secrets MATCH!"));
        Serial.println(F("Kyber-512 ran correctly on this Arduino!"));
    } else {
        Serial.println(F("FAIL: Shared secrets DO NOT match!"));
    }

    Serial.println();
    Serial.println(F("=== Summary ==="));
    Serial.print(F("Key generation: ")); Serial.print(keygen_ms); Serial.println(F(" ms"));
    Serial.print(F("Encapsulation:  ")); Serial.print(enc_ms);    Serial.println(F(" ms"));
    Serial.print(F("Decapsulation:  ")); Serial.print(dec_ms);    Serial.println(F(" ms"));
    Serial.print(F("Total:          ")); Serial.print(keygen_ms + enc_ms + dec_ms); Serial.println(F(" ms"));
    Serial.print(F("Free RAM left:  ")); Serial.print(freeRam()); Serial.println(F(" bytes"));
}

void loop() {
    // Nothing - we ran the test once in setup()
}

// Measure free RAM on AVR (stack grows down from top, heap grows up from bottom)
// Returns bytes between top of heap and bottom of stack
int freeRam() {
    extern int __heap_start, *__brkval;
    int v;
    return (int)&v - (__brkval == 0 ? (int)&__heap_start : (int)__brkval);
}
