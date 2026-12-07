// Method 2: Micro-RLWE on Arduino UNO
// Custom mini Ring-LWE KEM designed to fit in 2KB RAM.
//
// Why custom? Kyber-512 (smallest NIST PQC) needs ~8KB RAM.
// UNO has 2KB. So we built a smaller version of the same math.
//
// Parameters:
//   n=64 (degree),  q=769 (modulus),  eta=2 (noise)
//   pk=144B, sk=128B, ct=256B, key=8B
//
// Global RAM used here: 144 + 128 + 256 + 8 + 8 = 544 bytes
// + Arduino overhead: ~300 bytes
// + micro_rlwe.c statics (mul_tmp[64] = 256 bytes, rng_state = 4 bytes)
// Peak during keygen/enc: ~900 bytes total  ← fits in 2048!

#include "micro_rlwe.h"

// --- Global key/ciphertext storage ---
// These live in SRAM the whole time (static, not on stack).
uint8_t g_pk[RLWE_PK_BYTES];  // 144 bytes — public key
uint8_t g_sk[RLWE_SK_BYTES];  // 128 bytes — secret key
uint8_t g_ct[RLWE_CT_BYTES];  // 256 bytes — ciphertext
uint8_t g_key_enc[RLWE_KEY_BYTES]; //   8 bytes — key from encapsulate
uint8_t g_key_dec[RLWE_KEY_BYTES]; //   8 bytes — key from decapsulate

// --- Helper: print how much RAM is free right now ---
int freeRam() {
    extern int __heap_start, *__brkval;
    int v;
    return (int)&v - (__brkval == 0 ? (int)&__heap_start : (int)__brkval);
}

// --- Helper: print an 8-byte key as hex ---
void printKey(const char *label, const uint8_t *key) {
    Serial.print(label);
    for (int i = 0; i < RLWE_KEY_BYTES; i++) {
        if (key[i] < 0x10) Serial.print("0");
        Serial.print(key[i], HEX);
    }
    Serial.println();
}

// --- Helper: check if two keys match ---
bool keysMatch(const uint8_t *a, const uint8_t *b) {
    for (int i = 0; i < RLWE_KEY_BYTES; i++) {
        if (a[i] != b[i]) return false;
    }
    return true;
}

void setup() {
    Serial.begin(9600);
    while (!Serial); // wait for Serial to connect (not needed on UNO but harmless)

    Serial.println("=== Method 2: Micro-RLWE on UNO ===");
    Serial.println();

    // Show memory layout
    Serial.print("pk size:  "); Serial.print(RLWE_PK_BYTES);  Serial.println(" bytes");
    Serial.print("sk size:  "); Serial.print(RLWE_SK_BYTES);  Serial.println(" bytes");
    Serial.print("ct size:  "); Serial.print(RLWE_CT_BYTES);  Serial.println(" bytes");
    Serial.print("key size: "); Serial.print(RLWE_KEY_BYTES); Serial.println(" bytes");
    Serial.print("Free RAM before start: "); Serial.print(freeRam()); Serial.println(" bytes");
    Serial.println();

    // ---- Step 1: Seed the random number generator ----
    Serial.print("Seeding RNG... ");
    rlwe_seed_rng();
    Serial.println("done");
    Serial.println();

    // ---- Step 2: Key Generation ----
    Serial.print("Keygen... ");
    unsigned long t_start = millis();
    rlwe_keygen(g_pk, g_sk);
    unsigned long t_keygen = millis() - t_start;
    Serial.print("done in "); Serial.print(t_keygen); Serial.println(" ms");
    Serial.print("Free RAM after keygen: "); Serial.print(freeRam()); Serial.println(" bytes");
    Serial.println();

    // ---- Step 3: Encapsulation (make a shared key + ciphertext) ----
    Serial.print("Encapsulate (enc)... ");
    t_start = millis();
    rlwe_enc(g_pk, g_ct, g_key_enc);
    unsigned long t_enc = millis() - t_start;
    Serial.print("done in "); Serial.print(t_enc); Serial.println(" ms");
    printKey("  Sender   key: ", g_key_enc);
    Serial.print("Free RAM after enc: "); Serial.print(freeRam()); Serial.println(" bytes");
    Serial.println();

    // ---- Step 4: Decapsulation (recover the shared key from ciphertext) ----
    Serial.print("Decapsulate (dec)... ");
    t_start = millis();
    rlwe_dec(g_sk, g_ct, g_key_dec);
    unsigned long t_dec = millis() - t_start;
    Serial.print("done in "); Serial.print(t_dec); Serial.println(" ms");
    printKey("  Receiver key: ", g_key_dec);
    Serial.print("Free RAM after dec: "); Serial.print(freeRam()); Serial.println(" bytes");
    Serial.println();

    // ---- Step 5: Verify both sides got the same key ----
    Serial.print("Key match: ");
    if (keysMatch(g_key_enc, g_key_dec)) {
        Serial.println("YES — SUCCESS! Both sides agree.");
    } else {
        Serial.println("NO  — FAIL! Keys differ. Decryption error.");
    }
    Serial.println();

    // ---- Timing summary ----
    Serial.println("--- Timing ---");
    Serial.print("  Keygen: "); Serial.print(t_keygen); Serial.println(" ms");
    Serial.print("  Enc:    "); Serial.print(t_enc);    Serial.println(" ms");
    Serial.print("  Dec:    "); Serial.print(t_dec);    Serial.println(" ms");
    Serial.print("  Total:  "); Serial.print(t_keygen + t_enc + t_dec); Serial.println(" ms");
    Serial.println();
    Serial.println("Done. Looping (no more work in loop()).");
}

void loop() {
    // Nothing to do — all work done in setup()
    delay(10000);
}
