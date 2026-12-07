// keygen_tool.c — Generate Kyber-512 test data for Method 3
//
// This runs on your PC (Windows/Linux/Mac), NOT on Arduino.
// It generates a keypair and a test ciphertext, then prints them as
// C array initializers that you paste into k512_testdata.h.
//
// ============================================================
// COMPILE (Windows — run via Python, which fixes the MSYS2 PATH issue):
//
//   python compile_keygen.py
//   (see claude work/tools/compile_keygen.py)
//
// OR manually with Python subprocess from any terminal:
//   Set MSYS2 PATH first so gcc can find its helpers:
//   PATH = C:\msys64\ucrt64\bin;C:\msys64\usr\bin;<rest of PATH>
//
//   NOTE: The liboqs pqclean_shims/fips202.c is a thin wrapper that needs
//   the full OQS library. Use method1_kyber512_test/fips202.c instead —
//   it is a standalone SHA3/SHAKE implementation that compiles on its own.
//
// Files to compile:
//   keygen_tool.c
//   ../../claude work/method1_kyber512_test/fips202.c   <-- standalone SHA3
//   ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref/ntt.c
//   ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref/reduce.c
//   ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref/poly.c
//   ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref/polyvec.c
//   ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref/cbd.c
//   ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref/verify.c
//   ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref/symmetric-shake.c
//   ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref/indcpa.c
//
// Include paths:
//   -I ../../liboqs/src/kem/kyber/pqcrystals-kyber_kyber512_ref
//   -I ../../claude work/method1_kyber512_test   (for fips202.h and randombytes.h)
//   -DKYBER_K=2
// ============================================================

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

// Include Kyber-512 headers (path set by -I flag during compilation)
#define KYBER_K 2
#include "params.h"
#include "indcpa.h"
#include "randombytes.h"

// Simple random bytes using stdlib — NOT secure, fine for test data generation.
// This gives us deterministic-enough randomness to get valid Kyber math.
void randombytes(uint8_t *x, size_t xlen) {
    static int seeded = 0;
    if (!seeded) {
        srand((unsigned int)time(NULL));
        seeded = 1;
    }
    for (size_t i = 0; i < xlen; i++)
        x[i] = (uint8_t)(rand() & 0xFF);
}

// Print a byte array as a C array initializer
static void print_array(const char *name, const uint8_t *data, int len) {
    printf("// %s (%d bytes)\n", name, len);
    printf("const uint8_t %s[%d] PROGMEM = {\n  ", name, len);
    for (int i = 0; i < len; i++) {
        printf("0x%02X", data[i]);
        if (i < len - 1) printf(",");
        if ((i + 1) % 16 == 0 && i < len - 1) printf("\n  ");
        else if (i < len - 1) printf(" ");
    }
    printf("\n};\n\n");
}

int main(void) {
    // These are the sizes for Kyber-512 (K=2):
    //   indcpa pk: 800 bytes, indcpa sk: 768 bytes
    //   ciphertext: 768 bytes
    //   message: 32 bytes
    uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES];  // 800 bytes
    uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES];  // 768 bytes
    uint8_t ct[KYBER_INDCPA_BYTES];           // 768 bytes
    uint8_t m[KYBER_INDCPA_MSGBYTES];         // 32 bytes (the test message)
    uint8_t coins[KYBER_SYMBYTES];            // 32 bytes (randomness for enc)

    printf("Generating Kyber-512 test data...\n\n");

    // Step 1: Generate a keypair
    indcpa_keypair(pk, sk);
    printf("Keypair generated.\n");

    // Step 2: Generate a random message to encrypt
    randombytes(m, KYBER_INDCPA_MSGBYTES);
    printf("Message generated.\n");

    // Step 3: Generate random coins for encryption
    randombytes(coins, KYBER_SYMBYTES);

    // Step 4: Encrypt the message
    indcpa_enc(ct, m, pk, coins);
    printf("Ciphertext generated.\n\n");

    // Print instructions
    printf("// ===========================================\n");
    printf("// COPY EVERYTHING BELOW INTO k512_testdata.h\n");
    printf("// ===========================================\n\n");
    printf("#ifndef K512_TESTDATA_H\n");
    printf("#define K512_TESTDATA_H\n\n");
    printf("#include <avr/pgmspace.h>\n\n");

    // Print all arrays (method3 uses sk+ct+m; method4 also needs pk)
    print_array("pk_pgm", pk, KYBER_INDCPA_PUBLICKEYBYTES);  // 800 bytes
    print_array("sk_pgm", sk, KYBER_INDCPA_SECRETKEYBYTES);  // 768 bytes
    print_array("ct_pgm", ct, KYBER_INDCPA_BYTES);           // 768 bytes
    print_array("m_expected", m, KYBER_INDCPA_MSGBYTES);     // 32 bytes

    printf("#endif\n");

    return 0;
}
