// Kyber-512 parameters (K=2 is the smallest / lightest variant)
// Source: pqcrystals-kyber_kyber512_ref/params.h (unchanged except forcing K=2)

#ifndef PARAMS_H
#define PARAMS_H

// Force Kyber-512 (K=2 is the smallest; K=3 is 768; K=4 is 1024)
#ifndef KYBER_K
#define KYBER_K 2
#endif

// Function name prefix to avoid collisions
#if (KYBER_K == 2)
#define KYBER_NAMESPACE(s) pqcrystals_kyber512_ref_##s
#elif (KYBER_K == 3)
#define KYBER_NAMESPACE(s) pqcrystals_kyber768_ref_##s
#elif (KYBER_K == 4)
#define KYBER_NAMESPACE(s) pqcrystals_kyber1024_ref_##s
#else
#error "KYBER_K must be 2, 3, or 4"
#endif

// Polynomial degree
#define KYBER_N 256
// Modulus
#define KYBER_Q 3329

// Seed sizes
#define KYBER_SYMBYTES 32
#define KYBER_SSBYTES  32

// Serialized polynomial = 384 bytes (256 coeffs * 12 bits each)
#define KYBER_POLYBYTES 384
// Serialized polyvec = K * 384 bytes
#define KYBER_POLYVECBYTES (KYBER_K * KYBER_POLYBYTES)

// Kyber-512 specific noise and compression params
#if KYBER_K == 2
#define KYBER_ETA1 3
#define KYBER_POLYCOMPRESSEDBYTES    128
#define KYBER_POLYVECCOMPRESSEDBYTES (KYBER_K * 320)
#elif KYBER_K == 3
#define KYBER_ETA1 2
#define KYBER_POLYCOMPRESSEDBYTES    128
#define KYBER_POLYVECCOMPRESSEDBYTES (KYBER_K * 320)
#elif KYBER_K == 4
#define KYBER_ETA1 2
#define KYBER_POLYCOMPRESSEDBYTES    160
#define KYBER_POLYVECCOMPRESSEDBYTES (KYBER_K * 352)
#endif

#define KYBER_ETA2 2

// Internal sizes
#define KYBER_INDCPA_MSGBYTES       (KYBER_SYMBYTES)
#define KYBER_INDCPA_PUBLICKEYBYTES (KYBER_POLYVECBYTES + KYBER_SYMBYTES)
#define KYBER_INDCPA_SECRETKEYBYTES (KYBER_POLYVECBYTES)
#define KYBER_INDCPA_BYTES          (KYBER_POLYVECCOMPRESSEDBYTES + KYBER_POLYCOMPRESSEDBYTES)

// Public API sizes
// For Kyber-512: pk=800, sk=1632, ct=768, ss=32
#define KYBER_PUBLICKEYBYTES  (KYBER_INDCPA_PUBLICKEYBYTES)
#define KYBER_SECRETKEYBYTES  (KYBER_INDCPA_SECRETKEYBYTES + KYBER_INDCPA_PUBLICKEYBYTES + 2*KYBER_SYMBYTES)
#define KYBER_CIPHERTEXTBYTES (KYBER_INDCPA_BYTES)

#endif
