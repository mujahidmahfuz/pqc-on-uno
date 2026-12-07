#ifndef KEM_H
#define KEM_H

#include <stdint.h>
#include "params.h"

// extern "C" tells the C++ compiler (used by Arduino IDE for .ino files)
// to use plain C naming for these functions — no C++ name mangling.
// Without this, the linker can't find the functions defined in kem.c.
#ifdef __cplusplus
extern "C" {
#endif

#define CRYPTO_SECRETKEYBYTES  KYBER_SECRETKEYBYTES   // 1632 bytes
#define CRYPTO_PUBLICKEYBYTES  KYBER_PUBLICKEYBYTES   //  800 bytes
#define CRYPTO_CIPHERTEXTBYTES KYBER_CIPHERTEXTBYTES  //  768 bytes
#define CRYPTO_BYTES           KYBER_SSBYTES          //   32 bytes (shared secret)
#define CRYPTO_ALGNAME         "Kyber512"

#define crypto_kem_keypair KYBER_NAMESPACE(keypair)
int crypto_kem_keypair(uint8_t *pk, uint8_t *sk);

#define crypto_kem_enc KYBER_NAMESPACE(enc)
int crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);

#define crypto_kem_dec KYBER_NAMESPACE(dec)
int crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

#ifdef __cplusplus
}
#endif

#endif
