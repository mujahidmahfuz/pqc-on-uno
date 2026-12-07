#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "k512_kem.h"
#include "fips202.h"
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "k512_m5_testdata.h"

int main(void){
    uint8_t K_enc[32], K_dec[32], m[32];
    memcpy(m, m_kem, 32);
    memset(host_eeprom,0,sizeof(host_eeprom));
    k512_kem_enc(pk_pgm, H_pk_pgm, m, K_enc);
    printf("K_enc: "); for(int i=0;i<32;i++) printf("%02X",K_enc[i]); printf("\n");

    uint8_t m_prime[32];
    k512_stream_dec(sk_pgm, m_prime);
    printf("m     : "); for(int i=0;i<32;i++) printf("%02X",m[i]); printf("\n");
    printf("m_prime:"); for(int i=0;i<32;i++) printf("%02X",m_prime[i]); printf("\n");
    printf("m match: %d\n", memcmp(m,m_prime,32)==0);

    uint8_t r=k512_kem_dec(sk_pgm, pk_pgm, H_pk_pgm, z_pgm, K_dec);
    printf("ret=%u K_dec: ", r); for(int i=0;i<32;i++) printf("%02X",K_dec[i]); printf("\n");
    return 0;
}
