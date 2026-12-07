#include <avr/pgmspace.h>
#include <string.h>
#include "slh_stream.h"
#include "sha2_api.h"
#include "slh_testdata.h"
static sha2_256_t g;
static void sink(void*c,const uint8_t*b,size_t n){(void)c;sha2_256_update(&g,b,n);}
static void src(void*c,size_t o,uint8_t*b,size_t n){(void)c;memcpy_P(b,sig_pgm+o,n);}
volatile int r;
int main(void){
  uint8_t sk[64],pk[32],msg[32];
  memcpy_P(sk,sk_pgm,64);memcpy_P(pk,pk_pgm,32);memcpy_P(msg,msg_pgm,32);
  r=slh_stream_verify_lo(pk,msg,32,src,0,&slh_dsa_sha2_128s);
  sha2_256_init(&g);
  slh_stream_sign_lo(sk,msg,32,sink,0,&slh_dsa_sha2_128s);
  return r;
}
