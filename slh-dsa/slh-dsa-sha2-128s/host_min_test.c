#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "slh_stream.h"
#include "sha2_api.h"
#include "slh_testdata.h"
static sha2_256_t g_sink;
static void sink_sha(void *c,const uint8_t *b,size_t n){(void)c;sha2_256_update(&g_sink,b,n);}
static void src_pgm(void *c,size_t off,uint8_t *b,size_t n){(void)c;memcpy_P(b,sig_pgm+off,n);}
int main(void){
  const slh_param_t *prm=&slh_dsa_sha2_128s;
  uint8_t sk[SLH_SK_SZ],pk[SLH_PK_SZ],msg[SLH_MSG_SZ],expdg[32],dg[32];
  memcpy_P(sk,sk_pgm,SLH_SK_SZ);memcpy_P(pk,pk_pgm,SLH_PK_SZ);
  memcpy_P(msg,msg_pgm,SLH_MSG_SZ);memcpy_P(expdg,sig_sha256_pgm,32);
  int v=slh_stream_verify_lo(pk,msg,SLH_MSG_SZ,src_pgm,NULL,prm);
  sha2_256_init(&g_sink);
  size_t slen=slh_stream_sign_lo(sk,msg,SLH_MSG_SZ,sink_sha,NULL,prm);
  sha2_256_final(&g_sink,dg);
  int sgood=(slen==(size_t)SLH_SIG_SZ)&&(memcmp(dg,expdg,32)==0);
  printf("MIN_BUILD: verify=%d sign_len=%u sign_match=%d\n",v,(unsigned)slen,sgood);
  printf("%s\n",(v==1&&sgood)?"ALL PASS":"FAIL");
  return (v==1&&sgood)?0:1;
}
