#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"
#include "k512_m5_testdata.h"

static void zero_noise(void){ memset(g_b,0,sizeof(g_b)); }

static void stream_enc_zero_noise(const uint8_t *pk_pgm, const uint8_t msg[32]){
    int i,j;
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K512_K*K512_POLYBYTES);
    for(i=0;i<K512_K;i++){
        memset(g_c,0,sizeof(g_c));
        for(j=0;j<K512_K;j++){
            gen_matrix_poly((uint8_t)i,(uint8_t)j,pub_seed_pgm);
            zero_noise();                 // sp_j = 0
            ntt_fwd(g_b); poly_reduce(g_b);
            basemul_acc(g_c,g_a,g_b);
        }
        poly_reduce(g_c); ntt_inv(g_c);
        zero_noise();                     // ep_i = 0
        for(j=0;j<256;j++) g_c[j]+=g_b[j];
        poly_reduce(g_c);
        {
            int nz=0;
            for(int kk=0;kk<256;kk++){ int16_t v2=g_c[kk]%K512_Q; if(v2<0) v2+=K512_Q; if(v2!=0) nz++; }
            printf("u[%d] nonzero-mod-Q count: %d/256\n", i, nz);
        }
        compress_u_to_eeprom(g_c, i*320);
    }
    memset(g_c,0,sizeof(g_c));
    for(j=0;j<K512_K;j++){
        poly_from_pgm(g_a, pk_pgm + (uint16_t)((unsigned int)j*K512_POLYBYTES));
        zero_noise();                     // sp_j = 0
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c,g_a,g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    zero_noise();                         // epp = 0
    for(j=0;j<256;j++) g_c[j]+=g_b[j];
    poly_frommsg(g_a,msg);
    int16_t expect[256]; memcpy(expect,g_a,sizeof(expect));
    for(j=0;j<256;j++) g_c[j]+=g_a[j];
    poly_reduce(g_c);
    int mismatch=0;
    for(j=0;j<256;j++) if(g_c[j]!=expect[j]) mismatch++;
    printf("v vs expect(frommsg) mismatches before compress: %d/256\n", mismatch);
    for(j=0;j<8;j++) printf("j=%d g_c=%d expect=%d\n", j, g_c[j], expect[j]);
    compress_v_to_eeprom(g_c,640);
}

int main(void){
    uint8_t m[32]; memcpy(m,m_kem,32);
    memset(host_eeprom,0,sizeof(host_eeprom));

    stream_enc_zero_noise(pk_pgm, m);

    // trace decode manually
    {
        int16_t dv[256];
        decomp_v_eeprom(dv);
        int mism=0;
        int16_t expectv[256]; poly_frommsg(expectv, m);
        for(int i=0;i<256;i++) if(dv[i]!=expectv[i]) mism++;
        printf("decoded v vs expect(frommsg) mismatches: %d/256\n", mism);
        for(int i=0;i<8;i++) printf("i=%d dv=%d expectv=%d\n", i, dv[i], expectv[i]);

        int16_t du0[256], du1[256];
        decomp_u_eeprom(du0,0);
        decomp_u_eeprom(du1,1);
        int nz0=0,nz1=0;
        for(int i=0;i<256;i++){ if(du0[i]!=0) nz0++; if(du1[i]!=0) nz1++; }
        printf("decoded u[0] nonzero: %d/256   u[1] nonzero: %d/256\n", nz0, nz1);
    }

    uint8_t m2[32];
    k512_stream_dec(sk_pgm, m2);

    printf("ZERO noise (sp=ep=epp=0), m match: %d\n", memcmp(m,m2,32)==0);
    int agree=0;
    for(int i=0;i<32;i++){ uint8_t x=m[i]^m2[i]; for(int b=0;b<8;b++) if(!((x>>b)&1)) agree++; }
    printf("bit agreement: %d/256\n", agree);
    return 0;
}
