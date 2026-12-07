#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"
#include "k512_m5_testdata.h"

int main(void){
    uint8_t coins[32]; memset(coins,0x11,32);
    uint8_t m[32]; memcpy(m,m_kem,32);
    const uint8_t *pub_seed_pgm = pk_pgm + (uint16_t)(K512_K*K512_POLYBYTES);

    // ---- ENC SIDE: compute exact u[0],u[1],v BEFORE compression ----
    int16_t u[K512_K][256];
    for (int i=0;i<K512_K;i++){
        memset(g_c,0,sizeof(g_c));
        for (int j=0;j<K512_K;j++){
            gen_matrix_poly((uint8_t)i,(uint8_t)j,pub_seed_pgm);
            gen_sp_poly(coins,(uint8_t)j);
            ntt_fwd(g_b); poly_reduce(g_b);
            basemul_acc(g_c,g_a,g_b);
        }
        poly_reduce(g_c); ntt_inv(g_c);
        gen_ep_poly(coins,(uint8_t)(K512_K+i));
        for(int j=0;j<256;j++) g_c[j]+=g_b[j];
        poly_reduce(g_c);
        memcpy(u[i], g_c, sizeof(g_c));
    }
    int16_t v[256];
    memset(g_c,0,sizeof(g_c));
    for(int j=0;j<K512_K;j++){
        poly_from_pgm(g_a, pk_pgm + (uint16_t)((unsigned int)j*K512_POLYBYTES));
        gen_sp_poly(coins,(uint8_t)j);
        ntt_fwd(g_b); poly_reduce(g_b);
        basemul_acc(g_c,g_a,g_b);
    }
    poly_reduce(g_c); ntt_inv(g_c);
    gen_ep_poly(coins,(uint8_t)(2*K512_K));
    for(int j=0;j<256;j++) g_c[j]+=g_b[j];
    poly_frommsg(g_a,m);
    for(int j=0;j<256;j++) g_c[j]+=g_a[j];
    poly_reduce(g_c);
    memcpy(v,g_c,sizeof(g_c));

    // ---- DEC SIDE (analytic, NO compression involved): m' = v - s^T u ----
    int16_t acc[256]; memset(acc,0,sizeof(acc));
    for(int i=0;i<K512_K;i++){
        int16_t uu[256]; memcpy(uu,u[i],sizeof(uu));
        ntt_fwd(uu); poly_reduce(uu);
        poly_from_pgm(g_a, sk_pgm + (uint16_t)((unsigned int)i*K512_POLYBYTES));
        basemul_acc(acc, g_a, uu);
    }
    poly_reduce(acc); ntt_inv(acc);
    int16_t mp[256];
    for(int i=0;i<256;i++) mp[i]=v[i]-acc[i];
    poly_reduce(mp);
    uint8_t m2[32];
    poly_tomsg(m2,mp);
    printf("ANALYTIC (no compression) m match: %d\n", memcmp(m,m2,32)==0);
    printf("m : "); for(int i=0;i<32;i++) printf("%02X",m[i]); printf("\n");
    printf("m2: "); for(int i=0;i<32;i++) printf("%02X",m2[i]); printf("\n");

    // print magnitude distribution of mp vs expected message-bit centers (0 or ~1665)
    int near0=0, nearQ2=0, other=0;
    for(int i=0;i<256;i++){
        int16_t x = mp[i];
        int16_t xr = x % K512_Q; if(xr<0) xr+=K512_Q;
        int d0 = xr; int dQ2 = (xr>K512_Q/2)? xr-K512_Q/2 : K512_Q/2-xr;
        if(d0<400 || (K512_Q-d0)<400) near0++;
        else if(dQ2<400) nearQ2++;
        else other++;
    }
    printf("near0=%d nearQ/2=%d other=%d (expect near0+nearQ2=256, other~0)\n", near0,nearQ2,other);
    return 0;
}
