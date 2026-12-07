// Verify the ACCUMULATION pattern: sum_{j=0,1} A_j * B_j via two basemul_acc
// calls into the same accumulator, matching k512_stream_enc's real usage.
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"

static void schoolbook_mul_add(int16_t acc[256], const int16_t a[256], const int16_t b[256]) {
    for (int i = 0; i < 256; i++) {
        int32_t v = 0;
        for (int k = 0; k <= i; k++) v += (int32_t)a[k] * b[i-k];
        for (int k = i+1; k < 256; k++) v -= (int32_t)a[k] * b[256+i-k];
        acc[i] = (int16_t)(acc[i] + v);
    }
}

int main(void){
    int16_t A0[256], A1[256], B0[256], B1[256];
    for (int i=0;i<256;i++){
        A0[i]=(int16_t)(((i*13)%7)-3);
        A1[i]=(int16_t)(((i*17)%7)-3);
        B0[i]=(int16_t)(((i*19)%5)-2);
        B1[i]=(int16_t)(((i*23)%5)-2);
    }

    int32_t ref32[256]; memset(ref32,0,sizeof(ref32));
    int16_t ref[256]; memset(ref,0,sizeof(ref));
    schoolbook_mul_add(ref, A0, B0);
    schoolbook_mul_add(ref, A1, B1);
    for (int i=0;i<256;i++){
        int32_t v = ref[i] % K512_Q; if (v<0) v+=K512_Q; if (v>K512_Q/2) v-=K512_Q;
        ref[i]=(int16_t)v;
    }

    int16_t C[256]; memset(C, 0, sizeof(C));
    int16_t *Aj[2] = {A0, A1};
    int16_t *Bj[2] = {B0, B1};
    for (int j = 0; j < 2; j++) {
        int16_t a[256]; memcpy(a, Aj[j], sizeof(a));
        int16_t b[256]; memcpy(b, Bj[j], sizeof(b));
        ntt_fwd(a); poly_reduce(a);
        ntt_fwd(b); poly_reduce(b);
        basemul_acc(C, a, b);
    }
    poly_reduce(C);
    ntt_inv(C);
    poly_reduce(C);

    int bad = 0;
    for (int i = 0; i < 256; i++) {
        int16_t c = C[i] % K512_Q; if (c<0) c+=K512_Q; if (c>K512_Q/2) c-=K512_Q;
        if (c != ref[i]) { bad++; if (bad<=5) printf("  i=%d ref=%d got=%d\n", i, ref[i], c); }
    }
    printf("accumulate-2 mismatches: %d/256\n", bad);
    return 0;
}
