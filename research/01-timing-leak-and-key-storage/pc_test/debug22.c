// Verify basemul_acc + NTT correctly implements polynomial multiplication
// mod (X^256+1, Q) for simple, hand-verifiable nonzero cases.
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <avr/eeprom.h>
uint8_t host_eeprom[HOST_EEPROM_SIZE];
#include "../src/k512_kem.c"

static void schoolbook_mul(int16_t out[256], const int16_t a[256], const int16_t b[256]) {
    int32_t acc[512]; memset(acc, 0, sizeof(acc));
    for (int i = 0; i < 256; i++)
        for (int j = 0; j < 256; j++)
            acc[i+j] += (int32_t)a[i] * b[j];
    // reduce mod X^256+1: acc[i+256] contributes -acc[i+256] to coefficient i
    for (int i = 0; i < 256; i++) {
        int32_t v = acc[i] - acc[i+256];
        v %= K512_Q; if (v < 0) v += K512_Q;
        if (v > K512_Q/2) v -= K512_Q;
        out[i] = (int16_t)v;
    }
}

static void test_case(const char *label, int16_t a[256], int16_t b[256]) {
    int16_t ref[256];
    schoolbook_mul(ref, a, b);

    int16_t A[256]; memcpy(A, a, sizeof(A));
    int16_t B[256]; memcpy(B, b, sizeof(B));
    ntt_fwd(A); poly_reduce(A);
    ntt_fwd(B); poly_reduce(B);
    int16_t C[256]; memset(C, 0, sizeof(C));
    basemul_acc(C, A, B);
    poly_reduce(C);
    ntt_inv(C);
    poly_reduce(C);

    int bad = 0;
    for (int i = 0; i < 256; i++) {
        int16_t r = ref[i] % K512_Q; if (r < 0) r += K512_Q; if (r > K512_Q/2) r -= K512_Q;
        int16_t c = C[i] % K512_Q; if (c < 0) c += K512_Q; if (c > K512_Q/2) c -= K512_Q;
        if (r != c) { bad++; if (bad <= 5) printf("  i=%d ref=%d got=%d\n", i, r, c); }
    }
    printf("%s: mismatches %d/256\n", label, bad);
}

int main(void){
    int16_t a[256], b[256];

    memset(a,0,sizeof(a)); memset(b,0,sizeof(b));
    a[0]=1; b[0]=1;
    test_case("1 * 1", a, b);

    memset(a,0,sizeof(a)); memset(b,0,sizeof(b));
    a[0]=1; b[0]=5;
    test_case("1 * 5", a, b);

    memset(a,0,sizeof(a)); memset(b,0,sizeof(b));
    a[1]=1; b[1]=1;   // X * X = X^2
    test_case("X * X", a, b);

    memset(a,0,sizeof(a)); memset(b,0,sizeof(b));
    a[255]=1; b[1]=1;   // X^255 * X = X^256 = -1 (mod X^256+1)
    test_case("X^255 * X", a, b);

    memset(a,0,sizeof(a)); memset(b,0,sizeof(b));
    a[0]=1; a[1]=2; a[2]=3;
    b[0]=1; b[1]=1;
    test_case("(1+2X+3X^2) * (1+X)", a, b);

    memset(a,0,sizeof(a)); memset(b,0,sizeof(b));
    for (int i=0;i<256;i++){ a[i]=(int16_t)((i%7)-3); b[i]=(int16_t)((i%5)-2); }
    test_case("random-ish small-coefficient polys", a, b);

    return 0;
}
