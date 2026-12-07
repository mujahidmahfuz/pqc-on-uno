#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "fips202.h"

int main(void){
    uint8_t extkey[33]; memset(extkey, 0x42, 33);

    // Reference: squeeze block1 into scratch1, block2 into SEPARATE scratch2
    uint64_t s1[25];
    keccak_absorb_raw(s1, 136, extkey, 33, 0x1F);
    uint8_t block1[136]; keccak_squeeze_raw(block1, 1, s1, 136);
    uint8_t block2_ref[136]; keccak_squeeze_raw(block2_ref, 1, s1, 136);

    // Test: squeeze block2 with out==s (aliased)
    uint64_t s2[25];
    keccak_absorb_raw(s2, 136, extkey, 33, 0x1F);
    uint8_t block1b[136]; keccak_squeeze_raw(block1b, 1, s2, 136);
    keccak_squeeze_raw((uint8_t*)s2, 1, s2, 136);   // out == s, aliased!
    uint8_t *block2_aliased = (uint8_t*)s2;

    int bad1=0; for(int i=0;i<136;i++) if(block1[i]!=block1b[i]) bad1++;
    int bad2=0; for(int i=0;i<136;i++) if(block2_ref[i]!=block2_aliased[i]) bad2++;
    printf("block1 (non-aliased, sanity) mismatches: %d/136\n", bad1);
    printf("block2 aliased-squeeze vs non-aliased reference: %d/136\n", bad2);
    if (bad2) {
        for (int i=0;i<136 && i<10;i++) if(block2_ref[i]!=block2_aliased[i])
            printf("  i=%d ref=%02X aliased=%02X\n", i, block2_ref[i], block2_aliased[i]);
    }
    return 0;
}
