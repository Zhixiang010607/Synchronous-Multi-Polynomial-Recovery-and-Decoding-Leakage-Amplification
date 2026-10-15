#include "api.h"
#include "indcpa.h"
#include "params.h"
#include "poly.h"
#include <stdio.h>
#include <stdint.h>
#include <string.h>

int main(void) {
    uint8_t pk[PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES];
    uint8_t ct[KYBER_INDCPA_BYTES], out[KYBER_INDCPA_MSGBYTES];
    const uint8_t patterns[] = {0x00, 0x01, 0x03, 0x07, 0x0f, 0x1f, 0x3f, 0x7f, 0xff};
    poly v;
    unsigned int key, cls, i;
    for (key = 0; key < 20; key++) {
        if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk, sk) != 0) return 2;
        for (cls = 0; cls < sizeof(patterns); cls++) {
            memset(ct, 0, sizeof(ct));
            for (i = 0; i < KYBER_N; i++) {
                unsigned int bit = (i < 8) ? ((patterns[cls] >> i) & 1) : 0;
                v.coeffs[i] = bit ? (1600 + (i * 37 + key * 19) % 201)
                                   : (400 + (i * 29 + key * 11) % 201);
            }
            PQCLEAN_MLKEM768_CLEAN_poly_compress(ct + KYBER_POLYVECCOMPRESSEDBYTES, &v);
            PQCLEAN_MLKEM768_CLEAN_indcpa_dec(out, ct, sk);
            if (memcmp(out, (uint8_t[]){patterns[cls]}, 1) != 0 ||
                memcmp(out + 1, (uint8_t[31]){0}, 31) != 0) {
                printf("FAIL key=%u class=%u got=%02x\n", key, cls, out[0]); return 1;
            }
        }
    }
    printf("PASS: 20 random keys x 9 constructed messages = 180 cases\n");
    return 0;
}
