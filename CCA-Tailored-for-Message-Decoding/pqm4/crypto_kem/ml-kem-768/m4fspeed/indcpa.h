#ifndef INDCPA_H
#define INDCPA_H

#include <stdint.h>

#include "params.h"

void indcpa_keypair_derand(unsigned char *pk,
                    unsigned char *sk, 
                    const unsigned char *coins);

void indcpa_keypair_derand_with_secret_coefficients(
    unsigned char *pk,
    unsigned char *sk,
    const unsigned char *coins,
    const int8_t secret_coefficients[KYBER_K * KYBER_N]);

void indcpa_enc(unsigned char *c,
                const unsigned char *m,
                const unsigned char *pk,
                const unsigned char *coins);

unsigned char indcpa_enc_cmp(const unsigned char *ct,
                             const unsigned char *m,
                             const unsigned char *pk,
                             const unsigned char *coins);

void indcpa_dec(unsigned char *m,
                const unsigned char *c,
                const unsigned char *sk);

#endif
