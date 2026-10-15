#ifndef PQCLEAN_MLKEM512_CLEAN_INDCPA_H
#define PQCLEAN_MLKEM512_CLEAN_INDCPA_H
#include "params.h"
#include "polyvec.h"
#include <stdint.h>
void pack_pk(uint8_t r[KYBER_INDCPA_PUBLICKEYBYTES],polyvec *pk,const uint8_t seed[KYBER_SYMBYTES]);
void pack_sk(uint8_t r[KYBER_INDCPA_SECRETKEYBYTES], polyvec *sk);
void unpack_sk(polyvec *sk, const uint8_t packedsk[KYBER_INDCPA_SECRETKEYBYTES]);
void unpack_pk(polyvec *pk,uint8_t seed[KYBER_SYMBYTES],const uint8_t packedpk[KYBER_INDCPA_PUBLICKEYBYTES]);
void PQCLEAN_MLKEM512_CLEAN_gen_matrix(polyvec *a,const uint8_t seed[KYBER_SYMBYTES],int transposed);
void pack_ciphertext(uint8_t r[KYBER_INDCPA_BYTES], polyvec *b, poly *v);
#define gen_a(A,B)  PQCLEAN_MLKEM512_CLEAN_gen_matrix((A),(B),0)
#define gen_at(A,B) PQCLEAN_MLKEM512_CLEAN_gen_matrix((A),(B),1)
void unpack_ciphertext(polyvec *b, poly *v, const uint8_t c[KYBER_INDCPA_BYTES]);

void PQCLEAN_MLKEM512_CLEAN_indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES],
        uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES],
        const uint8_t coins[KYBER_SYMBYTES]);

void PQCLEAN_MLKEM512_CLEAN_indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES],
                                       const uint8_t m[KYBER_INDCPA_MSGBYTES],
                                       const uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES],
                                       const uint8_t coins[KYBER_SYMBYTES]);

void PQCLEAN_MLKEM512_CLEAN_indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES],
                                       const uint8_t c[KYBER_INDCPA_BYTES],
                                       const uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES]);

#endif
