#ifndef PARAMS_H
#define PARAMS_H

#define KYBER_K 2 /* Change this for different security strengths */

/* Don't change parameters below this line */

#define KYBER_N 256
#define KYBER_Q 3329

#define KYBER_ETA1 3
#define KYBER_ETA2 2

#define KYBER_SYMBYTES 32   /* size in bytes of hashes, and seeds */
#define KYBER_SSBYTES  32   /* size in bytes of shared key */

#define KYBER_POLYBYTES              384 /* (384*8)/256=12, every coefficient needs 12 bits for representation before compress*/
#define KYBER_POLYVECBYTES           (KYBER_K * KYBER_POLYBYTES)

#define KYBER_POLYCOMPRESSEDBYTES    128 /* (128*8)/256=4, every coefficient needs 4 bits for representation after compress*/
#define KYBER_POLYVECCOMPRESSEDBYTES (KYBER_K * 320)

#define KYBER_INDCPA_MSGBYTES       KYBER_SYMBYTES /* m */
#define KYBER_INDCPA_PUBLICKEYBYTES (KYBER_POLYVECBYTES + KYBER_SYMBYTES) /* t + Rho */
#define KYBER_INDCPA_SECRETKEYBYTES (KYBER_POLYVECBYTES) /* s */
#define KYBER_INDCPA_BYTES          (KYBER_POLYVECCOMPRESSEDBYTES + KYBER_POLYCOMPRESSEDBYTES) /* u + v */

#define KYBER_PUBLICKEYBYTES  (KYBER_INDCPA_PUBLICKEYBYTES) /* t + Rho */
#define KYBER_SECRETKEYBYTES  (KYBER_INDCPA_SECRETKEYBYTES +  KYBER_INDCPA_PUBLICKEYBYTES + 2*KYBER_SYMBYTES) /* s + t + Rho + z + 32 bytes of additional space to save H(pk) */
#define KYBER_CIPHERTEXTBYTES  KYBER_INDCPA_BYTES /* u + v */

#endif
