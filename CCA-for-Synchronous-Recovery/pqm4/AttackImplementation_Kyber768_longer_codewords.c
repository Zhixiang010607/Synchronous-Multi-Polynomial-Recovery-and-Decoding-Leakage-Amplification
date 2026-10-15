#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <stdlib.h>
#include <time.h>
#include "hal.h"
#include "poly.h"
#include "params.h"
#include "api.h"
#include "polyvec.h"
#include "symmetric.h"
#include "indcpa.h"
#include <libopencm3/stm32/gpio.h>
#include <libopencm3/stm32/rcc.h>

#define EXPORT_FIXED_SEED 1ULL
#define FIRST_ATTACK_KEY_COMMAND 'c'
#define ATTACK_KEY_COUNT 10
#define CHOSEN_CIPHERTEXT_COUNT 40
#define TRACES_PER_CHOSEN_CIPHERTEXT 100

static const int attack_v_value[CHOSEN_CIPHERTEXT_COUNT] =  {2418, 2478, 1134, 2924, 40, 3122, 749, 923, 2678, 782, 64, 486, 1097, 843, 358, 1125, 721, 3108, 2216, 1394, 2680, 15, 424, 438, 2036, 1494, 792, 2551, 556, 613, 3100, 2922, 1611, 523, 756, 92, 1732, 2363, 560, 635};
static const int attack_u0_value[CHOSEN_CIPHERTEXT_COUNT] =  {2401, 1741, 2083, 1647, 1174, 574, 2147, 1728, 272, 2197, 855, 2538, 1017, 239, 2525, 641, 718, 903, 763, 371, 89, 3043, 2850, 237, 888, 2260, 2519, 3159, 1916, 610, 1532, 1628, 1745, 1235, 1709, 735, 2613, 2474, 2884, 11};
static const int attack_u1_value[CHOSEN_CIPHERTEXT_COUNT] = {110, 2343, 3273, 2648, 2051, 1319, 1955, 1655, 2733, 2844, 3120, 2059, 1982, 260, 742, 14, 970, 1275, 641, 3026, 435, 1636, 1015, 1739, 2430, 1763, 2932, 205, 1160, 1633, 2419, 465, 1384, 775, 426, 2855, 3312, 2094, 10, 1097};
static const int attack_u2_value[CHOSEN_CIPHERTEXT_COUNT] =  {823, 1121, 472, 1596, 2808, 173, 1939, 2900, 1795, 2947, 2739, 689, 94, 1310, 3289, 3136, 2637, 3108, 2281, 1329, 1104, 2655, 775, 2804, 1315, 226, 2970, 66, 1745, 1784, 2606, 2561, 2186, 816, 186, 623, 1510, 2925, 2890, 254};
static void write_canary(unsigned char *d)
{
    *((uint64_t *) d) = 0x0123456789ABCDEFULL;
}

static void check_canary(const uint8_t *buf) {
    uint64_t expected = 0x0123456789ABCDEFULL;
    uint64_t actual   = *((const uint64_t *)buf);

    if(actual != expected){
        gpio_clear(GPIOC,GPIO13);
    }
}

static const uint8_t base_coins[2 * KYBER_SYMBYTES] = {
    0,1,2,3,4,5,6,7,
    8,9,10,11,12,13,14,15,
    16,17,18,19,20,21,22,23,
    24,25,26,27,28,29,30,31,
    32,33,34,35,36,37,38,39,
    40,41,42,43,44,45,46,47,
    48,49,50,51,52,53,54,55,
    56,57,58,59,60,61,62,63
};


static uint64_t splitmix64_next(uint64_t *state) {
    uint64_t z;

    *state += 0x9e3779b97f4a7c15ULL;
    z = *state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void derive_coins(uint8_t coins[2 * KYBER_SYMBYTES], uint64_t seed, uint8_t seed_index) {
    uint64_t state = seed ^ (0xd1b54a32d192ed03ULL * ((uint64_t)seed_index + 1ULL));

    for (size_t i = 0; i < 2 * KYBER_SYMBYTES; i += 8) {
        uint64_t block = splitmix64_next(&state);
        for (size_t j = 0; j < 8 && i + j < 2 * KYBER_SYMBYTES; j++) {
            coins[i + j] = (uint8_t)(block >> (8 * j));
        }
    }
}

static void clear_u(polyvec *u) {
    for (int i = 0; i < KYBER_K; i++) {
        for (int j = 0; j < KYBER_N; j++) {
            u->vec[i].coeffs[j] = 0;
        }
    }
}

static void fill_v_profile_a(poly *v) {
    for (int j = 0; j < KYBER_N; j++) {
        int temp = rand() % 500;
        v->coeffs[j] = temp;
    }
}

static void fill_v_profile_b(poly *v) {
    for (int j = 0; j < KYBER_N; j++) {
        if ((j % 8) > 7) {
            int temp = rand() % 500;
            v->coeffs[j] = temp;
        } else {
            int min = 1200;
            int max = 1900;
            int number = rand() % (max - min + 1) + min;
            v->coeffs[j] = number;
        }
    }
}

static void fill_chosen_attack(polyvec *u, poly *v, uint8_t ct_index) {
    for (int j = 0; j < KYBER_N; j++) {
        v->coeffs[j] = attack_v_value[ct_index];
    }

    clear_u(u);
    u->vec[0].coeffs[0] = attack_u0_value[ct_index];
    u->vec[1].coeffs[0] = attack_u1_value[ct_index];
    u->vec[2].coeffs[0] = attack_u2_value[ct_index];
}

static void pack_ciphertext(unsigned char *ct, polyvec *u, poly *v) {
    for (int i = 0; i < KYBER_K; i++) {
        poly_packcompress(ct + 8, &u->vec[i], i);
    }
    poly_compress(ct + 8 + KYBER_POLYVECCOMPRESSEDBYTES, v);
}

static int run_decapsulation(unsigned char *ss_dec,
                             unsigned char *ct,
                             unsigned char *sk,
                             polyvec *u,
                             poly *v,
                             unsigned char command,
                             uint8_t ct_index) {
    clear_u(u);

    if (command == 'a') {
        fill_v_profile_a(v);
    } else if (command == 'b') {
        fill_v_profile_b(v);
    } else {
        fill_chosen_attack(u, v, ct_index);
    }

    pack_ciphertext(ct, u, v);
    return crypto_kem_dec(ss_dec + 8, ct + 8, sk + 8);
}

static int attack_profiling(void){
    unsigned char pk[CRYPTO_PUBLICKEYBYTES+16];
    unsigned char sk[CRYPTO_SECRETKEYBYTES+16];
    unsigned char ct[CRYPTO_CIPHERTEXTBYTES+16];
    unsigned char ss_dec[CRYPTO_BYTES +16];

    write_canary(pk);
    write_canary(pk + sizeof(pk)-8);
    write_canary(sk);
    write_canary(sk + sizeof(sk)-8);
    write_canary(ct);
    write_canary(ct + sizeof(ct)-8);
    write_canary(ss_dec);
    write_canary(ss_dec + sizeof(ss_dec)-8);

    if (crypto_kem_keypair_derand(pk+8, sk+8, base_coins) != 0) {
        gpio_set(GPIOC,GPIO13);
    }

    polyvec u;
    poly v;
    int resA=0;
    int resB=0;
    uint16_t attack_counts[ATTACK_KEY_COUNT] = {0};
    unsigned char recv_byte_start;
    srand((unsigned int)time(NULL));
    while(1){
        recv_USART_bytes(&recv_byte_start,1);

        if(recv_byte_start == 'a' || recv_byte_start == 'b'){
            if (crypto_kem_keypair_derand(pk+8, sk+8, base_coins) != 0) {
                gpio_set(GPIOC,GPIO13);
            }
            if (run_decapsulation(ss_dec, ct, sk, &u, &v, recv_byte_start, 0) != 0){
                gpio_set(GPIOC,GPIO13);
            }

            send_USART_bytes(&recv_byte_start,1);
            resA+=1;
        }

        if(recv_byte_start >= FIRST_ATTACK_KEY_COMMAND &&
           recv_byte_start < FIRST_ATTACK_KEY_COMMAND + ATTACK_KEY_COUNT){
            uint8_t pqclean_coins[2 * KYBER_SYMBYTES];
            uint8_t key_index = (uint8_t)(recv_byte_start - FIRST_ATTACK_KEY_COMMAND);
            uint16_t trace_count = attack_counts[key_index];
            uint8_t ct_index = (uint8_t)(trace_count / TRACES_PER_CHOSEN_CIPHERTEXT);

            if (ct_index >= CHOSEN_CIPHERTEXT_COUNT) {
                gpio_set(GPIOC,GPIO14);
                send_USART_bytes(&recv_byte_start,1);
                continue;
            }

            derive_coins(pqclean_coins, EXPORT_FIXED_SEED, key_index);
            if (crypto_kem_keypair_derand(pk+8, sk+8, pqclean_coins) != 0) {
                gpio_set(GPIOC,GPIO13);
            }
            if (run_decapsulation(ss_dec, ct, sk, &u, &v, recv_byte_start, ct_index) != 0){
                gpio_set(GPIOC,GPIO13);
            }

            send_USART_bytes(&recv_byte_start,1);
            resB+=1;
            attack_counts[key_index] += 1;
            if (attack_counts[key_index] == CHOSEN_CIPHERTEXT_COUNT * TRACES_PER_CHOSEN_CIPHERTEXT) {
                gpio_set(GPIOC,GPIO14);
            }
        }

        if (resA == 2000){
            gpio_set(GPIOC,GPIO13);
        }
        if (resB == ATTACK_KEY_COUNT * CHOSEN_CIPHERTEXT_COUNT * TRACES_PER_CHOSEN_CIPHERTEXT){
            gpio_set(GPIOC,GPIO15);
        }
        check_canary(pk);
        check_canary(pk + sizeof(pk)-8);
        check_canary(sk);
        check_canary(sk + sizeof(sk)-8);
        check_canary(ct);
        check_canary(ct + sizeof(ct)-8);
        check_canary(ss_dec);
        check_canary(ss_dec + sizeof(ss_dec)-8);
    }

    return 0;
}

int main(void)
{
  hal_setup(CLOCK_BENCHMARK);
  attack_profiling();
  return 0;
}
