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
#define CHOSEN_CIPHERTEXT_COUNT 61
#define TRACES_PER_CHOSEN_CIPHERTEXT 100

static const int attack_v_value[CHOSEN_CIPHERTEXT_COUNT] = {925, 1582, 167, 2063, 1837, 1764, 3057, 1410, 1270, 1825, 975, 2605, 725, 2194, 659, 470, 2811, 1378, 2872, 2940, 2898, 325, 1328, 794, 196, 1018, 1417, 704, 583, 211, 1317, 3003, 2888, 2220, 2666, 559, 2175, 1034, 2557, 721, 1477, 1414, 2292, 2018, 1874, 854, 771, 2694, 1082, 2907, 2876, 838, 1322, 283, 1449, 2744, 554, 1351, 173, 441, 1796};
static const int attack_u0_value[CHOSEN_CIPHERTEXT_COUNT] =  {2737, 240, 3138, 2603, 2156, 2500, 1297, 2671, 481, 763, 1378, 1816, 71, 787, 913, 1274, 2833, 296, 3062, 553, 271, 1188, 2439, 1946, 1650, 489, 2686, 2145, 824, 119, 617, 393, 204, 2383, 897, 3258, 495, 626, 1548, 767, 733, 3264, 1079, 1165, 1196, 1792, 3104, 2040, 3061, 1594, 1803, 3287, 179, 2151, 472, 2646, 863, 2567, 237, 2845, 875};
static const int attack_u1_value[CHOSEN_CIPHERTEXT_COUNT] =  {2012, 882, 1093, 1678, 3041, 1576, 2090, 1337, 2624, 3316, 2486, 3165, 1571, 2980, 2063, 2424, 390, 1297, 540, 2572, 417, 1918, 307, 986, 359, 2291, 2728, 2487, 901, 72, 708, 1591, 1578, 1728, 793, 2308, 1980, 1471, 2243, 3106, 1031, 1519, 581, 2731, 2154, 2894, 1130, 2685, 2464, 3047, 2964, 2251, 1883, 1902, 2035, 2802, 1685, 2677, 1401, 2985, 2458};
static const int attack_u2_value[CHOSEN_CIPHERTEXT_COUNT] =  {3083, 395, 1012, 999, 414, 1496, 473, 2479, 62, 2400, 2252, 727, 2764, 3035, 614, 3246, 2459, 2474, 2439, 507, 1104, 2608, 3129, 336, 74, 2347, 2350, 118, 519, 1167, 2908, 2690, 1022, 811, 2814, 2492, 2989, 2872, 1125, 1547, 2218, 2711, 2283, 1115, 615, 1944, 237, 3001, 980, 2262, 2881, 1079, 2390, 1938, 254, 1594, 1057, 2316, 2328, 310, 1998};
static const int attack_u3_value[CHOSEN_CIPHERTEXT_COUNT] =  {1108, 2717, 1038, 2813, 226, 382, 2102, 2960, 1266, 2365, 433, 617, 993, 2720, 361, 971, 3057, 2352, 284, 2003, 2583, 922, 1164, 1064, 2148, 3176, 987, 3215, 1374, 3028, 2298, 3122, 668, 222, 1457, 2432, 495, 2021, 2178, 325, 2659, 6, 276, 2998, 1747, 320, 1244, 1588, 2465, 2151, 2234, 2528, 113, 913, 3144, 2745, 446, 2279, 1030, 3279, 3322};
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
    u->vec[3].coeffs[0] = attack_u3_value[ct_index];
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
