#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kem.h"
#include "params.h"
#include "polyvec.h"

#define EXPORT_FIXED_SEED 1ULL

#ifdef _WIN32
#include <direct.h>
#define MKDIR(path) _mkdir(path)
#else
#include <sys/stat.h>
#include <sys/types.h>
#define MKDIR(path) mkdir(path, 0777)
#endif

static int make_dir_if_needed(const char *path) {
    if (MKDIR(path) == 0 || errno == EEXIST) {
        return 0;
    }
    return 1;
}

static int16_t recover_secret_coefficient(int16_t coeff) {
    int32_t v = coeff;

    if (v < 0) {
        v += KYBER_Q;
    }

    int32_t s = (v * 3160) % KYBER_Q;
    if (s > KYBER_Q / 2) {
        s -= KYBER_Q;
    }

    return (int16_t)-s;
}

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

static int write_coefficients_csv(const char *path, const uint8_t *sk) {
    FILE *f = fopen(path, "w");
    if (f == NULL) {
        return 1;
    }

    polyvec skpv;
    PQCLEAN_MLKEM1024_CLEAN_polyvec_frombytes(&skpv, sk);
    PQCLEAN_MLKEM1024_CLEAN_polyvec_invntt_tomont(&skpv);

    fprintf(f, "poly_index,coeff_index,coefficient\n");
    for (size_t poly_index = 0; poly_index < KYBER_K; poly_index++) {
        for (size_t coeff_index = 0; coeff_index < KYBER_N; coeff_index++) {
            fprintf(f, "%zu,%zu,%d\n",
                    poly_index,
                    coeff_index,
                    recover_secret_coefficient(skpv.vec[poly_index].coeffs[coeff_index]));
        }
    }

    fclose(f);
    return 0;
}

static void write_coin_line(FILE *f, unsigned seed_index, const uint8_t *coins) {
    fprintf(f, "seed_%02u coins:", seed_index);
    for (size_t i = 0; i < 2 * KYBER_SYMBYTES; i++) {
        fprintf(f, "%s%u", i == 0 ? " " : ",", (unsigned)coins[i]);
    }
    fprintf(f, "\n");
}

int main(void) {
    const char *out_dir = "random_secret_key_Kyber1024_20";
    if (make_dir_if_needed(out_dir) != 0) {
        fprintf(stderr, "failed to create output directory: %s\n", out_dir);
        return 1;
    }

    char readme_path[128];
    snprintf(readme_path, sizeof(readme_path), "%s/README.md", out_dir);
    FILE *readme = fopen(readme_path, "w");
    if (readme == NULL) {
        fprintf(stderr, "failed to create README\n");
        return 1;
    }

    fprintf(readme, "# Secret key coefficients for 20 deterministic ML-KEM-1024 coins\n\n");
    fprintf(readme, "Each generated workbook stores the complete recovered ML-KEM-1024 secret polynomial vector coefficients.\n");
    fprintf(readme, "Each secret key has KYBER_K * KYBER_N = %d * %d = %d coefficients.\n\n",
            KYBER_K, KYBER_N, KYBER_K * KYBER_N);
    fprintf(readme, "EXPORT_FIXED_SEED = %llu\n\n", (unsigned long long)EXPORT_FIXED_SEED);
    fprintf(readme, "Each seed line below records the complete deterministic 64-byte coins input derived from EXPORT_FIXED_SEED.\n\n");

    for (uint8_t first = 0; first < 20; first++) {
        uint8_t coins[2 * KYBER_SYMBYTES];
        uint8_t pk[PQCLEAN_MLKEM1024_CLEAN_CRYPTO_PUBLICKEYBYTES];
        uint8_t sk[PQCLEAN_MLKEM1024_CLEAN_CRYPTO_SECRETKEYBYTES];
        char csv_path[160];

        derive_coins(coins, EXPORT_FIXED_SEED, first);

        if (PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair_derand(pk, sk, coins) != 0) {
            fprintf(stderr, "keypair failed for seed_%02u\n", (unsigned)first);
            fclose(readme);
            return 1;
        }

        snprintf(csv_path, sizeof(csv_path), "%s/secret_key_coefficients_%02u.csv", out_dir, (unsigned)first);
        if (write_coefficients_csv(csv_path, sk) != 0) {
            fprintf(stderr, "failed to write %s\n", csv_path);
            fclose(readme);
            return 1;
        }

        write_coin_line(readme, first, coins);
        printf("wrote %s\n", csv_path);
    }

    fclose(readme);
    printf("wrote %s\n", readme_path);
    return 0;
}
