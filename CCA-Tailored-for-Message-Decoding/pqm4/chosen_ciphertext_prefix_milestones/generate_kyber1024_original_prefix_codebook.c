#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdbool.h>
#include <stdint.h>
#include <math.h>
#include <errno.h>
#ifdef _WIN32
#include <direct.h>
#else
#include <sys/stat.h>
#endif


#define K 1
#define H 2
#define MAX_CIPHERTEXT 15
#define MAX_DUPLICATE_ATTEMPTS 10000
#define Q 3329
#define KYBER_LABEL "Kyber1024"
#define CHOSEN_OUTPUT_ROOT "DataAnalysis/chosen ciphertext"
#define GENERATOR_SOURCE "ChosenCiphertext_Kyber1024_prefix_milestones.c"
#define SEARCH_MASTER_SEED UINT64_C(20260913)
#define SEARCH_DOMAIN UINT64_C(1024)
#define SEARCH_PRNG "splitmix64-rejection-v1"

static const int exact_target_prefixes[] = {3, 10, 15};
static const int exact_target_min_distances[] = {1, 3, 7};
static const int exact_target_count =
    sizeof(exact_target_prefixes) / sizeof(exact_target_prefixes[0]);

int num_values = 2 * H + 1;
int num_s_combinations = 0;

int lowerBound;
int upperBound;

int **s;

typedef struct {
    int V_raw;
    int V;
    int *U_raw;
    int *U;
    int *bits;
} CtxRow;

CtxRow table[MAX_CIPHERTEXT];
int current_rows = 0;
static uint64_t search_prng_state;

static uint64_t splitmix64_next(void) {
    uint64_t z = (search_prng_state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

static uint32_t search_random_below(uint32_t bound) {
    const uint64_t threshold = (UINT64_C(0) - bound) % bound;
    uint64_t value;
    do {
        value = splitmix64_next();
    } while (value < threshold);
    return (uint32_t)(value % bound);
}


int power(int base, int exp) {
    int res = 1;
    for (int i = 0; i < exp; i++) res *= base;
    return res;
}

void generate_s_recursive(int dim, int *current_comb, int *row_idx) {
    if (dim == K) {
        for (int i = 0; i < K; i++) {
            s[*row_idx][i] = current_comb[i];
        }
        (*row_idx)++;
        return;
    }

    for (int val = -H; val <= H; val++) {
        current_comb[dim] = val;
        generate_s_recursive(dim + 1, current_comb, row_idx);
    }
}

void init_s() {
    num_s_combinations = power(num_values, K);

    s = (int **)malloc(num_s_combinations * sizeof(int *));
    if (!s) { perror("malloc s"); exit(1); }

    for (int i = 0; i < num_s_combinations; i++) {
        s[i] = (int *)malloc(K * sizeof(int));
        if (!s[i]) { perror("malloc s[i]"); exit(1); }
    }

    int *current_comb = (int *)malloc(K * sizeof(int));
    if (!current_comb) { perror("malloc current_comb"); exit(1); }

    int row_idx = 0;
    generate_s_recursive(0, current_comb, &row_idx);
    free(current_comb);
}

int v_compress_decompress_5(int x) {
    x %= Q;
    if (x < 0) x += Q;
    int t = ((x << 5) + (Q / 2)) / Q;
    t &= 0x1F;
    int y = (t * Q + 16) >> 5;
    return y;
}

int u_compress_decompress_11(int x) {
    x %= Q;
    if (x < 0) x += Q;
    int t = ((x << 11) + (Q / 2)) / Q;
    t &= 0x7FF;
    int y = (t * Q + 1024) >> 11;
    return y;
}

static inline int decode_bit_polytomsg(int a) {
    a %= Q;
    if (a < 0) a += Q;
    return ((((a << 1) + (Q / 2)) / Q) & 1);
}

bool is_bit_sequence_in_table(int *new_bits) {
    for (int i = 0; i < current_rows; i++) {
        bool match = true;
        for (int j = 0; j < num_s_combinations; j++) {
            if (table[i].bits[j] != new_bits[j]) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

bool exists_pair_hamming_zero_pairwise() {
    if (current_rows <= 1) return false;

    for (int col_i = 0; col_i < num_s_combinations - 1; col_i++) {
        for (int col_j = col_i + 1; col_j < num_s_combinations; col_j++) {
            int diff = 0;
            for (int r = 0; r < current_rows; r++) {
                if (table[r].bits[col_i] != table[r].bits[col_j]) diff++;
            }
            if (diff == 0) return true;
        }
    }
    return false;
}

void reset_table() {
    if (current_rows == 0) return;

    for (int i = 0; i < current_rows; i++) {
        free(table[i].U_raw);
        free(table[i].U);
        free(table[i].bits);
        table[i].U_raw = NULL;
        table[i].U = NULL;
        table[i].bits = NULL;
    }
    current_rows = 0;
}

bool min_hamming_distance_pairwise(int required_min_hamming_distance) {
    if (current_rows <= 1) return false;

    int min_dist = current_rows + 1;
    int max_dist = 0;
    long long sum_dist = 0;

    for (int i = 0; i < num_s_combinations - 1; i++) {
        for (int j = i + 1; j < num_s_combinations; j++) {
            int dist = 0;
            for (int r = 0; r < current_rows; r++) {
                if (table[r].bits[i] != table[r].bits[j]) dist++;
            }

            if (dist < required_min_hamming_distance) return false;

            if (dist < min_dist) min_dist = dist;
            if (dist > max_dist) max_dist = dist;
            sum_dist += dist;
        }
    }

    double avg_dist = (2.0 * sum_dist) / (num_s_combinations * (num_s_combinations - 1));
    printf("min_dist      = %d\n", min_dist);
    printf("max_dist      = %d\n", max_dist);
    printf("average_dist  = %f\n", avg_dist);

    printf("min_dist_pairs (index pairs):\n");
    for (int i = 0; i < num_s_combinations - 1; i++) {
        for (int j = i + 1; j < num_s_combinations; j++) {
            int dist = 0;
            for (int r = 0; r < current_rows; r++) {
                if (table[r].bits[i] != table[r].bits[j]) dist++;
            }
            if (dist == min_dist) {
                printf("  pair (%d, %d)\n", i, j);
            }
        }
    }
    return true;
}


void print_s() {
    printf("[");
    for (int i = 0; i < num_s_combinations; i++) {
        printf("(");
        for (int j = 0; j < K; j++) {
            printf("%d", s[i][j]);
            if (j < K - 1) printf(", ");
        }
        printf(")");
        if (i < num_s_combinations - 1) printf(", ");
    }
    printf("]\n");
}


void print_U_raw_columns() {
    for (int k = 0; k < K; k++) {
        printf("U_raw[%d] = [", k);
        for (int i = 0; i < current_rows; i++) {
            printf("%d", table[i].U_raw[k]);
            if (i < current_rows - 1) printf(", ");
        }
        printf("]\n");
    }
}


void print_U_cd_columns() {
    for (int k = 0; k < K; k++) {
        printf("U_cd[%d] = [", k);
        for (int i = 0; i < current_rows; i++) {
            printf("%d", table[i].U[k]);
            if (i < current_rows - 1) printf(", ");
        }
        printf("]\n");
    }
}

void print_columns_with_secret_pairs() {
    for (int i = 0; i < num_s_combinations; i++) {
        printf("(");
        for (int r = 0; r < current_rows; r++) {
            printf("%d", table[r].bits[i]);
            if (r < current_rows - 1) printf(", ");
        }
        printf(") : (");
        for (int j = 0; j < K; j++) {
            printf("%d", s[i][j]);
            if (j < K - 1) printf(", ");
        }
        printf("),\n");
    }
}

void print_python_secret_map() {
    printf("\nPython secret map:\n");
    printf("secret_map = {\n");
    for (int i = 0; i < num_s_combinations; i++) {
        printf("    (");
        for (int r = 0; r < current_rows; r++) {
            printf("%d%s", table[r].bits[i], r == current_rows - 1 ? "" : ", ");
        }
        printf("): (");
        for (int j = 0; j < K; j++) {
            printf("%d%s", s[i][j], j == K - 1 ? "" : ", ");
        }
        printf(")%s\n", i == num_s_combinations - 1 ? "" : ",");
    }
    printf("}\n");
}

void print_c_arrays() {
    printf("\nC arrays:\n");
    printf("static const int chosen_ciphertext_count = %d;\n", current_rows);

    printf("static const int attack_v_value[CHOSEN_CIPHERTEXT_COUNT] = {");
    for (int i = 0; i < current_rows; i++) {
        printf("%s%d", i == 0 ? "" : ", ", table[i].V_raw);
    }
    printf("};\n");

    printf("\n");
    for (int k = 0; k < K; k++) {
        printf("static const int attack_u0_value[CHOSEN_CIPHERTEXT_COUNT] = {");
        for (int i = 0; i < current_rows; i++) {
            printf("%s%d", i == 0 ? "" : ", ", table[i].U_raw[k]);
        }
        printf("};\n");
    }
}

int min_hamming_distance_for_prefix(int prefix_len) {
    if (prefix_len <= 0) return 0;

    int min_dist = prefix_len + 1;
    for (int col_i = 0; col_i < num_s_combinations - 1; col_i++) {
        for (int col_j = col_i + 1; col_j < num_s_combinations; col_j++) {
            int dist = 0;
            for (int r = 0; r < prefix_len; r++) {
                if (table[r].bits[col_i] != table[r].bits[col_j]) dist++;
            }
            if (dist < min_dist) min_dist = dist;
        }
    }

    return min_dist;
}

long long sum_hamming_distance_for_prefix(int prefix_len) {
    long long sum_dist = 0;

    for (int col_i = 0; col_i < num_s_combinations - 1; col_i++) {
        for (int col_j = col_i + 1; col_j < num_s_combinations; col_j++) {
            int dist = 0;
            for (int r = 0; r < prefix_len; r++) {
                if (table[r].bits[col_i] != table[r].bits[col_j]) dist++;
            }
            sum_dist += dist;
        }
    }

    return sum_dist;
}

double correction_ratio_from_distance(int min_dist, int prefix_len) {
    if (prefix_len <= 0) return 0.0;
    return ((double)((min_dist - 1) / 2)) / (double)prefix_len;
}

int correctable_bits_for_distance(int min_dist) {
    return (min_dist - 1) / 2;
}

bool exact_target_for_prefix(int prefix_len, int *target_min_dist) {
    for (int i = 0; i < exact_target_count; i++) {
        if (exact_target_prefixes[i] == prefix_len) {
            *target_min_dist = exact_target_min_distances[i];
            return true;
        }
    }
    return false;
}

bool exact_prefix_targets_reached(void) {
    for (int i = 0; i < exact_target_count; i++) {
        int prefix_len = exact_target_prefixes[i];
        int expected_min_dist = exact_target_min_distances[i];

        if (current_rows < prefix_len) return false;

        int min_dist = min_hamming_distance_for_prefix(prefix_len);
        if (min_dist != expected_min_dist) {
            return false;
        }
    }

    return true;
}

void reorder_table_for_prefix_milestones(void) {
    CtxRow source[MAX_CIPHERTEXT];
    CtxRow ordered[MAX_CIPHERTEXT];
    bool used[MAX_CIPHERTEXT] = {false};

    for (int i = 0; i < current_rows; i++) {
        source[i] = table[i];
    }

    for (int pos = 0; pos < current_rows; pos++) {
        int best_index = -1;
        int best_min_dist = -1;
        long long best_sum_dist = -1;
        int target_min_dist = 0;
        bool has_exact_target = exact_target_for_prefix(pos + 1, &target_min_dist);

        for (int candidate = 0; candidate < current_rows; candidate++) {
            if (used[candidate]) continue;

            CtxRow saved = table[pos];
            table[pos] = source[candidate];

            int min_dist = min_hamming_distance_for_prefix(pos + 1);
            long long sum_dist = sum_hamming_distance_for_prefix(pos + 1);

            table[pos] = saved;

            if (has_exact_target && min_dist != target_min_dist) {
                continue;
            }

            if (min_dist > best_min_dist ||
                (min_dist == best_min_dist && sum_dist > best_sum_dist)) {
                best_index = candidate;
                best_min_dist = min_dist;
                best_sum_dist = sum_dist;
            }
        }

        if (best_index < 0) {
            for (int candidate = 0; candidate < current_rows; candidate++) {
                if (used[candidate]) continue;

                CtxRow saved = table[pos];
                table[pos] = source[candidate];

                int min_dist = min_hamming_distance_for_prefix(pos + 1);
                long long sum_dist = sum_hamming_distance_for_prefix(pos + 1);

                table[pos] = saved;

                if (min_dist > best_min_dist ||
                    (min_dist == best_min_dist && sum_dist > best_sum_dist)) {
                    best_index = candidate;
                    best_min_dist = min_dist;
                    best_sum_dist = sum_dist;
                }
            }
        }

        ordered[pos] = source[best_index];
        used[best_index] = true;
        table[pos] = ordered[pos];
    }

    for (int i = 0; i < current_rows; i++) {
        table[i] = ordered[i];
    }
}

void print_prefix_correction_milestones(void) {
    printf("\nPrefix correction milestones:\n");
    printf("prefix, d_min, correctable_bits, correction_ratio\n");
    for (int prefix_len = 1; prefix_len <= current_rows; prefix_len++) {
        int min_dist = min_hamming_distance_for_prefix(prefix_len);
        int correctable_bits = correctable_bits_for_distance(min_dist);
        double ratio = correction_ratio_from_distance(min_dist, prefix_len);

        printf("%d, %d, %d, %.2f%%\n",
               prefix_len,
               min_dist,
               correctable_bits,
               100.0 * ratio);
    }

    printf("\nExact prefix distance targets:\n");
    printf("target_prefix, target_d_min, d_min, correctable_bits, correction_ratio, status\n");
    for (int target = 0; target < exact_target_count; target++) {
        int prefix_len = exact_target_prefixes[target];
        int expected_min_dist = exact_target_min_distances[target];

        if (current_rows < prefix_len) {
            printf("%d, %d, not enough ciphertexts\n",
                   prefix_len,
                   expected_min_dist);
        } else {
            int min_dist = min_hamming_distance_for_prefix(prefix_len);
            int correctable_bits = correctable_bits_for_distance(min_dist);
            double ratio = correction_ratio_from_distance(min_dist, prefix_len);
            printf("%d, %d, %d, %d, %.2f%%, %s\n",
                   prefix_len,
                   expected_min_dist,
                   min_dist,
                   correctable_bits,
                   100.0 * ratio,
                   min_dist == expected_min_dist ? "exact" : "not exact");
        }
    }
}

int make_dir_if_needed(const char *path) {
#ifdef _WIN32
    if (_mkdir(path) == 0 || errno == EEXIST) return 0;
#else
    if (mkdir(path, 0777) == 0 || errno == EEXIST) return 0;
#endif
    return 1;
}

int write_chosen_ciphertext_outputs(void) {
    char out_dir[256];
    char path[320];

    if (make_dir_if_needed("DataAnalysis") != 0) return 1;
    if (make_dir_if_needed(CHOSEN_OUTPUT_ROOT) != 0) return 1;

    snprintf(out_dir, sizeof(out_dir), "%s/%s", CHOSEN_OUTPUT_ROOT, KYBER_LABEL);
    if (make_dir_if_needed(out_dir) != 0) return 1;

    snprintf(path, sizeof(path), "%s/chosen_ciphertext_lookup_table.txt", out_dir);
    FILE *f = fopen(path, "w");
    if (f == NULL) return 1;

    fprintf(f, "# %s chosen ciphertext and lookup table\n\n", KYBER_LABEL);

    fprintf(f, "C arrays for AttackImplementation_unprotected_%s.c\n", KYBER_LABEL);
    fprintf(f, "Copy these two arrays into the attack .c file.\n\n");
    fprintf(f, "static const int attack_v_value[CHOSEN_CIPHERTEXT_COUNT] = {");
    for (int i = 0; i < current_rows; i++) fprintf(f, "%s%d", i == 0 ? "" : ", ", table[i].V_raw);
    fprintf(f, "};\n\n");
    fprintf(f, "static const int attack_u0_value[CHOSEN_CIPHERTEXT_COUNT] = {");
    for (int i = 0; i < current_rows; i++) fprintf(f, "%s%d", i == 0 ? "" : ", ", table[i].U_raw[0]);
    fprintf(f, "};\n\n");

    fprintf(f, "Python lookup table\n");
    fprintf(f, "Copy this into the Python analysis code if needed.\n\n");
    fprintf(f, "secret_map = {\n");
    for (int i = 0; i < num_s_combinations; i++) {
        fprintf(f, "    (");
        for (int r = 0; r < current_rows; r++) {
            fprintf(f, "%d%s", table[r].bits[i], r == current_rows - 1 ? "" : ", ");
        }
        fprintf(f, "): (");
        for (int k = 0; k < K; k++) {
            fprintf(f, "%d%s", s[i][k], k == K - 1 ? "" : ", ");
        }
        fprintf(f, ")%s\n", i == num_s_combinations - 1 ? "" : ",");
    }
    fprintf(f, "}\n\n");

    fprintf(f, "Chosen ciphertext raw rows\n");
    fprintf(f, "index | V_raw | U_raw[0]\n");
    for (int i = 0; i < current_rows; i++) {
        fprintf(f, "%5d | %5d | %8d\n",
                i,
                table[i].V_raw,
                table[i].U_raw[0]);
    }

    fprintf(f, "\nPrefix correction milestones\n");
    fprintf(f, "prefix | d_min | correctable_bits | correction_ratio\n");
    for (int prefix_len = 1; prefix_len <= current_rows; prefix_len++) {
        int min_dist = min_hamming_distance_for_prefix(prefix_len);
        int correctable_bits = correctable_bits_for_distance(min_dist);
        double ratio = correction_ratio_from_distance(min_dist, prefix_len);
        fprintf(f, "%6d | %5d | %16d | %.2f%%\n",
                prefix_len,
                min_dist,
                correctable_bits,
                100.0 * ratio);
    }

    fprintf(f, "\nExact prefix distance targets\n");
    fprintf(f, "target_prefix | target_d_min | d_min | correctable_bits | correction_ratio | status\n");
    for (int target = 0; target < exact_target_count; target++) {
        int prefix_len = exact_target_prefixes[target];
        int expected_min_dist = exact_target_min_distances[target];

        if (current_rows < prefix_len) {
            fprintf(f, "%13d | %12d | not enough ciphertexts\n",
                    prefix_len,
                    expected_min_dist);
        } else {
            int min_dist = min_hamming_distance_for_prefix(prefix_len);
            int correctable_bits = correctable_bits_for_distance(min_dist);
            double ratio = correction_ratio_from_distance(min_dist, prefix_len);
            fprintf(f, "%13d | %12d | %5d | %16d | %.2f%% | %s\n",
                    prefix_len,
                    expected_min_dist,
                    min_dist,
                    correctable_bits,
                    100.0 * ratio,
                    min_dist == expected_min_dist ? "exact" : "not exact");
        }
    }

    fclose(f);

    return 0;
}

static int append_combined_csv(void) {
    const char *path = getenv("CHOSEN_RUN_CSV");
    FILE *output;

    if (path == NULL || path[0] == '\0') {
        fprintf(stderr, "CHOSEN_RUN_CSV is not set\n");
        return 1;
    }
    output = fopen(path, "a");
    if (output == NULL) {
        perror(path);
        return 1;
    }

    for (int row = 0; row < current_rows; ++row) {
        fprintf(output,
                "%s,original,raw_precompression,%d,%d,%d,%d,%d,,\"",
                KYBER_LABEL, row + 1,
                table[row].U_raw[0], table[row].V_raw,
                table[row].U[0], table[row].V);

        for (int secret_index = 0;
             secret_index < num_s_combinations;
             ++secret_index) {
            fprintf(output, "%s%d",
                    secret_index == 0 ? "" : ";",
                    s[secret_index][0]);
        }

        fputs("\",\"", output);
        for (int secret_index = 0;
             secret_index < num_s_combinations;
             ++secret_index) {
            fputc(table[row].bits[secret_index] ? '1' : '0', output);
        }

        fprintf(output, "\",%llu\n",
                (unsigned long long)SEARCH_MASTER_SEED);
    }

    if (ferror(output)) {
        fclose(output);
        return 1;
    }
    return fclose(output) == 0 ? 0 : 1;
}


int main() {
    search_prng_state = SEARCH_MASTER_SEED ^
        (SEARCH_DOMAIN * UINT64_C(0xd1b54a32d192ed03));

    lowerBound = (Q - 1) / 4;
    upperBound = (3 * Q + 1) / 4;
    (void)lowerBound;
    (void)upperBound;

    init_s();

    bool terminal = false;
    int duplicate_attempts = 0;

    int *temp_bits  = (int *)malloc(num_s_combinations * sizeof(int));
    int *temp_U_raw = (int *)malloc(K * sizeof(int));
    int *temp_U_cd  = (int *)malloc(K * sizeof(int));
    if (!temp_bits || !temp_U_raw || !temp_U_cd) { perror("malloc temp"); exit(1); }

    while (!terminal) {
        int V_raw = (int)search_random_below(Q);
        int V_cd  = v_compress_decompress_5(V_raw);

        for (int i = 0; i < K; i++) {
            temp_U_raw[i] = (int)search_random_below(Q);
            temp_U_cd[i]  = u_compress_decompress_11(temp_U_raw[i]);
        }

        for (int i = 0; i < num_s_combinations; i++) {
            long long poly_m = V_cd;
            for (int j = 0; j < K; j++) {
                poly_m = poly_m - (long long)s[i][j] * temp_U_cd[j];
            }

            poly_m %= Q;
            if (poly_m < 0) poly_m += Q;

            temp_bits[i] = decode_bit_polytomsg((int)poly_m);
        }

        if (!is_bit_sequence_in_table(temp_bits)) {
            duplicate_attempts = 0;
            table[current_rows].V_raw = V_raw;
            table[current_rows].V     = V_cd;

            table[current_rows].U_raw = (int *)malloc(K * sizeof(int));
            table[current_rows].U     = (int *)malloc(K * sizeof(int));
            table[current_rows].bits  = (int *)malloc(num_s_combinations * sizeof(int));
            if (!table[current_rows].U_raw || !table[current_rows].U || !table[current_rows].bits) {
                perror("malloc table row");
                exit(1);
            }

            for (int k = 0; k < K; k++) {
                table[current_rows].U_raw[k] = temp_U_raw[k];
                table[current_rows].U[k]     = temp_U_cd[k];
            }
            for (int i = 0; i < num_s_combinations; i++) {
                table[current_rows].bits[i] = temp_bits[i];
            }

            current_rows++;

            if (current_rows > 1) {
                reorder_table_for_prefix_milestones();
                if (!exists_pair_hamming_zero_pairwise() &&
                    exact_prefix_targets_reached()) {
                    terminal = true;
                }
            }
        } else {
            duplicate_attempts++;
        }

        if (!terminal &&
            (current_rows == MAX_CIPHERTEXT || duplicate_attempts >= MAX_DUPLICATE_ATTEMPTS)) {
            reset_table();
            duplicate_attempts = 0;
        }
    }

    reorder_table_for_prefix_milestones();

    printf("=== horizontalCheckTable (RAW values) ===\n");
    for (int i = 0; i < current_rows; i++) {
        printf("Row %d: V_raw=%d, U_raw=[", i, table[i].V_raw);
        for (int k = 0; k < K; k++) {
            printf("%d", table[i].U_raw[k]);
            if (k < K - 1) printf(", ");
        }
        printf("]\n");
    }

    printf("\nGenerated S combination list (Total %d):\n", num_s_combinations);
    print_s();

    printf("\nV_raw Column:\n[");
    for (int i = 0; i < current_rows; i++) {
        printf("%d", table[i].V_raw);
        if (i < current_rows - 1) printf(", ");
    }
    printf("]\n");

    printf("\nU_raw Columns:\n");
    print_U_raw_columns();
    print_c_arrays();

    printf("\nColumns (Traces) corresponding to secrets:\n");
    print_columns_with_secret_pairs();
    print_python_secret_map();
    print_prefix_correction_milestones();
    int run_csv_status = append_combined_csv();
    if (run_csv_status != 0) {
        fprintf(stderr, "\nFailed to append results to CHOSEN_RUN_CSV\n");
    } else {
        printf("Appended %d ciphertext rows to %s\n",
               current_rows, getenv("CHOSEN_RUN_CSV"));
    }

    free(temp_bits);
    free(temp_U_raw);
    free(temp_U_cd);

    for (int i = 0; i < current_rows; i++) {
        free(table[i].U_raw);
        free(table[i].U);
        free(table[i].bits);
    }

    for (int i = 0; i < num_s_combinations; i++) free(s[i]);
    free(s);

    return run_csv_status != 0;
}
