#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdbool.h>
#include <math.h>


#define K 4
#define H 2

#define CIPHERTEXT_REQUIRED 61
#define MIN_HAMMING_DISTANCE 15
#define Q 3329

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

CtxRow table[CIPHERTEXT_REQUIRED];
int current_rows = 0;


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

bool min_hamming_distance_pairwise() {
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

            if (dist < MIN_HAMMING_DISTANCE) return false;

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

    printf("static const int V_raw[%d] = {", current_rows);
    for (int i = 0; i < current_rows; i++) {
        printf("%s%d", i == 0 ? "" : ", ", table[i].V_raw);
    }
    printf("};\n");

    printf("\n");
    for (int k = 0; k < K; k++) {
        printf("static const int U_raw_%d[%d] = {", k, current_rows);
        for (int i = 0; i < current_rows; i++) {
            printf("%s%d", i == 0 ? "" : ", ", table[i].U_raw[k]);
        }
        printf("};\n");
    }
}



int main() {
    srand((unsigned int)time(NULL));

    lowerBound = (Q - 1) / 4;
    upperBound = (3 * Q + 1) / 4;
    (void)lowerBound;
    (void)upperBound;

    init_s();

    bool terminal = false;

    int *temp_bits  = (int *)malloc(num_s_combinations * sizeof(int));
    int *temp_U_raw = (int *)malloc(K * sizeof(int));
    int *temp_U_cd  = (int *)malloc(K * sizeof(int));
    if (!temp_bits || !temp_U_raw || !temp_U_cd) { perror("malloc temp"); exit(1); }

    while (!terminal) {
        int V_raw = rand() % Q;
        int V_cd  = v_compress_decompress_5(V_raw);

        for (int i = 0; i < K; i++) {
            temp_U_raw[i] = rand() % Q;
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
        }

        if (current_rows == CIPHERTEXT_REQUIRED) {
            bool flag = exists_pair_hamming_zero_pairwise();
            if (flag) {
                reset_table();
            } else {
                bool res = min_hamming_distance_pairwise();
                if (res) terminal = true;
                else reset_table();
            }
        }
    }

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

    return 0;
}
