/*
 * Deterministic Kyber1024 chosen-ciphertext selection with zero tail bits.
 *
 * The target coefficient uses v_target - u*s.  The other seven coefficients
 * in every decoded byte use v_tail=0 and must decode to zero for every
 * s in {-2,-1,0,1,2}, after Kyber's real 11-bit/5-bit quantization.
 *
 * Under this constraint each useful row separates one of the four adjacent
 * secret boundaries.  Five alternating rounds cover all four boundaries and
 * give the provably optimal prefix milestones:
 *
 *   4 ciphertexts: d_min=1 (basic five-value distinguishability)
 *  12 ciphertexts: d_min=3 (one guaranteed bit correction)
 *  20 ciphertexts: d_min=5 (two guaranteed bit corrections)
 */

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define Q 3329
#define SECRET_MIN (-2)
#define SECRET_MAX 2
#define SECRET_COUNT 5
#define U_EFFECTIVE_MIN 0
#define U_EFFECTIVE_MAX 400
#define V_TAIL_RAW 0
#define MAX_CIPHERTEXTS 20
#define POLYNOMIAL_DEGREE 256
#define ROTATION_COUNT 8
#define MAX_GROUP_CANDIDATES 2048
#define SELECTION_SEED UINT64_C(20260916)
#define KYBER_LABEL "Kyber1024"
#define SEARCH_DOMAIN UINT64_C(1024)

typedef struct {
    int u_code;
    int u_raw;
    int v_code;
    int v_raw;
    int bits[SECRET_COUNT];
    int boundary;
    int lower_side_is_one;
    int score_margin_times_four;
    int target_margin_times_four;
    int tail_margin_times_four;
    uint64_t tie_break;
} Candidate;

typedef struct {
    Candidate rows[MAX_GROUP_CANDIDATES];
    int count;
} CandidateGroup;

static CandidateGroup groups[SECRET_COUNT - 1][2];
static Candidate selected[MAX_CIPHERTEXTS];

static int mod_q(int value)
{
    value %= Q;
    return value < 0 ? value + Q : value;
}

static int u_compress(int raw)
{
    raw = mod_q(raw);
    return ((((raw << 11) + Q / 2) / Q) & 0x7ff);
}

static int u_decompress(int code)
{
    return ((code * Q) + 1024) >> 11;
}

static int u_compress_decompress(int raw)
{
    return u_decompress(u_compress(raw));
}

static int v_compress(int raw)
{
    raw = mod_q(raw);
    return ((((raw << 5) + Q / 2) / Q) & 0x1f);
}

static int v_decompress(int code)
{
    return ((code * Q) + 16) >> 5;
}

static int v_compress_decompress(int raw)
{
    return v_decompress(v_compress(raw));
}

static int decode_bit(int value)
{
    value = mod_q(value);
    return ((((value << 1) + Q / 2) / Q) & 1);
}

/* Four times the distance from a residue to the closest q/4 or 3q/4
 * PolyToMsg decision boundary.  Integer arithmetic avoids float tie drift. */
static int decision_margin_times_four(int value)
{
    int residue = mod_q(value);
    int first = abs(4 * residue - Q);
    int second = abs(4 * residue - 3 * Q);
    return first < second ? first : second;
}

static uint64_t splitmix64_hash(uint64_t value)
{
    value += UINT64_C(0x9e3779b97f4a7c15);
    value = (value ^ (value >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    value = (value ^ (value >> 27)) * UINT64_C(0x94d049bb133111eb);
    return value ^ (value >> 31);
}

static int tail_is_always_zero(int u)
{
    int secret;
    for (secret = SECRET_MIN; secret <= SECRET_MAX; ++secret) {
        if (decode_bit(V_TAIL_RAW - u * secret) != 0) return 0;
    }
    return 1;
}

static int identify_single_boundary(const int bits[SECRET_COUNT],
                                    int *boundary,
                                    int *lower_side_is_one)
{
    int index;
    int transition_count = 0;
    int transition = -1;

    for (index = 0; index < SECRET_COUNT - 1; ++index) {
        if (bits[index] != bits[index + 1]) {
            transition = index;
            ++transition_count;
        }
    }
    if (transition_count != 1) return 0;

    *boundary = transition;
    *lower_side_is_one = bits[0] == 1;
    return 1;
}

static void add_candidate(const Candidate *candidate)
{
    CandidateGroup *group =
        &groups[candidate->boundary][candidate->lower_side_is_one];
    if (group->count >= MAX_GROUP_CANDIDATES) {
        fprintf(stderr, "candidate group capacity exceeded\n");
        exit(EXIT_FAILURE);
    }
    group->rows[group->count++] = *candidate;
}

static void enumerate_candidates(void)
{
    int u_code;
    for (u_code = 0; u_code < 2048; ++u_code) {
        int u = u_decompress(u_code);
        int v_code;

        if (u < U_EFFECTIVE_MIN || u > U_EFFECTIVE_MAX) continue;
        if (!tail_is_always_zero(u)) continue;

        for (v_code = 0; v_code < 32; ++v_code) {
            Candidate candidate = {0};
            int secret;

            candidate.u_code = u_code;
            candidate.u_raw = u;
            candidate.v_code = v_code;
            candidate.v_raw = v_decompress(v_code);
            candidate.target_margin_times_four = 4 * Q;
            candidate.tail_margin_times_four = 4 * Q;

            for (secret = SECRET_MIN; secret <= SECRET_MAX; ++secret) {
                int index = secret - SECRET_MIN;
                int target_margin = decision_margin_times_four(
                    candidate.v_raw - candidate.u_raw * secret);
                int tail_margin = decision_margin_times_four(
                    V_TAIL_RAW - candidate.u_raw * secret);

                candidate.bits[index] = decode_bit(
                    candidate.v_raw - candidate.u_raw * secret);
                if (target_margin < candidate.target_margin_times_four) {
                    candidate.target_margin_times_four = target_margin;
                }
                if (tail_margin < candidate.tail_margin_times_four) {
                    candidate.tail_margin_times_four = tail_margin;
                }
            }

            if (!identify_single_boundary(candidate.bits,
                                          &candidate.boundary,
                                          &candidate.lower_side_is_one)) {
                continue;
            }
            candidate.score_margin_times_four =
                candidate.target_margin_times_four
                    < candidate.tail_margin_times_four
                ? candidate.target_margin_times_four
                : candidate.tail_margin_times_four;
            candidate.tie_break = splitmix64_hash(
                SELECTION_SEED
                ^ ((uint64_t)(unsigned int)u_code << 8)
                ^ (uint64_t)(unsigned int)v_code);
            add_candidate(&candidate);
        }
    }
}

static int compare_candidates(const void *left_pointer,
                              const void *right_pointer)
{
    const Candidate *left = (const Candidate *)left_pointer;
    const Candidate *right = (const Candidate *)right_pointer;

    if (left->score_margin_times_four != right->score_margin_times_four) {
        return left->score_margin_times_four > right->score_margin_times_four
            ? -1 : 1;
    }
    if (left->target_margin_times_four != right->target_margin_times_four) {
        return left->target_margin_times_four
                   > right->target_margin_times_four
            ? -1 : 1;
    }
    if (left->tail_margin_times_four != right->tail_margin_times_four) {
        return left->tail_margin_times_four > right->tail_margin_times_four
            ? -1 : 1;
    }
    if (left->tie_break != right->tie_break) {
        return left->tie_break < right->tie_break ? -1 : 1;
    }
    if (left->u_code != right->u_code) {
        return left->u_code < right->u_code ? -1 : 1;
    }
    return left->v_code - right->v_code;
}

static void rank_groups(void)
{
    int boundary;
    int direction;
    for (boundary = 0; boundary < SECRET_COUNT - 1; ++boundary) {
        for (direction = 0; direction < 2; ++direction) {
            CandidateGroup *group = &groups[boundary][direction];
            qsort(group->rows, (size_t)group->count,
                  sizeof(group->rows[0]), compare_candidates);
            if (group->count < 3) {
                fprintf(stderr,
                        "boundary %d direction %d has only %d candidates\n",
                        boundary, direction, group->count);
                exit(EXIT_FAILURE);
            }
        }
    }
}

/* Five complete rounds.  Even rounds use lower-side=1 on even boundaries;
 * odd rounds use the complement.  This makes every 20-bit codeword contain
 * nine or ten ones while still adding exactly one unit of distance to every
 * adjacent secret pair per complete round. */
static void select_balanced_prefixes(void)
{
    int used[SECRET_COUNT - 1][2] = {{0}};
    int row;

    for (row = 0; row < MAX_CIPHERTEXTS; ++row) {
        int round = row / (SECRET_COUNT - 1);
        int boundary = row % (SECRET_COUNT - 1);
        int lower_side_is_one = ((round & 1) == (boundary & 1));
        CandidateGroup *group = &groups[boundary][lower_side_is_one];
        int index = used[boundary][lower_side_is_one]++;

        if (index >= group->count) {
            fprintf(stderr, "not enough ranked candidates\n");
            exit(EXIT_FAILURE);
        }
        selected[row] = group->rows[index];
    }
}

static int hamming_distance(int left_secret, int right_secret, int prefix)
{
    int row;
    int distance = 0;
    for (row = 0; row < prefix; ++row) {
        distance += selected[row].bits[left_secret]
                 != selected[row].bits[right_secret];
    }
    return distance;
}

static int minimum_distance(int prefix)
{
    int left;
    int minimum = prefix + 1;
    for (left = 0; left < SECRET_COUNT - 1; ++left) {
        int right;
        for (right = left + 1; right < SECRET_COUNT; ++right) {
            int distance = hamming_distance(left, right, prefix);
            if (distance < minimum) minimum = distance;
        }
    }
    return minimum;
}

/* Reproduce the complete monomial/negacyclic schedule used by the firmware.
 * Rotation r represents u*x^{-r}; output coefficient t therefore contains
 * +u*s[t+r] before the modulus wrap and -u*s[t+r-256] after it.  The 32
 * target positions t=8*b never wrap for r in [0,7]. */
static void verify_full_firmware_schedule(void)
{
    int coverage[POLYNOMIAL_DEGREE] = {0};
    int rotation;
    int row;

    for (rotation = 0; rotation < ROTATION_COUNT; ++rotation) {
        int coefficient;
        for (coefficient = 0; coefficient < POLYNOMIAL_DEGREE;
             coefficient += 8) {
            int secret_index = coefficient + rotation;
            if (secret_index >= POLYNOMIAL_DEGREE) {
                fprintf(stderr,
                        "target position wrapped at rotation %d coefficient %d\n",
                        rotation, coefficient);
                exit(EXIT_FAILURE);
            }
            ++coverage[secret_index];
        }
    }
    for (row = 0; row < POLYNOMIAL_DEGREE; ++row) {
        if (coverage[row] != 1) {
            fprintf(stderr, "secret index %d has coverage %d\n",
                    row, coverage[row]);
            exit(EXIT_FAILURE);
        }
    }

    for (row = 0; row < MAX_CIPHERTEXTS; ++row) {
        const Candidate *candidate = &selected[row];
        for (rotation = 0; rotation < ROTATION_COUNT; ++rotation) {
            int coefficient;
            for (coefficient = 0; coefficient < POLYNOMIAL_DEGREE;
                 ++coefficient) {
                int shifted_index = coefficient + rotation;
                int product_sign = 1;
                int is_target = (coefficient & 7) == 0;
                int secret;

                if (shifted_index >= POLYNOMIAL_DEGREE) {
                    shifted_index -= POLYNOMIAL_DEGREE;
                    product_sign = -1;
                }
                (void)shifted_index;

                for (secret = SECRET_MIN; secret <= SECRET_MAX; ++secret) {
                    int product = product_sign * candidate->u_raw * secret;
                    int v = is_target ? candidate->v_raw : V_TAIL_RAW;
                    int actual = decode_bit(v - product);
                    int expected = is_target
                        ? candidate->bits[secret - SECRET_MIN]
                        : 0;

                    if (actual != expected) {
                        fprintf(stderr,
                                "schedule failure row=%d rotation=%d "
                                "coefficient=%d secret=%d actual=%d expected=%d\n",
                                row + 1, rotation, coefficient, secret,
                                actual, expected);
                        exit(EXIT_FAILURE);
                    }
                }
            }
        }
    }
}

static void verify_selected_rows(void)
{
    static const int milestone_prefixes[] = {4, 12, 20};
    static const int milestone_distances[] = {1, 3, 5};
    int row;
    int milestone;

    for (row = 0; row < MAX_CIPHERTEXTS; ++row) {
        const Candidate *candidate = &selected[row];
        int secret;

        if (u_compress_decompress(candidate->u_raw) != candidate->u_raw
            || u_compress_decompress(Q - candidate->u_raw)
                   != Q - candidate->u_raw
            || v_compress_decompress(candidate->v_raw) != candidate->v_raw
            || v_compress_decompress(V_TAIL_RAW) != V_TAIL_RAW) {
            fprintf(stderr, "row %d is not stable under quantization/rotation\n",
                    row + 1);
            exit(EXIT_FAILURE);
        }
        for (secret = SECRET_MIN; secret <= SECRET_MAX; ++secret) {
            int index = secret - SECRET_MIN;
            if (decode_bit(V_TAIL_RAW - candidate->u_raw * secret) != 0
                || decode_bit(candidate->v_raw
                              - candidate->u_raw * secret)
                       != candidate->bits[index]) {
                fprintf(stderr, "row %d failed exhaustive secret check\n",
                        row + 1);
                exit(EXIT_FAILURE);
            }
        }
    }

    for (milestone = 0; milestone < 3; ++milestone) {
        int prefix = milestone_prefixes[milestone];
        int actual = minimum_distance(prefix);
        int theoretical_maximum = prefix / (SECRET_COUNT - 1);
        if (actual != milestone_distances[milestone]
            || actual != theoretical_maximum) {
            fprintf(stderr,
                    "prefix %d: d_min=%d, expected optimal value %d\n",
                    prefix, actual, theoretical_maximum);
            exit(EXIT_FAILURE);
        }
    }

    verify_full_firmware_schedule();
}

static void print_codewords(int prefix)
{
    int secret_index;
    int distance = minimum_distance(prefix);
    printf("prefix %2d: d_min=%d, correctable=%d\n",
           prefix, distance, (distance - 1) / 2);
    for (secret_index = 0; secret_index < SECRET_COUNT; ++secret_index) {
        int row;
        int weight = 0;
        printf("  s=%2d: ", secret_index + SECRET_MIN);
        for (row = 0; row < prefix; ++row) {
            int bit = selected[row].bits[secret_index];
            printf("%d", bit);
            weight += bit;
        }
        printf("  weight=%d\n", weight);
    }
}

static void print_c_array(const char *name, int field)
{
    int row;
    printf("static const uint16_t %s[%d] = {\n    ",
           name, MAX_CIPHERTEXTS);
    for (row = 0; row < MAX_CIPHERTEXTS; ++row) {
        int value = field == 0 ? selected[row].u_raw
                  : field == 1 ? selected[row].v_raw
                               : V_TAIL_RAW;
        printf("%dU%s", value,
               row == MAX_CIPHERTEXTS - 1 ? "" : ", ");
        if (row != MAX_CIPHERTEXTS - 1 && (row + 1) % 5 == 0) {
            printf("\n    ");
        }
    }
    printf("\n};\n\n");
}

static int append_combined_csv(void)
{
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

    for (int row = 0; row < MAX_CIPHERTEXTS; ++row) {
        const Candidate *candidate = &selected[row];

        fprintf(output,
                "%s,zero_tail,compressed_code,%d,%d,%d,%d,%d,%d,\"",
                KYBER_LABEL, row + 1,
                candidate->u_code, candidate->v_code,
                candidate->u_raw, candidate->v_raw,
                V_TAIL_RAW);

        for (int secret = SECRET_MIN; secret <= SECRET_MAX; ++secret) {
            fprintf(output, "%s%d",
                    secret == SECRET_MIN ? "" : ";",
                    secret);
        }

        fputs("\",\"", output);
        for (int secret_index = 0;
             secret_index < SECRET_COUNT;
             ++secret_index) {
            fprintf(output, "%d", candidate->bits[secret_index]);
        }

        fprintf(output, "\",%" PRIu64 "\n", SELECTION_SEED);
    }

    if (ferror(output)) {
        fclose(output);
        return 1;
    }
    return fclose(output) == 0 ? 0 : 1;
}
int main(void)
{
    enumerate_candidates();
    rank_groups();
    select_balanced_prefixes();
    verify_selected_rows();

    printf("Kyber1024 zero-tail deterministic selection\n");
    printf("effective u range: [%d,%d], v_tail=%d, seed=%" PRIu64 "\n\n",
           U_EFFECTIVE_MIN, U_EFFECTIVE_MAX, V_TAIL_RAW, SELECTION_SEED);
    printf("full schedule verified: %d rows x %d rotations x %d "
           "coefficients x %d secret values; all 256 target indices covered\n\n",
           MAX_CIPHERTEXTS, ROTATION_COUNT, POLYNOMIAL_DEGREE,
           SECRET_COUNT);
    print_codewords(4);
    print_codewords(12);
    print_codewords(20);
    printf("\nFirmware arrays:\n");
    print_c_array("chosen_u_raw", 0);
    print_c_array("chosen_v_target_raw", 1);
    print_c_array("chosen_v_tail_raw", 2);

    if (append_combined_csv() != 0) return EXIT_FAILURE;
    printf("Appended %d ciphertext rows to %s\n",
           MAX_CIPHERTEXTS, getenv("CHOSEN_RUN_CSV"));
    return EXIT_SUCCESS;
}


