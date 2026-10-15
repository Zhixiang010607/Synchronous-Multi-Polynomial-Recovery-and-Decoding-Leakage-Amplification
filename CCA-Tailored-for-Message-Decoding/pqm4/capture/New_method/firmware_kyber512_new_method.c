/*
 * UART-controlled ChipWhisperer target for the Kyber512 32-by-8 experiment.
 *
 * The host sends only an absolute capture index.  This firmware owns the
 * complete experiment schedule, deterministic key generation, chosen-
 * ciphertext constants, negacyclic rotations, ciphertext packing, and
 * decapsulation.  Repeating an index repeats exactly the same condition,
 * which makes host-side timeout retries safe.
 */

#include <stdint.h>

#include "api.h"
#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "pqm4-hal.h"

#define CMD_PING    ((uint8_t)'p')
#define CMD_INFO    ((uint8_t)'i')
#define CMD_CAPTURE ((uint8_t)'c')

#define RESPONSE_READY         ((uint8_t)'R')
#define RESPONSE_OK            ((uint8_t)0x00)
#define RESPONSE_BAD_COMMAND   ((uint8_t)0x01)
#define RESPONSE_OUT_OF_RANGE  ((uint8_t)0x02)
#define RESPONSE_CRYPTO_ERROR  ((uint8_t)0x03)

#ifdef LOCALIZATION_KEY_BANK
#define PROTOCOL_VERSION 4U
#define INFO_RESPONSE_BYTES 29U
#define FIXED_KEY_SEED UINT64_C(20260917)
#else
#define PROTOCOL_VERSION 3U
#define INFO_RESPONSE_BYTES 21U
#define FIXED_KEY_SEED UINT64_C(20260913)
#endif
#define CAPTURE_RESPONSE_BYTES 10U

#define CIPHERTEXT_SELECTION_SEED UINT64_C(20260916)
#define TEST_PARAMETER_SET 512U
#define TEST_SECRET_ETA 3U
#define TEST_SECRET_WIDTH (2U * TEST_SECRET_ETA + 1U)
#define TEST_SECRET_ACCEPT_LIMIT (256U - (256U % TEST_SECRET_WIDTH))
#define KEY_INDEX_MULTIPLIER UINT64_C(0xd1b54a32d192ed03)
#define PARAMETER_SET_MULTIPLIER UINT64_C(0x94d049bb133111eb)
#define TEST_SECRET_DOMAIN UINT64_C(0x6b65796265722d73)
#define ATTACK_KEY_COUNT 10U
#define CHOSEN_CIPHERTEXT_COUNT 30U
#define ROTATION_COUNT 8U
#define TRACES_PER_ROTATION 30U
#define TOTAL_TRACE_COUNT                                                   \
    (ATTACK_KEY_COUNT * KYBER_K * CHOSEN_CIPHERTEXT_COUNT *                \
     ROTATION_COUNT * TRACES_PER_ROTATION)

/* Kyber512 zero-tail rows from chosen_ciphertext_codebooks_001.csv. */
static const uint16_t chosen_u_raw[CHOSEN_CIPHERTEXT_COUNT] = {
    244U, 250U, 260U, 260U, 250U, 244U,
    244U, 250U, 260U, 260U, 250U, 244U,
    241U, 247U, 257U, 257U, 247U, 241U,
    241U, 247U, 257U, 257U, 247U, 241U,
    247U, 244U, 254U, 254U, 244U, 247U
};

static const uint16_t chosen_v_target_raw[CHOSEN_CIPHERTEXT_COUNT] = {
    208U, 2081U, 624U, 2705U, 1248U, 3121U,
    1873U, 416U, 2289U, 1040U, 2913U, 1456U,
    208U, 2081U, 624U, 2705U, 1248U, 3121U,
    1873U, 416U, 2289U, 1040U, 2913U, 1456U,
    208U, 2081U, 624U, 2705U, 1248U, 3121U
};

/* Kept as a separate table so future experiments may optimize a public,
 * key-independent safe tail value without changing the construction logic. */
static const uint16_t chosen_v_tail_raw[CHOSEN_CIPHERTEXT_COUNT] = {
    0U, 0U, 0U, 0U, 0U, 0U,
    0U, 0U, 0U, 0U, 0U, 0U,
    0U, 0U, 0U, 0U, 0U, 0U,
    0U, 0U, 0U, 0U, 0U, 0U,
    0U, 0U, 0U, 0U, 0U, 0U
};

typedef struct {
    uint8_t key_index;
    uint8_t polynomial_index;
    uint8_t ciphertext_index;
    uint8_t rotation;
    uint8_t repetition;
} capture_condition;

/* randombytes.c expects this application-level switch. */
uint8_t en_rand = 1;

static unsigned char public_key[CRYPTO_PUBLICKEYBYTES];
static unsigned char secret_key[CRYPTO_SECRETKEYBYTES];
static unsigned char ciphertext[CRYPTO_CIPHERTEXTBYTES];
static unsigned char shared_secret[CRYPTO_BYTES];
static polyvec chosen_u;
static poly chosen_v;
static int8_t active_secret_coefficients[KYBER_K * KYBER_N];
static uint8_t loaded_key_index = UINT8_MAX;

typedef struct {
    uint64_t state;
    uint64_t block;
    uint8_t bytes_remaining;
} splitmix64_stream;

static uint32_t read_u32_le(const uint8_t input[4])
{
    return (uint32_t)input[0]
         | ((uint32_t)input[1] << 8)
         | ((uint32_t)input[2] << 16)
         | ((uint32_t)input[3] << 24);
}

static void write_u32_le(uint8_t output[4], uint32_t value)
{
    output[0] = (uint8_t)value;
    output[1] = (uint8_t)(value >> 8);
    output[2] = (uint8_t)(value >> 16);
    output[3] = (uint8_t)(value >> 24);
}

static void write_u64_le(uint8_t output[8], uint64_t value)
{
    unsigned int index;
    for (index = 0U; index < 8U; ++index) {
        output[index] = (uint8_t)(value >> (8U * index));
    }
}

static uint64_t splitmix64_next(uint64_t *state)
{
    uint64_t value;

    *state += UINT64_C(0x9e3779b97f4a7c15);
    value = *state;
    value = (value ^ (value >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    value = (value ^ (value >> 27)) * UINT64_C(0x94d049bb133111eb);
    return value ^ (value >> 31);
}

static uint8_t splitmix64_next_byte(splitmix64_stream *stream)
{
    uint8_t result;

    if (stream->bytes_remaining == 0U) {
        stream->block = splitmix64_next(&stream->state);
        stream->bytes_remaining = 8U;
    }
    result = (uint8_t)stream->block;
    stream->block >>= 8;
    --stream->bytes_remaining;
    return result;
}

static void derive_key_coins(uint8_t coins[2 * KYBER_SYMBYTES],
                             uint8_t key_index)
{
    uint64_t state = FIXED_KEY_SEED
        ^ (KEY_INDEX_MULTIPLIER * ((uint64_t)key_index + 1U));
    unsigned int offset;

    for (offset = 0U; offset < 2U * KYBER_SYMBYTES; offset += 8U) {
        uint64_t block = splitmix64_next(&state);
        unsigned int byte_index;

        for (byte_index = 0U; byte_index < 8U; ++byte_index) {
            coins[offset + byte_index] =
                (uint8_t)(block >> (8U * byte_index));
        }
    }
}

static void derive_secret_coefficients(
    int8_t coefficients[KYBER_K * KYBER_N], uint8_t key_index)
{
    splitmix64_stream stream;
    unsigned int coefficient_index;

    stream.state = FIXED_KEY_SEED
        ^ (KEY_INDEX_MULTIPLIER * ((uint64_t)key_index + 1U))
        ^ (PARAMETER_SET_MULTIPLIER * TEST_PARAMETER_SET)
        ^ TEST_SECRET_DOMAIN;
    stream.block = 0U;
    stream.bytes_remaining = 0U;

    for (coefficient_index = 0U;
         coefficient_index < KYBER_K * KYBER_N;
         ++coefficient_index) {
        uint8_t sample;

        do {
            sample = splitmix64_next_byte(&stream);
        } while ((unsigned int)sample >= TEST_SECRET_ACCEPT_LIMIT);
        coefficients[coefficient_index] = (int8_t)(
            (int)(sample % TEST_SECRET_WIDTH) - (int)TEST_SECRET_ETA);
    }
}

static int select_key(uint8_t key_index)
{
    uint8_t coins[2 * KYBER_SYMBYTES];

    if (loaded_key_index == key_index) {
        return 0;
    }

    derive_key_coins(coins, key_index);
    derive_secret_coefficients(active_secret_coefficients, key_index);
    if (crypto_kem_keypair_derand_with_secret_coefficients(
            public_key, secret_key, coins,
            active_secret_coefficients) != 0) {
        loaded_key_index = UINT8_MAX;
        return -1;
    }
    loaded_key_index = key_index;
    return 0;
}

static int decode_capture_index(uint32_t capture_index,
                                capture_condition *condition)
{
    uint32_t remaining;

    if (capture_index >= TOTAL_TRACE_COUNT) {
        return -1;
    }

    remaining = capture_index;
    condition->repetition = (uint8_t)(remaining % TRACES_PER_ROTATION);
    remaining /= TRACES_PER_ROTATION;
    condition->rotation = (uint8_t)(remaining % ROTATION_COUNT);
    remaining /= ROTATION_COUNT;
    condition->ciphertext_index =
        (uint8_t)(remaining % CHOSEN_CIPHERTEXT_COUNT);
    remaining /= CHOSEN_CIPHERTEXT_COUNT;
    condition->polynomial_index = (uint8_t)(remaining % KYBER_K);
    remaining /= KYBER_K;
    condition->key_index = (uint8_t)remaining;
    return 0;
}

static void construct_ciphertext(const capture_condition *condition)
{
    unsigned int polynomial_index;
    unsigned int coefficient_index;
    uint16_t u_value = chosen_u_raw[condition->ciphertext_index];
    unsigned int u_index = 0U;

    for (polynomial_index = 0U; polynomial_index < KYBER_K;
         ++polynomial_index) {
        for (coefficient_index = 0U; coefficient_index < KYBER_N;
             ++coefficient_index) {
            chosen_u.vec[polynomial_index].coeffs[coefficient_index] = 0;
        }
    }

    for (coefficient_index = 0U; coefficient_index < KYBER_N;
         ++coefficient_index) {
        /* poly_tomsg maps coefficients 8*i+j to message bit j.  Only bit 0
         * receives v_target; bits 1..7 use the exhaustively safe v_tail. */
        chosen_v.coeffs[coefficient_index] = (int16_t)(
            (coefficient_index & 7U) == 0U
                ? chosen_v_target_raw[condition->ciphertext_index]
                : chosen_v_tail_raw[condition->ciphertext_index]);
    }

    /* X^rotation in R_q = Z_q[X]/(X^256 + 1):
     * rotation 0 uses u[0]; rotations 1..7 use -u at u[256-r]. */
    if (condition->rotation != 0U) {
        u_index = KYBER_N - condition->rotation;
        u_value = (uint16_t)((KYBER_Q - u_value) % KYBER_Q);
    }
    chosen_u.vec[condition->polynomial_index].coeffs[u_index] =
        (int16_t)u_value;

    polyvec_compress(ciphertext, &chosen_u);
    poly_compress(ciphertext + KYBER_POLYVECCOMPRESSEDBYTES, &chosen_v);
}

static void send_capture_response(uint8_t status,
                                  uint32_t capture_index,
                                  const capture_condition *condition)
{
    uint8_t response[CAPTURE_RESPONSE_BYTES] = {0U};

    response[0] = status;
    write_u32_le(response + 1, capture_index);
    if (condition != 0) {
        response[5] = condition->key_index;
        response[6] = condition->polynomial_index;
        response[7] = condition->ciphertext_index;
        response[8] = condition->rotation;
        response[9] = condition->repetition;
    }
    send_USART_bytes(response, CAPTURE_RESPONSE_BYTES);
}

static void handle_info(void)
{
    uint8_t response[INFO_RESPONSE_BYTES] = {0U};

    response[0] = RESPONSE_OK;
    response[1] = PROTOCOL_VERSION;
    response[2] = ATTACK_KEY_COUNT;
    response[3] = KYBER_K;
    response[4] = CHOSEN_CIPHERTEXT_COUNT;
    response[5] = ROTATION_COUNT;
    response[6] = TRACES_PER_ROTATION;
    write_u32_le(response + 7, TOTAL_TRACE_COUNT);
    response[11] = (uint8_t)KYBER_Q;
    response[12] = (uint8_t)(KYBER_Q >> 8);
    write_u64_le(response + 13, CIPHERTEXT_SELECTION_SEED);
#ifdef LOCALIZATION_KEY_BANK
    write_u64_le(response + 21, FIXED_KEY_SEED);
#endif
    send_USART_bytes(response, INFO_RESPONSE_BYTES);
}

static void handle_capture(void)
{
    uint8_t encoded_index[4];
    uint32_t capture_index;
    capture_condition condition;

    recv_USART_bytes(encoded_index, 4);
    capture_index = read_u32_le(encoded_index);
    if (decode_capture_index(capture_index, &condition) != 0) {
        send_capture_response(RESPONSE_OUT_OF_RANGE, capture_index, 0);
        return;
    }
    if (select_key(condition.key_index) != 0) {
        send_capture_response(RESPONSE_CRYPTO_ERROR,
                              capture_index, &condition);
        return;
    }

    construct_ciphertext(&condition);
    /* poly_tomsg() raises PA12 while the 32 decoded bytes are produced. */
    if (crypto_kem_dec(shared_secret, ciphertext, secret_key) != 0) {
        send_capture_response(RESPONSE_CRYPTO_ERROR,
                              capture_index, &condition);
        return;
    }
    send_capture_response(RESPONSE_OK, capture_index, &condition);
}

int main(void)
{
    uint8_t command;
    const uint8_t ready = RESPONSE_READY;

    hal_setup(CLOCK_BENCHMARK);
    send_USART_bytes(&ready, 1);

    for (;;) {
        recv_USART_bytes(&command, 1);
        switch (command) {
        case CMD_PING:
            send_USART_bytes(&ready, 1);
            break;
        case CMD_INFO:
            handle_info();
            break;
        case CMD_CAPTURE:
            handle_capture();
            break;
        default:
            command = RESPONSE_BAD_COMMAND;
            send_USART_bytes(&command, 1);
            break;
        }
    }
}
