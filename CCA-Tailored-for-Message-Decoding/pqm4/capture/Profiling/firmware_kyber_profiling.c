/* Shared controlled-message profiling firmware for ML-KEM-512/768/1024. */

#include <stdint.h>

#include "api.h"
#include "indcpa.h"
#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "pqm4-hal.h"
#include "randombytes.h"

#define CMD_PING    ((uint8_t)'p')
#define CMD_INFO    ((uint8_t)'i')
#define CMD_CAPTURE ((uint8_t)'c')

#define RESPONSE_READY       ((uint8_t)'R')
#define RESPONSE_OK          ((uint8_t)0x00)
#define RESPONSE_BAD_COMMAND ((uint8_t)0x01)
#define RESPONSE_BAD_CLASS   ((uint8_t)0x02)

#define PROTOCOL_VERSION 2U
#define CLASS_COUNT 9U
#define BYTE_PATTERN_CLASS_COUNT 9U
#define RESPONSE_BYTES (2U + KYBER_INDCPA_MSGBYTES)
#define INFO_BYTES 15U

#ifndef PROFILE_PARAMETER_SET
#error PROFILE_PARAMETER_SET must be 512, 768, or 1024
#endif
#if PROFILE_PARAMETER_SET != 512 && PROFILE_PARAMETER_SET != 768 && \
    PROFILE_PARAMETER_SET != 1024
#error PROFILE_PARAMETER_SET must be 512, 768, or 1024
#endif

#ifndef V_ZERO_MIN
#define V_ZERO_MIN 400
#endif
#ifndef V_ZERO_MAX
#define V_ZERO_MAX 600
#endif
#ifndef V_ONE_MIN
#define V_ONE_MIN 1600
#endif
#ifndef V_ONE_MAX
#define V_ONE_MAX 1800
#endif

static const uint8_t repeated_pattern_bytes[BYTE_PATTERN_CLASS_COUNT] = {
    0x00U, 0x01U, 0x03U, 0x07U, 0x0fU,
    0x1fU, 0x3fU, 0x7fU, 0xffU
};

uint8_t en_rand = 1;

extern unsigned char pqm4_recorded_decoded_message[KYBER_SYMBYTES];

static unsigned char public_key[CRYPTO_PUBLICKEYBYTES];
static unsigned char secret_key[CRYPTO_SECRETKEYBYTES];
static unsigned char ciphertext[CRYPTO_CIPHERTEXTBYTES];
static unsigned char shared_secret[CRYPTO_BYTES];
static unsigned char decoded_message[KYBER_INDCPA_MSGBYTES];
static polyvec controlled_u;
static poly controlled_v;

static uint16_t random_u16(void)
{
    uint8_t bytes[2];
    randombytes(bytes, sizeof(bytes));
    return (uint16_t)bytes[0] | ((uint16_t)bytes[1] << 8);
}

static int16_t random_coefficient(int16_t minimum, int16_t maximum)
{
    uint16_t width = (uint16_t)(maximum - minimum + 1);
    return (int16_t)(minimum + (random_u16() % width));
}

static uint8_t class_message_bit(uint8_t class_index,
                                 unsigned int coefficient_index)
{
    if (class_index < BYTE_PATTERN_CLASS_COUNT) {
        return (uint8_t)(
            (repeated_pattern_bytes[class_index] >>
             (coefficient_index & 7U)) & 1U);
    }
    return 0U;
}

static uint8_t expected_message_byte(uint8_t class_index)
{
    if (class_index < BYTE_PATTERN_CLASS_COUNT) {
        return repeated_pattern_bytes[class_index];
    }
    return 0x00U;
}

static void construct_ciphertext(uint8_t class_index)
{
    unsigned int polynomial_index;
    unsigned int coefficient_index;

    for (polynomial_index = 0U; polynomial_index < KYBER_K;
         ++polynomial_index) {
        for (coefficient_index = 0U; coefficient_index < KYBER_N;
             ++coefficient_index) {
            controlled_u.vec[polynomial_index].coeffs[coefficient_index] = 0;
        }
    }

    for (coefficient_index = 0U; coefficient_index < KYBER_N;
         ++coefficient_index) {
        controlled_v.coeffs[coefficient_index] =
            class_message_bit(class_index, coefficient_index)
                ? random_coefficient(V_ONE_MIN, V_ONE_MAX)
                : random_coefficient(V_ZERO_MIN, V_ZERO_MAX);
    }

    polyvec_compress(ciphertext, &controlled_u);
    poly_compress(ciphertext + KYBER_POLYVECCOMPRESSEDBYTES,
                  &controlled_v);
}

static uint8_t decoded_message_is_correct(uint8_t class_index)
{
    unsigned int byte_index;
    for (byte_index = 0U; byte_index < KYBER_INDCPA_MSGBYTES;
         ++byte_index) {
        if (decoded_message[byte_index] !=
            expected_message_byte(class_index)) {
            return 0U;
        }
    }
    return 1U;
}

static void handle_info(void)
{
    uint8_t response[INFO_BYTES] = {0U};

    response[0] = RESPONSE_OK;
    response[1] = PROTOCOL_VERSION;
    response[2] = CLASS_COUNT;
    response[3] = KYBER_INDCPA_MSGBYTES;
    response[4] = (uint8_t)KYBER_Q;
    response[5] = (uint8_t)(KYBER_Q >> 8);
    response[6] = (uint8_t)V_ZERO_MIN;
    response[7] = (uint8_t)(V_ZERO_MIN >> 8);
    response[8] = (uint8_t)V_ZERO_MAX;
    response[9] = (uint8_t)(V_ZERO_MAX >> 8);
    response[10] = (uint8_t)V_ONE_MIN;
    response[11] = (uint8_t)(V_ONE_MIN >> 8);
    response[12] = (uint8_t)PROFILE_PARAMETER_SET;
    response[13] = (uint8_t)(PROFILE_PARAMETER_SET >> 8);
    response[14] = (uint8_t)KYBER_K;
    send_USART_bytes(response, INFO_BYTES);
}

static void handle_capture(void)
{
    uint8_t class_index;
    uint8_t response[RESPONSE_BYTES] = {0U};
    unsigned int byte_index;

    recv_USART_bytes(&class_index, 1);
    response[1] = class_index;
    if (class_index >= CLASS_COUNT) {
        response[0] = RESPONSE_BAD_CLASS;
        send_USART_bytes(response, RESPONSE_BYTES);
        return;
    }

    construct_ciphertext(class_index);
    /* Match mkm4: execute the complete ML-KEM decapsulation.  PA12 remains
     * high only around the internal poly_tomsg() target region. */
    if (crypto_kem_dec(shared_secret, ciphertext, secret_key) != 0) {
        response[0] = RESPONSE_BAD_CLASS;
        send_USART_bytes(response, RESPONSE_BYTES);
        return;
    }
    for (byte_index = 0U; byte_index < KYBER_INDCPA_MSGBYTES;
         ++byte_index) {
        decoded_message[byte_index] =
            pqm4_recorded_decoded_message[byte_index];
    }
    response[0] = decoded_message_is_correct(class_index)
        ? RESPONSE_OK : RESPONSE_BAD_CLASS;
    for (byte_index = 0U; byte_index < KYBER_INDCPA_MSGBYTES;
         ++byte_index) {
        response[2U + byte_index] = decoded_message[byte_index];
    }
    send_USART_bytes(response, RESPONSE_BYTES);
}

int main(void)
{
    uint8_t command;
    const uint8_t ready = RESPONSE_READY;

    hal_setup(CLOCK_BENCHMARK);
    if (crypto_kem_keypair(public_key, secret_key) != 0) {
        return 1;
    }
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
