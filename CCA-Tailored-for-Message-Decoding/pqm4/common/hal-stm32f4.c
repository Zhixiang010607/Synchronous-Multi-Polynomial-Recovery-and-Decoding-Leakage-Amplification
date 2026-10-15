#include "pqm4-hal.h"

#include <libopencm3/cm3/systick.h>
#include <libopencm3/stm32/flash.h>
#include <libopencm3/stm32/gpio.h>
#include <libopencm3/stm32/rcc.h>
#include <libopencm3/stm32/rng.h>
#include <libopencm3/stm32/usart.h>

static const struct rcc_clock_scale benchmarkclock = {
    .pllm = 8,
    .plln = 192,
    .pllp = 8,
    .pllq = 4,
    .pllr = 0,
    .hpre = RCC_CFGR_HPRE_DIV_NONE,
    .ppre1 = RCC_CFGR_PPRE_DIV_2,
    .ppre2 = RCC_CFGR_PPRE_DIV_NONE,
    .pll_source = RCC_CFGR_PLLSRC_HSE_CLK,
    .voltage_scale = PWR_SCALE1,
    .flash_config = FLASH_ACR_DCEN | FLASH_ACR_ICEN | FLASH_ACR_LATENCY_0WS,
    .ahb_frequency = 24000000,
    .apb1_frequency = 12000000,
    .apb2_frequency = 24000000,
};

static void clock_setup(enum clock_mode clock)
{
    if (clock == CLOCK_BENCHMARK) {
        rcc_clock_setup_pll(&benchmarkclock);
    } else {
        rcc_clock_setup_pll(&rcc_hse_8mhz_3v3[RCC_CLOCK_3V3_168MHZ]);
    }

    rcc_periph_clock_enable(RCC_GPIOA);
    rcc_periph_clock_enable(RCC_USART1);
    rcc_periph_clock_enable(RCC_DMA1);
    rcc_periph_clock_enable(RCC_RNG);
    flash_prefetch_enable();
}

static void gpio_setup(void)
{
    gpio_mode_setup(GPIOA, GPIO_MODE_AF, GPIO_PUPD_NONE, GPIO9 | GPIO10);
    gpio_set_af(GPIOA, GPIO_AF7, GPIO9 | GPIO10);

    /* ChipWhisperer trigger: low while idle, high only in poly_tomsg(). */
    gpio_mode_setup(GPIOA, GPIO_MODE_OUTPUT, GPIO_PUPD_NONE, GPIO12);
    gpio_clear(GPIOA, GPIO12);
}

static void usart_setup(void)
{
    usart_set_baudrate(USART1, 38400);
    usart_set_databits(USART1, 8);
    usart_set_stopbits(USART1, USART_STOPBITS_1);
    usart_set_mode(USART1, USART_MODE_TX_RX);
    usart_set_parity(USART1, USART_PARITY_NONE);
    usart_set_flow_control(USART1, USART_FLOWCONTROL_NONE);
    usart_enable(USART1);
}

static void systick_setup(void)
{
    systick_set_clocksource(STK_CSR_CLKSOURCE_AHB);
    systick_set_reload(16777215);
    systick_interrupt_enable();
    systick_counter_enable();
}

void hal_setup(enum clock_mode clock)
{
    clock_setup(clock);
    gpio_setup();
    usart_setup();
    systick_setup();
    rng_enable();
}

void hal_send_str(const char *in)
{
    while (*in != '\0') {
        usart_send_blocking(USART1, (uint16_t)(uint8_t)*in++);
    }
    usart_send_blocking(USART1, '\n');
}

void send_USART_bytes(const unsigned char *in, int n)
{
    int i;
    for (i = 0; i < n; ++i) {
        usart_send_blocking(USART1, in[i]);
    }
}

void recv_USART_bytes(unsigned char *out, int n)
{
    int i;
    for (i = 0; i < n; ++i) {
        out[i] = (unsigned char)usart_recv_blocking(USART1);
    }
}

static volatile unsigned long long overflow_count;

void sys_tick_handler(void)
{
    ++overflow_count;
}

uint64_t hal_get_time(void)
{
    for (;;) {
        unsigned long long before = overflow_count;
        unsigned long long result =
            (before + 1U) * 16777216ULL - systick_get_value();
        if (overflow_count == before) {
            return result;
        }
    }
}
