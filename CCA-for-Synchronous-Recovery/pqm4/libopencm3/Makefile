OPENCM3DIR   = ./libopencm3
OPENCM3NAME  = opencm3_stm32f4
OPENCM3FILE  = $(OPENCM3DIR)/lib/lib$(OPENCM3NAME).a
LDSCRIPT     = ldscripts/stm32f405x6.ld

PREFIX      ?= arm-none-eabi
CC           = $(PREFIX)-gcc
LD           = $(PREFIX)-gcc
OBJCOPY      = $(PREFIX)-objcopy

ARCH_FLAGS   = -mthumb -mcpu=cortex-m4 -mfloat-abi=hard -mfpu=fpv4-sp-d16
DEFINES      = -DSTM32F4 -Dasm=__asm__

CFLAGS  += -O3 \
           -Wall -Wextra -Wimplicit-function-declaration \
           -Wredundant-decls -Wmissing-prototypes -Wstrict-prototypes \
           -Wundef -Wshadow \
           -fno-common $(ARCH_FLAGS) -MD $(DEFINES) -std=c99 -g \
           -I$(OPENCM3DIR)/include \
           -Icommon \
           -Imupq/common \
           -Icrypto_$(TYPE) \
           -Icrypto_$(TYPE)/$(ALG_DIR)/m4f$(ALG_SUB)\

CC_HOST      = gcc
LD_HOST      = gcc
CFLAGS_HOST  = -O3 -Wall -Wextra -Wpedantic
LDFLAGS_HOST = -lm


TYPE         ?= kem
TARGET       ?= ml-kem-512-speed

TARGET_CLEAN := $(strip $(TARGET))
TARGET_WORDS := $(subst -, ,$(TARGET_CLEAN))
ALG_DIR      := $(word 1,$(TARGET_WORDS))-$(word 2,$(TARGET_WORDS))-$(word 3,$(TARGET_WORDS))
ALG_SUB      := $(word 4,$(TARGET_WORDS))
ALG_PATH     := crypto_$(TYPE)/$(ALG_DIR)/m4f$(ALG_SUB)
ALG_SRCS     := $(wildcard $(ALG_PATH)/*.c) \
				$(wildcard $(ALG_PATH)/*.s) \
				$(wildcard $(ALG_PATH)/*.S)


ifneq ("$(wildcard ldscripts/$(TARGET_NAME).ld)","")
    LDSCRIPT = ldscripts/$(TARGET_NAME).ld
endif

LDFLAGS += --static -Wl,--start-group -lc -lgcc -lnosys -Wl,--end-group \
           -T$(LDSCRIPT) -nostartfiles -Wl,--gc-sections \
           $(ARCH_FLAGS) -L$(OPENCM3DIR)/lib -lm -l$(OPENCM3NAME)


TEST_SRC   = AttackImplementation_Kyber768.c
COMMON_SRCS := common/hal-stm32f4.c \
               mupq/common/fips202.c \
               mupq/common/keccakf1600.c \
               mupq/common/randombytes.c

TEST_ELF   = elf/test.elf
TEST_HEX   = bin/test.hex

.PHONY: all test clean info

all: test

test: $(TEST_HEX)

$(TEST_ELF): $(TEST_SRC) $(ALG_SRCS) $(COMMON_SRCS) $(OPENCM3FILE)
	@mkdir -p elf
	$(CC) $(CFLAGS) -o $@ \
		$(ALG_SRCS) $(TEST_SRC) $(COMMON_SRCS) \
		$(LDFLAGS)

$(TEST_HEX): $(TEST_ELF)
	@mkdir -p bin
	$(OBJCOPY) -O ihex $< $@

clean:
	rm -rf elf/*.elf bin/*.hex

info:
	@echo "TARGET     = $(TARGET)"
	@echo "ALG_DIR    = $(ALG_DIR)"
	@echo "ALG_PATH   = $(ALG_PATH)"
	@echo "ALG_SRCS   = $(ALG_SRCS)"
	@echo "COMMON_SRCS= $(COMMON_SRCS)"


