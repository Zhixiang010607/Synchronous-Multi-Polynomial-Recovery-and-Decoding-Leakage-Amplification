# ============================================================
# Windows-compatible Makefile
# For ChipWhisperer / STM32F4 / ML-KEM implementation
# ============================================================

SHELL := cmd.exe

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

TYPE         ?= kem


TARGET       ?= ml-kem-1024-speed

TARGET_CLEAN := $(strip $(TARGET))
TARGET_WORDS := $(subst -, ,$(TARGET_CLEAN))
ALG_DIR      := $(word 1,$(TARGET_WORDS))-$(word 2,$(TARGET_WORDS))-$(word 3,$(TARGET_WORDS))
ALG_SUB      := $(word 4,$(TARGET_WORDS))
ALG_PATH     := crypto_$(TYPE)/$(ALG_DIR)/m4f$(ALG_SUB)

ALG_SRCS     := $(wildcard $(ALG_PATH)/*.c) \
                $(wildcard $(ALG_PATH)/*.s) \
                $(wildcard $(ALG_PATH)/*.S)

CFLAGS  += -O3 \
           -Wall -Wextra -Wimplicit-function-declaration \
           -Wredundant-decls -Wmissing-prototypes -Wstrict-prototypes \
           -Wundef -Wshadow \
           -fno-common $(ARCH_FLAGS) -MD $(DEFINES) -std=c99 -g \
           -I$(OPENCM3DIR)/include \
           -Icommon \
           -Imupq/common \
           -Icrypto_$(TYPE) \
           -Icrypto_$(TYPE)/$(ALG_DIR)/m4f$(ALG_SUB)

LDFLAGS += --static -Wl,--start-group -lc -lgcc -lnosys -Wl,--end-group \
           -T$(LDSCRIPT) -nostartfiles -Wl,--gc-sections \
           $(ARCH_FLAGS) -L$(OPENCM3DIR)/lib -lm -l$(OPENCM3NAME)

CC_HOST      = gcc
LD_HOST      = gcc
CFLAGS_HOST  = -O3 -Wall -Wextra -Wpedantic
LDFLAGS_HOST = -lm

TEST_SRC   = AttackImplementation_Kyber1024_longer_codewords.c
CHOSEN_KYBER512_SRC = ChosenCiphertext_Kyber512.c
CHOSEN_KYBER512_EXE = bin/chosen_ciphertext_kyber512.exe
CHOSEN_KYBER768_SRC = ChosenCiphertext_Kyber768.c
CHOSEN_KYBER768_EXE = bin/chosen_ciphertext_kyber768.exe
CHOSEN_KYBER1024_SRC = ChosenCiphertext_Kyber1024.c
CHOSEN_KYBER1024_EXE = bin/chosen_ciphertext_kyber1024.exe

COMMON_SRCS := common/hal-stm32f4.c \
               mupq/common/fips202.c \
               mupq/common/keccakf1600.c \
               mupq/common/randombytes.c

TEST_ELF   = elf/test.elf
TEST_HEX   = bin/test.hex

.PHONY: all test attack-kyber512-longer-codewords attack-kyber512-basic-codewords attack-kyber768-longer-codewords attack-kyber768-basic-codewords attack-kyber1024-longer-codewords attack-kyber1024-basic-codewords chosen-kyber512 run-chosen-kyber512 chosen-kyber768 run-chosen-kyber768 chosen-kyber1024 run-chosen-kyber1024 clean info

all: test

test: $(TEST_HEX)

attack-kyber512-longer-codewords:
	$(MAKE) test TARGET=ml-kem-512-speed TEST_SRC=AttackImplementation_Kyber512_longer_codewords.c

attack-kyber512-basic-codewords:
	$(MAKE) test TARGET=ml-kem-512-speed TEST_SRC=AttackImplementation_Kyber512_basic_codewords.c

attack-kyber768-longer-codewords:
	$(MAKE) test TARGET=ml-kem-768-speed TEST_SRC=AttackImplementation_Kyber768_longer_codewords.c

attack-kyber768-basic-codewords:
	$(MAKE) test TARGET=ml-kem-768-speed TEST_SRC=AttackImplementation_Kyber768_basic_codewords.c

attack-kyber1024-longer-codewords:
	$(MAKE) test TARGET=ml-kem-1024-speed TEST_SRC=AttackImplementation_Kyber1024_longer_codewords.c

attack-kyber1024-basic-codewords:
	$(MAKE) test TARGET=ml-kem-1024-speed TEST_SRC=AttackImplementation_Kyber1024_basic_codewords.c

chosen-kyber512: $(CHOSEN_KYBER512_EXE)
	$(CHOSEN_KYBER512_EXE)

run-chosen-kyber512: $(CHOSEN_KYBER512_EXE)
	$(CHOSEN_KYBER512_EXE)

chosen-kyber768: $(CHOSEN_KYBER768_EXE)
	$(CHOSEN_KYBER768_EXE)

run-chosen-kyber768: $(CHOSEN_KYBER768_EXE)
	$(CHOSEN_KYBER768_EXE)

chosen-kyber1024: $(CHOSEN_KYBER1024_EXE)
	$(CHOSEN_KYBER1024_EXE)

run-chosen-kyber1024: $(CHOSEN_KYBER1024_EXE)
	$(CHOSEN_KYBER1024_EXE)

$(TEST_ELF): $(TEST_SRC) $(ALG_SRCS) $(COMMON_SRCS) $(OPENCM3FILE)
	@if not exist elf mkdir elf
	$(CC) $(CFLAGS) -o $@ $(ALG_SRCS) $(TEST_SRC) $(COMMON_SRCS) $(LDFLAGS)

$(TEST_HEX): $(TEST_ELF)
	@if not exist bin mkdir bin
	$(OBJCOPY) -O ihex $< $@

$(CHOSEN_KYBER512_EXE): $(CHOSEN_KYBER512_SRC)
	@if not exist bin mkdir bin
	$(CC_HOST) $(CFLAGS_HOST) -o $@ $(CHOSEN_KYBER512_SRC) $(LDFLAGS_HOST)

$(CHOSEN_KYBER768_EXE): $(CHOSEN_KYBER768_SRC)
	@if not exist bin mkdir bin
	$(CC_HOST) $(CFLAGS_HOST) -o $@ $(CHOSEN_KYBER768_SRC) $(LDFLAGS_HOST)

$(CHOSEN_KYBER1024_EXE): $(CHOSEN_KYBER1024_SRC)
	@if not exist bin mkdir bin
	$(CC_HOST) $(CFLAGS_HOST) -o $@ $(CHOSEN_KYBER1024_SRC) $(LDFLAGS_HOST)

clean:
	@if exist elf rmdir /S /Q elf
	@if exist bin rmdir /S /Q bin
	@if exist *.d del /Q *.d

info:
	@echo TARGET      = $(TARGET)
	@echo ALG_DIR     = $(ALG_DIR)
	@echo ALG_PATH    = $(ALG_PATH)
	@echo ALG_SRCS    = $(ALG_SRCS)
	@echo COMMON_SRCS = $(COMMON_SRCS)
	@echo TEST_SRC    = $(TEST_SRC)
