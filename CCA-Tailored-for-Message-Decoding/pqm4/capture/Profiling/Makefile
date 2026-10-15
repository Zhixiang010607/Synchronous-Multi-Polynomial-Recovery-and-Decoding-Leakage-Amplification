.DEFAULT_GOAL := all

SHELL := C:/Windows/System32/cmd.exe
.SHELLFLAGS := /C

PQM4_ROOT := ../..
PYTHON ?= python
CC ?= arm-none-eabi-gcc
OBJCOPY ?= arm-none-eabi-objcopy
OPENCM3 := $(PQM4_ROOT)/libopencm3
OPENCM3_LIB := $(OPENCM3)/lib/libopencm3_stm32f4.a
PARAMETER_SETS := 512 768 1024
HEXES := $(foreach p,$(PARAMETER_SETS),bin/firmware_kyber$(p)_profiling.hex)
RESOLVED_ROOT := $(PQM4_ROOT)/.resolved_sources
MATERIALIZER := $(PQM4_ROOT)/message_ground_truth_validation/materialize_link_stubs.py
SHARED_ALG := $(PQM4_ROOT)/crypto_kem/ml-kem-768/m4fspeed
SOURCE_NAMES_C := $(notdir $(wildcard $(SHARED_ALG)/*.c))
SOURCE_NAMES_S := $(notdir $(wildcard $(SHARED_ALG)/*.S))

ARCH := -mthumb -mcpu=cortex-m4 -mfloat-abi=hard -mfpu=fpv4-sp-d16
CFLAGS := -O3 -g -std=gnu99 -Wall -Wextra -fno-common \
          -ffunction-sections -fdata-sections $(ARCH) -DSTM32F4 \
          -I$(OPENCM3)/include -I$(PQM4_ROOT)/common \
          -I$(PQM4_ROOT)/mupq/common
LDFLAGS := --static -T$(PQM4_ROOT)/ldscripts/stm32f405x6.ld -nostartfiles \
           -Wl,--gc-sections $(ARCH) -L$(OPENCM3)/lib \
           -Wl,--start-group -lc -lgcc -lnosys -lm \
           -lopencm3_stm32f4 -Wl,--end-group
COMMON_SOURCES := \
	$(PQM4_ROOT)/common/hal-stm32f4.c \
	$(PQM4_ROOT)/mupq/common/fips202.c \
	$(PQM4_ROOT)/mupq/common/keccakf1600.c \
	$(PQM4_ROOT)/common/randombytes.c

.PHONY: all kyber512 kyber512-zero-0-200 kyber768 kyber1024 clean FORCE

all: $(HEXES)
kyber512: bin/firmware_kyber512_profiling.hex
kyber512-zero-0-200: bin/firmware_kyber512_profiling_zero_0_200.hex
kyber768: bin/firmware_kyber768_profiling.hex
kyber1024: bin/firmware_kyber1024_profiling.hex

FORCE:

$(RESOLVED_ROOT)/ml-kem-%/m4fspeed/.materialized: $(MATERIALIZER) FORCE
	"$(PYTHON)" "$(MATERIALIZER)" --source "$(PQM4_ROOT)/crypto_kem/ml-kem-$*/m4fspeed" --output "$(RESOLVED_ROOT)/ml-kem-$*/m4fspeed"

define BUILD_PARAMETER_SET
elf/firmware_kyber$1_profiling.elf: firmware_kyber_profiling.c $(OPENCM3_LIB) $(RESOLVED_ROOT)/ml-kem-$1/m4fspeed/.materialized
	@if not exist "elf" mkdir "elf"
	"$(CC)" -o "$$@" -I$(RESOLVED_ROOT)/ml-kem-$1/m4fspeed $(CFLAGS) -DPROFILE_PARAMETER_SET=$1 -DPQM4_RECORD_DECODED_MESSAGE "$$<" $(COMMON_SOURCES) $(addprefix $(RESOLVED_ROOT)/ml-kem-$1/m4fspeed/,$(SOURCE_NAMES_C)) $(addprefix $(RESOLVED_ROOT)/ml-kem-$1/m4fspeed/,$(SOURCE_NAMES_S)) $(LDFLAGS)

bin/firmware_kyber$1_profiling.hex: elf/firmware_kyber$1_profiling.elf
	@if not exist "bin" mkdir "bin"
	"$(OBJCOPY)" -O ihex "$$<" "$$@"
endef

$(foreach p,$(PARAMETER_SETS),$(eval $(call BUILD_PARAMETER_SET,$(p))))

elf/firmware_kyber512_profiling_zero_0_200.elf: firmware_kyber_profiling.c $(OPENCM3_LIB) $(RESOLVED_ROOT)/ml-kem-512/m4fspeed/.materialized
	@if not exist "elf" mkdir "elf"
	"$(CC)" -o "$@" -I$(RESOLVED_ROOT)/ml-kem-512/m4fspeed $(CFLAGS) -DPROFILE_PARAMETER_SET=512 -DV_ZERO_MIN=0 -DV_ZERO_MAX=200 -DPQM4_RECORD_DECODED_MESSAGE "$<" $(COMMON_SOURCES) $(addprefix $(RESOLVED_ROOT)/ml-kem-512/m4fspeed/,$(SOURCE_NAMES_C)) $(addprefix $(RESOLVED_ROOT)/ml-kem-512/m4fspeed/,$(SOURCE_NAMES_S)) $(LDFLAGS)

bin/firmware_kyber512_profiling_zero_0_200.hex: elf/firmware_kyber512_profiling_zero_0_200.elf
	@if not exist "bin" mkdir "bin"
	"$(OBJCOPY)" -O ihex "$<" "$@"

clean:
	@if exist "bin" rmdir /S /Q "bin"
	@if exist "elf" rmdir /S /Q "elf"
