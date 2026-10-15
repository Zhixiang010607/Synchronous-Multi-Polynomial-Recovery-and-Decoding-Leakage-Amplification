.DEFAULT_GOAL := help

SHELL := C:/Windows/System32/cmd.exe
.SHELLFLAGS := /C

CC := gcc
CFLAGS := -std=c99 -O2 -Wall -Wextra -Werror -pedantic
PYTHON ?= python

SOURCE_DIR := chosen_ciphertext_prefix_milestones
BUILD_DIR := $(SOURCE_DIR)/.build_generators
RESULT_DIR ?= $(SOURCE_DIR)
RESULT_PREFIX := chosen_ciphertext_codebooks
REPORT_SCRIPT := tools/generate_chosen_ciphertext_report.ps1
TEST_KEY_SCRIPT := test_random_generated_secret_key/generate_test_secret_keys.py

# ChipWhisperer capture firmware (STM32F4 / Cortex-M4).
# Activate the desired Python environment and place the ARM toolchain on PATH,
# or override these variables when invoking make.
KYBER_PYTHON ?= python
ARM_PREFIX ?= arm-none-eabi
ARM_CC ?= $(ARM_PREFIX)-gcc
ARM_OBJCOPY ?= $(ARM_PREFIX)-objcopy
OPENCM3_LIB := libopencm3/lib/libopencm3_stm32f4.a
CAPTURE_ARCH := -mthumb -mcpu=cortex-m4 -mfloat-abi=hard -mfpu=fpv4-sp-d16
CAPTURE_CFLAGS := -O3 -g -std=gnu99 -Wall -Wextra -fno-common \
                  -ffunction-sections -fdata-sections $(CAPTURE_ARCH) -DSTM32F4 \
                  -Ilibopencm3/include -Icommon -Imupq/common
CAPTURE_LDFLAGS := --static -Tldscripts/stm32f405x6.ld -nostartfiles \
                   -Wl,--gc-sections $(CAPTURE_ARCH) -Llibopencm3/lib \
                   -Wl,--start-group -lc -lgcc -lnosys -lm \
                   -lopencm3_stm32f4 -Wl,--end-group
CAPTURE_RESOLVED_ROOT := .resolved_sources
CAPTURE_LINK_MATERIALIZER := tools/materialize_link_stubs.py
CAPTURE_SOURCE_NAMES_C := $(notdir $(wildcard crypto_kem/ml-kem-768/m4fspeed/*.c))
CAPTURE_SOURCE_NAMES_S := $(notdir $(wildcard crypto_kem/ml-kem-768/m4fspeed/*.S))

NEW_METHOD_TARGETS := new-method-512 new-method-768 new-method-1024
NEW_METHOD_HEXES := $(addprefix capture/New_method/bin/firmware_kyber,$(addsuffix _new_method.hex,$(subst new-method-,,$(NEW_METHOD_TARGETS))))
NEWMETHOD_VALIDATION_TARGETS := newmethod-validation-512 newmethod-validation-768 newmethod-validation-1024
XU_METHOD_TARGETS := xu-method-512 xu-method-768 xu-method-1024
RAVI_METHOD_TARGETS := ravi-method-512 ravi-method-768 ravi-method-1024
PROFILING_TARGETS := profiling-512 profiling-768 profiling-1024

# Add one filename stem here for each future generator.
GENERATORS := \
	generate_kyber512_original_prefix_codebook \
	generate_kyber512_zero_tail_prefix_codebook \
	generate_kyber768_original_prefix_codebook \
	generate_kyber768_zero_tail_prefix_codebook \
	generate_kyber1024_original_prefix_codebook \
	generate_kyber1024_zero_tail_prefix_codebook

PROGRAMS := $(addprefix $(BUILD_DIR)/,$(addsuffix .exe,$(GENERATORS)))
CSV_HEADER := scheme,construction,source_value_type,ciphertext_index,u_source,v_source,u_decompressed,v_decompressed,v_tail_decompressed,secret_values,target_pattern,selection_seed

.PHONY: help run-chosen-ciphertext-generators clean-chosen-ciphertext-generators generate-random-test-secret-keys FORCE_CAPTURE_SOURCES \
        $(NEW_METHOD_TARGETS) clean-new-method $(NEWMETHOD_VALIDATION_TARGETS) clean-newmethod-validation $(XU_METHOD_TARGETS) clean-xu-method \
        $(RAVI_METHOD_TARGETS) clean-ravi-method $(PROFILING_TARGETS) profiling-512-zero-0-200 clean-profiling

FORCE_CAPTURE_SOURCES:

define MATERIALIZE_CAPTURE_SOURCE
$(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed/.materialized: $(CAPTURE_LINK_MATERIALIZER) FORCE_CAPTURE_SOURCES
	"$(KYBER_PYTHON)" "$(CAPTURE_LINK_MATERIALIZER)" \
		--source "crypto_kem/ml-kem-$1/m4fspeed" \
		--output "$(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed"
endef

$(foreach level,512 768 1024,$(eval $(call MATERIALIZE_CAPTURE_SOURCE,$(level))))

help:
	@echo No default action is performed.
	@echo Run:   make run-chosen-ciphertext-generators
	@echo Clean: make clean-chosen-ciphertext-generators
	@echo Keys:  make generate-random-test-secret-keys
	@echo Capture: make new-method-512 / new-method-768 / new-method-1024
	@echo Validation: make newmethod-validation-512 / newmethod-validation-768 / newmethod-validation-1024
	@echo Xu:     make xu-method-512 / xu-method-768 / xu-method-1024
	@echo Ravi:   make ravi-method-512 / ravi-method-768 / ravi-method-1024
	@echo Profile: make profiling-512 / profiling-768 / profiling-1024
	@echo Profile candidate: make profiling-512-zero-0-200
	@echo Clean:  make clean-new-method / clean-xu-method / clean-ravi-method

new-method-512: capture/New_method/bin/firmware_kyber512_new_method.hex
new-method-768: capture/New_method/bin/firmware_kyber768_new_method.hex
new-method-1024: capture/New_method/bin/firmware_kyber1024_new_method.hex

define BUILD_NEW_METHOD
capture/New_method/elf/firmware_kyber$1_new_method.elf: capture/New_method/firmware_kyber$1_new_method.c $(OPENCM3_LIB) $(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed/.materialized
	@if not exist "capture\\New_method\\bin" mkdir "capture\\New_method\\bin"
	@if not exist "capture\\New_method\\elf" mkdir "capture\\New_method\\elf"
	"$(ARM_CC)" -o "$$@" $(CAPTURE_CFLAGS) -I$(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed \
		"$$<" common/hal-stm32f4.c mupq/common/fips202.c mupq/common/keccakf1600.c \
		common/randombytes.c $(addprefix $(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed/,$(CAPTURE_SOURCE_NAMES_C)) \
		$(addprefix $(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed/,$(CAPTURE_SOURCE_NAMES_S)) $(CAPTURE_LDFLAGS)

capture/New_method/bin/firmware_kyber$1_new_method.hex: capture/New_method/elf/firmware_kyber$1_new_method.elf
	"$(ARM_OBJCOPY)" -O ihex "$$<" "$$@"
endef

$(foreach level,512 768 1024,$(eval $(call BUILD_NEW_METHOD,$(level))))

clean-new-method:
	@if exist "capture\\New_method\\bin" rmdir /S /Q "capture\\New_method\\bin"
	@if exist "capture\\New_method\\elf" rmdir /S /Q "capture\\New_method\\elf"

newmethod-validation-512: capture/Validation/new_method/bin/firmware_kyber512_newmethod_validation.hex
newmethod-validation-768: capture/Validation/new_method/bin/firmware_kyber768_newmethod_validation.hex
newmethod-validation-1024: capture/Validation/new_method/bin/firmware_kyber1024_newmethod_validation.hex

define BUILD_NEWMETHOD_VALIDATION
capture/Validation/new_method/elf/firmware_kyber$1_newmethod_validation.elf: capture/New_method/firmware_kyber$1_new_method.c $(OPENCM3_LIB) $(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed/.materialized
	@if not exist "capture\\Validation\\new_method\\bin" mkdir "capture\\Validation\\new_method\\bin"
	@if not exist "capture\\Validation\\new_method\\elf" mkdir "capture\\Validation\\new_method\\elf"
	"$(ARM_CC)" -o "$$@" $(CAPTURE_CFLAGS) -DVALIDATION_KEY_BANK -I$(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed \
		"$$<" common/hal-stm32f4.c mupq/common/fips202.c mupq/common/keccakf1600.c \
		common/randombytes.c $(addprefix $(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed/,$(CAPTURE_SOURCE_NAMES_C)) \
		$(addprefix $(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed/,$(CAPTURE_SOURCE_NAMES_S)) $(CAPTURE_LDFLAGS)

capture/Validation/new_method/bin/firmware_kyber$1_newmethod_validation.hex: capture/Validation/new_method/elf/firmware_kyber$1_newmethod_validation.elf
	"$(ARM_OBJCOPY)" -O ihex "$$<" "$$@"
endef

$(foreach level,512 768 1024,$(eval $(call BUILD_NEWMETHOD_VALIDATION,$(level))))

clean-newmethod-validation:
	@if exist "capture\\Validation\\new_method\\bin" rmdir /S /Q "capture\\Validation\\new_method\\bin"
	@if exist "capture\\Validation\\new_method\\elf" rmdir /S /Q "capture\\Validation\\new_method\\elf"

xu-method-512: capture/Xu_method/bin/firmware_kyber512_Xu_method.hex
xu-method-768: capture/Xu_method/bin/firmware_kyber768_Xu_method.hex
xu-method-1024: capture/Xu_method/bin/firmware_kyber1024_Xu_method.hex

define BUILD_XU_METHOD
capture/Xu_method/elf/firmware_kyber$1_Xu_method.elf: capture/Xu_method/firmware_kyber$1_Xu_method.c $(OPENCM3_LIB) $(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed/.materialized
	@if not exist "capture\\Xu_method\\bin" mkdir "capture\\Xu_method\\bin"
	@if not exist "capture\\Xu_method\\elf" mkdir "capture\\Xu_method\\elf"
	"$(ARM_CC)" -o "$$@" $(CAPTURE_CFLAGS) -I$(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed \
		"$$<" common/hal-stm32f4.c mupq/common/fips202.c mupq/common/keccakf1600.c \
		common/randombytes.c $(addprefix $(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed/,$(CAPTURE_SOURCE_NAMES_C)) \
		$(addprefix $(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed/,$(CAPTURE_SOURCE_NAMES_S)) $(CAPTURE_LDFLAGS)

capture/Xu_method/bin/firmware_kyber$1_Xu_method.hex: capture/Xu_method/elf/firmware_kyber$1_Xu_method.elf
	"$(ARM_OBJCOPY)" -O ihex "$$<" "$$@"
endef

$(foreach level,512 768 1024,$(eval $(call BUILD_XU_METHOD,$(level))))

clean-xu-method:
	@if exist "capture\\Xu_method\\bin" rmdir /S /Q "capture\\Xu_method\\bin"
	@if exist "capture\\Xu_method\\elf" rmdir /S /Q "capture\\Xu_method\\elf"

ravi-method-512: capture/Ravi_method/bin/firmware_kyber512_Ravi_method.hex
ravi-method-768: capture/Ravi_method/bin/firmware_kyber768_Ravi_method.hex
ravi-method-1024: capture/Ravi_method/bin/firmware_kyber1024_Ravi_method.hex

define BUILD_RAVI_METHOD
capture/Ravi_method/elf/firmware_kyber$1_Ravi_method.elf: capture/Ravi_method/firmware_kyber$1_Ravi_method.c $(OPENCM3_LIB) $(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed/.materialized
	@if not exist "capture\\Ravi_method\\bin" mkdir "capture\\Ravi_method\\bin"
	@if not exist "capture\\Ravi_method\\elf" mkdir "capture\\Ravi_method\\elf"
	"$(ARM_CC)" -o "$$@" $(CAPTURE_CFLAGS) -I$(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed \
		"$$<" common/hal-stm32f4.c mupq/common/fips202.c mupq/common/keccakf1600.c \
		common/randombytes.c $(addprefix $(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed/,$(CAPTURE_SOURCE_NAMES_C)) \
		$(addprefix $(CAPTURE_RESOLVED_ROOT)/ml-kem-$1/m4fspeed/,$(CAPTURE_SOURCE_NAMES_S)) $(CAPTURE_LDFLAGS)

capture/Ravi_method/bin/firmware_kyber$1_Ravi_method.hex: capture/Ravi_method/elf/firmware_kyber$1_Ravi_method.elf
	"$(ARM_OBJCOPY)" -O ihex "$$<" "$$@"
endef

$(foreach level,512 768 1024,$(eval $(call BUILD_RAVI_METHOD,$(level))))

clean-ravi-method:
	@if exist "capture\\Ravi_method\\bin" rmdir /S /Q "capture\\Ravi_method\\bin"
	@if exist "capture\\Ravi_method\\elf" rmdir /S /Q "capture\\Ravi_method\\elf"

profiling-512:
	$(MAKE) -C capture/profiling kyber512

profiling-512-zero-0-200:
	$(MAKE) -C capture/profiling kyber512-zero-0-200

profiling-768:
	$(MAKE) -C capture/profiling kyber768

profiling-1024:
	$(MAKE) -C capture/profiling kyber1024

clean-profiling:
	$(MAKE) -C capture/profiling clean

$(OPENCM3_LIB):
	$(MAKE) -C libopencm3 TARGETS=stm32/f4 PREFIX="$(ARM_PREFIX)-"

generate-random-test-secret-keys:
	$(PYTHON) "$(TEST_KEY_SCRIPT)"

$(BUILD_DIR):
	@powershell.exe -NoProfile -Command "New-Item -ItemType Directory -Path '$(BUILD_DIR)' -Force | Out-Null"

$(BUILD_DIR)/%.exe: $(SOURCE_DIR)/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) "$<" -lm -o "$@"

run-chosen-ciphertext-generators: $(PROGRAMS)
	powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "New-Item -ItemType Directory -Path '$(RESULT_DIR)' -Force | Out-Null; $$numbers=@(Get-ChildItem -LiteralPath '$(RESULT_DIR)' -Filter '$(RESULT_PREFIX)_*' -File | Where-Object {@('.csv','.html') -contains $$_.Extension} | ForEach-Object {if($$_.BaseName -match '^$(RESULT_PREFIX)_(\d+)$$'){[int]$$Matches[1]}}); $$next=1; if($$numbers.Count -gt 0){$$next=([int](($$numbers | Measure-Object -Maximum).Maximum))+1}; $$csv=Join-Path '$(RESULT_DIR)' ('$(RESULT_PREFIX)_{0:D3}.csv' -f $$next); $$html=[System.IO.Path]::ChangeExtension($$csv,'.html'); if((Test-Path -LiteralPath $$csv) -or (Test-Path -LiteralPath $$html)){throw ('Refusing to overwrite run '+$$next)}; Set-Content -LiteralPath $$csv -Value '$(CSV_HEADER)' -Encoding Ascii; $$env:CHOSEN_RUN_CSV=(Resolve-Path -LiteralPath $$csv).Path; $$programs='$(PROGRAMS)'.Split(' ',[System.StringSplitOptions]::RemoveEmptyEntries); foreach($$program in $$programs){Write-Host ('Running '+$$program); & $$program; if($$LASTEXITCODE -ne 0){throw ('Generator failed: '+$$program)}}; & '$(REPORT_SCRIPT)' -CsvPath $$env:CHOSEN_RUN_CSV; Write-Host ('Created '+$$env:CHOSEN_RUN_CSV)"

clean-chosen-ciphertext-generators:
	powershell.exe -NoProfile -Command "$$build=[System.IO.Path]::GetFullPath('$(BUILD_DIR)'); $$root=[System.IO.Path]::GetFullPath('.'); if(-not $$build.StartsWith($$root+[System.IO.Path]::DirectorySeparatorChar)){throw ('Unsafe build path: '+$$build)}; if(Test-Path -LiteralPath $$build){Remove-Item -LiteralPath $$build -Recurse -Force}"
