# This Makefile can be used with GNU Make or BSD Make
# Windows version: use GCC instead of default cc

CC = gcc
AR = ar
RM = del /Q

LIB=libml-kem-512_clean.a

HEADERS=api.h cbd.h indcpa.h kem.h ntt.h params.h poly.h polyvec.h reduce.h symmetric.h verify.h

OBJECTS=cbd.o indcpa.o kem.o ntt.o poly.o polyvec.o reduce.o symmetric-shake.o verify.o

CFLAGS=-O3 -Wall -Wextra -Wpedantic -Werror -Wmissing-prototypes -Wredundant-decls -std=c99 -I../../../common $(EXTRAFLAGS)

COMMON_DIR   = ../../../common

COMMON_SRCS  = \
	$(COMMON_DIR)/fips202.c \
	$(COMMON_DIR)/sha2.c \
	$(COMMON_DIR)/aes.c \
	$(COMMON_DIR)/randombytes.c

COMMON_OBJS  = $(COMMON_SRCS:.c=.o)

all: $(LIB)

%.o: %.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $<

$(COMMON_DIR)/%.o: $(COMMON_DIR)/%.c
	$(CC) $(CFLAGS) -c -o $@ $<

$(LIB): $(OBJECTS)
	$(AR) -r $@ $(OBJECTS)

clean:
	-$(RM) $(OBJECTS)
	-$(RM) $(COMMON_OBJS)
	-$(RM) $(LIB)
	-$(RM) main.o main.exe
	-$(RM) export20SecretKeyCoefficients.o export20SecretKeyCoefficients.exe

###############################################################
##  EXTRA: Build Windows executable with testKeyGeneration.c
###############################################################

main.o: testKeyGeneration.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $<

test: $(OBJECTS) main.o $(COMMON_OBJS)
	$(CC) $(CFLAGS) $(OBJECTS) $(COMMON_OBJS) main.o -o main.exe

export20SecretKeyCoefficients.o: export20SecretKeyCoefficients.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $<

export: $(OBJECTS) export20SecretKeyCoefficients.o $(COMMON_OBJS)
	$(CC) $(CFLAGS) $(OBJECTS) $(COMMON_OBJS) export20SecretKeyCoefficients.o -o export20SecretKeyCoefficients.exe
