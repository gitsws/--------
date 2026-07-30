# Makefile — AES / SM4 / GIFT / TWINE / SM3 密码算法优化实现
# 运行环境: WSL2 Ubuntu 20.04, i7-1165G7

CC       = gcc
CFLAGS   = -O3 -march=native -mtune=native -Wall -Wextra -Wno-unused-variable -Wno-unused-function -std=gnu11
LDFLAGS  = -lm

# AES (保留旧CTR/GCM直到Step5改造)
AES_SRCS = aes/aes_ttable.c aes/aes_shuffle.c aes/aes_ni.c \
           aes/aes_ctr.c aes/aes_gcm.c \
           modes/modes_ctr.c modes/modes_gcm.c modes/modes_xts.c \
           aes/benchmark_aes.c common/cpu_detect.c

# SM3
SM3_SRCS = sm3/sm3_baseline.c sm3/sm3_avx2.c \
           sm3/benchmark_sm3.c common/cpu_detect.c

# SM4
SM4_SRCS = sm4/sm4_basic.c sm4/sm4_ttable.c sm4/sm4_shuffle.c \
           modes/modes_ctr.c modes/modes_gcm.c modes/modes_xts.c \
           sm4/benchmark_sm4.c common/cpu_detect.c

# GIFT-128
GIFT_SRCS = gift/gift_basic.c gift/gift_ttable.c gift/gift_shuffle.c \
            modes/modes_ctr.c modes/modes_gcm.c modes/modes_xts.c \
            gift/benchmark_gift.c common/cpu_detect.c

# TWINE-128 (CTR only, no GCM/XTS)
TWINE_SRCS = twine/twine_basic.c twine/twine_ttable.c twine/twine_shuffle.c \
             modes/modes_ctr.c \
             twine/benchmark_twine.c common/cpu_detect.c

SM3_NEON_CC = aarch64-linux-gnu-gcc
SM3_NEON_CFLAGS = -O3 -march=armv8-a+simd -Wall -std=c11

.PHONY: all aes sm3 sm4 gift twine clean check

all: aes_test sm3_test sm4_test gift_test twine_test
	@echo "=== Build complete ==="
	@echo "  ./aes_test  ./sm3_test  ./sm4_test  ./gift_test  ./twine_test"

aes_test: $(AES_SRCS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

sm3_test: $(SM3_SRCS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

sm4_test: $(SM4_SRCS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

gift_test: $(GIFT_SRCS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

twine_test: $(TWINE_SRCS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

sm3_neon_check: sm3/sm3_neon.c sm3/sm3_baseline.c
	$(SM3_NEON_CC) $(SM3_NEON_CFLAGS) -c sm3/sm3_neon.c -o /dev/null
	@echo "ARM64 NEON cross-compilation: OK"

aes: aes_test
	./aes_test

sm3: sm3_test
	./sm3_test

sm4: sm4_test
	./sm4_test

gift: gift_test
	./gift_test

twine: twine_test
	./twine_test

bench: aes_test sm3_test sm4_test gift_test twine_test
	@echo "=== Running AES ===" && ./aes_test
	@echo ""
	@echo "=== Running SM3 ===" && ./sm3_test
	@echo ""
	@echo "=== Running SM4 ===" && ./sm4_test
	@echo ""
	@echo "=== Running GIFT ===" && ./gift_test
	@echo ""
	@echo "=== Running TWINE ===" && ./twine_test

clean:
	rm -f aes_test sm3_test sm4_test gift_test twine_test sm3_neon_test
