#ifndef COMMON_H
#define COMMON_H

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 199309L
#endif

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Compiler macros ---- */
#if defined(__GNUC__) || defined(__clang__)
  #define ALWAYS_INLINE __attribute__((always_inline)) inline
  #define ALIGNED(x)    __attribute__((aligned(x)))
#elif defined(_MSC_VER)
  #define ALWAYS_INLINE __forceinline
  #define ALIGNED(x)    __declspec(align(x))
#else
  #define ALWAYS_INLINE inline
  #define ALIGNED(x)
#endif

#define ARRAY_SIZE(arr)  (sizeof(arr) / sizeof((arr)[0]))

/* ---- Crypto constants ---- */
#define AES_BLOCK_SIZE      16
#define AES128_KEY_SIZE     16
#define AES192_KEY_SIZE     24
#define AES256_KEY_SIZE     32
#define AES_MAX_ROUNDS      14
#define AES_MAX_RK_WORDS    60   /* 4 × (14 + 1) */

#define SM3_BLOCK_SIZE      64
#define SM3_DIGEST_SIZE     32

#define GCM_BLOCK_SIZE      16
#define GCM_IV_SIZE         12

/* ---- Byte-order helpers ---- */
static ALWAYS_INLINE uint32_t load32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static ALWAYS_INLINE void store32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)(v);
}

static ALWAYS_INLINE void store64_be(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56); p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40); p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24); p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);  p[7] = (uint8_t)(v);
}

/* ---- 32-bit rotate left ---- */
static ALWAYS_INLINE uint32_t rotl32(uint32_t x, int n) {
    n &= 31;
    if (n == 0) return x;
    return (x << n) | (x >> (32 - n));
}

/* ---- Wall-clock + RDTSC timer ---- */
typedef struct {
    struct timespec ts_start, ts_end;
    uint64_t cycles_start, cycles_end;
} bench_timer_t;

static ALWAYS_INLINE void timer_start(bench_timer_t *t) {
    clock_gettime(CLOCK_MONOTONIC, &t->ts_start);
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    { uint32_t lo, hi;
      __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
      t->cycles_start = ((uint64_t)hi << 32) | lo; }
#else
    t->cycles_start = 0;
#endif
}

static ALWAYS_INLINE void timer_stop(bench_timer_t *t) {
    clock_gettime(CLOCK_MONOTONIC, &t->ts_end);
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    { uint32_t lo, hi;
      __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
      t->cycles_end = ((uint64_t)hi << 32) | lo; }
#else
    t->cycles_end = 0;
#endif
}

static ALWAYS_INLINE double timer_elapsed_ns(const bench_timer_t *t) {
    return (t->ts_end.tv_sec - t->ts_start.tv_sec) * 1e9 +
           (t->ts_end.tv_nsec - t->ts_start.tv_nsec);
}

static ALWAYS_INLINE uint64_t timer_elapsed_cycles(const bench_timer_t *t) {
    return t->cycles_end - t->cycles_start;
}

/* 阻止编译器优化掉未使用的变量 */
static ALWAYS_INLINE void dont_optimize(void *p) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : : "r"(p) : "memory");
#else
    (void)p;
#endif
}

#ifdef __cplusplus
}
#endif

#endif /* COMMON_H */
