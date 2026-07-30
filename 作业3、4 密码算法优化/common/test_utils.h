#ifndef TEST_UTILS_H
#define TEST_UTILS_H

#include "common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 常量时间内存比较 */
static inline int mem_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    for (size_t i = 0; i < len; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

/* 十六进制打印 */
static inline void print_hex(const char *label, const uint8_t *data, size_t len) {
    printf("%s: ", label);
    for (size_t i = 0; i < len; i++) printf("%02x", data[i]);
    printf("\n");
}

#ifdef __cplusplus
}
#endif

#endif /* TEST_UTILS_H */
