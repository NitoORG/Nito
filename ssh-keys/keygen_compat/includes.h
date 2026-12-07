#pragma once
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#if defined(_WIN32) || !defined(__u_char_defined)
typedef uint8_t u_int8_t;
typedef uint16_t u_int16_t;
typedef uint32_t u_int32_t;
#endif
#define HAVE_STDLIB_H 1
#define HAVE_BLF_H 1
#define explicit_bzero(p, n) OPENSSL_cleanse((p), (n))
static inline void freezero(void *p, size_t n) {
    if (p) { OPENSSL_cleanse(p, n); free(p); }
}
static inline void nito_random(void *p, size_t n) {
    if (n > 2147483647 || RAND_bytes(p, (int)n) != 1) abort();
}
#define arc4random_buf(p, n) nito_random((p), (n))
