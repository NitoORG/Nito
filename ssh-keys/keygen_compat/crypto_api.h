#pragma once
#include <openssl/sha.h>
#define crypto_hash_sha512_BYTES 64
static inline int crypto_hash_sha512(unsigned char *out, const void *in, size_t length) {
    return SHA512(in, length, out) ? 0 : -1;
}
