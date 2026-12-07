#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
static inline uint32_t nito_host_to_be32(uint32_t value) {
    const uint8_t bytes[4] = { (uint8_t)(value >> 24), (uint8_t)(value >> 16), (uint8_t)(value >> 8), (uint8_t)value };
    uint32_t result; memcpy(&result, bytes, sizeof result); return result;
}
#ifdef htobe32
#undef htobe32
#endif
#define htobe32(value) nito_host_to_be32(value)
#define fatal_f(...) abort()
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#endif
#include "../third_party/openssh/libcrux_internal.h"
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

int nito_mldsa44_public(unsigned char public_key[1312], const unsigned char seed[32]) {
    libcrux_mldsa44_keypair_rnd randomness;
    memcpy(randomness.data, seed, sizeof randomness.data);
    libcrux_mldsa44_keypair pair = libcrux_ml_dsa_ml_dsa_44_portable_generate_key_pair(randomness);
    memcpy(public_key, pair.verification_key.data, 1312);
    OPENSSL_cleanse(&randomness, sizeof randomness);
    OPENSSL_cleanse(&pair, sizeof pair);
    return 0;
}
