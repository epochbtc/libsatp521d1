/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef BK_HASH512_H
#define BK_HASH512_H

#include <stdlib.h>
#include <stdint.h>

/* SHA-512 (FIPS 180-4), HMAC-SHA512 (RFC 2104) and the RFC 6979 section 3.2
 * generator over HMAC-SHA512, with the same internal API shape as the SHA-256
 * functions in ../src/hash.h. Used by curves whose header defines
 * BK_HASH_SHA512 (satp521d1). Variable-time only in the message length. */

typedef struct {
    uint64_t s[8];
    unsigned char buf[128];
    uint64_t bytes;
} bk_sha512;

static void bk_sha512_initialize(bk_sha512 *hash);
/* Start from a midstate after `bytes` bytes (a multiple of 128). */
static void bk_sha512_initialize_midstate(bk_sha512 *hash, uint64_t bytes, const uint64_t state[8]);
static void bk_sha512_write(bk_sha512 *hash, const unsigned char *data, size_t size);
static void bk_sha512_finalize(bk_sha512 *hash, unsigned char *out64);
static void bk_sha512_clear(bk_sha512 *hash);
/* BIP340-style tagged hash start: SHA512(tag) || SHA512(tag), one 128-byte block. */
static void bk_sha512_initialize_tagged(bk_sha512 *hash, const unsigned char *tag, size_t taglen);

typedef struct {
    bk_sha512 inner, outer;
} bk_hmac_sha512;

static void bk_hmac_sha512_initialize(bk_hmac_sha512 *hash, const unsigned char *key, size_t size);
static void bk_hmac_sha512_write(bk_hmac_sha512 *hash, const unsigned char *data, size_t size);
static void bk_hmac_sha512_finalize(bk_hmac_sha512 *hash, unsigned char *out64);
static void bk_hmac_sha512_clear(bk_hmac_sha512 *hash);

typedef struct {
    unsigned char v[64];
    unsigned char k[64];
    int retry;
} bk_rfc6979_hmac_sha512;

static void bk_rfc6979_hmac_sha512_initialize(bk_rfc6979_hmac_sha512 *rng, const unsigned char *key, size_t keylen);
/* Produces outlen bytes: the leftmost outlen bytes of T = V_1 || V_2 || ...
 * (RFC 6979 3.2.h). Each call after the first first does the retry update
 * K = HMAC(K, V || 0x00), V = HMAC(K, V). */
static void bk_rfc6979_hmac_sha512_generate(bk_rfc6979_hmac_sha512 *rng, unsigned char *out, size_t outlen);
static void bk_rfc6979_hmac_sha512_finalize(bk_rfc6979_hmac_sha512 *rng);
static void bk_rfc6979_hmac_sha512_clear(bk_rfc6979_hmac_sha512 *rng);

#endif /* BK_HASH512_H */
