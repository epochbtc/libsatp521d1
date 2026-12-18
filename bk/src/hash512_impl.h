/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef BK_HASH512_IMPL_H
#define BK_HASH512_IMPL_H

#include <string.h>

#include "hash512.h"
#include "util.h"

static const uint64_t bk_sha512_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

#define BK_ROTR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

static uint64_t bk_read_be64(const unsigned char *p) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)
         | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) | ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}

static void bk_write_be64(unsigned char *p, uint64_t x) {
    int i;
    for (i = 7; i >= 0; i--) {
        p[i] = (unsigned char)x;
        x >>= 8;
    }
}

static void bk_sha512_initialize(bk_sha512 *hash) {
    hash->s[0] = 0x6a09e667f3bcc908ULL;
    hash->s[1] = 0xbb67ae8584caa73bULL;
    hash->s[2] = 0x3c6ef372fe94f82bULL;
    hash->s[3] = 0xa54ff53a5f1d36f1ULL;
    hash->s[4] = 0x510e527fade682d1ULL;
    hash->s[5] = 0x9b05688c2b3e6c1fULL;
    hash->s[6] = 0x1f83d9abfb41bd6bULL;
    hash->s[7] = 0x5be0cd19137e2179ULL;
    hash->bytes = 0;
}

static void bk_sha512_initialize_midstate(bk_sha512 *hash, uint64_t bytes, const uint64_t state[8]) {
    int i;
    VERIFY_CHECK(bytes % 128 == 0);
    for (i = 0; i < 8; i++) hash->s[i] = state[i];
    hash->bytes = bytes;
}

static void bk_sha512_transform(uint64_t *s, const unsigned char *block) {
    uint64_t w[80];
    uint64_t a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    int i;
    for (i = 0; i < 16; i++) w[i] = bk_read_be64(block + 8 * i);
    for (i = 16; i < 80; i++) {
        uint64_t s0 = BK_ROTR64(w[i - 15], 1) ^ BK_ROTR64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = BK_ROTR64(w[i - 2], 19) ^ BK_ROTR64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    for (i = 0; i < 80; i++) {
        uint64_t S1 = BK_ROTR64(e, 14) ^ BK_ROTR64(e, 18) ^ BK_ROTR64(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + S1 + ch + bk_sha512_k[i] + w[i];
        uint64_t S0 = BK_ROTR64(a, 28) ^ BK_ROTR64(a, 34) ^ BK_ROTR64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    s[0] += a; s[1] += b; s[2] += c; s[3] += d;
    s[4] += e; s[5] += f; s[6] += g; s[7] += h;
    secp256k1_memclear_explicit(w, sizeof(w));
}

static void bk_sha512_write(bk_sha512 *hash, const unsigned char *data, size_t len) {
    size_t bufsize = (size_t)(hash->bytes & 127);
    hash->bytes += len;
    VERIFY_CHECK(hash->bytes >= len);
    while (len >= 128 - bufsize) {
        size_t chunk_len = 128 - bufsize;
        memcpy(hash->buf + bufsize, data, chunk_len);
        data += chunk_len;
        len -= chunk_len;
        bk_sha512_transform(hash->s, hash->buf);
        bufsize = 0;
    }
    if (len) {
        memcpy(hash->buf + bufsize, data, len);
    }
}

static void bk_sha512_finalize(bk_sha512 *hash, unsigned char *out64) {
    static const unsigned char pad[128] = {0x80};
    unsigned char sizedesc[16];
    int i;
    /* The 128-bit length; messages here are far below 2^61 bytes. */
    memset(sizedesc, 0, 8);
    bk_write_be64(sizedesc + 8, hash->bytes << 3);
    bk_sha512_write(hash, pad, 1 + ((239 - (hash->bytes % 128)) % 128));
    bk_sha512_write(hash, sizedesc, 16);
    for (i = 0; i < 8; i++) {
        bk_write_be64(out64 + 8 * i, hash->s[i]);
        hash->s[i] = 0;
    }
}

static void bk_sha512_clear(bk_sha512 *hash) {
    secp256k1_memclear_explicit(hash, sizeof(*hash));
}

static void bk_sha512_initialize_tagged(bk_sha512 *hash, const unsigned char *tag, size_t taglen) {
    unsigned char buf[64];
    bk_sha512_initialize(hash);
    bk_sha512_write(hash, tag, taglen);
    bk_sha512_finalize(hash, buf);
    bk_sha512_initialize(hash);
    bk_sha512_write(hash, buf, 64);
    bk_sha512_write(hash, buf, 64);
    secp256k1_memclear_explicit(buf, sizeof(buf));
}

static void bk_hmac_sha512_initialize(bk_hmac_sha512 *hash, const unsigned char *key, size_t keylen) {
    size_t n;
    unsigned char rkey[128];
    if (keylen <= sizeof(rkey)) {
        memcpy(rkey, key, keylen);
        memset(rkey + keylen, 0, sizeof(rkey) - keylen);
    } else {
        bk_sha512 sha;
        bk_sha512_initialize(&sha);
        bk_sha512_write(&sha, key, keylen);
        bk_sha512_finalize(&sha, rkey);
        memset(rkey + 64, 0, sizeof(rkey) - 64);
    }
    bk_sha512_initialize(&hash->outer);
    for (n = 0; n < sizeof(rkey); n++) rkey[n] ^= 0x5c;
    bk_sha512_write(&hash->outer, rkey, sizeof(rkey));
    bk_sha512_initialize(&hash->inner);
    for (n = 0; n < sizeof(rkey); n++) rkey[n] ^= 0x5c ^ 0x36;
    bk_sha512_write(&hash->inner, rkey, sizeof(rkey));
    secp256k1_memclear_explicit(rkey, sizeof(rkey));
}

static void bk_hmac_sha512_write(bk_hmac_sha512 *hash, const unsigned char *data, size_t size) {
    bk_sha512_write(&hash->inner, data, size);
}

static void bk_hmac_sha512_finalize(bk_hmac_sha512 *hash, unsigned char *out64) {
    unsigned char temp[64];
    bk_sha512_finalize(&hash->inner, temp);
    bk_sha512_write(&hash->outer, temp, 64);
    secp256k1_memclear_explicit(temp, sizeof(temp));
    bk_sha512_finalize(&hash->outer, out64);
}

static void bk_hmac_sha512_clear(bk_hmac_sha512 *hash) {
    secp256k1_memclear_explicit(hash, sizeof(*hash));
}

static void bk_rfc6979_hmac_sha512_initialize(bk_rfc6979_hmac_sha512 *rng, const unsigned char *key, size_t keylen) {
    bk_hmac_sha512 hmac;
    static const unsigned char zero[1] = {0x00};
    static const unsigned char one[1] = {0x01};

    memset(rng->v, 0x01, 64); /* RFC6979 3.2.b. */
    memset(rng->k, 0x00, 64); /* RFC6979 3.2.c. */

    /* RFC6979 3.2.d. */
    bk_hmac_sha512_initialize(&hmac, rng->k, 64);
    bk_hmac_sha512_write(&hmac, rng->v, 64);
    bk_hmac_sha512_write(&hmac, zero, 1);
    bk_hmac_sha512_write(&hmac, key, keylen);
    bk_hmac_sha512_finalize(&hmac, rng->k);
    /* RFC6979 3.2.e. */
    bk_hmac_sha512_initialize(&hmac, rng->k, 64);
    bk_hmac_sha512_write(&hmac, rng->v, 64);
    bk_hmac_sha512_finalize(&hmac, rng->v);

    /* RFC6979 3.2.f. */
    bk_hmac_sha512_initialize(&hmac, rng->k, 64);
    bk_hmac_sha512_write(&hmac, rng->v, 64);
    bk_hmac_sha512_write(&hmac, one, 1);
    bk_hmac_sha512_write(&hmac, key, keylen);
    bk_hmac_sha512_finalize(&hmac, rng->k);
    /* RFC6979 3.2.g. */
    bk_hmac_sha512_initialize(&hmac, rng->k, 64);
    bk_hmac_sha512_write(&hmac, rng->v, 64);
    bk_hmac_sha512_finalize(&hmac, rng->v);
    rng->retry = 0;
    bk_hmac_sha512_clear(&hmac);
}

static void bk_rfc6979_hmac_sha512_generate(bk_rfc6979_hmac_sha512 *rng, unsigned char *out, size_t outlen) {
    /* RFC6979 3.2.h. */
    static const unsigned char zero[1] = {0x00};
    bk_hmac_sha512 hmac;
    if (rng->retry) {
        bk_hmac_sha512_initialize(&hmac, rng->k, 64);
        bk_hmac_sha512_write(&hmac, rng->v, 64);
        bk_hmac_sha512_write(&hmac, zero, 1);
        bk_hmac_sha512_finalize(&hmac, rng->k);
        bk_hmac_sha512_initialize(&hmac, rng->k, 64);
        bk_hmac_sha512_write(&hmac, rng->v, 64);
        bk_hmac_sha512_finalize(&hmac, rng->v);
    }

    while (outlen > 0) {
        size_t now = outlen;
        bk_hmac_sha512_initialize(&hmac, rng->k, 64);
        bk_hmac_sha512_write(&hmac, rng->v, 64);
        bk_hmac_sha512_finalize(&hmac, rng->v);
        if (now > 64) {
            now = 64;
        }
        memcpy(out, rng->v, now);
        out += now;
        outlen -= now;
    }

    rng->retry = 1;
    bk_hmac_sha512_clear(&hmac);
}

static void bk_rfc6979_hmac_sha512_finalize(bk_rfc6979_hmac_sha512 *rng) {
    (void) rng;
}

static void bk_rfc6979_hmac_sha512_clear(bk_rfc6979_hmac_sha512 *rng) {
    secp256k1_memclear_explicit(rng, sizeof(*rng));
}

#undef BK_ROTR64

#endif /* BK_HASH512_IMPL_H */
