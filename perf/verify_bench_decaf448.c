/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* Times key decoding and Schnorr verification for Decaf448 (bip-decaf448-
 * tapscript draft: bip-bk-schnorr over the RFC 9496 decaf448 group, BIP340
 * tagged SHA-256) using libdecaf for the group and libsecp256k1's public
 * secp256k1_tagged_sha256 for hashing. Self-tests against signatures from
 * perf/gen_decaf448_sigs.py (the draft's Python reference) before timing. */

#include "bench_timer.h"
#include <string.h>

#include <decaf/point_448.h>
#include "secp256k1.h"
#include "decaf448_sigs.h"

void bench_verify_decaf448(struct verify_bench_result *out, int iters, int rounds);

static secp256k1_context *hctx;

/* hash_to_scalar(tag, r || pk || m) with H0 || H1, first 56 bytes, mod 2^446, mod l. */
static void challenge(decaf_448_scalar_t e, const unsigned char *r, const unsigned char *pk, const unsigned char *m) {
    unsigned char in[56 + 56 + 32], h[64];
    static const unsigned char tag0[] = "DECAF448/challenge/0", tag1[] = "DECAF448/challenge/1";
    memcpy(in, r, 56);
    memcpy(in + 56, pk, 56);
    memcpy(in + 112, m, 32);
    if (!secp256k1_tagged_sha256(hctx, h, tag0, sizeof(tag0) - 1, in, sizeof(in)) ||
        !secp256k1_tagged_sha256(hctx, h + 32, tag1, sizeof(tag1) - 1, in, sizeof(in))) {
        abort();
    }
    h[55] &= 0x3f; /* little-endian: clear bits 446 and 447 */
    decaf_448_scalar_decode_long(e, h, 56);
}

static int parse_pk(decaf_448_point_t P, const unsigned char *pk) {
    return decaf_448_point_decode(P, pk, DECAF_FALSE) == DECAF_SUCCESS;
}

static int verify(const unsigned char *sig, const unsigned char *m, const unsigned char *pk, const decaf_448_point_t P) {
    decaf_448_scalar_t s, e, ne;
    decaf_448_point_t R;
    unsigned char enc[56];
    if (decaf_448_scalar_decode(s, sig + 56) != DECAF_SUCCESS) return 0; /* s >= l */
    challenge(e, sig, pk, m);
    decaf_448_scalar_sub(ne, decaf_448_scalar_zero, e);
    decaf_448_base_double_scalarmul_non_secret(R, s, P, ne);
    if (decaf_448_point_eq(R, decaf_448_point_identity)) return 0;
    decaf_448_point_encode(enc, R);
    return memcmp(enc, sig, 56) == 0;
}

void bench_verify_decaf448(struct verify_bench_result *out, int iters, int rounds) {
    static decaf_448_point_t keys[DECAF_BENCH_COUNT];
    int i, j, k, sink = 0;
    unsigned char bad[112];

    hctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    out->ok = 1;
    for (i = 0; i < DECAF_BENCH_COUNT; i++) {
        if (!parse_pk(keys[i], decaf_bench[i].pk) || !verify(decaf_bench[i].sig, decaf_bench[i].msg, decaf_bench[i].pk, keys[i])) out->ok = 0;
        memcpy(bad, decaf_bench[i].sig, 112);
        bad[111] ^= 1;
        if (verify(bad, decaf_bench[i].msg, decaf_bench[i].pk, keys[i])) out->ok = 0;
        memcpy(bad, decaf_bench[i].sig, 112);
        bad[0] ^= 2;
        if (verify(bad, decaf_bench[i].msg, decaf_bench[i].pk, keys[i])) out->ok = 0;
    }
    out->parse_ns = out->verify_ns = out->both_ns = 1e30;
    for (k = 0; k < rounds; k++) {
        int64_t t0, t1, t2, t3;
        decaf_448_point_t tmp;
        t0 = bench_now_ns();
        for (j = 0; j < iters; j++) {
            for (i = 0; i < DECAF_BENCH_COUNT; i++) sink += parse_pk(tmp, decaf_bench[i].pk);
        }
        t1 = bench_now_ns();
        for (j = 0; j < iters; j++) {
            for (i = 0; i < DECAF_BENCH_COUNT; i++) sink += verify(decaf_bench[i].sig, decaf_bench[i].msg, decaf_bench[i].pk, keys[i]);
        }
        t2 = bench_now_ns();
        for (j = 0; j < iters; j++) {
            for (i = 0; i < DECAF_BENCH_COUNT; i++) {
                sink += parse_pk(tmp, decaf_bench[i].pk);
                sink += verify(decaf_bench[i].sig, decaf_bench[i].msg, decaf_bench[i].pk, tmp);
            }
        }
        t3 = bench_now_ns();
        out->parse_ns = bench_min(out->parse_ns, (double)(t1 - t0) / ((double)iters * DECAF_BENCH_COUNT));
        out->verify_ns = bench_min(out->verify_ns, (double)(t2 - t1) / ((double)iters * DECAF_BENCH_COUNT));
        out->both_ns = bench_min(out->both_ns, (double)(t3 - t2) / ((double)iters * DECAF_BENCH_COUNT));
    }
    if (sink != rounds * iters * DECAF_BENCH_COUNT * 4) out->ok = 0;
    secp256k1_context_destroy(hctx);
}
