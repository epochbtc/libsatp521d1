/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* Times the main operations of satp521d1 next to bk511 and upstream
 * secp256k1: key generation, ECDSA sign and verify, Schnorr sign and verify
 * (BIP 340 for secp256k1, bip-bk-schnorr for the others) and ECDH. All three
 * libraries are linked into one binary through their public APIs; same
 * compiler, flags and timer. Usage: ops_bench [iters] [rounds]. */

#include "bench_timer.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../include/secp256k1.h"
#include "../../include/secp256k1_ecdh.h"
#include "../../include/secp256k1_extrakeys.h"
#include "../../include/secp256k1_schnorrsig.h"
#include "../include/bk511.h"
#include "../include/bk511_ecdh.h"
#include "../include/bk511_extrakeys.h"
#include "../include/bk511_schnorrsig.h"
#include "../include/satp521d1.h"
#include "../include/satp521d1_ecdh.h"
#include "../include/satp521d1_extrakeys.h"
#include "../include/satp521d1_schnorrsig.h"

#define NKEYS 16
#define NOPS 6
static const char *op_name[NOPS] = {"keygen", "ECDSA sign", "ECDSA verify", "Schnorr sign", "Schnorr verify", "ECDH"};

static int sink;

static void fill(unsigned char *b, size_t n, unsigned int seed) {
    size_t i;
    for (i = 0; i < n; i++) {
        seed = seed * 1103515245u + 12345u;
        b[i] = (unsigned char)(seed >> 16);
    }
}

/* One timing loop: best of `rounds`, ns per operation over NKEYS * iters. */
#define TIME_OP(dst, BODY) do { \
    int r_, j_, i; \
    double best_ = 1e30; \
    for (r_ = 0; r_ < rounds; r_++) { \
        int64_t t0_ = bench_now_ns(); \
        for (j_ = 0; j_ < iters; j_++) { \
            for (i = 0; i < NKEYS; i++) { BODY; } \
        } \
        best_ = bench_min(best_, (double)(bench_now_ns() - t0_) / ((double)iters * NKEYS)); \
    } \
    (dst) = best_; \
} while (0)

/* bk511 and satp521d1 share one API shape; L is the scalar size, M the ECDSA
 * message size. */
#define DEFINE_BK_BENCH(PFX, UPFX, L, M) \
static int bench_##PFX(double *out, int iters, int rounds) { \
    PFX##_context *ctx = PFX##_context_create(UPFX##_CONTEXT_NONE); \
    static unsigned char sk[NKEYS][L], msg[NKEYS][M], sig[NKEYS][2 * L], ssig[NKEYS][2 * L], sh[64]; \
    static PFX##_pubkey pk[NKEYS]; \
    static PFX##_keypair kp[NKEYS]; \
    static PFX##_ecdsa_signature es[NKEYS]; \
    unsigned char seed[32]; \
    int k, ok = 1; \
    fill(seed, 32, 7); \
    if (!PFX##_context_randomize(ctx, seed)) return 0; \
    for (k = 0; k < NKEYS; k++) { \
        fill(sk[k], L, 100 + k); \
        sk[k][0] = 0; \
        fill(msg[k], M, 200 + k); \
        ok &= PFX##_ec_pubkey_create(ctx, &pk[k], sk[k]); \
        ok &= PFX##_keypair_create(ctx, &kp[k], sk[k]); \
        ok &= PFX##_ecdsa_sign(ctx, &es[k], msg[k], sk[k], NULL, NULL); \
        ok &= PFX##_schnorrsig_sign32(ctx, ssig[k], msg[k], &kp[k], NULL); \
        ok &= PFX##_ecdsa_verify(ctx, &es[k], msg[k], &pk[k]); \
        ok &= PFX##_schnorrsig_verify(ctx, ssig[k], msg[k], 32, &pk[k]); \
    } \
    TIME_OP(out[0], { PFX##_pubkey t; sink += PFX##_ec_pubkey_create(ctx, &t, sk[i]); }); \
    TIME_OP(out[1], { PFX##_ecdsa_signature t; sink += PFX##_ecdsa_sign(ctx, &t, msg[i], sk[i], NULL, NULL); }); \
    TIME_OP(out[2], { sink += PFX##_ecdsa_verify(ctx, &es[i], msg[i], &pk[i]); }); \
    TIME_OP(out[3], { sink += PFX##_schnorrsig_sign32(ctx, sig[i], msg[i], &kp[i], NULL); }); \
    TIME_OP(out[4], { sink += PFX##_schnorrsig_verify(ctx, ssig[i], msg[i], 32, &pk[i]); }); \
    TIME_OP(out[5], { sink += PFX##_ecdh(ctx, sh, &pk[(i + 1) % NKEYS], sk[i], NULL, NULL); }); \
    PFX##_context_destroy(ctx); \
    return ok; \
}

DEFINE_BK_BENCH(bk511, BK511, 64, 64)
DEFINE_BK_BENCH(satp521d1, SATP521D1, 66, 64)

static int bench_secp256k1(double *out, int iters, int rounds) {
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    static unsigned char sk[NKEYS][32], msg[NKEYS][32], sig[NKEYS][64], ssig[NKEYS][64], sh[32];
    static secp256k1_pubkey pk[NKEYS];
    static secp256k1_keypair kp[NKEYS];
    static secp256k1_xonly_pubkey xpk[NKEYS];
    static secp256k1_ecdsa_signature es[NKEYS];
    unsigned char seed[32];
    int k, ok = 1;
    fill(seed, 32, 7);
    if (!secp256k1_context_randomize(ctx, seed)) return 0;
    for (k = 0; k < NKEYS; k++) {
        fill(sk[k], 32, 100 + k);
        sk[k][0] &= 0x7f;
        fill(msg[k], 32, 200 + k);
        ok &= secp256k1_ec_pubkey_create(ctx, &pk[k], sk[k]);
        ok &= secp256k1_keypair_create(ctx, &kp[k], sk[k]);
        ok &= secp256k1_keypair_xonly_pub(ctx, &xpk[k], NULL, &kp[k]);
        ok &= secp256k1_ecdsa_sign(ctx, &es[k], msg[k], sk[k], NULL, NULL);
        ok &= secp256k1_schnorrsig_sign32(ctx, ssig[k], msg[k], &kp[k], NULL);
    }
    TIME_OP(out[0], { secp256k1_pubkey t; sink += secp256k1_ec_pubkey_create(ctx, &t, sk[i]); });
    TIME_OP(out[1], { secp256k1_ecdsa_signature t; sink += secp256k1_ecdsa_sign(ctx, &t, msg[i], sk[i], NULL, NULL); });
    TIME_OP(out[2], { sink += secp256k1_ecdsa_verify(ctx, &es[i], msg[i], &pk[i]); });
    TIME_OP(out[3], { sink += secp256k1_schnorrsig_sign32(ctx, sig[i], msg[i], &kp[i], NULL); });
    TIME_OP(out[4], { sink += secp256k1_schnorrsig_verify(ctx, ssig[i], msg[i], 32, &xpk[i]); });
    TIME_OP(out[5], { sink += secp256k1_ecdh(ctx, sh, &pk[(i + 1) % NKEYS], sk[i], NULL, NULL); });
    secp256k1_context_destroy(ctx);
    return ok;
}

int main(int argc, char **argv) {
    double r[3][NOPS];
    static const char *curve[3] = {"secp256k1", "bk511", "satp521d1"};
    int iters = argc > 1 ? atoi(argv[1]) : 20;
    int rounds = argc > 2 ? atoi(argv[2]) : 5;
    int c, o;
    if (iters < 1 || rounds < 1) {
        fprintf(stderr, "Usage: %s [iters] [rounds]\n", argv[0]);
        return 1;
    }
    if (!bench_secp256k1(r[0], iters, rounds) || !bench_bk511(r[1], iters, rounds) ||
        !bench_satp521d1(r[2], iters, rounds)) {
        fprintf(stderr, "SELF-TEST FAILED: timings are not valid\n");
        return 1;
    }
    if (sink != 3 * NOPS * rounds * iters * NKEYS) {
        fprintf(stderr, "SELF-TEST FAILED: an operation returned 0 during timing\n");
        return 1;
    }
    printf("Microseconds per operation (best of %d rounds x %d x %d keys)\n\n", rounds, iters, NKEYS);
    printf("%-16s", "");
    for (c = 0; c < 3; c++) printf(" %12s", curve[c]);
    printf(" %16s\n", "satp/secp");
    for (o = 0; o < NOPS; o++) {
        printf("%-16s", op_name[o]);
        for (c = 0; c < 3; c++) printf(" %12.1f", r[c][o] / 1e3);
        printf(" %16.1f\n", r[2][o] / r[0][o]);
    }
    return 0;
}
