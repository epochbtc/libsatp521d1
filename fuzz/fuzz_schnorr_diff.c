/* libFuzzer target: differential Schnorr verification comparing the public
 * schnorrsig_verify (parsing, challenge, checks) against a direct call of the
 * verification core (satp_schnorr_verify_2d). */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "satp521d1_impl.h"

#define FUZZ_CHECK(cond) do { if (!(cond)) abort(); } while (0)

static SATP_CONTEXT *g_ctx = NULL;

static SATP_CONTEXT *fuzz_ctx(void) {
    if (g_ctx == NULL) {
        g_ctx = SATP_FN(context_create)(SATP_FLAGS_TYPE_CONTEXT);
        FUZZ_CHECK(g_ctx != NULL);
    }
    return g_ctx;
}

static int verify_2d_ref(
    const SATP_CONTEXT *ctx,
    const unsigned char *sig,
    const unsigned char *msg,
    size_t msglen,
    const SATP_PUBKEY *pubkey
) {
    secp256k1_scalar s, e;
    secp256k1_ge pk, rge;
    unsigned char pk_enc[SATP_L];
    int over;

    secp256k1_scalar_set_bytes(&s, sig + SATP_L, &over);
    if (over) {
        return 0;
    }
    if (!secp256k1_eckey_pubkey_parse(&rge, sig, SATP_L)) {
        return 0;
    }
    if (!secp256k1_pubkey_load(ctx, &pk, pubkey)) {
        return 0;
    }
    secp256k1_eckey_pubkey_serialize_compressed(&pk, pk_enc);
    satp_schnorrsig_challenge(secp256k1_get_hash_context(ctx), &e, sig, pk_enc, msg, msglen);
    return satp_schnorr_verify_2d(&rge, &pk, &e, &s);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    SATP_CONTEXT *ctx = fuzz_ctx();

    /* 1. Arbitrary (sig, pk, msg): the API and the core MUST agree. */
    if (size >= 3 * SATP_L) {
        const unsigned char *sig = data;
        const unsigned char *pk_in = data + 2 * SATP_L;
        const unsigned char *msg = data + 3 * SATP_L;
        size_t msglen = size - 3 * SATP_L;
        SATP_PUBKEY pk;

        if (SATP_FN(ec_pubkey_parse)(ctx, &pk, pk_in, SATP_L)) {
            int r_api = SATP_FN(schnorrsig_verify)(ctx, sig, msg, msglen, &pk);
            int r_core = verify_2d_ref(ctx, sig, msg, msglen, &pk);
            FUZZ_CHECK(r_api == r_core);
        }
    }

    /* 2. Valid sign -> both accept, and mutated sigs agree. */
    if (size >= SATP_L + 32 && SATP_FN(ec_seckey_verify)(ctx, data)) {
        SATP_KEYPAIR kp;
        SATP_PUBKEY pk;
        unsigned char sig[2 * SATP_L];
        const unsigned char *aux = data + SATP_L;
        const unsigned char *msg = data + SATP_L + 32;
        size_t msglen = size - (SATP_L + 32);
        SATP_SCHNORRSIG_EXTRAPARAMS ep =
            SATP521D1_SCHNORRSIG_EXTRAPARAMS_INIT;
        ep.ndata = (void *)aux;

        FUZZ_CHECK(SATP_FN(keypair_create)(ctx, &kp, data) == 1);
        FUZZ_CHECK(SATP_FN(keypair_pub)(ctx, &pk, &kp) == 1);
        FUZZ_CHECK(SATP_FN(schnorrsig_sign_custom)(ctx, sig, msg, msglen, &kp, &ep) == 1);
        FUZZ_CHECK(SATP_FN(schnorrsig_verify)(ctx, sig, msg, msglen, &pk) == 1);
        FUZZ_CHECK(verify_2d_ref(ctx, sig, msg, msglen, &pk) == 1);

        /* Perturb R and s and confirm both reject. */
        sig[0] ^= 0x80;
        FUZZ_CHECK(SATP_FN(schnorrsig_verify)(ctx, sig, msg, msglen, &pk) == 0);
        FUZZ_CHECK(verify_2d_ref(ctx, sig, msg, msglen, &pk) == 0);
        sig[0] ^= 0x80;

        sig[2 * SATP_L - 1] ^= 0x01;
        FUZZ_CHECK(SATP_FN(schnorrsig_verify)(ctx, sig, msg, msglen, &pk) == 0);
        FUZZ_CHECK(verify_2d_ref(ctx, sig, msg, msglen, &pk) == 0);
    }

    return 0;
}
