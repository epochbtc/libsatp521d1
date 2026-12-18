/* Link test: the libsatp521d1 static archive links cleanly through its
 * public API, core and all optional modules, and every public header compiles
 * in strict C89 and in C++ alongside secp256k1.h (with -DTEST_LINK_SECP256K1
 * also linked against upstream libsecp256k1, so the prefixes do not clash). */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "secp256k1.h"
#include "satp521d1.h"
#include "satp521d1_preallocated.h"
#include "satp521d1_ecdh.h"
#include "satp521d1_recovery.h"
#include "satp521d1_extrakeys.h"
#include "satp521d1_schnorrsig.h"
#include "satp521d1_musig.h"
#include "satp521d1_silentpayments.h"

#define DEFINE_CURVE_LINK_CHECK(PFX, UPFX, L, MASK) \
static int check_##PFX(void) { \
    unsigned char sk[L], sk2[L], msg[L], msg32[32], aux32[32]; \
    PFX##_context *ctx = NULL; \
    PFX##_context *pctx = NULL; \
    void *prebuf = NULL; \
    size_t presz; \
    PFX##_pubkey pk, pk2; \
    PFX##_ecdsa_signature sig; \
    int ok = 0; \
    size_t i; \
    for (i = 0; i < L; i++) { \
        sk[i] = (unsigned char)(i * 13 + 5); \
        sk2[i] = (unsigned char)(i * 17 + 9); \
        msg[i] = (unsigned char)(i * 23 + 11); \
    } \
    sk[0] &= MASK; \
    sk2[0] &= MASK; \
    for (i = 0; i < 32; i++) { \
        msg32[i] = (unsigned char)(i * 7 + 3); \
        aux32[i] = (unsigned char)(i * 19 + 1); \
    } \
    PFX##_selftest(); \
    ctx = PFX##_context_create(UPFX##_CONTEXT_NONE); \
    if (ctx == NULL) goto done; \
    /* Preallocated module (always built into core archive). */ \
    presz = PFX##_context_preallocated_size(UPFX##_CONTEXT_NONE); \
    prebuf = malloc(presz); \
    if (prebuf == NULL) goto done; \
    pctx = PFX##_context_preallocated_create(prebuf, UPFX##_CONTEXT_NONE); \
    if (pctx == NULL) goto done; \
    /* Core keys + ECDSA. */ \
    if (!PFX##_ec_pubkey_create(pctx, &pk, sk) || \
        !PFX##_ec_pubkey_create(ctx, &pk2, sk2) || \
        !PFX##_ecdsa_sign(ctx, &sig, msg, sk, NULL, NULL) || \
        !PFX##_ecdsa_verify(pctx, &sig, msg, &pk)) { \
        goto done; \
    } \
    /* Optional modules (exercised whenever compiled into the archive). */ \
    do { \
        (void)pk2; (void)msg32; (void)aux32; \
    } while (0); \
    ok = 1; \
done: \
    if (pctx != NULL) PFX##_context_preallocated_destroy(pctx); \
    free(prebuf); \
    if (ctx != NULL) PFX##_context_destroy(ctx); \
    return ok; \
}

DEFINE_CURVE_LINK_CHECK(satp521d1, SATP521D1, 66, 0x00)

static int check_optional_modules_521(void) {
    unsigned char sk[66], sk2[66], msg[66], msg32[32], aux32[32];
    satp521d1_context *ctx;
    satp521d1_pubkey pk, pk2;
    size_t i;
    int ok = 0;

    for (i = 0; i < 66; i++) {
        sk[i] = (unsigned char)(i * 13 + 5);
        sk2[i] = (unsigned char)(i * 17 + 9);
        msg[i] = (unsigned char)(i * 23 + 11);
    }
    sk[0] = 0;
    sk2[0] = 1;
    for (i = 0; i < 32; i++) {
        msg32[i] = (unsigned char)(i * 7 + 3);
        aux32[i] = (unsigned char)(i * 19 + 1);
    }

    ctx = satp521d1_context_create(SATP521D1_CONTEXT_NONE);
    if (ctx == NULL) return 0;
    if (!satp521d1_ec_pubkey_create(ctx, &pk, sk) ||
        !satp521d1_ec_pubkey_create(ctx, &pk2, sk2)) {
        goto done;
    }
    (void)msg; (void)msg32; (void)aux32;

#ifdef ENABLE_MODULE_ECDH
    {
        unsigned char sec[64];
        if (!satp521d1_ecdh(ctx, sec, &pk2, sk, NULL, NULL)) goto done;
    }
#endif
#ifdef ENABLE_MODULE_RECOVERY
    {
        satp521d1_ecdsa_recoverable_signature rsig;
        satp521d1_pubkey rec_pk;
        if (!satp521d1_ecdsa_sign_recoverable(ctx, &rsig, msg, sk, NULL, NULL) ||
            !satp521d1_ecdsa_recover(ctx, &rec_pk, &rsig, msg) ||
            satp521d1_ec_pubkey_cmp(ctx, &rec_pk, &pk) != 0) {
            goto done;
        }
    }
#endif
#ifdef ENABLE_MODULE_EXTRAKEYS
    {
        satp521d1_keypair kp;
        satp521d1_pubkey kpk;
        if (!satp521d1_keypair_create(ctx, &kp, sk) ||
            !satp521d1_keypair_pub(ctx, &kpk, &kp) ||
            satp521d1_ec_pubkey_cmp(ctx, &kpk, &pk) != 0) {
            goto done;
        }
#ifdef ENABLE_MODULE_SCHNORRSIG
        {
            unsigned char ssig[132];
            if (!satp521d1_schnorrsig_sign32(ctx, ssig, msg32, &kp, aux32) ||
                !satp521d1_schnorrsig_verify(ctx, ssig, msg32, 32, &kpk)) {
                goto done;
            }
        }
#endif
#ifdef ENABLE_MODULE_MUSIG
        {
            const satp521d1_pubkey *pks[2];
            satp521d1_pubkey agg_pk;
            satp521d1_musig_keyagg_cache cache;
            satp521d1_musig_secnonce sn[2];
            satp521d1_musig_pubnonce pn[2];
            const satp521d1_musig_pubnonce *pns[2];
            satp521d1_musig_aggnonce an;
            satp521d1_musig_session sess;
            satp521d1_musig_partial_sig ps[2];
            const satp521d1_musig_partial_sig *pss[2];
            satp521d1_keypair kp2;
            unsigned char msig[132];
            if (!satp521d1_keypair_create(ctx, &kp2, sk2)) goto done;
            pks[0] = &pk; pks[1] = &pk2;
            pns[0] = &pn[0]; pns[1] = &pn[1];
            pss[0] = &ps[0]; pss[1] = &ps[1];
            if (!satp521d1_musig_pubkey_agg(ctx, &agg_pk, &cache, pks, 2) ||
                !satp521d1_musig_nonce_gen_counter(ctx, &sn[0], &pn[0], 1, &kp, msg32, &cache, NULL) ||
                !satp521d1_musig_nonce_gen_counter(ctx, &sn[1], &pn[1], 2, &kp2, msg32, &cache, NULL) ||
                !satp521d1_musig_nonce_agg(ctx, &an, pns, 2) ||
                !satp521d1_musig_nonce_process(ctx, &sess, &an, msg32, &cache) ||
                !satp521d1_musig_partial_sign(ctx, &ps[0], &sn[0], &kp, &cache, &sess) ||
                !satp521d1_musig_partial_sign(ctx, &ps[1], &sn[1], &kp2, &cache, &sess) ||
                !satp521d1_musig_partial_sig_verify(ctx, &ps[0], &pn[0], &pk, &cache, &sess) ||
                !satp521d1_musig_partial_sig_agg(ctx, msig, &sess, pss, 2) ||
                !satp521d1_schnorrsig_verify(ctx, msig, msg32, 32, &agg_pk)) {
                goto done;
            }
        }
#endif
    }
#endif
#ifdef ENABLE_MODULE_SILENTPAYMENTS
    {
        unsigned char op36[36];
        satp521d1_silentpayments_recipient rec;
        const satp521d1_silentpayments_recipient *recs[1];
        satp521d1_pubkey out, *outs[1];
        const unsigned char *sks[1];
        const satp521d1_pubkey *prevs[1], *txo[1];
        satp521d1_silentpayments_prevouts_summary sum;
        satp521d1_silentpayments_found_output fo, *fos[1];
        uint32_t nf = 0;
        memset(op36, 0x42, sizeof(op36));
        rec.scan_pubkey = pk2; rec.spend_pubkey = pk; rec.index = 0;
        recs[0] = &rec; outs[0] = &out; sks[0] = sk; prevs[0] = &pk; fos[0] = &fo;
        if (!satp521d1_silentpayments_sender_create_outputs(ctx, outs, recs, 1, op36, NULL, 0, sks, 1) ||
            !satp521d1_silentpayments_recipient_prevouts_summary_create(ctx, &sum, op36, prevs, 1)) {
            goto done;
        }
        txo[0] = &out;
        if (!satp521d1_silentpayments_recipient_scan_outputs(ctx, fos, &nf, txo, 1, sk2, &sum, &pk, NULL, NULL) ||
            nf != 1) {
            goto done;
        }
    }
#endif
    ok = 1;
done:
    satp521d1_context_destroy(ctx);
    return ok;
}

int main(void) {
#ifdef TEST_LINK_SECP256K1
    secp256k1_selftest();
#endif
    if (!check_satp521d1() || !check_optional_modules_521()) {
        fprintf(stderr, "test_link: satp521d1 archive check failed\n");
        return 1;
    }
    printf("test_link: satp521d1 static archive link test passed\n");
    return 0;
}
