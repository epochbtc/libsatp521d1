/* libFuzzer target: DER, compact, and recoverable ECDSA signature parsing,
 * normalization, signing, recovery, and verification for satp521d1. */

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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    SATP_CONTEXT *ctx = fuzz_ctx();
    SATP_ECDSA_SIGNATURE sig, sig2, norm;
    unsigned char der[2 * SATP_L + 16];
    unsigned char compact[2 * SATP_L];
    unsigned char msg[SATP_L];
    size_t derlen;

    /* 1. Arbitrary DER parse -> serialize -> re-parse -> normalize roundtrip. */
    if (SATP_FN(ecdsa_signature_parse_der)(ctx, &sig, data, size)) {
        int was_high;
        derlen = sizeof(der);
        FUZZ_CHECK(SATP_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig) == 1);
        FUZZ_CHECK(SATP_FN(ecdsa_signature_parse_der)(ctx, &sig2, der, derlen) == 1);
        FUZZ_CHECK(memcmp(&sig, &sig2, sizeof(sig)) == 0);

        FUZZ_CHECK(SATP_FN(ecdsa_signature_serialize_compact)(ctx, compact, &sig) == 1);
        FUZZ_CHECK(SATP_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 1);
        FUZZ_CHECK(memcmp(&sig, &sig2, sizeof(sig)) == 0);

        was_high = SATP_FN(ecdsa_signature_normalize)(ctx, &norm, &sig);
        FUZZ_CHECK(SATP_FN(ecdsa_signature_normalize)(ctx, NULL, &norm) == 0);
        if (!was_high) {
            FUZZ_CHECK(memcmp(&sig, &norm, sizeof(sig)) == 0);
        }
    }

    /* 2. Compact parse + verify against arbitrary pubkey and message. */
    if (size >= 2 * SATP_L) {
        if (SATP_FN(ecdsa_signature_parse_compact)(ctx, &sig, data)) {
            FUZZ_CHECK(SATP_FN(ecdsa_signature_serialize_compact)(ctx, compact, &sig) == 1);
            FUZZ_CHECK(memcmp(compact, data, 2 * SATP_L) == 0);
            derlen = sizeof(der);
            FUZZ_CHECK(SATP_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig) == 1);
            FUZZ_CHECK(SATP_FN(ecdsa_signature_parse_der)(ctx, &sig2, der, derlen) == 1);
            FUZZ_CHECK(memcmp(&sig, &sig2, sizeof(sig)) == 0);

            if (size >= 4 * SATP_L) {
                SATP_PUBKEY pk;
                if (SATP_FN(ec_pubkey_parse)(ctx, &pk, data + 2 * SATP_L, SATP_L)) {
                    int was_high = SATP_FN(ecdsa_signature_normalize)(ctx, &norm, &sig);
                    int v_raw = SATP_FN(ecdsa_verify)(ctx, &sig, data + 3 * SATP_L, &pk);
                    int v_norm = SATP_FN(ecdsa_verify)(ctx, &norm, data + 3 * SATP_L, &pk);
                    if (was_high) {
                        FUZZ_CHECK(v_raw == 0);
                    } else {
                        FUZZ_CHECK(v_raw == v_norm);
                    }
                }
            }
        }
    }

    /* 3. Sign -> DER/compact/recovery roundtrip when fuzz bytes give a valid seckey. */
    if (size >= 2 * SATP_L && SATP_FN(ec_seckey_verify)(ctx, data)) {
        SATP_PUBKEY pk;
        memcpy(msg, data + SATP_L, SATP_L);
        FUZZ_CHECK(SATP_FN(ec_pubkey_create)(ctx, &pk, data) == 1);
        FUZZ_CHECK(SATP_FN(ecdsa_sign)(ctx, &sig, msg, data, NULL, NULL) == 1);
        FUZZ_CHECK(SATP_FN(ecdsa_verify)(ctx, &sig, msg, &pk) == 1);

        derlen = sizeof(der);
        FUZZ_CHECK(SATP_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig) == 1);
        FUZZ_CHECK(SATP_FN(ecdsa_signature_parse_der)(ctx, &sig2, der, derlen) == 1);
        FUZZ_CHECK(SATP_FN(ecdsa_verify)(ctx, &sig2, msg, &pk) == 1);

#ifdef ENABLE_MODULE_RECOVERY
        {
            SATP_ECDSA_RECOVERABLE_SIGNATURE rsig, rsig2;
            SATP_PUBKEY rec_pk;
            int recid = -1, recid2 = -1;
            FUZZ_CHECK(SATP_FN(ecdsa_sign_recoverable)(ctx, &rsig, msg, data, NULL, NULL) == 1);
            FUZZ_CHECK(SATP_FN(ecdsa_recoverable_signature_serialize_compact)(ctx, compact, &recid, &rsig) == 1);
            FUZZ_CHECK(recid >= 0 && recid <= 3);
            FUZZ_CHECK(SATP_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact, recid) == 1);
            FUZZ_CHECK(SATP_FN(ecdsa_recoverable_signature_serialize_compact)(ctx, compact, &recid2, &rsig2) == 1);
            FUZZ_CHECK(recid == recid2);
            FUZZ_CHECK(SATP_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, msg) == 1);
            FUZZ_CHECK(SATP_FN(ec_pubkey_cmp)(ctx, &pk, &rec_pk) == 0);
        }
#endif
    }

#ifdef ENABLE_MODULE_RECOVERY
    /* 4. Arbitrary recoverable signature parse + recover. */
    if (size >= 3 * SATP_L + 1) {
        SATP_ECDSA_RECOVERABLE_SIGNATURE rsig;
        int recid = data[2 * SATP_L] & 3;
        if (SATP_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig, data, recid)) {
            SATP_PUBKEY rec_pk;
            if (SATP_FN(ecdsa_recover)(ctx, &rec_pk, &rsig, data + 2 * SATP_L + 1)) {
                SATP_ECDSA_SIGNATURE conv;
                FUZZ_CHECK(SATP_FN(ecdsa_recoverable_signature_convert)(ctx, &conv, &rsig) == 1);
                SATP_FN(ecdsa_signature_normalize)(ctx, &conv, &conv);
                FUZZ_CHECK(SATP_FN(ecdsa_verify)(ctx, &conv, data + 2 * SATP_L + 1, &rec_pk) == 1);
            }
        }
    }
#endif

    return 0;
}
