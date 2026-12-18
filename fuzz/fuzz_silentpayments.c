/* libFuzzer target: Silent Payments label parsing, tampered prevouts_summary
 * rejection, and end-to-end sender/recipient/label scanning for satp521d1. */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "satp521d1_impl.h"

#define FUZZ_CHECK(cond) do { if (!(cond)) abort(); } while (0)

static SATP_CONTEXT *g_ctx = NULL;

static void fuzz_illegal_cb(const char *msg, void *data) {
    (void)msg;
    (void)data;
    abort();
}

static SATP_CONTEXT *fuzz_ctx(void) {
    if (g_ctx == NULL) {
        g_ctx = SATP_FN(context_create)(SATP_FLAGS_TYPE_CONTEXT);
        FUZZ_CHECK(g_ctx != NULL);
        SATP_FN(context_set_illegal_callback)(g_ctx, fuzz_illegal_cb, NULL);
    }
    return g_ctx;
}

struct fuzz_label_ctx {
    SATP_SP_LABEL lbl;
    unsigned char lbl_ser[SATP_L];
    unsigned char tweak[SATP_L];
};

static const unsigned char *fuzz_label_lookup(const unsigned char *label_ser, const void *ctx_ptr) {
    const struct fuzz_label_ctx *lc = (const struct fuzz_label_ctx *)ctx_ptr;
    if (memcmp(label_ser, lc->lbl_ser, SATP_L) == 0) {
        return lc->tweak;
    }
    return NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    SATP_CONTEXT *ctx = fuzz_ctx();

    /* 1. Arbitrary label parse -> serialize roundtrip. */
    if (size >= SATP_L) {
        SATP_SP_LABEL lbl;
        unsigned char ser[SATP_L];
        if (SATP_FN(silentpayments_recipient_label_parse)(ctx, &lbl, data)) {
            FUZZ_CHECK(SATP_FN(silentpayments_recipient_label_serialize)(ctx, ser, &lbl) == 1);
            FUZZ_CHECK(memcmp(ser, data, SATP_L) == 0);
        }
    }

    /* 2. Arbitrary tampered prevouts_summary bytes must never trigger illegal_callback. */
    if (size >= sizeof(SATP_SP_PREVOUTS_SUMMARY) + 2 * SATP_L) {
        SATP_SP_PREVOUTS_SUMMARY bad_sum;
        unsigned char sk_scan[SATP_L], sk_spend[SATP_L];
        SATP_PUBKEY pk_spend;
        const SATP_PUBKEY *tx_outs[1];
        SATP_SP_FOUND_OUTPUT found;
        SATP_SP_FOUND_OUTPUT *founds[1];
        uint32_t n_found = 0;

        memcpy(&bad_sum, data, sizeof(bad_sum));
        memcpy(sk_scan, data + sizeof(bad_sum), SATP_L);
        memcpy(sk_spend, data + sizeof(bad_sum) + SATP_L, SATP_L);
        sk_scan[0] &= (unsigned char)(0x7f >> SATP_SPARE_BITS);
        sk_spend[0] &= (unsigned char)(0x7f >> SATP_SPARE_BITS);
        if (!SATP_FN(ec_seckey_verify)(ctx, sk_scan)) sk_scan[SATP_L - 1] |= 1;
        if (!SATP_FN(ec_seckey_verify)(ctx, sk_spend)) sk_spend[SATP_L - 1] |= 1;
        FUZZ_CHECK(SATP_FN(ec_pubkey_create)(ctx, &pk_spend, sk_spend) == 1);
        tx_outs[0] = &pk_spend;
        founds[0] = &found;
        {
            int scan_ret = SATP_FN(silentpayments_recipient_scan_outputs)(
                ctx, founds, &n_found, tx_outs, 1, sk_scan, &bad_sum, &pk_spend, NULL, NULL);
            (void)scan_ret;
        }
    }

    /* 3. End-to-end sender -> recipient scan with optional label. */
    if (size >= 4 * SATP_L + 37) {
        unsigned char flags = data[0];
        const unsigned char *outpoint36 = data + 1;
        unsigned char sk_a1[SATP_L], sk_a2[SATP_L], sk_scan[SATP_L], sk_spend[SATP_L];
        SATP_PUBKEY pk_a1, pk_a2, pk_scan, pk_spend, pk_labeled_spend;
        SATP_KEYPAIR kp_a1;
        const SATP_KEYPAIR *kps[1];
        const unsigned char *sks[1];
        const SATP_PUBKEY *prev_pks[2];
        SATP_SP_RECIPIENT recs[2];
        const SATP_SP_RECIPIENT *rec_ptrs[2];
        SATP_PUBKEY outs[2];
        SATP_PUBKEY *out_ptrs[2];
        const SATP_PUBKEY *tx_outs[2];
        SATP_SP_PREVOUTS_SUMMARY sum;
        SATP_SP_FOUND_OUTPUT founds[2];
        SATP_SP_FOUND_OUTPUT *found_ptrs[2];
        struct fuzz_label_ctx lctx;
        uint32_t n_found = 0;
        size_t n_recs = (flags & 1) ? 2 : 1;
        int use_label = (flags >> 1) & 1;
        uint32_t m_label = (uint32_t)((flags >> 2) & 3) + 1;
        size_t i;

        memcpy(sk_a1, data + 37, SATP_L);
        memcpy(sk_a2, data + 37 + SATP_L, SATP_L);
        memcpy(sk_scan, data + 37 + 2 * SATP_L, SATP_L);
        memcpy(sk_spend, data + 37 + 3 * SATP_L, SATP_L);
        sk_a1[0] &= (unsigned char)(0x7f >> SATP_SPARE_BITS); sk_a2[0] &= (unsigned char)(0x7f >> SATP_SPARE_BITS); sk_scan[0] &= (unsigned char)(0x7f >> SATP_SPARE_BITS); sk_spend[0] &= (unsigned char)(0x7f >> SATP_SPARE_BITS);
        if (!SATP_FN(ec_seckey_verify)(ctx, sk_a1)) sk_a1[SATP_L - 1] |= 1;
        if (!SATP_FN(ec_seckey_verify)(ctx, sk_a2)) sk_a2[SATP_L - 1] |= 1;
        if (!SATP_FN(ec_seckey_verify)(ctx, sk_scan)) sk_scan[SATP_L - 1] |= 1;
        if (!SATP_FN(ec_seckey_verify)(ctx, sk_spend)) sk_spend[SATP_L - 1] |= 1;

        FUZZ_CHECK(SATP_FN(keypair_create)(ctx, &kp_a1, sk_a1) == 1);
        FUZZ_CHECK(SATP_FN(keypair_pub)(ctx, &pk_a1, &kp_a1) == 1);
        FUZZ_CHECK(SATP_FN(ec_pubkey_create)(ctx, &pk_a2, sk_a2) == 1);
        FUZZ_CHECK(SATP_FN(ec_pubkey_create)(ctx, &pk_scan, sk_scan) == 1);
        FUZZ_CHECK(SATP_FN(ec_pubkey_create)(ctx, &pk_spend, sk_spend) == 1);

        pk_labeled_spend = pk_spend;
        if (use_label) {
            FUZZ_CHECK(SATP_FN(silentpayments_recipient_label_create)(ctx, &lctx.lbl, lctx.tweak, sk_scan, m_label) == 1);
            FUZZ_CHECK(SATP_FN(silentpayments_recipient_label_serialize)(ctx, lctx.lbl_ser, &lctx.lbl) == 1);
            if (!SATP_FN(silentpayments_recipient_create_labeled_spend_pubkey)(ctx, &pk_labeled_spend, &pk_spend, &lctx.lbl)) {
                return 0;
            }
        }

        kps[0] = &kp_a1;
        sks[0] = sk_a2;
        prev_pks[0] = &pk_a1;
        prev_pks[1] = &pk_a2;

        recs[0].scan_pubkey = pk_scan;
        recs[0].spend_pubkey = use_label ? pk_labeled_spend : pk_spend;
        recs[0].index = 0;
        recs[1].scan_pubkey = pk_scan;
        recs[1].spend_pubkey = pk_spend;
        recs[1].index = 1;
        rec_ptrs[0] = &recs[0];
        rec_ptrs[1] = &recs[1];
        out_ptrs[0] = &outs[0];
        out_ptrs[1] = &outs[1];

        if (!SATP_FN(silentpayments_sender_create_outputs)(ctx, out_ptrs, rec_ptrs, n_recs, outpoint36, kps, 1, sks, 1)) {
            return 0;
        }
        FUZZ_CHECK(SATP_FN(silentpayments_recipient_prevouts_summary_create)(ctx, &sum, outpoint36, prev_pks, 2) == 1);
        tx_outs[0] = &outs[0];
        tx_outs[1] = &outs[1];
        found_ptrs[0] = &founds[0];
        found_ptrs[1] = &founds[1];

        FUZZ_CHECK(SATP_FN(silentpayments_recipient_scan_outputs)(
                       ctx, found_ptrs, &n_found, tx_outs, n_recs, sk_scan, &sum, &pk_spend,
                       use_label ? fuzz_label_lookup : NULL,
                       use_label ? &lctx : NULL) == 1);
        FUZZ_CHECK(n_found == (uint32_t)n_recs);

        for (i = 0; i < n_recs; i++) {
            unsigned char derived_sk[SATP_L];
            SATP_PUBKEY derived_pk;
            memcpy(derived_sk, sk_spend, SATP_L);
            /* found.tweak already includes label_tweak when found_with_label == 1. */
            FUZZ_CHECK(SATP_FN(ec_seckey_tweak_add)(ctx, derived_sk, founds[i].tweak) == 1);
            if (founds[i].found_with_label) {
                unsigned char found_lbl_ser[SATP_L];
                FUZZ_CHECK(SATP_FN(silentpayments_recipient_label_serialize)(ctx, found_lbl_ser, &founds[i].label) == 1);
                FUZZ_CHECK(memcmp(found_lbl_ser, lctx.lbl_ser, SATP_L) == 0);
            }
            FUZZ_CHECK(SATP_FN(ec_pubkey_create)(ctx, &derived_pk, derived_sk) == 1);
            FUZZ_CHECK(SATP_FN(ec_pubkey_cmp)(ctx, &derived_pk, &founds[i].output) == 0);
        }
    }

    return 0;
}
