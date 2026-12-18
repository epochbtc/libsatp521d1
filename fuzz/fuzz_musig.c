/* libFuzzer target: MuSig2 parsing (pubnonce, aggnonce, partial_sig), key
 * aggregation, tweaking, nonce generation/aggregation/processing, partial
 * signing/verification, and final signature aggregation for satp521d1. */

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

    /* 1. Arbitrary parser roundtrips for pubnonce, aggnonce, and partial_sig. */
    if (size >= 2 * SATP_L) {
        SATP_MUSIG_PUBNONCE pn;
        SATP_MUSIG_AGGNONCE an;
        unsigned char out[2 * SATP_L];
        if (SATP_FN(musig_pubnonce_parse)(ctx, &pn, data)) {
            FUZZ_CHECK(SATP_FN(musig_pubnonce_serialize)(ctx, out, &pn) == 1);
            FUZZ_CHECK(memcmp(out, data, 2 * SATP_L) == 0);
        }
        if (SATP_FN(musig_aggnonce_parse)(ctx, &an, data)) {
            FUZZ_CHECK(SATP_FN(musig_aggnonce_serialize)(ctx, out, &an) == 1);
            FUZZ_CHECK(memcmp(out, data, 2 * SATP_L) == 0);
        }
    }
    if (size >= SATP_L) {
        SATP_MUSIG_PARTIAL_SIG ps;
        unsigned char out[SATP_L];
        if (SATP_FN(musig_partial_sig_parse)(ctx, &ps, data)) {
            FUZZ_CHECK(SATP_FN(musig_partial_sig_serialize)(ctx, out, &ps) == 1);
            FUZZ_CHECK(memcmp(out, data, SATP_L) == 0);
        }
    }

    /* 2. Full 2-to-3 signer MuSig2 session driven by fuzz entropy. */
    if (size >= 4 * SATP_L + 33) {
        unsigned int n_signers = (data[0] & 1U) ? 3U : 2U;
        int do_tweak = (data[0] >> 1) & 1;
        int dup_key = (data[0] >> 2) & 1;
        const unsigned char *msg32 = data + 1;
        const unsigned char *base = data + 33;
        SATP_KEYPAIR kps[3];
        SATP_PUBKEY pks[3], agg_pk;
        const SATP_PUBKEY *pk_ptrs[3];
        SATP_MUSIG_KEYAGG_CACHE cache;
        SATP_MUSIG_SECNONCE secnonces[3];
        SATP_MUSIG_PUBNONCE pubnonces[3];
        const SATP_MUSIG_PUBNONCE *pn_ptrs[3];
        SATP_MUSIG_AGGNONCE aggnonce;
        SATP_MUSIG_SESSION session;
        SATP_MUSIG_PARTIAL_SIG psigs[3];
        const SATP_MUSIG_PARTIAL_SIG *psig_ptrs[3];
        unsigned char sks[3][SATP_L];
        unsigned char sig[2 * SATP_L];
        unsigned int i;

        for (i = 0; i < n_signers; i++) {
            if (dup_key && i == 1) {
                memcpy(sks[1], sks[0], SATP_L);
            } else {
                memcpy(sks[i], base + (i % 2) * SATP_L, SATP_L);
                if (i == 2) {
                    sks[2][SATP_L - 1] ^= 0x55;
                }
            }
            sks[i][0] &= (unsigned char)(0x7f >> SATP_SPARE_BITS);
            if (!SATP_FN(ec_seckey_verify)(ctx, sks[i])) {
                sks[i][SATP_L - 1] |= 1;
            }
            FUZZ_CHECK(SATP_FN(keypair_create)(ctx, &kps[i], sks[i]) == 1);
            FUZZ_CHECK(SATP_FN(keypair_pub)(ctx, &pks[i], &kps[i]) == 1);
            pk_ptrs[i] = &pks[i];
        }

        if (!SATP_FN(musig_pubkey_agg)(ctx, &agg_pk, &cache, pk_ptrs, n_signers)) {
            return 0;
        }
        if (do_tweak) {
            unsigned char tw[SATP_L];
            memcpy(tw, base + 2 * SATP_L, SATP_L);
            tw[0] &= (unsigned char)(0x7f >> SATP_SPARE_BITS);
            if (SATP_FN(ec_seckey_verify)(ctx, tw)) {
                if (!SATP_FN(musig_pubkey_ec_tweak_add)(ctx, &agg_pk, &cache, tw)) {
                    return 0;
                }
            }
        }

        for (i = 0; i < n_signers; i++) {
            unsigned char secrand[SATP_L];
            unsigned char pn_ser[2 * SATP_L];
            memcpy(secrand, base + 3 * SATP_L, SATP_L);
            secrand[0] ^= (unsigned char)(i + 1);
            FUZZ_CHECK(SATP_FN(musig_nonce_gen)(ctx, &secnonces[i], &pubnonces[i], secrand,
                                              sks[i], &pks[i], msg32, &cache, NULL) == 1);
            FUZZ_CHECK(SATP_FN(musig_pubnonce_serialize)(ctx, pn_ser, &pubnonces[i]) == 1);
            FUZZ_CHECK(SATP_FN(musig_pubnonce_parse)(ctx, &pubnonces[i], pn_ser) == 1);
            pn_ptrs[i] = &pubnonces[i];
        }

        FUZZ_CHECK(SATP_FN(musig_nonce_agg)(ctx, &aggnonce, pn_ptrs, n_signers) == 1);
        {
            unsigned char an_ser[2 * SATP_L];
            FUZZ_CHECK(SATP_FN(musig_aggnonce_serialize)(ctx, an_ser, &aggnonce) == 1);
            FUZZ_CHECK(SATP_FN(musig_aggnonce_parse)(ctx, &aggnonce, an_ser) == 1);
        }
        FUZZ_CHECK(SATP_FN(musig_nonce_process)(ctx, &session, &aggnonce, msg32, &cache) == 1);

        for (i = 0; i < n_signers; i++) {
            unsigned char ps_ser[SATP_L];
            FUZZ_CHECK(SATP_FN(musig_partial_sign)(ctx, &psigs[i], &secnonces[i], &kps[i], &cache, &session) == 1);
            FUZZ_CHECK(SATP_FN(musig_partial_sig_serialize)(ctx, ps_ser, &psigs[i]) == 1);
            FUZZ_CHECK(SATP_FN(musig_partial_sig_parse)(ctx, &psigs[i], ps_ser) == 1);
            FUZZ_CHECK(SATP_FN(musig_partial_sig_verify)(ctx, &psigs[i], &pubnonces[i], &pks[i], &cache, &session) == 1);
            psig_ptrs[i] = &psigs[i];
        }

        FUZZ_CHECK(SATP_FN(musig_partial_sig_agg)(ctx, sig, &session, psig_ptrs, n_signers) == 1);
        FUZZ_CHECK(SATP_FN(schnorrsig_verify)(ctx, sig, msg32, 32, &agg_pk) == 1);
    }

    return 0;
}
