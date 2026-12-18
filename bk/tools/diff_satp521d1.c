/* Differential driver for satp521d1, used by tools/diff_satp521d1.py.
 *
 * Reads one request per line on stdin and writes one answer per line on
 * stdout, all byte strings in lower-case hex:
 *
 *   M <k:66> <P:66>             -> <k*G> <k*P tweak_mul> <k*P ecdh> <k*P recompressed>
 *   E <sk:66> <msg:64> <bit>    -> <sig:132> <recid> <verify> <verify with bit flipped>
 *   S <sk:66> <msg:32> <aux:32> <bit>
 *                               -> <sig:132> <verify> <verify with bit flipped>
 *
 * Points are written compressed (66 bytes). A step the library refuses (a
 * zero or out-of-range scalar, an invalid key) is written as "-". */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "satp521d1.h"
#include "satp521d1_ecdh.h"
#include "satp521d1_recovery.h"
#include "satp521d1_extrakeys.h"
#include "satp521d1_schnorrsig.h"

#define L 66

static int unhex(unsigned char *out, size_t n, const char *s) {
    size_t i;
    if (strlen(s) != 2 * n) return 0;
    for (i = 0; i < n; i++) {
        unsigned int v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) return 0;
        out[i] = (unsigned char)v;
    }
    return 1;
}

static void puthex(const unsigned char *b, size_t n) {
    size_t i;
    putchar(' ');
    for (i = 0; i < n; i++) printf("%02x", b[i]);
}

static void putpk(const satp521d1_context *ctx, const satp521d1_pubkey *pk) {
    unsigned char out[L];
    size_t len = L;
    if (!satp521d1_ec_pubkey_serialize(ctx, out, &len, pk, SATP521D1_EC_COMPRESSED)) abort();
    puthex(out, L);
}

/* ECDH hash that returns the shared point itself, compressed. */
static int ecdh_point(unsigned char *out, const unsigned char *x, const unsigned char *y, void *data) {
    (void)data;
    memcpy(out, x, L);
    out[0] |= (unsigned char)((y[L - 1] & 1) << 7);
    return 1;
}

int main(void) {
    static char line[4096];
    satp521d1_context *ctx = satp521d1_context_create(SATP521D1_CONTEXT_NONE);
    unsigned char seed[32];
    memset(seed, 0x5a, sizeof(seed));
    if (!satp521d1_context_randomize(ctx, seed)) return 1;

    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *tok[6];
        int nt = 0;
        char *p = strtok(line, " \n");
        while (p != NULL && nt < 6) {
            tok[nt++] = p;
            p = strtok(NULL, " \n");
        }
        if (nt == 0) continue;
        if (strcmp(tok[0], "M") == 0 && nt == 3) {
            unsigned char k[L], pin[L], sh[L];
            satp521d1_pubkey pk, q;
            if (!unhex(k, L, tok[1]) || !unhex(pin, L, tok[2])) return 2;
            putchar('M');
            if (satp521d1_ec_pubkey_create(ctx, &q, k)) putpk(ctx, &q); else printf(" -");
            if (!satp521d1_ec_pubkey_parse(ctx, &pk, pin, L)) return 3;
            q = pk;
            if (satp521d1_ec_pubkey_tweak_mul(ctx, &q, k)) putpk(ctx, &q); else printf(" -");
            if (satp521d1_ecdh(ctx, sh, &pk, k, ecdh_point, NULL)) puthex(sh, L); else printf(" -");
            putpk(ctx, &pk);
            putchar('\n');
        } else if (strcmp(tok[0], "E") == 0 && nt == 4) {
            unsigned char sk[L], msg[64], sig[2 * L];
            satp521d1_ecdsa_recoverable_signature rsig;
            satp521d1_ecdsa_signature s;
            satp521d1_pubkey pk;
            int recid, bit = atoi(tok[3]);
            if (!unhex(sk, L, tok[1]) || !unhex(msg, 64, tok[2])) return 2;
            putchar('E');
            if (!satp521d1_ec_pubkey_create(ctx, &pk, sk)) {
                printf(" - - - -\n");
                continue;
            }
            if (!satp521d1_ecdsa_sign_recoverable(ctx, &rsig, msg, sk, NULL, NULL)) abort();
            if (!satp521d1_ecdsa_recoverable_signature_serialize_compact(ctx, sig, &recid, &rsig)) abort();
            puthex(sig, 2 * L);
            printf(" %d", recid);
            if (!satp521d1_ecdsa_signature_parse_compact(ctx, &s, sig)) abort();
            printf(" %d", satp521d1_ecdsa_verify(ctx, &s, msg, &pk));
            sig[(bit >> 3) % (2 * L)] ^= (unsigned char)(1 << (bit & 7));
            printf(" %d\n", satp521d1_ecdsa_signature_parse_compact(ctx, &s, sig) &&
                            satp521d1_ecdsa_verify(ctx, &s, msg, &pk));
        } else if (strcmp(tok[0], "S") == 0 && nt == 5) {
            unsigned char sk[L], msg[32], aux[32], sig[2 * L];
            satp521d1_keypair kp;
            satp521d1_pubkey pk;
            int bit = atoi(tok[4]);
            if (!unhex(sk, L, tok[1]) || !unhex(msg, 32, tok[2]) || !unhex(aux, 32, tok[3])) return 2;
            putchar('S');
            if (!satp521d1_keypair_create(ctx, &kp, sk)) {
                printf(" - - -\n");
                continue;
            }
            if (!satp521d1_keypair_pub(ctx, &pk, &kp)) abort();
            if (!satp521d1_schnorrsig_sign32(ctx, sig, msg, &kp, aux)) abort();
            puthex(sig, 2 * L);
            printf(" %d", satp521d1_schnorrsig_verify(ctx, sig, msg, 32, &pk));
            sig[(bit >> 3) % (2 * L)] ^= (unsigned char)(1 << (bit & 7));
            printf(" %d\n", satp521d1_schnorrsig_verify(ctx, sig, msg, 32, &pk));
        } else {
            return 4;
        }
    }
    satp521d1_context_destroy(ctx);
    return 0;
}
