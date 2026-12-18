#!/usr/bin/env python3
"""Independent check of the satp521d1 ECDSA vectors.

This script does not import reference.py. It has its own RFC 6979 section 3.2
generator (written from the RFC text: bits2int, int2octets, bits2octets, the
K/V loop) and its own affine arithmetic on y^2 = x^3 - 3x + b, and:

 1. checks the generator against RFC 6979 appendix A.2.7 (NIST P-521 with
    SHA-512, messages "sample" and "test"): the nonces k, and, when the
    `cryptography` package is installed, r and s computed with OpenSSL's P-521;
 2. recomputes every signing row of bk/vectors/satp521d1-ecdsa.csv (nonce,
    r, s with low-S, DER encoding) and checks every verification row.

    python3 bk/tools/check_rfc6979.py
"""

import csv
import hashlib
import hmac
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# satp521d1 (bk/doc/satp521d1.md).
P = 2**521 - 1
A = P - 3
B = 167884
N = 0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF139745087A83E47635739115A4CCBDAF870D79CD03D9C1A9D91F6E0317D94B809
GX = 4
GY = 0x1E214FA6332BEE91649ACDA7E5669BB3841BCF8BBB6FA1A877B1F8D4A00632852A186DF1DA75C3494C545EB2D6C7AC51F3C6D6F90101D935787B854DCF41E25BB58
ROLEN = 66


# --- RFC 6979 section 2.3 and 3.2 --------------------------------------------

def bits2int(b, qlen):
    v = int.from_bytes(b, "big")
    blen = 8 * len(b)
    if qlen < blen:
        v >>= blen - qlen
    return v


def int2octets(x, rolen):
    return x.to_bytes(rolen, "big")


def bits2octets(b, q, qlen, rolen):
    z1 = bits2int(b, qlen)
    z2 = z1 - q if z1 >= q else z1
    return int2octets(z2, rolen)


def rfc6979_k(q, x, h1, hashfn, extra=b""):
    """Yields the candidates k of section 3.2 step h that lie in [1, q-1]."""
    qlen = q.bit_length()
    rolen = (qlen + 7) // 8
    hlen = hashfn().digest_size
    V = b"\x01" * hlen
    K = b"\x00" * hlen
    seed = int2octets(x, rolen) + bits2octets(h1, q, qlen, rolen) + extra
    K = hmac.new(K, V + b"\x00" + seed, hashfn).digest()
    V = hmac.new(K, V, hashfn).digest()
    K = hmac.new(K, V + b"\x01" + seed, hashfn).digest()
    V = hmac.new(K, V, hashfn).digest()
    while True:
        T = b""
        while len(T) * 8 < qlen:
            V = hmac.new(K, V, hashfn).digest()
            T = T + V
        k = bits2int(T, qlen)
        if 1 <= k <= q - 1:
            yield k
        K = hmac.new(K, V + b"\x00", hashfn).digest()
        V = hmac.new(K, V, hashfn).digest()


# --- Affine arithmetic on satp521d1 -------------------------------------------

def ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        m = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (m * m - x1 - x2) % P
    return (x3, (m * (x1 - x3) - y1) % P)


def ec_mul(k, pt):
    acc = None
    while k:
        if k & 1:
            acc = ec_add(acc, pt)
        pt = ec_add(pt, pt)
        k >>= 1
    return acc


def decompress(b):
    v = int.from_bytes(b, "big")
    odd = v >> 527
    x = v & ((1 << 527) - 1)
    if x >= P:
        return None
    c = (x * x * x + A * x + B) % P
    y = pow(c, (P + 1) // 4, P)
    if y * y % P != c:
        return None
    if (y & 1) != odd:
        y = P - y
    return (x, y)


def der_encode(r, s):
    def one(v):
        b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
        if b[0] >= 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b
    body = one(r) + one(s)
    head = b"\x30" + (bytes([len(body)]) if len(body) < 0x80 else b"\x81" + bytes([len(body)]))
    return head + body


def check_rfc_vectors():
    q = 0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409
    x = 0x0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75CAA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538
    cases = [
        (b"sample",
         0x1DAE2EA071F8110DC26882D4D5EAE0621A3256FC8847FB9022E2B7D28E6F10198B1574FDD03A9053C08A1854A168AA5A57470EC97DD5CE090124EF52A2F7ECBFFD3,
         0x0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F174E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E377FA,
         0x0617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF282623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A67A),
        (b"test",
         0x16200813020EC986863BEDFC1B121F605C1215645018AEA1A7B215A564DE9EB1B38A67AA1128B80CE391C4FB71187654AAA3431027BFC7F395766CA988C964DC56D,
         0x13E99020ABF5CEE7525D16B69B229652AB6BDF2AFFCAEF38773B4B7D08725F10CDB93482FDCC54EDCEE91ECA4166B2A7C6265EF0CE2BD7051B7CEF945BABD47EE6D,
         0x1FBD0013C674AA79CB39849527916CE301C66EA7CE8B80682786AD60F98F7E78A19CA69EFF5C57400E3B3A0AD66CE0978214D13BAF4E9AC60752F7B155E2DE4DCE3),
    ]
    try:
        from cryptography.hazmat.primitives.asymmetric import ec as cec
    except ImportError:
        cec = None
    for msg, k_want, r_want, s_want in cases:
        h1 = hashlib.sha512(msg).digest()
        k = next(rfc6979_k(q, x, h1, hashlib.sha512))
        assert k == k_want, msg
        if cec is not None:
            rx = cec.derive_private_key(k, cec.SECP521R1()).public_key().public_numbers().x
            r = rx % q
            s = pow(k, -1, q) * (bits2int(h1, 521) + x * r) % q
            assert (r, s) == (r_want, s_want), msg
    print("RFC 6979 A.2.7 (P-521, SHA-512): nonces match%s" % ("" if cec is None else ", r and s match (OpenSSL P-521)"))


def check_satp_vectors():
    G = (GX, GY)
    assert (GY * GY - GX**3 - A * GX - B) % P == 0
    path = os.path.join(HERE, "..", "vectors", "satp521d1-ecdsa.csv")
    signed = verified = 0
    for row in csv.DictReader(open(path)):
        pk = bytes.fromhex(row["public key"])
        msg = bytes.fromhex(row["message"])
        sig = bytes.fromhex(row["signature"])
        assert len(msg) == 64
        Q = decompress(pk)
        if row["secret key"]:
            d = int(row["secret key"], 16)
            extra = bytes.fromhex(row["extra data"])
            assert ec_mul(d, G) == Q
            z = int.from_bytes(msg, "big")  # 512 bits < qlen: no truncation
            for k in rfc6979_k(N, d, msg, hashlib.sha512, extra):
                R = ec_mul(k, G)
                r = R[0] % N
                s = pow(k, -1, N) * (z + r * d) % N
                if r and s:
                    break
            recid = (R[1] & 1) | (2 if R[0] >= N else 0)
            if s > N // 2:
                s = N - s
                recid ^= 1
            assert sig == r.to_bytes(ROLEN, "big") + s.to_bytes(ROLEN, "big"), row["index"]
            assert bytes.fromhex(row["der"]) == der_encode(r, s), row["index"]
            assert int(row["recovery id"]) == recid, row["index"]
            signed += 1
        # Verification (low S only).
        r = int.from_bytes(sig[:ROLEN], "big")
        s = int.from_bytes(sig[ROLEN:], "big")
        ok = Q is not None and 1 <= r < N and 1 <= s <= N // 2
        if ok:
            z = int.from_bytes(msg, "big") % N
            w = pow(s, -1, N)
            X = ec_add(ec_mul(z * w % N, G), ec_mul(r * w % N, Q))
            ok = X is not None and X[0] % N == r
        assert ok == (row["verification result"] == "TRUE"), row["index"]
        verified += 1
    print("satp521d1-ecdsa.csv: %d signatures recomputed, %d verification results match" % (signed, verified))


if __name__ == "__main__":
    check_rfc_vectors()
    check_satp_vectors()
