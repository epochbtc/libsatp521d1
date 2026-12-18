#!/usr/bin/env python3
"""Generate the satp521d1 test vectors from reference.py:

    bk/vectors/satp521d1-schnorr.csv   bip-bk-schnorr signatures (same columns
                                       as the bip-bk-schnorr vectors)
    bk/vectors/satp521d1-ecdsa.csv     ECDSA with RFC 6979 (HMAC-SHA512) nonces

Every expected value comes from reference.py (Python integers and hashlib).
The C tests read the vectors through gen_sigdata.py and gen_moduledata.py.
Run from anywhere; the output is deterministic:

    python3 bk/tools/gen_satp521d1_vectors.py
"""

import csv
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reference as ref  # noqa: E402

C = ref.SATP521D1
L = C.size
OUT = os.path.join(HERE, "..", "vectors")


def hx(b):
    return b.hex().upper()


def ib(v):
    return v.to_bytes(L, "big")


def schnorr_rows():
    rng = random.Random(0x5A7521D1)
    rows = []

    def add_sign(sk, aux, msg, comment):
        pk = ref.pubkey_gen(C, ib(sk))
        sig = ref.sign(C, msg, ib(sk), aux)
        assert ref.verify(C, msg, pk, sig)
        rows.append([ib(sk), pk, aux, msg, sig, True, comment])
        return pk, sig

    add_sign(3, bytes(32), bytes(32), "secret key 3, zero aux, 32-byte zero message")
    pk1, sig1 = add_sign(rng.randrange(1, C.n), rng.randbytes(32), rng.randbytes(32), "random key, 32-byte message")
    msg1 = rows[-1][3]
    add_sign(C.n - 1, rng.randbytes(32), b"", "secret key n-1, empty message")
    add_sign(rng.randrange(1, C.n), rng.randbytes(32), rng.randbytes(1), "1-byte message")
    add_sign(rng.randrange(1, C.n), rng.randbytes(32), rng.randbytes(64), "64-byte message")
    add_sign(rng.randrange(1, C.n), rng.randbytes(32), rng.randbytes(100), "100-byte message")
    add_sign(rng.randrange(1, C.n), rng.randbytes(32), rng.randbytes(200), "200-byte message (two SHA-512 blocks)")
    add_sign(1, rng.randbytes(32), rng.randbytes(32), "secret key 1 (public key G)")
    add_sign((C.n - 1) // 2, rng.randbytes(32), rng.randbytes(32), "secret key (n-1)/2")
    add_sign(2**520, rng.randbytes(32), rng.randbytes(32), "secret key 2^520")

    def add_verify(pk, msg, sig, comment):
        ok = ref.verify(C, msg, pk, sig)
        assert not ok, comment
        rows.append([b"", pk, b"", msg, sig, False, comment])

    r1, s1 = sig1[:L], sig1[L:]
    add_verify(bytes([pk1[0] ^ 0x80]) + pk1[1:], msg1, sig1, "public key parity bit flipped")
    add_verify(ib(C.p), msg1, sig1, "public key x = p (not a field element)")
    for x in range(4):
        add_verify(ib(x), msg1, sig1, "public key x = %d (not on the curve)" % x)
    for bit in range(1, 7):
        bad = bytes([pk1[0] | (1 << bit)]) + pk1[1:]
        add_verify(bad, msg1, sig1, "public key with spare bit %d of byte 0 set" % bit)
    add_verify(pk1, msg1[:-1] + bytes([msg1[-1] ^ 1]), sig1, "message altered")
    add_verify(pk1, msg1, bytes([r1[0] ^ 0x80]) + r1[1:] + s1, "R parity bit flipped")
    # An x below p with no point on the curve.
    x = 5
    while ref.decode_point(C, ib(x)) is not None:
        x += 1
    add_verify(pk1, msg1, ib(x) + s1, "R x not on the curve")
    add_verify(pk1, msg1, ib(C.p) + s1, "R x = p")
    for bit in (1, 6):
        add_verify(pk1, msg1, bytes([r1[0] | (1 << bit)]) + r1[1:] + s1, "R with spare bit %d of byte 0 set" % bit)
    s = int.from_bytes(s1, "big")
    add_verify(pk1, msg1, r1 + ib(s + C.n), "s + n (same s mod n)")
    add_verify(pk1, msg1, r1 + ib(C.n), "s = n")
    add_verify(pk1, msg1, r1 + ib(s | (1 << 527)), "s with a spare bit set")
    add_verify(pk1, msg1, sig1[:-1], "signature one byte short")
    # R' = s*G - e*P at infinity: pick s = e*d with any encoded R.
    d = 7
    pk = ref.pubkey_gen(C, ib(d))
    r = ref.encode_point(C, ref.point_mul(C, ref.G(C), 11))
    e = ref.challenge(C, r, pk, msg1)
    add_verify(pk, msg1, r + ib(e * d % C.n), "R' at infinity (r = 11G, s = e*d)")
    return rows


def ecdsa_recid(d, msg, sig):
    """Recovery id of a low-S signature made by reference.ecdsa_sign."""
    r = int.from_bytes(sig[:L], "big")
    s = int.from_bytes(sig[L:], "big")
    z = ref.bits2int(C, msg) % C.n
    P = ref.point_mul(C, ref.G(C), d)
    for recid in range(4):
        x = r + (C.n if recid & 2 else 0)
        if x >= C.p:
            continue
        enc = ref.bytes_from_int(C, x | ((recid & 1) << (8 * L - 1)))
        R = ref.decode_point(C, enc)
        if R is None:
            continue
        rinv = pow(r, -1, C.n)
        Q = ref.point_add(C, ref.point_mul(C, R, s * rinv % C.n), ref.point_mul(C, ref.G(C), (-z * rinv) % C.n))
        if Q == P:
            return recid
    raise AssertionError("no recovery id")


def der(sig):
    def enc_int(v):
        b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b
    body = enc_int(int.from_bytes(sig[:L], "big")) + enc_int(int.from_bytes(sig[L:], "big"))
    if len(body) < 128:
        return b"\x30" + bytes([len(body)]) + body
    return b"\x30\x81" + bytes([len(body)]) + body


def ecdsa_rows():
    rng = random.Random(0xEC521D1)
    rows = []

    def add_sign(d, msg, extra, comment):
        sig = ref.ecdsa_sign(C, msg, ib(d), extra)
        pk = ref.pubkey_gen(C, ib(d))
        recid = ecdsa_recid(d, msg, sig)
        rows.append([ib(d), pk, msg, extra, sig, der(sig), str(recid), True, comment])
        return pk, sig

    add_sign(1, bytes(64), b"", "secret key 1, zero message")
    pk1, sig1 = add_sign(rng.randrange(1, C.n), rng.randbytes(64), b"", "random key")
    msg1 = rows[-1][2]
    add_sign(C.n - 1, b"\xff" * 64, b"", "secret key n-1, all-ones message")
    add_sign(rng.randrange(1, C.n), rng.randbytes(64), rng.randbytes(32), "random key, 32 bytes of extra data")
    add_sign(2**520, rng.randbytes(64), b"", "secret key 2^520")
    add_sign((C.n - 1) // 2, rng.randbytes(64), b"", "secret key (n-1)/2")
    for i in range(6):
        add_sign(rng.randrange(1, C.n), rng.randbytes(64), b"", "random key %d" % i)

    def add_verify(pk, msg, sig, comment):
        assert not ref.ecdsa_verify(C, msg, pk, sig), comment
        rows.append([b"", pk, msg, b"", sig, b"", "", False, comment])

    r = int.from_bytes(sig1[:L], "big")
    s = int.from_bytes(sig1[L:], "big")
    add_verify(pk1, msg1, ib(r) + ib(C.n - s), "high S (n - s)")
    add_verify(pk1, msg1, ib(0) + ib(s), "r = 0")
    add_verify(pk1, msg1, ib(r) + ib(0), "s = 0")
    add_verify(pk1, msg1, ib(C.n) + ib(s), "r = n")
    add_verify(pk1, msg1, ib(r + C.n) + ib(s), "r + n")
    add_verify(pk1, msg1[:-1] + bytes([msg1[-1] ^ 1]), sig1, "message altered")
    add_verify(bytes([pk1[0] ^ 0x80]) + pk1[1:], msg1, sig1, "public key parity bit flipped")
    return rows


def main():
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, "satp521d1-schnorr.csv")
    with open(path, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["curve", "index", "secret key", "public key", "aux_rand", "message", "signature",
                    "verification result", "comment"])
        for i, (sk, pk, aux, msg, sig, ok, comment) in enumerate(schnorr_rows()):
            w.writerow(["SATP521D1", i, hx(sk), hx(pk), hx(aux), hx(msg), hx(sig), "TRUE" if ok else "FALSE", comment])
    print("wrote", os.path.relpath(path))
    path = os.path.join(OUT, "satp521d1-ecdsa.csv")
    with open(path, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["index", "secret key", "public key", "message", "extra data", "signature", "der",
                    "recovery id", "verification result", "comment"])
        for i, (sk, pk, msg, extra, sig, d, recid, ok, comment) in enumerate(ecdsa_rows()):
            w.writerow([i, hx(sk), hx(pk), hx(msg), hx(extra), hx(sig), hx(d), recid, "TRUE" if ok else "FALSE", comment])
    print("wrote", os.path.relpath(path))


if __name__ == "__main__":
    main()
