#!/usr/bin/env python3
"""Generate bk/src/testdata/<curve>_modules.h: independent Python Known-Answer
Tests for ECDSA/RFC6979, MuSig2, ElligatorSwift (+ BIP324/prefix XDH), and
Silent Payments.

Everything here is computed with Python integers, stdlib hashlib/hmac, and
bk/tools/reference.py, completely independently of the C implementation.

    python3 bk/tools/gen_moduledata.py
"""

import hashlib
import hmac
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reference as ref  # noqa: E402

OUT = os.path.join(HERE, "..", "src", "testdata")


def fmt_bytes(b, indent=4):
    pad = " " * indent
    lines = []
    for i in range(0, len(b), 12):
        chunk = ", ".join("0x%02x" % x for x in b[i:i + 12])
        lines.append(pad + chunk + ("," if i + 12 < len(b) else ""))
    return "\n".join(lines)


def emit_arr(o, name, b):
    o.append("static const unsigned char %s[%d] = {" % (name, len(b)))
    o.append(fmt_bytes(b))
    o.append("};")


def emit_arr2d(o, name, rows):
    n = len(rows)
    m = len(rows[0])
    o.append("static const unsigned char %s[%d][%d] = {" % (name, n, m))
    for idx, b in enumerate(rows):
        assert len(b) == m
        o.append("    {")
        o.append(fmt_bytes(b, indent=8))
        o.append("    }" + ("," if idx + 1 < n else ""))
    o.append("};")


def bits2int(C, b):
    v = int.from_bytes(b, "big")
    bl = len(b) * 8
    return v >> (bl - C.bits) if bl > C.bits else v


def rfc6979_nonces(C, x, h1, extra=b"", count=3):
    """Return the first `count` valid RFC 6979 nonces (attempt 0, 1, ...)."""
    L = C.size
    qlen = C.bits
    bx = x.to_bytes(L, "big")
    bh = (bits2int(C, h1) % C.n).to_bytes(L, "big")
    H = ref.hash_fn(C.hash)
    V = b"\x01" * H().digest_size
    K = b"\x00" * H().digest_size
    K = hmac.new(K, V + b"\x00" + bx + bh + extra, H).digest()
    V = hmac.new(K, V, H).digest()
    K = hmac.new(K, V + b"\x01" + bx + bh + extra, H).digest()
    V = hmac.new(K, V, H).digest()
    out = []
    while len(out) < count:
        T = b""
        while len(T) * 8 < qlen:
            V = hmac.new(K, V, H).digest()
            T += V
        k = bits2int(C, T)
        if 1 <= k < C.n:
            out.append(k)
        K = hmac.new(K, V + b"\x00", H).digest()
        V = hmac.new(K, V, H).digest()
    return out


def ecdsa_section(o, C):
    L = C.size
    sk = bytes((((i + 1) * 0x11 - 0x10) & 0xff) for i in range(L))
    if 8 * L - C.bits > 1:
        sk = bytes([sk[0] & (0xff >> (8 * L - C.bits))]) + sk[1:]
    msg = bytes(((((i * 31 + 5) ^ (i & 1)) & 0xff) | (0x80 if i == 0 else 0)) for i in range(ref.ecdsa_msg_bytes(C)))
    extra = bytes(((i * 11 + 3) & 0xff) for i in range(32))

    d = int.from_bytes(sk, "big")
    assert 1 <= d < C.n
    pk_comp = ref.pubkey_gen(C, sk)
    k_list = rfc6979_nonces(C, d, msg, b"", count=3)
    k0_extra = rfc6979_nonces(C, d, msg, extra, count=1)[0]
    z = bits2int(C, msg)

    def sign_with_k(k):
        R = ref.point_mul(C, ref.G(C), k)
        r = R[0] % C.n
        s = (pow(k, -1, C.n) * (z + r * d)) % C.n
        if s > C.n // 2:
            s = C.n - s
        return r.to_bytes(L, "big") + s.to_bytes(L, "big")

    o.append("/* ECDSA / RFC 6979 KATs (SEC1 bits2int + HMAC-%s + low-S). */" % C.hash.upper())
    emit_arr(o, "td_ecdsa_sk", sk)
    emit_arr(o, "td_ecdsa_msg", msg)
    emit_arr(o, "td_ecdsa_extra", extra)
    emit_arr(o, "td_ecdsa_pk_comp", pk_comp)
    emit_arr(o, "td_ecdsa_nonce0", k_list[0].to_bytes(L, "big"))
    emit_arr(o, "td_ecdsa_nonce1", k_list[1].to_bytes(L, "big"))
    emit_arr(o, "td_ecdsa_nonce2", k_list[2].to_bytes(L, "big"))
    emit_arr(o, "td_ecdsa_sig0", sign_with_k(k_list[0]))
    emit_arr(o, "td_ecdsa_sig1", sign_with_k(k0_extra))


def musig_section(o, C):
    L = C.size

    def pat(mul, add, n, mask=False):
        b = bytearray(((i * mul + add) & 0xff) for i in range(n))
        if mask:
            b[0] &= 0x7f >> (8 * L - C.bits)
        return bytes(b)

    sk0, sk1, tw = pat(19, 3, L, True), pat(23, 11, L, True), pat(7, 5, L, True)
    sr0 = pat(17, 1, L)
    msg, ex0, ex1 = pat(13, 9, 32), pat(29, 2, 32), pat(31, 4, 32)
    d = [int.from_bytes(sk0, "big"), int.from_bytes(sk1, "big")]
    P = [ref.point_mul(C, ref.G(C), x) for x in d]
    ser = [ref.encode_point(C, p) for p in P]

    pks_hash = ref.tagged_hash(C.name + "/KeyAgg list", b"".join(ser), C.hash)
    second = next((s for s in ser[1:] if s != ser[0]), None)

    def coef(s):
        if s == second:
            return 1
        return ref.hash_to_scalar(C, "KeyAgg coefficient", pks_hash + s)

    a = [coef(s) for s in ser]
    Q = None
    for ai, p in zip(a, P):
        Q = ref.point_add(C, Q, ref.point_mul(C, p, ai))
    t = int.from_bytes(tw, "big")
    assert t < C.n
    Q = ref.point_add(C, Q, ref.point_mul(C, ref.G(C), t))
    qser = ref.encode_point(C, Q)

    def noncegen(secrand, sk, pk, extra):
        mask = ref.hash_wide(C, "MuSig/aux", secrand)
        rand = bytes(x ^ y for x, y in zip(mask, sk))
        out = []
        for idx in (0, 1):
            m = (rand + bytes([L]) + pk + bytes([L]) + qser + b"\x01"
                 + (32).to_bytes(8, "big") + msg
                 + (32).to_bytes(4, "big") + extra + bytes([idx]))
            out.append(ref.hash_to_scalar(C, "MuSig/nonce", m))
        return out

    k = [noncegen(sr0, sk0, ser[0], ex0),
         noncegen((7).to_bytes(8, "big") + bytes(L - 8), sk1, ser[1], ex1)]
    Rp = [[ref.point_mul(C, ref.G(C), kk) for kk in ks] for ks in k]
    agg = [ref.point_add(C, Rp[0][j], Rp[1][j]) for j in (0, 1)]
    an = b"".join(ref.encode_point(C, p) for p in agg)
    b_coef = ref.hash_to_scalar(C, "MuSig/noncecoef", an + qser + msg)
    Rf = ref.point_add(C, agg[0], ref.point_mul(C, agg[1], b_coef))
    rser = ref.encode_point(C, Rf)
    e = ref.challenge(C, rser, qser, msg)
    s = [(k[i][0] + b_coef * k[i][1] + e * a[i] * d[i]) % C.n for i in (0, 1)]
    sig = rser + ((s[0] + s[1] + e * t) % C.n).to_bytes(L, "big")
    assert ref.verify(C, msg, qser, sig)

    o.append("")
    o.append("/* MuSig2 KATs (2-of-2 with plain EC tweak, nonce_gen + nonce_gen_counter). */")
    emit_arr(o, "td_musig_agg_pk", qser)
    emit_arr(o, "td_musig_aggnonce", an)
    emit_arr(o, "td_musig_psig0", s[0].to_bytes(L, "big"))
    emit_arr(o, "td_musig_psig1", s[1].to_bytes(L, "big"))
    emit_arr(o, "td_musig_sig", sig)


def ellswift_decode_ref(C, enc):
    """Exact reference matching bk/doc/ellswift.md and bk/src/modules/ellswift/main_impl.h."""
    p, b, beta = C.p, C.b, C.beta
    L = C.size
    u = int.from_bytes(enc[:L], "big") % p
    t_orig = int.from_bytes(enc[L:], "big") % p
    t = t_orig
    if u == 0:
        u = 1
    if t == 0:
        t = 1
    if (u * u * u + b + t * t) % p == 0:
        t = (2 * t) % p
    # C = 2*beta + 1 mod p (matching bk*_ellswift.h spec).
    c_s3 = (2 * beta + 1) % p
    assert (c_s3 * c_s3) % p == (-3) % p
    g = (u * u * u + b) % p
    inv_2t = pow(2 * t, -1, p)
    X = (g - t * t) * inv_2t % p
    Y = (X + t) * pow(c_s3 * u, -1, p) % p
    inv_2 = pow(2, -1, p)
    inv_Y = pow(Y, -1, p)
    # Candidate order per bk*_ellswift.h: [u + 4*Y^2, (-X/Y - u)/2, (X/Y - u)/2].
    cands = [
        (u + 4 * Y * Y) % p,
        ((-X * inv_Y - u) * inv_2) % p,
        ((X * inv_Y - u) * inv_2) % p,
    ]
    for idx, x in enumerate(cands):
        rhs = (x * x * x + b) % p
        y = pow(rhs, (p + 1) // 4, p)
        if (y * y) % p == rhs:
            if (y & 1) != (t_orig & 1):
                y = p - y
            return (x, y), idx
    raise AssertionError("ellswift decode failed")


def ellswift_section(o, C):
    L = C.size
    p, b = C.p, C.b
    # Deterministically pick 3 inputs hitting candidate branches 0, 1, 2:
    # (u, t) = (H(tag, seed), H(tag, seed+1)) tiled to L bytes.
    def make_pair(seed):
        u_h = hashlib.sha256(("%s-ell-u-%d" % (C.name, seed)).encode()).digest()
        t_h = hashlib.sha256(("%s-ell-t-%d" % (C.name, seed)).encode()).digest()
        u_b = (u_h * ((L + 31) // 32))[:L]
        t_b = (t_h * ((L + 31) // 32))[:L]
        return u_b + t_b

    chosen = {}
    seed = 0
    while len(chosen) < 3:
        enc = make_pair(seed)
        pt, branch = ellswift_decode_ref(C, enc)
        if branch not in chosen:
            chosen[branch] = (enc, ref.encode_point(C, pt))
        seed += 1

    # Case 3: degenerate u^3 + b + t^2 == 0 with lifted u = p + u0, t = p + t0.
    u0 = 1
    while True:
        rhs = (-(u0 * u0 * u0 + b)) % p
        t0 = pow(rhs, (p + 1) // 4, p)
        if (t0 * t0) % p == rhs and t0 != 0 and u0 + p < (1 << (8 * L)) and t0 + p < (1 << (8 * L)):
            break
        u0 += 1
    enc_deg = (u0 + p).to_bytes(L, "big") + (t0 + p).to_bytes(L, "big")
    pt_deg, _ = ellswift_decode_ref(C, enc_deg)

    # Case 4: all zero (u=0 -> 1, t=0 -> 1; y is even because y-parity follows original t mod p == 0).
    enc_zero = bytes(2 * L)
    pt_zero, _ = ellswift_decode_ref(C, enc_zero)

    ell_in = [chosen[0][0], chosen[1][0], chosen[2][0], enc_deg, enc_zero]
    ell_dec = [chosen[0][1], chosen[1][1], chosen[2][1], ref.encode_point(C, pt_deg), ref.encode_point(C, pt_zero)]

    # Independent ElligatorSwift XDH KATs (party 0 = Alice with ell_a, party 1 = Bob with ell_b).
    sk_a_bytes = bytearray(((i * 19 + 5) & 0xff) for i in range(L))
    sk_a_bytes[0] &= 0x3f
    sk_a = int.from_bytes(sk_a_bytes, "big")
    ell_a = ell_in[0]
    ell_b = ell_in[1]
    prefix64 = bytes(((i * 7 + 3) & 0xff) for i in range(64))
    pb, _ = ellswift_decode_ref(C, ell_b)
    shared_pt = ref.point_mul(C, pb, sk_a)
    raw_x = shared_pt[0].to_bytes(L, "big")
    bip324_tag = "bk%d_bip324_ellswift_xonly_ecdh" % C.bits
    xdh_bip324 = ref.tagged_hash(bip324_tag, ell_a + ell_b + raw_x)
    xdh_prefix = hashlib.sha256(prefix64 + ell_a + ell_b + raw_x).digest()

    o.append("")
    o.append("/* ElligatorSwift decode KATs (branches 0/1/2, lifted degenerate, all-zero) and XDH KATs. */")
    emit_arr2d(o, "td_ell_in", ell_in)
    emit_arr2d(o, "td_ell_dec", ell_dec)
    emit_arr(o, "td_ell_xdh_sk_a", bytes(sk_a_bytes))
    emit_arr(o, "td_ell_xdh_ell_a", ell_a)
    emit_arr(o, "td_ell_xdh_ell_b", ell_b)
    emit_arr(o, "td_ell_xdh_prefix64", prefix64)
    emit_arr(o, "td_ell_xdh_raw_x", raw_x)
    emit_arr(o, "td_ell_xdh_bip324", xdh_bip324)
    emit_arr(o, "td_ell_xdh_prefix", xdh_prefix)


def silentpayments_section(o, C):
    L = C.size

    def pat(mul, add, n, mask=False):
        b = bytearray(((i * mul + add) & 0xff) for i in range(n))
        if mask:
            b[0] &= 0x7f >> (8 * L - C.bits)
        return bytes(b)

    outpoint36 = pat(11, 3, 36)
    a1_b = pat(13, 5, L, True)
    b_scan_b = pat(19, 11, L, True)
    b_spend_b = pat(23, 13, L, True)

    # Choose a2 deterministically so a2*G has odd y-coordinate (exercises odd-y keypair input);
    # emitted as td_sp_a2 from a2_base = (0x07, 0x18, ...) negated mod n when even-y.
    a2_base = bytearray(((i * 0x11 + 7) & 0xff) for i in range(L))
    a2_base[0] &= 0x7f >> (8 * L - C.bits)
    a2 = int.from_bytes(a2_base, "big")
    P_a2 = ref.point_mul(C, ref.G(C), a2)
    if (P_a2[1] & 1) == 0:
        a2 = C.n - a2
        P_a2 = ref.point_mul(C, ref.G(C), a2)
    assert (P_a2[1] & 1) == 1
    a2_b = a2.to_bytes(L, "big")

    a1 = int.from_bytes(a1_b, "big")
    b_scan = int.from_bytes(b_scan_b, "big")
    b_spend = int.from_bytes(b_spend_b, "big")

    a_sum = (a1 + a2) % C.n
    A_sum = ref.point_mul(C, ref.G(C), a_sum)
    ih = ref.hash_to_scalar(C, "SilentPayments/Inputs", outpoint36 + ref.encode_point(C, A_sum))
    B_scan = ref.point_mul(C, ref.G(C), b_scan)
    B_spend = ref.point_mul(C, ref.G(C), b_spend)

    lbl_tw = ref.hash_to_scalar(C, "SilentPayments/Label", b_scan_b + (1).to_bytes(4, "big"))
    lbl_pt = ref.point_mul(C, ref.G(C), lbl_tw)
    B_spend_lbl = ref.point_add(C, B_spend, lbl_pt)

    ss = ref.encode_point(C, ref.point_mul(C, B_scan, (a_sum * ih) % C.n))
    assert ss == ref.encode_point(C, ref.point_mul(C, A_sum, (b_scan * ih) % C.n))

    tw0 = ref.hash_to_scalar(C, "SilentPayments/SharedSecret", ss + (0).to_bytes(4, "big"))
    tw1 = ref.hash_to_scalar(C, "SilentPayments/SharedSecret", ss + (1).to_bytes(4, "big"))
    out0 = ref.encode_point(C, ref.point_add(C, B_spend, ref.point_mul(C, ref.G(C), tw0)))
    out1 = ref.encode_point(C, ref.point_add(C, B_spend_lbl, ref.point_mul(C, ref.G(C), tw1)))

    o.append("")
    o.append("/* Silent Payments KATs (seckey + odd-y keypair input, unlabeled k=0 + labeled m=1 k=1). */")
    emit_arr(o, "td_sp_a2", a2_b)
    emit_arr(o, "td_sp_lbl_tw", lbl_tw.to_bytes(L, "big"))
    emit_arr(o, "td_sp_lbl_ser", ref.encode_point(C, lbl_pt))
    emit_arr(o, "td_sp_out0", out0)
    emit_arr(o, "td_sp_out1", out1)
    emit_arr(o, "td_sp_tw0", tw0.to_bytes(L, "big"))
    emit_arr(o, "td_sp_tw1", ((tw1 + lbl_tw) % C.n).to_bytes(L, "big"))


def ecdsa_vectors_section(o, C):
    """bk/vectors/satp521d1-ecdsa.csv (from gen_satp521d1_vectors.py), each row
    re-checked here against reference.py."""
    import csv
    L = C.size
    ml = ref.ecdsa_msg_bytes(C)
    rows = list(csv.DictReader(open(os.path.join(HERE, "..", "vectors", "satp521d1-ecdsa.csv"))))
    o.append("")
    o.append("/* bk/vectors/satp521d1-ecdsa.csv. */")
    o.append("#define TD_ECDSA_VEC_COUNT %d" % len(rows))
    o.append("static const struct { unsigned char sk[%d]; unsigned char pk[%d]; unsigned char msg[%d]; "
             "unsigned char extra[32]; int has_extra; unsigned char sig[%d]; unsigned char der[%d]; "
             "size_t derlen; int recid; int expect; } td_ecdsa_vec[%d] = {" % (L, L, ml, 2 * L, 2 * L + 7, len(rows)))

    def c(b, n):
        b = b.ljust(n, b"\0")
        return "{" + ",".join("0x%02x" % x for x in b) + "}"
    for r in rows:
        sk, pk, msg, extra, sig, der = (bytes.fromhex(r[k]) for k in
                                        ("secret key", "public key", "message", "extra data", "signature", "der"))
        ok = r["verification result"] == "TRUE"
        assert ref.ecdsa_verify(C, msg, pk, sig) == ok
        if sk:
            assert ref.pubkey_gen(C, sk) == pk
            assert ref.ecdsa_sign(C, msg, sk, extra) == sig
        o.append("    {%s, %s, %s, %s, %d, %s, %s, %d, %d, %d}," % (
            c(sk, L), c(pk, L), c(msg, ml), c(extra, 32), int(bool(extra)), c(sig, 2 * L), c(der, 2 * L + 7),
            len(der), int(r["recovery id"]) if r["recovery id"] else -1, int(ok)))
    o.append("};")

    # RFC 6979 appendix A.2.7: NIST P-521 with SHA-512. The nonce depends only on
    # q, x and the message hash, so these check the C HMAC-SHA512 generator
    # (key material x || bits2octets(h1), 66-byte output, bits2int) directly.
    q = int("1" + "F" * 63 + "FFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409", 16)
    x = int("0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75C"
            "AA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538", 16)
    kats = [(b"sample", int("1DAE2EA071F8110DC26882D4D5EAE0621A3256FC8847FB9022E2B7D28E6F1019"
                            "8B1574FDD03A9053C08A1854A168AA5A57470EC97DD5CE090124EF52A2F7ECBFFD3", 16)),
            (b"test", int("16200813020EC986863BEDFC1B121F605C1215645018AEA1A7B215A564DE9EB1"
                          "B38A67AA1128B80CE391C4FB71187654AAA3431027BFC7F395766CA988C964DC56D", 16))]
    Cq = ref.Curve(name="P521", bits=521, size=66, p=2**521 - 1, b=0, n=q, gx=0, gy=0,
                   hash="sha512", ecdsa_msg_bytes=64)
    o.append("/* RFC 6979 A.2.7 (P-521, SHA-512): key material and the first nonce. */")
    o.append("static const struct { unsigned char key[%d]; unsigned char k[%d]; } td_rfc6979_p521[%d] = {"
             % (2 * L, L, len(kats)))
    for m, k in kats:
        h1 = hashlib.sha512(m).digest()
        assert ref.rfc6979_nonce(Cq, x, h1) == k
        key = x.to_bytes(L, "big") + (ref.bits2int(Cq, h1) % q).to_bytes(L, "big")
        o.append("    {%s, %s}," % (c(key, 2 * L), c(k.to_bytes(L, "big"), L)))
    o.append("};")


def main():
    os.makedirs(OUT, exist_ok=True)
    for name, C in (("bk383", ref.BK383), ("bk511", ref.BK511), ("satp521d1", ref.SATP521D1)):
        o = ["/* Generated by bk/tools/gen_moduledata.py. Do not edit. */", ""]
        ecdsa_section(o, C)
        musig_section(o, C)
        if C.a == 0:
            ellswift_section(o, C)
        silentpayments_section(o, C)
        if C is ref.SATP521D1:
            ecdsa_vectors_section(o, C)
        path = os.path.join(OUT, name + "_modules.h")
        with open(path, "w") as f:
            f.write("\n".join(o) + "\n")
        print("wrote", os.path.relpath(path))


if __name__ == "__main__":
    main()
