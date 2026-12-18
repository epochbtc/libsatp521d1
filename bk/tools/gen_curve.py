#!/usr/bin/env python3
"""Generate bk/src/curves/<name>.h: every derived constant for one curve.

Each value is computed from the parameters in reference.py (vendored from
rbitcoin-org/bips) and checked here before it is written. Run from anywhere:

    python3 bk/tools/gen_curve.py

The output is deterministic; CI can regenerate and diff it.
"""

from fractions import Fraction
import math
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reference as ref  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "curves")

# Field layouts: radix R bits per limb, N limbs. Chosen so the fold constant
# 2^(R*N) mod p stays small (see check_field_layout for the bounds).
LAYOUTS = {
    # 2^521 - 1: 9 x 58 = 522 bits, fold 2^522 mod p = 2. The multiplication
    # bounds model in emit_mulsqr passes at MUL_MAG = 8 (checked when the
    # header is generated).
    "satp521d1": dict(N=9, R=58),
    # secp256k1 at upstream's 5x52 layout, only to calibrate the generic field
    # code against upstream's hand-written field_5x52.
    "secp256k1": dict(N=5, R=52),
}

# 32-bit fallback field layouts (SECP256K1_WIDEMUL_INT64): 26-bit limbs so
# 2 * MAX_MAG * (2^26 - 1) < 2^32 and products use only 32x32->64 multiplies.
LAYOUTS32 = {
    # 21 x 25 = 525 bits, fold 2^525 mod p = 16; 2 * 32 * (2^25 - 1) < 2^32.
    "satp521d1": dict(N=21, R=25),
    "secp256k1": dict(N=10, R=26),
}

# GLV bases for curves with an efficient endomorphism (libsecp256k1
# convention: a1, b1, a2, b2, g1, g2, shift). satp521d1 has none; the
# machinery is kept from libbkcurves, whose bk383 and bk511 used it.
GLV = {}

MAX_MAG = 32   # largest magnitude any field element may have
MUL_MAG = 8    # largest magnitude of a fe_mul / fe_sqr input


def words(v, count, bits=64):
    assert 0 <= v < 1 << (bits * count), (v, count, bits)
    return [(v >> (bits * i)) & ((1 << bits) - 1) for i in range(count)]


def c_array(ws, fmt="0x%016xULL"):
    return "{" + ", ".join(fmt % w for w in ws) + "}"


def fe_limbs(lay, v):
    N, R = lay["N"], lay["R"]
    return words(v, N, R)


def check_field_layout(name, p, lay):
    """Asserts the limb bounds the generic field code relies on."""
    N, R = lay["N"], lay["R"]
    K = p.bit_length()
    c = 2**K - p
    TOP = K - R * (N - 1)
    assert 0 < TOP <= R, (name, TOP)
    fold = (2 ** (R * N)) % p
    assert fold == c << (R * N - K)
    # negate: 2*(m+1)*(2^R - c) >= 2*m*(2^R - 1) for limb 0, all m <= MAX_MAG.
    assert c * (MAX_MAG + 1) < 2**R
    # Every limb of a magnitude-MAX_MAG element fits in 64 bits.
    assert 2 * MAX_MAG * (2**R - 1) < 2**64
    # fe_mul / fe_sqr bounds are checked by the model in emit_mulsqr.
    return K, c, TOP, fold


class Bound:
    """Upper bound of a non-negative accumulator, for the field_mul model."""

    def __init__(self, v=0):
        self.v = v

    def add(self, x):
        self.v += x
        assert self.v < 2**128, "accumulator overflow"

    def shr(self, k):
        self.v >>= k

    def low(self, bits):
        return min(self.v, 2**bits - 1)


def emit_mulsqr(lay, K, c, fold, sqr):
    """Straight-line C for fe_mul / fe_sqr, following upstream's 5x52 schedule
    generalized to N limbs (see field_nxr_impl.h), and an upper-bound model of
    every accumulator for inputs of magnitude MUL_MAG."""
    N, R = lay["N"], lay["R"]
    TOP = K - R * (N - 1)
    SHIFT = R * N - K
    assert 0 < SHIFT and R + SHIFT <= 64, "u = (lo << SHIFT) | tx must fit 64 bits"
    assert fold == c << SHIFT and (fold << (64 - R)) < 2**64
    M = 2**R - 1
    lim = [2 * MUL_MAG * (2**R - 1)] * (N - 1) + [2 * MUL_MAG * (2**TOP - 1)]
    out = []
    w = out.append

    def terms(k):
        res = []
        lo = max(0, k - N + 1)
        hi = min(k, N - 1)
        if not sqr:
            for i in range(lo, hi + 1):
                res.append(("a%d" % i, "b->n[%d]" % (k - i), lim[i] * lim[k - i]))
        else:
            for i in range(lo, hi + 1):
                j = k - i
                if i < j:
                    res.append(("(a%d * 2)" % i, "a%d" % j, 2 * lim[i] * lim[j]))
                elif i == j:
                    res.append(("a%d" % i, "a%d" % i, lim[i] * lim[i]))
        return res

    def col(acc, bnd, k):
        for x, y, b in terms(k):
            w("    secp256k1_u128_accum_mul(&%s, %s, %s);" % (acc, x, y))
            bnd.add(b)

    for i in range(N):
        w("    uint64_t a%d = a->n[%d];" % (i, i))
    w("    uint64_t tn2, tn1, tx, u;")
    w("    secp256k1_uint128 c, d;")
    d, cc = Bound(), Bound()
    w("    secp256k1_u128_from_u64(&d, 0);")
    col("d", d, N - 2)
    w("    secp256k1_u128_from_u64(&c, 0);")
    col("c", cc, 2 * N - 2)
    w("    secp256k1_u128_accum_mul(&d, secp256k1_u128_to_u64(&c), 0x%xULL);" % fold)
    d.add(cc.low(64) * fold)
    w("    secp256k1_u128_rshift(&c, 64);")
    cc.shr(64)
    w("    tn2 = secp256k1_u128_to_u64(&d) & 0x%xULL;" % M)
    w("    secp256k1_u128_rshift(&d, %d);" % R)
    d.shr(R)
    col("d", d, N - 1)
    w("    secp256k1_u128_accum_mul(&d, secp256k1_u128_to_u64(&c), 0x%xULL);" % (fold << (64 - R)))
    assert cc.v < 2**64
    d.add(cc.v * (fold << (64 - R)))
    w("    tn1 = secp256k1_u128_to_u64(&d) & 0x%xULL;" % M)
    w("    secp256k1_u128_rshift(&d, %d);" % R)
    d.shr(R)
    w("    tx = tn1 >> %d;" % TOP)
    w("    tn1 &= 0x%xULL;" % (2**TOP - 1))
    cc = Bound()
    w("    secp256k1_u128_from_u64(&c, 0);")
    for j in range(N - 2):
        col("c", cc, j)
        col("d", d, N + j)
        if j == 0:
            w("    u = secp256k1_u128_to_u64(&d) & 0x%xULL;" % M)
            w("    secp256k1_u128_rshift(&d, %d);" % R)
            w("    u = (u << %d) | tx;" % SHIFT)
            w("    secp256k1_u128_accum_mul(&c, u, 0x%xULL);" % c)
            cc.add(((M << SHIFT) | (2**SHIFT - 1)) * c)
            d.shr(R)
        elif j < N - 3:
            w("    secp256k1_u128_accum_mul(&c, secp256k1_u128_to_u64(&d) & 0x%xULL, 0x%xULL);" % (M, fold))
            cc.add(d.low(R) * fold)
            w("    secp256k1_u128_rshift(&d, %d);" % R)
            d.shr(R)
        else:
            w("    secp256k1_u128_accum_mul(&c, secp256k1_u128_to_u64(&d), 0x%xULL);" % fold)
            cc.add(d.low(64) * fold)
            w("    secp256k1_u128_rshift(&d, 64);")
            d.shr(64)
        w("    r->n[%d] = secp256k1_u128_to_u64(&c) & 0x%xULL;" % (j, M))
        w("    secp256k1_u128_rshift(&c, %d);" % R)
        cc.shr(R)
    assert d.v < 2**64
    w("    secp256k1_u128_accum_mul(&c, secp256k1_u128_to_u64(&d), 0x%xULL);" % (fold << (64 - R)))
    cc.add(d.v * (fold << (64 - R)))
    w("    secp256k1_u128_accum_u64(&c, tn2);")
    cc.add(M)
    w("    r->n[%d] = secp256k1_u128_to_u64(&c) & 0x%xULL;" % (N - 2, M))
    w("    secp256k1_u128_rshift(&c, %d);" % R)
    cc.shr(R)
    w("    secp256k1_u128_accum_u64(&c, tn1);")
    cc.add(2**TOP - 1)
    assert cc.v < 2**64
    # Output magnitude 1: the top limb is at most 2 * (2^TOP - 1).
    assert cc.v <= 2 * (2**TOP - 1), "top limb exceeds magnitude 1"
    # Tight ops (bk_fe_add_x_t, bk_fe_double_x_t) require top excess <= TOPM // 3.
    topm = 2**TOP - 1
    assert cc.v <= topm + topm // 3, "top limb excess exceeds TOPM // 3"
    w("    r->n[%d] = secp256k1_u128_to_u64(&c);" % (N - 1))
    return "\n".join(out), cc.v - topm


def check_field_layout_32(name, p, lay):
    """Asserts the limb bounds the 32-bit generic field code relies on."""
    N, R = lay["N"], lay["R"]
    K = p.bit_length()
    c = 2**K - p
    TOP = K - R * (N - 1)
    assert 0 < TOP <= R, (name, TOP)
    fold = (2 ** (R * N)) % p
    assert fold == c << (R * N - K)
    # Every limb of a magnitude-MAX_MAG element fits in 32 bits.
    assert 2 * MAX_MAG * (2**R - 1) < 2**32
    P = fe_limbs(lay, p)
    M, TOPM = 2**R - 1, 2**TOP - 1
    direct_ok = all(
        P[i] * 2 * (m + 1) >= 2 * m * (TOPM if i == N - 1 else M)
        for m in range(MAX_MAG) for i in range(N)
    )
    if direct_ok:
        neg_borrow = 0
    else:
        # Borrow (k - 1) from limb 1 to limb 0 in negate/sub/sub2 (needed when
        # p[0] is small relative to 2^R, as for bk511 at R=26).
        for m in range(MAX_MAG):
            k = 2 * (m + 1)
            b0 = P[0] * k + (k - 1) * (1 << R)
            b1 = P[1] * k - (k - 1)
            assert 2 * m * M <= b0 <= k * M < 2**32, (name, m, b0)
            assert 2 * m * M <= b1 <= k * M < 2**32, (name, m, b1)
            for i in range(2, N):
                lim_i = TOPM if i == N - 1 else M
                assert P[i] * k >= 2 * m * lim_i
        neg_borrow = 1
    return K, c, TOP, fold, neg_borrow


class Acc32:
    """Upper-bound tracker for a uint64_t accumulator plus optional carry
    uint64_t <name>_hi (weighted 2^R), used by emit_mulsqr_32."""

    def __init__(self, name, R, w):
        self.name = name
        self.hi_name = name + "_hi"
        self.R = R
        self.M = (1 << R) - 1
        self.w = w
        self.v = 0
        self.hi = 0
        self.hi_used = False

    def reset(self):
        self.w("    %s = 0;" % self.name)
        if self.hi > 0:
            self.w("    %s = 0;" % self.hi_name)
        self.v = 0
        self.hi = 0

    def maybe_flush(self, add_b):
        if self.v + add_b >= 2**64:
            assert add_b < 2**64 - self.M, "single term too large"
            self.hi_used = True
            if self.hi == 0:
                self.w("    %s = %s >> %d; %s &= 0x%xULL;" % (self.hi_name, self.name, self.R, self.name, self.M))
            else:
                self.w("    %s += %s >> %d; %s &= 0x%xULL;" % (self.hi_name, self.name, self.R, self.name, self.M))
            self.hi += self.v >> self.R
            assert self.hi < 2**64
            self.v = min(self.v, self.M)

    def add_expr(self, expr, b):
        self.maybe_flush(b)
        self.w("    %s += %s;" % (self.name, expr))
        self.v += b
        assert self.v < 2**64

    def extract_rshift(self):
        if self.hi > 0:
            self.w("    %s = (%s >> %d) + %s;" % (self.name, self.name, self.R, self.hi_name))
            self.v = (self.v >> self.R) + self.hi
            self.hi = 0
            assert self.v < 2**64
        else:
            self.w("    %s >>= %d;" % (self.name, self.R))
            self.v >>= self.R


def emit_mulsqr_32(lay, K, c_const, fold, sqr):
    """Straight-line C for 32-bit fe_mul / fe_sqr using only 32x32->64
    multiplies, with an upper-bound model verifying no uint64_t overflow for
    inputs of magnitude MUL_MAG."""
    N, R = lay["N"], lay["R"]
    TOP = K - R * (N - 1)
    SHIFT = R * N - K
    M = 2**R - 1
    TOPM = 2**TOP - 1
    assert 0 < SHIFT and R + SHIFT <= 64
    assert fold == c_const << SHIFT
    lim = [2 * MUL_MAG * M] * (N - 1) + [2 * MUL_MAG * TOPM]
    assert all(2 * x < 2**32 for x in lim)

    body = []
    w = body.append

    def col(acc, k):
        lo = max(0, k - N + 1)
        hi = min(k, N - 1)
        if not sqr:
            for i in range(lo, hi + 1):
                acc.add_expr("(uint64_t)a%d * b->n[%d]" % (i, k - i), lim[i] * lim[k - i])
        else:
            for i in range(lo, hi + 1):
                j = k - i
                if i < j:
                    acc.add_expr("(uint64_t)(a%d * 2) * a%d" % (i, j), 2 * lim[i] * lim[j])
                elif i == j:
                    acc.add_expr("(uint64_t)a%d * a%d" % (i, i), lim[i] * lim[i])

    def fold_expr(var_expr):
        if fold >= 2**32 and c_const < 2**32:
            return "(((uint64_t)((uint32_t)%s & 0x%xUL) * 0x%xUL) << %d)" % (var_expr, M, c_const, SHIFT)
        return "(%s & 0x%xULL) * 0x%xULL" % (var_expr, M, fold)

    def fold_rem_expr(var_expr):
        if fold >= 2**32 and c_const < 2**32:
            return "(((uint64_t)(uint32_t)%s * 0x%xUL) << %d)" % (var_expr, c_const, SHIFT)
        return "%s * 0x%xULL" % (var_expr, fold)

    d = Acc32("d", R, w)
    cc = Acc32("c", R, w)
    d.reset()
    col(d, N - 2)
    cc.reset()
    col(cc, 2 * N - 2)
    d.add_expr(fold_expr("c"), min(cc.v, M) * fold)
    cc.extract_rshift()
    w("    tn2 = (uint32_t)d & 0x%xUL;" % M)
    d.extract_rshift()
    col(d, N - 1)
    assert cc.v * fold < 2**64
    if fold >= 2**32 and c_const < 2**32:
        assert cc.v < 2**32
    d.add_expr(fold_rem_expr("c"), cc.v * fold)
    w("    tn1 = (uint32_t)d & 0x%xUL;" % M)
    d.extract_rshift()
    w("    tx = tn1 >> %d;" % TOP)
    w("    tn1 &= 0x%xUL;" % TOPM)
    cc.reset()
    for j in range(N - 2):
        col(cc, j)
        col(d, N + j)
        if j == 0:
            w("    u = ((d & 0x%xULL) << %d) | tx;" % (M, SHIFT))
            d.extract_rshift()
            u_max = (M << SHIFT) | (2**SHIFT - 1)
            assert u_max * c_const < 2**64
            cc.add_expr("u * 0x%xULL" % c_const, u_max * c_const)
        else:
            cc.add_expr(fold_expr("d"), min(d.v, M) * fold)
            d.extract_rshift()
        w("    r->n[%d] = (uint32_t)c & 0x%xUL;" % (j, M))
        cc.extract_rshift()
    cc.add_expr(fold_expr("d"), min(d.v, M) * fold)
    d.extract_rshift()
    cc.add_expr("tn2", M)
    w("    r->n[%d] = (uint32_t)c & 0x%xUL;" % (N - 2, M))
    cc.extract_rshift()
    if d.v > 0:
        assert d.v * fold < 2**64
        if fold >= 2**32 and c_const < 2**32:
            assert d.v < 2**32
        cc.add_expr(fold_rem_expr("d"), d.v * fold)
    cc.add_expr("tn1", TOPM)
    if cc.v <= 2 * TOPM:
        out_top_excess = max(0, cc.v - TOPM)
        assert out_top_excess <= TOPM // 3, "32-bit top limb excess exceeds TOPM // 3"
        w("    r->n[%d] = (uint32_t)c;" % (N - 1))
    else:
        out_top_excess = 0
        tx_max = cc.v >> TOP
        assert tx_max < 2**32
        f0_max = M + tx_max * c_const
        assert f0_max < 2**64
        f1_max = M + (f0_max >> R)
        assert f1_max < 2**64
        assert M + (f1_max >> R) <= 2 * M, "top-fold carry exceeds magnitude 1"
        w("    tx = (uint32_t)(c >> %d);" % TOP)
        w("    r->n[%d] = (uint32_t)c & 0x%xUL;" % (N - 1, TOPM))
        w("    c = (uint64_t)r->n[0] + (uint64_t)tx * 0x%xULL;" % c_const)
        w("    r->n[0] = (uint32_t)c & 0x%xUL;" % M)
        w("    c = (c >> %d) + r->n[1];" % R)
        w("    r->n[1] = (uint32_t)c & 0x%xUL;" % M)
        w("    r->n[2] += (uint32_t)(c >> %d);" % R)

    decls = []
    for i in range(N):
        decls.append("    uint32_t a%d = a->n[%d];" % (i, i))
    decls.append("    uint32_t tn2, tn1, tx;")
    u64s = ["c", "d", "u"]
    if cc.hi_used:
        u64s.append("c_hi")
    if d.hi_used:
        u64s.append("d_hi")
    decls.append("    uint64_t " + ", ".join(u64s) + ";")
    return "\n".join(decls + body), out_top_excess


def emit_field_mul_header(name, lay, lay32, p):
    K = p.bit_length()
    c = 2**K - p
    fold = (2 ** (lay["R"] * lay["N"])) % p
    fold32 = (2 ** (lay32["R"] * lay32["N"])) % p
    sqr_body, sqr_top_excess = emit_mulsqr(lay, K, c, fold, True)
    mul_school_body, mul_top_excess = emit_mulsqr(lay, K, c, fold, False)
    top_excess64 = max(256, sqr_top_excess, mul_top_excess)
    mul32_body, mul32_top_excess = emit_mulsqr_32(lay32, K, c, fold32, False)
    sqr32_body, sqr32_top_excess = emit_mulsqr_32(lay32, K, c, fold32, True)
    top_excess32 = max(256, mul32_top_excess, sqr32_top_excess)
    sqr_n_loop = "    int i;\n    for (i = 0; i < n; i++) {\n        bk_fe_sqr_body(r, r);\n    }"
    # Schoolbook multiplication with the bounds-checked fold for every curve.
    # (libbkcurves also carried hand-scheduled Karatsuba and low-register
    # emitters tuned for bk383's and bk511's limb sizes; they do not apply to
    # 9 x 58 and were removed with those curves.)
    mul_body = mul_school_body
    sqr_inner_body = "    bk_fe_sqr_body(r, a);"
    sqr_low_block = []
    sqr_n_body = sqr_n_loop
    low32_block = []
    sqr_n32_call = "        bk_fe_sqr_inner(&t, &t);"
    o = ["/* Generated by bk/tools/gen_curve.py. Do not edit. */",
         "/* Straight-line fe_mul / fe_sqr for %s (%dx%d / 32-bit %dx%d). */" % (
             name, lay["N"], lay["R"], lay32["N"], lay32["R"]),
         "#ifndef BK_CURVE_%s_FIELD_MUL_H" % name.upper(),
         "#define BK_CURVE_%s_FIELD_MUL_H" % name.upper(),
         "",
         "#if defined(SECP256K1_WIDEMUL_INT64)",
         "",
         "static void bk_fe_mul_inner(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {",
         mul32_body,
         "}",
         "",
         "static void bk_fe_sqr_inner(secp256k1_fe *r, const secp256k1_fe *a) {",
         sqr32_body,
         "}",
         ""] + low32_block + [
         "static void bk_fe_sqr_n_inner(secp256k1_fe *r, int n) {",
         "    secp256k1_fe t = *r;",
         "    int i;",
         "    for (i = 0; i < n; i++) {",
         sqr_n32_call,
         "    }",
         "    *r = t;",
         "}",
         "",
         "#else",
         "",
         "static void bk_fe_mul_inner(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {",
         mul_body,
         "}",
         "",
         "SECP256K1_FORCE_INLINE static void bk_fe_sqr_body(secp256k1_fe *r, const secp256k1_fe *a) {",
         sqr_body,
         "}",
         "",
         "static void bk_fe_sqr_inner(secp256k1_fe *r, const secp256k1_fe *a) {",
         sqr_inner_body,
         "}",
         ""] + sqr_low_block + [
         "static void bk_fe_sqr_n_inner(secp256k1_fe *r, int n) {",
         sqr_n_body,
         "}",
         "",
         "#endif",
         "",
         "#endif"]
    return "\n".join(o) + "\n"


def pow_schedule(e):
    """Splits e as (2^m - 1) * 2^t + low with low < 2^t and t minimal."""
    bl = e.bit_length()
    t = 0
    for i in range(bl):
        if not (e >> i) & 1:
            t = i + 1
    m = bl - t
    low = e & ((1 << t) - 1)
    assert ((2**m - 1) << t) + low == e and m > 0
    return m, t, low


def signed62(v, limbs):
    out = []
    for _ in range(limbs):
        out.append(v & ((1 << 62) - 1))
        v >>= 62
    assert v == 0
    return out


def signed30(v, limbs):
    out = []
    for _ in range(limbs):
        out.append(v & ((1 << 30) - 1))
        v >>= 30
    assert v == 0
    return out


def glv_checks(C, g):
    n = C.n
    assert (g["a1"] + g["b1"] * C.lam) % n == 0
    assert (g["a2"] + g["b2"] * C.lam) % n == 0
    assert g["a1"] > 0 and g["b1"] < 0 and g["a2"] == -g["b1"] and g["b2"] > 0
    assert g["a1"] * g["a1"] - g["a1"] * g["b1"] + g["b1"] * g["b1"] == n
    det = g["a1"] * g["b2"] - g["a2"] * g["b1"]
    assert abs(det) == n
    shift = g["shift"]
    # Recompute g1, g2 as round(2^shift * b2 / n) and round(2^shift * (-b1) / n).
    assert g["g1"] == (2**shift * g["b2"] + n // 2) // n
    assert g["g2"] == (2**shift * -g["b1"] + n // 2) // n
    eps = Fraction(n, 1 << shift)
    half_plus_eps = Fraction(1, 2) + eps
    b_k1 = math.floor((abs(g["a1"]) + abs(g["a2"])) * half_plus_eps) + 2
    b_k2 = math.floor((abs(g["b1"]) + abs(g["b2"])) * half_plus_eps) + 2
    half_bits = max(b_k1.bit_length(), b_k2.bit_length())
    minus_b1 = -g["b1"] % n
    minus_b2 = -g["b2"] % n
    minus_lam = -C.lam % n
    rng = random.Random(1)
    worst = 0
    for i in range(20000):
        k = rng.randrange(n) if i > 2 else [0, 1, n - 1][i]
        c1 = (k * g["g1"] + (1 << (shift - 1))) >> shift
        c2 = (k * g["g2"] + (1 << (shift - 1))) >> shift
        r2 = (c1 * minus_b1 + c2 * minus_b2) % n
        r1 = (k + r2 * minus_lam) % n
        assert (r1 + r2 * C.lam) % n == k
        for r in (r1, r2):
            mag = r if r < n // 2 else n - r
            worst = max(worst, mag.bit_length())
    assert worst <= half_bits, (worst, half_bits)
    return half_bits, minus_b1, minus_b2, minus_lam


def is_probable_prime(m):
    """20-base deterministic Miller-Rabin check (full ECPP certs live in bip-bk-curves/certs/)."""
    if m <= 3 or (m & 1) == 0:
        return False
    d_mr, s_mr = m - 1, 0
    while (d_mr & 1) == 0:
        d_mr >>= 1
        s_mr += 1
    for base in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71):
        x_mr = pow(base, d_mr, m)
        if x_mr != 1 and x_mr != m - 1:
            for _ in range(s_mr - 1):
                x_mr = (x_mr * x_mr) % m
                if x_mr == m - 1:
                    break
            else:
                return False
    return True


def poly_mulmod(a, b, m, p):
    """Product of polynomials a*b mod the monic polynomial m over F_p (lists, low first)."""
    r = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            r[i + j] = (r[i + j] + x * y) % p
    d = len(m) - 1
    for k in range(len(r) - 1, d - 1, -1):
        c = r[k]
        if c:
            for j in range(d + 1):
                r[k - d + j] = (r[k - d + j] - c * m[j]) % p
    return r[:d] + [0] * (d - len(r[:d]))


def cubic_has_root(a, b, p):
    """True iff f = x^3 + a*x + b has a root in F_p, that is iff
    gcd(x^p - x, f) has positive degree."""
    m = [b % p, a % p, 0, 1]
    r, base, e = [1, 0, 0], [0, 1, 0], p
    while e:
        if e & 1:
            r = poly_mulmod(r, base, m, p)
        base = poly_mulmod(base, base, m, p)
        e >>= 1
    g = [(r[0]) % p, (r[1] - 1) % p, r[2] % p]  # x^p - x mod f

    def trim(u):
        while u and u[-1] == 0:
            u = u[:-1]
        return u

    def pmod(u, v):
        u = u[:]
        while len(u) >= len(v):
            c = u[-1] * pow(v[-1], -1, p) % p
            sh = len(u) - len(v)
            for j in range(len(v)):
                u[sh + j] = (u[sh + j] - c * v[j]) % p
            u = trim(u)
        return u

    u, v = trim(m[:]), trim(g)
    while v:
        u, v = v, pmod(u, v)
    return len(u) > 1  # gcd of positive degree


def gen(name, C, lay, lay32, glv):
    p = C.p
    assert is_probable_prime(p), "field modulus p failed Miller-Rabin primality test"
    K, c, TOP, fold = check_field_layout(name, p, lay)
    K32, c32, TOP32, fold32, neg_borrow32 = check_field_layout_32(name, p, lay32)
    assert K == K32 and c == c32
    _, sqr_top_excess = emit_mulsqr(lay, K, c, fold, True)
    _, mul_top_excess = emit_mulsqr(lay, K, c, fold, False)
    top_excess64 = max(256, sqr_top_excess, mul_top_excess)
    _, sqr32_top_excess = emit_mulsqr_32(lay32, K32, c32, fold32, True)
    _, mul32_top_excess = emit_mulsqr_32(lay32, K32, c32, fold32, False)
    top_excess32 = max(256, sqr32_top_excess, mul32_top_excess)
    assert top_excess32 <= (2**TOP32 - 1) // 3, "32-bit BK_FE_FRESH_TOP_EXCESS exceeds TOPM // 3"
    N, R = lay["N"], lay["R"]
    N32, R32 = lay32["N"], lay32["R"]
    fe_bytes = C.size
    fe_words = (K + 63) // 64
    fe_words32 = (K + 31) // 32
    P_limbs = fe_limbs(lay, p)
    P_limbs32 = fe_limbs(lay32, p)
    o = []
    w = o.append
    guard = "BK_CURVE_%s_H" % name.upper()
    w("/* Generated by bk/tools/gen_curve.py. Do not edit. */")
    w("#ifndef %s" % guard)
    w("#define %s" % guard)
    w("")
    w("#define BK_FE_K %d" % K)
    w("#define BK_FE_C 0x%xULL" % c)
    w("#define BK_FE_BYTES %d" % fe_bytes)
    p_bytes = p.to_bytes(fe_bytes, "big")
    w("#define BK_FE_P_BYTES { " + ", ".join("0x%02x" % b for b in p_bytes) + " }")
    w("")
    # Proven upper bound on half-delta divsteps for 0 <= g <= f <= 2^K:
    # floor((45907 * K + 26313) / 19929) from sipa/safegcd-bounds/genproofhd.md
    # (proven by convex-hull analysis). Exact convex-hull thresholds from
    # sipa/safegcd-bounds/half_delta_output.txt:
    #   K=256:  590 (exact threshold 2^256.010, matches upstream libsecp256k1)
    #   K=383:  883 (exact threshold 2^383.190; 15*59 = 885, 30*30 = 900)
    #   K=511: 1178 (exact threshold 2^511.262; 20*59 = 1180, 40*30 = 1200)
    hd_bound = 590 if K == 256 else (45907 * K + 26313) // 19929
    ct_iters32 = (hd_bound + 29) // 30
    ct_iters64 = (hd_bound + 58) // 59
    assert ct_iters32 * 30 >= hd_bound and ct_iters64 * 59 >= hd_bound
    w("#if defined(SECP256K1_WIDEMUL_INT64)")
    w("#define BK_FE_N %d" % N32)
    w("#define BK_FE_R %d" % R32)
    w("#define BK_FE_TOP %d" % TOP32)
    w("#define BK_FE_FRESH_TOP_EXCESS %dUL" % top_excess32)
    w("#define BK_FE_FOLD 0x%xULL /* 2^(R*N) mod p */" % fold32)
    w("#define BK_FE_WORDS %d" % fe_words32)
    w("#define BK_FE_NEG_BORROW %d" % neg_borrow32)
    w("#define BK_FE_P_LIMBS %s" % c_array(P_limbs32, "0x%08xUL"))
    limbs30 = (K + 2 + 29) // 30
    if 30 * (limbs30 - 1) + 29 < K + 2:
        limbs30 += 1
    w("#define BK_MODINV32_LIMBS %d" % limbs30)
    w("#define BK_MODINV32_P %s" % c_array(signed30(p, limbs30), "0x%08xL"))
    w("#define BK_MODINV32_P_INV30 0x%08xUL" % (pow(p, -1, 2**30)))
    w("/* Proven safegcd-bounds half-delta bound: %d divsteps (%d * 30 = %d). */" % (hd_bound, ct_iters32, ct_iters32 * 30))
    w("#define BK_MODINV32_CT_ITERS %d" % ct_iters32)
    w("#define BK_MODINV32_MAX_ITERS %d" % ((3 * K) // 30 + 3))
    w("#else")
    w("#define BK_FE_N %d" % N)
    w("#define BK_FE_R %d" % R)
    w("#define BK_FE_TOP %d" % TOP)
    w("#define BK_FE_FRESH_TOP_EXCESS %dULL" % top_excess64)
    w("#define BK_FE_FOLD 0x%xULL /* 2^(R*N) mod p */" % fold)
    w("#define BK_FE_WORDS %d" % fe_words)
    w("#define BK_FE_P_LIMBS %s" % c_array(P_limbs))
    limbs = (K + 2 + 61) // 62
    if 62 * (limbs - 1) + 61 < K + 2:
        limbs += 1
    w("#define BK_MODINV64_LIMBS %d" % limbs)
    w("#define BK_MODINV64_P %s" % c_array(signed62(p, limbs)))
    w("#define BK_MODINV64_P_INV62 0x%016xULL" % (pow(p, -1, 2**62)))
    w("/* Proven safegcd-bounds half-delta bound: %d divsteps (%d * 59 = %d). */" % (hd_bound, ct_iters64, ct_iters64 * 59))
    w("#define BK_MODINV64_CT_ITERS %d" % ct_iters64)
    w("#define BK_MODINV64_MAX_ITERS %d" % ((3 * K) // 62 + 2))
    w("#endif")
    w("")
    for label, e in (("SQRT", (p + 1) // 4), ("LEGENDRE", (p - 1) // 2)):
        m, t, low = pow_schedule(e)
        w("#define BK_FE_POW_%s_ONES %d" % (label, m))
        w("#define BK_FE_POW_%s_LOWBITS %d" % (label, t))
        w("#define BK_FE_POW_%s_LOW 0x%xULL" % (label, low))
        # bk_fe_pow_schedule reads LOW as one 64-bit word, or squares LOWBITS
        # times when LOW is 0 (2^519 for 2^521 - 1).
        assert t <= 64 or low == 0
    if C is not Secp:
        n = C.n
        Kn = n.bit_length()
        assert Kn == K
        # Verify cofactor == 1 via Hasse's bound: ref.check_curve(C) checks
        # G != O and n*G == O; verifying n is prime (20-base Miller-Rabin here;
        # full ECPP certificates live in bip-bk-curves/certs/) forces ord(G) = n
        # so n | #E(F_p), and 2*n > p + 1 + floor(2*sqrt(p)) forces #E(F_p) = n.
        assert is_probable_prime(n), "n failed Miller-Rabin primality test"
        hasse = math.isqrt(4 * p)
        assert abs(p + 1 - n) <= hasse and 2 * n > p + 1 + hasse
        if C.a == 0:
            # Verify -b is not a cube mod p (so x^3 + b == 0 has no roots in F_p,
            # ensuring no 2-torsion / y == 0 points and g != 0 in ecmult_const_xonly).
            assert (p - 1) % 3 == 0 and pow((-C.b) % p, (p - 1) // 3, p) != 1
        else:
            # x^3 + a*x + b has no root in F_p: no point with y == 0 (n is odd and
            # the cofactor is 1, so this follows, but check it directly).
            assert C.a == -3
            assert not cubic_has_root(C.a, C.b, p)
        # Verify b is not a square mod p (so x == 0 is never on the curve,
        # allowing all-zero pubkeys to serve as an unambiguous invalid sentinel).
        assert pow(C.b, (p - 1) // 2, p) == p - 1
        # Verify n < p < 2*n (for inversion-free ECDSA verification and recovery).
        assert p > n and 2 * n > p
        sw = (Kn + 63) // 64
        nc = 2**Kn - n
        split_g = (Kn + 1) // 2
        w("")
        w("#define BK_B %d" % C.b)
        if C.a == 0:
            w("/* y^2 = x^3 + b with the GLV endomorphism (x, y) -> (beta*x, y) = lambda*(x, y). */")
            w("#define BK_HAS_GLV 1")
        else:
            w("/* y^2 = x^3 - 3x + b; no efficient endomorphism. */")
            w("#define BK_A_IS_MINUS_3 1")
        if C.hash == "sha512":
            w("/* Tagged hashes, hash_wide, RFC 6979 and ECDH use SHA-512. */")
            w("#define BK_HASH_SHA512 1")
        else:
            assert C.hash == "sha256"
        w("/* ECDSA message (digest) length in bytes. */")
        w("#define BK_ECDSA_MSG_BYTES %d" % ref.ecdsa_msg_bytes(C))
        w("/* Spare top bits in a %d-byte encoding of a %d-bit value. */" % (fe_bytes, K))
        w("#define BK_SPARE_BITS %d" % (8 * fe_bytes - K))
        w("#if defined(SECP256K1_WIDEMUL_INT64)")
        w("#define BK_GX_LIMBS %s" % c_array(fe_limbs(lay32, C.gx), "0x%08xUL"))
        w("#define BK_GY_LIMBS %s" % c_array(fe_limbs(lay32, C.gy), "0x%08xUL"))
        if glv is not None:
            w("#define BK_BETA_LIMBS %s" % c_array(fe_limbs(lay32, C.beta), "0x%08xUL"))
        w("#define BK_FE_ORDER_LIMBS %s" % c_array(fe_limbs(lay32, n), "0x%08xUL"))
        w("#define BK_FE_P_MINUS_ORDER_LIMBS %s" % c_array(fe_limbs(lay32, p - n), "0x%08xUL"))
        w("#define BK_MODINV32_N %s" % c_array(signed30(n, limbs30), "0x%08xL"))
        w("#define BK_MODINV32_N_INV30 0x%08xUL" % (pow(n, -1, 2**30)))
        w("#else")
        w("#define BK_GX_LIMBS %s" % c_array(fe_limbs(lay, C.gx)))
        w("#define BK_GY_LIMBS %s" % c_array(fe_limbs(lay, C.gy)))
        if glv is not None:
            w("#define BK_BETA_LIMBS %s" % c_array(fe_limbs(lay, C.beta)))
        w("#define BK_FE_ORDER_LIMBS %s" % c_array(fe_limbs(lay, n)))
        w("#define BK_FE_P_MINUS_ORDER_LIMBS %s" % c_array(fe_limbs(lay, p - n)))
        w("#define BK_MODINV64_N %s" % c_array(signed62(n, limbs)))
        w("#define BK_MODINV64_N_INV62 0x%016xULL" % (pow(n, -1, 2**62)))
        w("#endif")
        w("")
        w("#define BK_SC_BITS %d" % Kn)
        w("#define BK_SC_WORDS %d" % sw)
        w("#define BK_SC_N %s" % c_array(words(n, sw)))
        w("#define BK_SC_NC_WORDS %d" % ((nc.bit_length() + 63) // 64))
        w("#define BK_SC_NC %s /* 2^BITS - n */" % c_array(words(nc, (nc.bit_length() + 63) // 64)))
        if glv is None:
            # No endomorphism: the verification and signing paths work on full-width
            # scalars. The generator table is split at bit SPLIT_G (G and 2^SPLIT_G * G).
            w("/* The generator scalar is split at this bit (tables for G and 2^SPLIT_G * G). */")
            w("#define BK_SC_SPLIT_G %d" % split_g)
            w("/* wNAF length for a full scalar (BITS + 1 digits). */")
            w("#define BK_WNAF_LEN %d" % (Kn + 1))
            w("/* wNAF length for one half of a split generator scalar. */")
            w("#define BK_WNAF_G_LEN %d" % (max(split_g, Kn - split_g) + 1))
            # Constants for secp256k1_ecmult_const (Hamburg signed-digit comb without
            # GLV): for v in [0, 2^l), sum_i (2*v_i - 1) * 2^i = 2v + 1 - 2^l, so
            # q*A = C_l(v, A) for v = (q + K) / 2 mod n with K = 2^l - 1 mod n.
            # v < n < 2^Kn requires l >= Kn.
            w("/* Constants for constant-time scalar multiplication (ecmult_const): K = 2^l - 1 mod n. */")
            const_ls = sorted(set(((Kn + gs - 1) // gs) * gs for gs in range(1, 7)))
            inv2 = pow(2, -1, n)
            rng_ec = random.Random(2)
            for l_bits in const_ls:
                assert l_bits >= Kn
                k_const = ((1 << l_bits) - 1) % n
                for idx_ec in range(256):
                    q_ec = [0, 1, n - 1, n - 2][idx_ec] if idx_ec < 4 else rng_ec.randrange(n)
                    v = ((q_ec + k_const) * inv2) % n
                    assert 0 <= v < (1 << l_bits)
                    assert (2 * v + 1 - (1 << l_bits)) % n == q_ec
                w("#define BK_ECMULT_CONST_K_%d %s" % (l_bits, c_array(words(k_const, sw))))
            w("")
            w("#endif")
            return "\n".join(o) + "\n"
        half_bits, mb1, mb2, mlam = glv_checks(C, glv)
        gw = max(glv["g1"].bit_length(), glv["g2"].bit_length())
        gw = (gw + 63) // 64
        w("#define BK_SC_LAMBDA %s" % c_array(words(C.lam, sw)))
        w("#define BK_SC_MINUS_LAMBDA %s" % c_array(words(mlam, sw)))
        w("#define BK_SC_MINUS_B1 %s" % c_array(words(mb1, sw)))
        w("#define BK_SC_MINUS_B2 %s" % c_array(words(mb2, sw)))
        w("#define BK_SC_GWORDS %d" % gw)
        w("#define BK_SC_G1 %s" % c_array(words(glv["g1"], gw)))
        w("#define BK_SC_G2 %s" % c_array(words(glv["g2"], gw)))
        w("#define BK_SC_GLV_SHIFT %d" % glv["shift"])
        hw = (half_bits + 63) // 64
        split_g4 = split_g // 2
        assert split_g4 * 2 == split_g
        w("#define BK_SC_HALF_WORDS %d" % hw)
        w("#define BK_SC_A1 %s" % c_array(words(glv["a1"], hw)))
        w("#define BK_SC_NEG_B1 %s" % c_array(words(-glv["b1"], hw)))
        w("#define BK_SC_B2 %s" % c_array(words(glv["b2"], hw)))
        w("/* After the lambda split both halves are below 2^HALF_BITS in absolute value. */")
        w("#define BK_SC_HALF_BITS %d" % half_bits)
        w("/* The generator scalar is split at this bit (and halved again for 4D GLV). */")
        w("#define BK_SC_SPLIT_G %d" % split_g)
        w("#define BK_SC_SPLIT_G4 %d" % split_g4)
        w("#define BK_WNAF_LEN %d" % (max(half_bits, split_g) + 1))
        w("#define BK_WNAF4_LEN %d" % (split_g4 + 6))
        # Constants for secp256k1_ecmult_const:
        # S_OFFSET = 2^half_bits, K(l) = (2^l - 2^(half_bits+1) - 1) * (1 + lambda) mod n.
        w("/* Constants for constant-time GLV scalar multiplication (ecmult_const). */")
        w("#define BK_ECMULT_CONST_OFFSET %s" % c_array(words(1 << half_bits, sw)))
        const_ls = sorted(set(((half_bits + 1 + gs - 1) // gs) * gs for gs in range(1, 7)))
        rng_ec = random.Random(2)
        inv2 = pow(2, -1, n)
        for l_bits in const_ls:
            k_const = ((1 << l_bits) - (1 << (half_bits + 1)) - 1) * (1 + C.lam) % n
            # Verify the ecmult_const identity on edge and random scalars.
            for idx_ec in range(256):
                q_ec = [0, 1, n - 1][idx_ec] if idx_ec < 3 else rng_ec.randrange(n)
                s_ec = ((q_ec + k_const) * inv2) % n
                c1 = (s_ec * glv["g1"] + (1 << (glv["shift"] - 1))) >> glv["shift"]
                c2 = (s_ec * glv["g2"] + (1 << (glv["shift"] - 1))) >> glv["shift"]
                r2 = (c1 * mb1 + c2 * mb2) % n
                r1 = (s_ec + r2 * mlam) % n
                v1 = (r1 + (1 << half_bits)) % n
                v2 = (r2 + (1 << half_bits)) % n
                assert 0 <= v1 < (1 << (half_bits + 1))
                assert 0 <= v2 < (1 << (half_bits + 1))
                lhs = ((2 * v1 + 1 - (1 << l_bits)) + (2 * v2 + 1 - (1 << l_bits)) * C.lam) % n
                assert lhs == q_ec
            w("#define BK_ECMULT_CONST_K_%d %s" % (l_bits, c_array(words(k_const, sw))))
    w("")
    w("#endif")
    return "\n".join(o) + "\n"


class Secp:
    name = "SECP256K1"
    p = 2**256 - 2**32 - 977
    size = 32


def main():
    os.makedirs(OUT, exist_ok=True)
    targets = [("satp521d1", ref.SATP521D1), ("secp256k1", Secp)]
    for name, C in targets:
        if C is not Secp:
            ref.check_curve(C)
        text = gen(name, C, LAYOUTS[name], LAYOUTS32[name], GLV.get(name))
        path = os.path.join(OUT, name + ".h")
        with open(path, "w") as f:
            f.write(text)
        print("wrote", os.path.relpath(path))
        path = os.path.join(OUT, name + "_field_mul.h")
        with open(path, "w") as f:
            f.write(emit_field_mul_header(name, LAYOUTS[name], LAYOUTS32[name], C.p))
        print("wrote", os.path.relpath(path))


if __name__ == "__main__":
    main()
