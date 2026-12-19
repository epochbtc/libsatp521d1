#!/usr/bin/env python3
"""Generate src/curves/<name>.h: every derived constant for one curve.

Each value is computed from the parameters in reference.py (vendored from
rbitcoin-org/bips) and checked here before it is written. Run from anywhere:

    python3 tools/gen_curve.py

The output is deterministic; CI can regenerate and diff it.
"""

from fractions import Fraction
import hashlib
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

MAX_MAG = 32   # largest magnitude any field element may have
MUL_MAG = 8    # largest magnitude of a fe_mul / fe_sqr input


SHA256_IV = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]
SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]


def sha256_compress(state, block):
    """One SHA-256 compression (FIPS 180-4 6.2.2) of a 64-byte block: the
    midstate after that block. hashlib does not expose midstates."""
    assert len(block) == 64

    def rotr(x, r):
        return ((x >> r) | (x << (32 - r))) & 0xffffffff

    m = [int.from_bytes(block[4 * i:4 * i + 4], "big") for i in range(16)]
    for i in range(16, 64):
        s0 = rotr(m[i - 15], 7) ^ rotr(m[i - 15], 18) ^ (m[i - 15] >> 3)
        s1 = rotr(m[i - 2], 17) ^ rotr(m[i - 2], 19) ^ (m[i - 2] >> 10)
        m.append((m[i - 16] + s0 + m[i - 7] + s1) & 0xffffffff)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g))
              + SHA256_K[i] + m[i]) & 0xffffffff
        t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) & 0xffffffff
        a, b, c, d, e, f, g, h = (t1 + t2) & 0xffffffff, a, b, c, (d + t1) & 0xffffffff, e, f, g
    return [(x + y) & 0xffffffff for x, y in zip(state, (a, b, c, d, e, f, g, h))]


def _sha256_selftest():
    # The compression function, finished by hand, must agree with hashlib.
    msg = b"abc"
    block = msg + b"\x80" + b"\x00" * (55 - len(msg)) + (8 * len(msg)).to_bytes(8, "big")
    out = b"".join(x.to_bytes(4, "big") for x in sha256_compress(SHA256_IV, block))
    assert out == hashlib.sha256(msg).digest()


_sha256_selftest()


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
    # Tight ops (satp_fe_add_x_t, satp_fe_double_x_t) require top excess <= TOPM // 3.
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
        # p[0] is small relative to 2^R).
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


def emit_mul_low_521(lay, K, c_const, fold):
    """Single-accumulator 9x58 fe_mul_low for p = 2^521 - 1 (fold = 2, c = 1)."""
    N, R = lay["N"], lay["R"]
    TOP = K - R * (N - 1)
    M = 2**R - 1
    TOPM = 2**TOP - 1
    assert N == 9 and R == 58 and TOP == 57 and c_const == 1 and fold == 2
    out = []
    w = out.append
    for i in range(N):
        w("    uint64_t a%d = a->n[%d];" % (i, i))
    for i in range(1, N):
        w("    uint64_t a%d_2 = a%d * 2;" % (i, i))
    w("    uint64_t t0, t1;")
    w("    secp256k1_uint128 c;")
    w("    secp256k1_u128_from_u64(&c, 0);")
    for k in range(N):
        for i in range(N):
            j = (k - i) % N
            if i + j < N:
                w("    secp256k1_u128_accum_mul(&c, a%d, b->n[%d]);" % (i, j))
            else:
                w("    secp256k1_u128_accum_mul(&c, a%d_2, b->n[%d]);" % (i, j))
        if k == 0:
            w("    t0 = secp256k1_u128_to_u64(&c) & 0x%xULL;" % M)
            w("    secp256k1_u128_rshift(&c, %d);" % R)
        elif k == 1:
            w("    t1 = secp256k1_u128_to_u64(&c) & 0x%xULL;" % M)
            w("    secp256k1_u128_rshift(&c, %d);" % R)
        elif k < N - 1:
            w("    r->n[%d] = secp256k1_u128_to_u64(&c) & 0x%xULL;" % (k, M))
            w("    secp256k1_u128_rshift(&c, %d);" % R)
        else:
            w("    r->n[%d] = secp256k1_u128_to_u64(&c) & 0x%xULL;" % (k, TOPM))
            w("    secp256k1_u128_rshift(&c, %d);" % TOP)
    w("    secp256k1_u128_accum_u64(&c, t0);")
    w("    r->n[0] = secp256k1_u128_to_u64(&c) & 0x%xULL;" % M)
    w("    secp256k1_u128_rshift(&c, %d);" % R)
    w("    r->n[1] = t1 + secp256k1_u128_to_u64(&c);")
    return "\n".join(out)


def emit_sqr_low_521(lay, K, c_const, fold):
    """Single-accumulator 9x58 fe_sqr_low for p = 2^521 - 1 (fold = 2, c = 1)."""
    N, R = lay["N"], lay["R"]
    TOP = K - R * (N - 1)
    M = 2**R - 1
    TOPM = 2**TOP - 1
    assert N == 9 and R == 58 and TOP == 57 and c_const == 1 and fold == 2
    out = []
    w = out.append
    for i in range(N):
        w("    uint64_t a%d = a->n[%d];" % (i, i))
    w("    uint64_t t0, t1;")
    w("    secp256k1_uint128 c;")
    w("    secp256k1_u128_from_u64(&c, 0);")
    for k in range(N):
        for i in range(N):
            j = (k - i) % N
            if i > j:
                continue
            if i + j < N:
                if i == j:
                    w("    secp256k1_u128_accum_mul(&c, a%d, a%d);" % (i, i))
                else:
                    w("    secp256k1_u128_accum_mul(&c, a%d * 2, a%d);" % (i, j))
            else:
                if i == j:
                    w("    secp256k1_u128_accum_mul(&c, a%d * 2, a%d);" % (i, i))
                else:
                    w("    secp256k1_u128_accum_mul(&c, a%d * 4, a%d);" % (i, j))
        if k == 0:
            w("    t0 = secp256k1_u128_to_u64(&c) & 0x%xULL;" % M)
            w("    secp256k1_u128_rshift(&c, %d);" % R)
        elif k == 1:
            w("    t1 = secp256k1_u128_to_u64(&c) & 0x%xULL;" % M)
            w("    secp256k1_u128_rshift(&c, %d);" % R)
        elif k < N - 1:
            w("    r->n[%d] = secp256k1_u128_to_u64(&c) & 0x%xULL;" % (k, M))
            w("    secp256k1_u128_rshift(&c, %d);" % R)
        else:
            w("    r->n[%d] = secp256k1_u128_to_u64(&c) & 0x%xULL;" % (k, TOPM))
            w("    secp256k1_u128_rshift(&c, %d);" % TOP)
    w("    secp256k1_u128_accum_u64(&c, t0);")
    w("    r->n[0] = secp256k1_u128_to_u64(&c) & 0x%xULL;" % M)
    w("    secp256k1_u128_rshift(&c, %d);" % R)
    w("    r->n[1] = t1 + secp256k1_u128_to_u64(&c);")
    return "\n".join(out)


def emit_karatsuba3_521(sqr, mag8):
    """3-way Karatsuba (54 muls for mul, 36 muls for sqr) for satp521d1 9x58
    over p = 2^521 - 1 (X = 2^174, X^3 = 2^522 = 2 mod p), using native uint128_t.
    All intermediates are non-negative and strictly below 2^128 even at mag 8."""
    M = (1 << 58) - 1
    TOPM = (1 << 57) - 1
    decls = []
    body = []
    w = body.append

    for i in range(9):
        decls.append(f"    uint64_t a{i} = a->n[{i}];")
    if not sqr:
        for i in range(9):
            decls.append(f"    uint64_t b{i} = b->n[{i}];")
    decls.append("    uint64_t sa0, sa1, sa2;")
    if not sqr:
        decls.append("    uint64_t sb0, sb1, sb2;")
    decls.append("    uint64_t t0, t1, t2;")
    for pref in ("p0_", "p1_", "p2_", "q01_", "q02_", "q12_", "d01_", "d02_", "d12_"):
        decls.append("    uint128_t " + ", ".join(f"{pref}{k}" for k in range(5)) + ";")
    decls.append("    uint128_t c;")

    def emit_3x3(prefix, ax, bx):
        if not sqr:
            w(f"    {prefix}0 = (uint128_t){ax[0]} * {bx[0]};")
            w(f"    {prefix}1 = (uint128_t){ax[0]} * {bx[1]} + (uint128_t){ax[1]} * {bx[0]};")
            w(f"    {prefix}2 = (uint128_t){ax[0]} * {bx[2]} + (uint128_t){ax[1]} * {bx[1]} + (uint128_t){ax[2]} * {bx[0]};")
            w(f"    {prefix}3 = (uint128_t){ax[1]} * {bx[2]} + (uint128_t){ax[2]} * {bx[1]};")
            w(f"    {prefix}4 = (uint128_t){ax[2]} * {bx[2]};")
        else:
            w(f"    {prefix}0 = (uint128_t){ax[0]} * {ax[0]};")
            w(f"    {prefix}1 = (uint128_t)({ax[0]} * 2) * {ax[1]};")
            w(f"    {prefix}2 = (uint128_t)({ax[0]} * 2) * {ax[2]} + (uint128_t){ax[1]} * {ax[1]};")
            w(f"    {prefix}3 = (uint128_t)({ax[1]} * 2) * {ax[2]};")
            w(f"    {prefix}4 = (uint128_t){ax[2]} * {ax[2]};")

    A = [[f"a{i}" for i in range(0, 3)], [f"a{i}" for i in range(3, 6)], [f"a{i}" for i in range(6, 9)]]
    B = [[f"b{i}" for i in range(0, 3)], [f"b{i}" for i in range(3, 6)], [f"b{i}" for i in range(6, 9)]] if not sqr else A

    # P0, P1, P2
    emit_3x3("p0_", A[0], B[0])
    emit_3x3("p1_", A[1], B[1])
    emit_3x3("p2_", A[2], B[2])

    # D01 = (A0+A1)*(B0+B1) - P0 - P1
    w("    sa0 = a0 + a3; sa1 = a1 + a4; sa2 = a2 + a5;")
    if not sqr:
        w("    sb0 = b0 + b3; sb1 = b1 + b4; sb2 = b2 + b5;")
    emit_3x3("q01_", ["sa0", "sa1", "sa2"], ["sb0", "sb1", "sb2"] if not sqr else ["sa0", "sa1", "sa2"])
    for k in range(5):
        w(f"    d01_{k} = q01_{k} - p0_{k} - p1_{k};")

    # D02 = (A0+A2)*(B0+B2) - P0 - P2
    w("    sa0 = a0 + a6; sa1 = a1 + a7; sa2 = a2 + a8;")
    if not sqr:
        w("    sb0 = b0 + b6; sb1 = b1 + b7; sb2 = b2 + b8;")
    emit_3x3("q02_", ["sa0", "sa1", "sa2"], ["sb0", "sb1", "sb2"] if not sqr else ["sa0", "sa1", "sa2"])
    for k in range(5):
        w(f"    d02_{k} = q02_{k} - p0_{k} - p2_{k};")

    # D12 = (A1+A2)*(B1+B2) - P1 - P2
    w("    sa0 = a3 + a6; sa1 = a4 + a7; sa2 = a5 + a8;")
    if not sqr:
        w("    sb0 = b3 + b6; sb1 = b4 + b7; sb2 = b5 + b8;")
    emit_3x3("q12_", ["sa0", "sa1", "sa2"], ["sb0", "sb1", "sb2"] if not sqr else ["sa0", "sa1", "sa2"])
    for k in range(5):
        w(f"    d12_{k} = q12_{k} - p1_{k} - p2_{k};")

    # Combine into 9 columns mod (2^522 - 2) and carry-propagate in one pass
    w("    c = p0_0 + ((d12_0 + d02_3 + p1_3) << 1);")
    w(f"    t0 = (uint64_t)c & 0x{M:x}ULL; c >>= 58;")
    w("    c += p0_1 + ((d12_1 + d02_4 + p1_4) << 1);")
    w(f"    t1 = (uint64_t)c & 0x{M:x}ULL; c >>= 58;")
    w("    c += p0_2 + (d12_2 << 1);")
    w(f"    t2 = (uint64_t)c & 0x{M:x}ULL; c >>= 58;")
    w("    c += p0_3 + d01_0 + ((d12_3 + p2_0) << 1);")
    w(f"    r->n[3] = (uint64_t)c & 0x{M:x}ULL; c >>= 58;")
    w("    c += p0_4 + d01_1 + ((d12_4 + p2_1) << 1);")
    w(f"    r->n[4] = (uint64_t)c & 0x{M:x}ULL; c >>= 58;")
    w("    c += d01_2 + (p2_2 << 1);")
    w(f"    r->n[5] = (uint64_t)c & 0x{M:x}ULL; c >>= 58;")
    w("    c += d01_3 + (p2_3 << 1) + d02_0 + p1_0;")
    w(f"    r->n[6] = (uint64_t)c & 0x{M:x}ULL; c >>= 58;")
    w("    c += d01_4 + (p2_4 << 1) + d02_1 + p1_1;")
    w(f"    r->n[7] = (uint64_t)c & 0x{M:x}ULL; c >>= 58;")
    w("    c += d02_2 + p1_2;")
    w(f"    r->n[8] = (uint64_t)c & 0x{TOPM:x}ULL; c >>= 57;")
    # Fold top carry (2^521 = 1 mod p) into t0, t1, t2
    w("    c += t0;")
    w(f"    r->n[0] = (uint64_t)c & 0x{M:x}ULL; c >>= 58;")
    if mag8:
        w("    t1 += (uint64_t)c;")
        w(f"    r->n[1] = t1 & 0x{M:x}ULL;")
        w("    r->n[2] = t2 + (t1 >> 58);")
    else:
        w("    r->n[1] = t1 + (uint64_t)c;")
        w("    r->n[2] = t2;")
    return "\n".join(decls + body)


def emit_karatsuba3_low_stream_521():
    """Streaming 3-way Karatsuba (54 muls) for satp521d1 mul_low.
    Streams Q01, Q02, Q12, then P0, P1, P2 directly into c0..c8 using a single
    temporary uint128_t v, cutting peak live uint128_t variables from 30 to 10.
    Every intermediate is non-negative and < 2^125 < 2^128."""
    M = (1 << 58) - 1
    TOPM = (1 << 57) - 1
    decls = []
    body = []
    w = body.append

    for i in range(9):
        decls.append(f"    uint64_t a{i} = a->n[{i}];")
    for i in range(9):
        decls.append(f"    uint64_t b{i} = b->n[{i}];")
    decls.append("    uint64_t sa0, sa1, sa2, sb0, sb1, sb2;")
    decls.append("    uint64_t t0, t1;")
    decls.append("    uint128_t c0, c1, c2, c3, c4, c5, c6, c7, c8, v;")

    def expr3(k, ax, bx):
        if k == 0:
            return f"(uint128_t){ax[0]} * {bx[0]}"
        elif k == 1:
            return f"(uint128_t){ax[0]} * {bx[1]} + (uint128_t){ax[1]} * {bx[0]}"
        elif k == 2:
            return f"(uint128_t){ax[0]} * {bx[2]} + (uint128_t){ax[1]} * {bx[1]} + (uint128_t){ax[2]} * {bx[0]}"
        elif k == 3:
            return f"(uint128_t){ax[1]} * {bx[2]} + (uint128_t){ax[2]} * {bx[1]}"
        else:
            return f"(uint128_t){ax[2]} * {bx[2]}"

    A = [[f"a{i}" for i in range(0, 3)], [f"a{i}" for i in range(3, 6)], [f"a{i}" for i in range(6, 9)]]
    B = [[f"b{i}" for i in range(0, 3)], [f"b{i}" for i in range(3, 6)], [f"b{i}" for i in range(6, 9)]]
    SA = ["sa0", "sa1", "sa2"]
    SB = ["sb0", "sb1", "sb2"]

    # 1. Q01 -> c3..c7
    w("    sa0 = a0 + a3; sa1 = a1 + a4; sa2 = a2 + a5;")
    w("    sb0 = b0 + b3; sb1 = b1 + b4; sb2 = b2 + b5;")
    for k in range(5):
        w(f"    c{3+k} = {expr3(k, SA, SB)};")

    # 2. Q02 -> c6..c8, 2* -> c0..c1
    w("    sa0 = a0 + a6; sa1 = a1 + a7; sa2 = a2 + a8;")
    w("    sb0 = b0 + b6; sb1 = b1 + b7; sb2 = b2 + b8;")
    w(f"    c6 += {expr3(0, SA, SB)};")
    w(f"    c7 += {expr3(1, SA, SB)};")
    w(f"    c8 = {expr3(2, SA, SB)};")
    w(f"    c0 = ({expr3(3, SA, SB)}) << 1;")
    w(f"    c1 = ({expr3(4, SA, SB)}) << 1;")

    # 3. 2*Q12 -> c0..c4
    w("    sa0 = a3 + a6; sa1 = a4 + a7; sa2 = a5 + a8;")
    w("    sb0 = b3 + b6; sb1 = b4 + b7; sb2 = b5 + b8;")
    w(f"    c0 += ({expr3(0, SA, SB)}) << 1;")
    w(f"    c1 += ({expr3(1, SA, SB)}) << 1;")
    w(f"    c2 = ({expr3(2, SA, SB)}) << 1;")
    w(f"    c3 += ({expr3(3, SA, SB)}) << 1;")
    w(f"    c4 += ({expr3(4, SA, SB)}) << 1;")

    # 4. P0: +c[0..4], -c[3..7], -c[6..8], -2*c[0..1]
    for k in range(5):
        w(f"    v = {expr3(k, A[0], B[0])};")
        if k < 3:
            w(f"    c{k} += v; c{3+k} -= v; c{6+k} -= v;")
        else:
            # k = 3, 4: +c[k], -c[3+k], -2*c[k-3]
            w(f"    c{k} += v; c{3+k} -= v; c{k-3} -= (v << 1);")

    # 5. P1: -2*c[0..4], -c[3..7], +c[6..8], +2*c[0..1]
    for k in range(5):
        w(f"    v = {expr3(k, A[1], B[1])};")
        if k < 3:
            w(f"    c{k} -= (v << 1); c{3+k} -= v; c{6+k} += v;")
        else:
            w(f"    c{k} -= (v << 1); c{3+k} -= v; c{k-3} += (v << 1);")

    # 6. P2: -2*c[0..4], +2*c[3..7], -c[6..8], -2*c[0..1]
    for k in range(5):
        w(f"    v = {expr3(k, A[2], B[2])};")
        if k < 3:
            w(f"    c{k} -= (v << 1); c{3+k} += (v << 1); c{6+k} -= v;")
        else:
            w(f"    c{k} -= (v << 1); c{3+k} += (v << 1); c{k-3} -= (v << 1);")

    # Carry-propagate c0..c8
    w(f"    t0 = (uint64_t)c0 & 0x{M:x}ULL; v = c0 >> 58;")
    w(f"    v += c1; t1 = (uint64_t)v & 0x{M:x}ULL; v >>= 58;")
    w(f"    v += c2; r->n[2] = (uint64_t)v & 0x{M:x}ULL; v >>= 58;")
    w(f"    v += c3; r->n[3] = (uint64_t)v & 0x{M:x}ULL; v >>= 58;")
    w(f"    v += c4; r->n[4] = (uint64_t)v & 0x{M:x}ULL; v >>= 58;")
    w(f"    v += c5; r->n[5] = (uint64_t)v & 0x{M:x}ULL; v >>= 58;")
    w(f"    v += c6; r->n[6] = (uint64_t)v & 0x{M:x}ULL; v >>= 58;")
    w(f"    v += c7; r->n[7] = (uint64_t)v & 0x{M:x}ULL; v >>= 58;")
    w(f"    v += c8; r->n[8] = (uint64_t)v & 0x{TOPM:x}ULL; v >>= 57;")
    w(f"    v += t0; r->n[0] = (uint64_t)v & 0x{M:x}ULL; v >>= 58;")
    w("    r->n[1] = t1 + (uint64_t)v;")
    return "\n".join(decls + body)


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
    sqr_n_loop = "    int i;\n    for (i = 0; i < n; i++) {\n        satp_fe_sqr_body(r, r);\n    }"
    # Schoolbook multiplication with the bounds-checked fold.
    mul_body = mul_school_body
    sqr_inner_body = "    satp_fe_sqr_body(r, a);"
    sqr_low_block = []
    sqr_n_body = sqr_n_loop
    if name == "satp521d1":
        mul_low_body = emit_mul_low_521(lay, K, c, fold)
        sqr_low_body = emit_sqr_low_521(lay, K, c, fold)
        k3_mul_mag8 = emit_karatsuba3_521(sqr=False, mag8=True)
        k3_mul_low = emit_karatsuba3_521(sqr=False, mag8=False)
        k3_sqr_mag8 = emit_karatsuba3_521(sqr=True, mag8=True)
        sqr_low_block = [
            "#define SATP_FE_HAS_MUL_LOW 1",
            "#define SATP_FE_HAS_SQR_LOW 1",
            "#if defined(SECP256K1_INT128_NATIVE)",
            "static void satp_fe_mul_inner(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {",
            k3_mul_mag8,
            "}",
            "",
            "SECP256K1_FORCE_INLINE static void satp_fe_sqr_body(secp256k1_fe *r, const secp256k1_fe *a) {",
            k3_sqr_mag8,
            "}",
            "",
            "static void satp_fe_mul_low_inner(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {",
            k3_mul_low,
            "}",
            "",
            "SECP256K1_FORCE_INLINE static void satp_fe_sqr_low_body(secp256k1_fe *r, const secp256k1_fe *a) {",
            sqr_low_body,
            "}",
            "#else",
            "static void satp_fe_mul_inner(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {",
            mul_body,
            "}",
            "",
            "SECP256K1_FORCE_INLINE static void satp_fe_sqr_body(secp256k1_fe *r, const secp256k1_fe *a) {",
            sqr_body,
            "}",
            "",
            "static void satp_fe_mul_low_inner(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {",
            mul_low_body,
            "}",
            "",
            "SECP256K1_FORCE_INLINE static void satp_fe_sqr_low_body(secp256k1_fe *r, const secp256k1_fe *a) {",
            sqr_low_body,
            "}",
            "#endif",
            "",
            "static void satp_fe_sqr_low_inner(secp256k1_fe *r, const secp256k1_fe *a) {",
            "    satp_fe_sqr_low_body(r, a);",
            "}",
            "",
        ]
        sqr_n_body = "    int i;\n    for (i = 0; i < n; i++) {\n        satp_fe_sqr_low_body(r, r);\n    }"
    low32_block = []
    sqr_n32_call = "        satp_fe_sqr_inner(&t, &t);"
    o = ["/* Generated by tools/gen_curve.py. Do not edit. */",
         "/* Straight-line fe_mul / fe_sqr for %s (%dx%d / 32-bit %dx%d). */" % (
             name, lay["N"], lay["R"], lay32["N"], lay32["R"]),
         "#ifndef SATP_CURVE_%s_FIELD_MUL_H" % name.upper(),
         "#define SATP_CURVE_%s_FIELD_MUL_H" % name.upper(),
         "",
         "#if defined(SECP256K1_WIDEMUL_INT64)",
         "",
         "static void satp_fe_mul_inner(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {",
         mul32_body,
         "}",
         "",
         "static void satp_fe_sqr_inner(secp256k1_fe *r, const secp256k1_fe *a) {",
         sqr32_body,
         "}",
         ""] + low32_block + [
         "static void satp_fe_sqr_n_inner(secp256k1_fe *r, int n) {",
         "    secp256k1_fe t = *r;",
         "    int i;",
         "    for (i = 0; i < n; i++) {",
         sqr_n32_call,
         "    }",
         "    *r = t;",
         "}",
         "",
         "#else",
         ""] + (sqr_low_block + [
         "static void satp_fe_sqr_inner(secp256k1_fe *r, const secp256k1_fe *a) {",
         sqr_inner_body,
         "}",
         ""] if name == "satp521d1" else [
         "static void satp_fe_mul_inner(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {",
         mul_body,
         "}",
         "",
         "SECP256K1_FORCE_INLINE static void satp_fe_sqr_body(secp256k1_fe *r, const secp256k1_fe *a) {",
         sqr_body,
         "}",
         "",
         "static void satp_fe_sqr_inner(secp256k1_fe *r, const secp256k1_fe *a) {",
         sqr_inner_body,
         "}",
         ""]) + [
         "static void satp_fe_sqr_n_inner(secp256k1_fe *r, int n) {",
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


def gen(name, C, lay, lay32):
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
    assert top_excess32 <= (2**TOP32 - 1) // 3, "32-bit SATP_FE_FRESH_TOP_EXCESS exceeds TOPM // 3"
    N, R = lay["N"], lay["R"]
    N32, R32 = lay32["N"], lay32["R"]
    fe_bytes = C.size
    fe_words = (K + 63) // 64
    fe_words32 = (K + 31) // 32
    P_limbs = fe_limbs(lay, p)
    P_limbs32 = fe_limbs(lay32, p)
    o = []
    w = o.append
    guard = "SATP_CURVE_%s_H" % name.upper()
    w("/* Generated by tools/gen_curve.py. Do not edit. */")
    w("#ifndef %s" % guard)
    w("#define %s" % guard)
    w("")
    w("#define SATP_FE_K %d" % K)
    w("#define SATP_FE_C 0x%xULL" % c)
    w("#define SATP_FE_BYTES %d" % fe_bytes)
    p_bytes = p.to_bytes(fe_bytes, "big")
    w("#define SATP_FE_P_BYTES { " + ", ".join("0x%02x" % b for b in p_bytes) + " }")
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
    w("#define SATP_FE_N %d" % N32)
    w("#define SATP_FE_R %d" % R32)
    w("#define SATP_FE_TOP %d" % TOP32)
    w("#define SATP_FE_FRESH_TOP_EXCESS %dUL" % top_excess32)
    w("#define SATP_FE_FOLD 0x%xULL /* 2^(R*N) mod p */" % fold32)
    w("#define SATP_FE_WORDS %d" % fe_words32)
    w("#define SATP_FE_NEG_BORROW %d" % neg_borrow32)
    w("#define SATP_FE_P_LIMBS %s" % c_array(P_limbs32, "0x%08xUL"))
    limbs30 = (K + 2 + 29) // 30
    if 30 * (limbs30 - 1) + 29 < K + 2:
        limbs30 += 1
    w("#define SATP_MODINV32_LIMBS %d" % limbs30)
    w("#define SATP_MODINV32_P %s" % c_array(signed30(p, limbs30), "0x%08xL"))
    w("#define SATP_MODINV32_P_INV30 0x%08xUL" % (pow(p, -1, 2**30)))
    w("/* Proven safegcd-bounds half-delta bound: %d divsteps (%d * 30 = %d). */" % (hd_bound, ct_iters32, ct_iters32 * 30))
    w("#define SATP_MODINV32_CT_ITERS %d" % ct_iters32)
    w("#define SATP_MODINV32_MAX_ITERS %d" % ((3 * K) // 30 + 3))
    w("#else")
    w("#define SATP_FE_N %d" % N)
    w("#define SATP_FE_R %d" % R)
    w("#define SATP_FE_TOP %d" % TOP)
    w("#define SATP_FE_FRESH_TOP_EXCESS %dULL" % top_excess64)
    w("#define SATP_FE_FOLD 0x%xULL /* 2^(R*N) mod p */" % fold)
    w("#define SATP_FE_WORDS %d" % fe_words)
    w("#define SATP_FE_P_LIMBS %s" % c_array(P_limbs))
    limbs = (K + 2 + 61) // 62
    if 62 * (limbs - 1) + 61 < K + 2:
        limbs += 1
    w("#define SATP_MODINV64_LIMBS %d" % limbs)
    w("#define SATP_MODINV64_P %s" % c_array(signed62(p, limbs)))
    w("#define SATP_MODINV64_P_INV62 0x%016xULL" % (pow(p, -1, 2**62)))
    w("/* Proven safegcd-bounds half-delta bound: %d divsteps (%d * 59 = %d). */" % (hd_bound, ct_iters64, ct_iters64 * 59))
    w("#define SATP_MODINV64_CT_ITERS %d" % ct_iters64)
    w("#define SATP_MODINV64_MAX_ITERS %d" % ((3 * K) // 62 + 2))
    w("#endif")
    w("")
    for label, e in (("SQRT", (p + 1) // 4), ("LEGENDRE", (p - 1) // 2)):
        m, t, low = pow_schedule(e)
        w("#define SATP_FE_POW_%s_ONES %d" % (label, m))
        w("#define SATP_FE_POW_%s_LOWBITS %d" % (label, t))
        w("#define SATP_FE_POW_%s_LOW 0x%xULL" % (label, low))
        # satp_fe_pow_schedule reads LOW as one 64-bit word, or squares LOWBITS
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
        w("#define SATP_B %d" % C.b)
        # The library implements a = -3, SHA-512 for ECDSA (RFC 6979) and
        # tagged SHA-256 for hash_wide.
        assert C.hash == "sha512" and C.tag_hash == "sha256"
        w("/* y^2 = x^3 - 3x + b; no efficient endomorphism. hash_wide (Schnorr, MuSig2,")
        w(" * Silent Payments) uses BIP340 tagged SHA-256; RFC 6979 and ECDH use SHA-512. */")
        pieces = (fe_bytes + 31) // 32
        assert ref.hash_wide_pieces(C) == pieces
        w("/* SHA-256 midstates after the 64-byte tag block of each hash_wide piece")
        w(" * (tag \"%s/<tag>/<i>\", i = 0..%d) for the fixed Schnorr tags. */" % (C.name, pieces - 1))
        for t in ("aux", "nonce", "challenge"):
            mids = []
            for i in range(pieces):
                th = hashlib.sha256(("%s/%s/%d" % (C.name, t, i)).encode("ascii")).digest()
                mids.append(c_array(sha256_compress(SHA256_IV, th + th), "0x%08xUL"))
            w("#define SATP_SCHNORR_MIDSTATE_%s { \\" % t.upper())
            for i, m in enumerate(mids):
                w("    %s%s \\" % (m, "," if i + 1 < pieces else ""))
            w("}")
        w("/* ECDSA message (digest) length in bytes. */")
        w("#define SATP_ECDSA_MSG_BYTES %d" % ref.ecdsa_msg_bytes(C))
        w("/* Spare top bits in a %d-byte encoding of a %d-bit value. */" % (fe_bytes, K))
        w("#define SATP_SPARE_BITS %d" % (8 * fe_bytes - K))
        w("#if defined(SECP256K1_WIDEMUL_INT64)")
        w("#define SATP_GX_LIMBS %s" % c_array(fe_limbs(lay32, C.gx), "0x%08xUL"))
        w("#define SATP_GY_LIMBS %s" % c_array(fe_limbs(lay32, C.gy), "0x%08xUL"))
        w("#define SATP_FE_ORDER_LIMBS %s" % c_array(fe_limbs(lay32, n), "0x%08xUL"))
        w("#define SATP_FE_P_MINUS_ORDER_LIMBS %s" % c_array(fe_limbs(lay32, p - n), "0x%08xUL"))
        w("#define SATP_MODINV32_N %s" % c_array(signed30(n, limbs30), "0x%08xL"))
        w("#define SATP_MODINV32_N_INV30 0x%08xUL" % (pow(n, -1, 2**30)))
        w("#else")
        w("#define SATP_GX_LIMBS %s" % c_array(fe_limbs(lay, C.gx)))
        w("#define SATP_GY_LIMBS %s" % c_array(fe_limbs(lay, C.gy)))
        w("#define SATP_FE_ORDER_LIMBS %s" % c_array(fe_limbs(lay, n)))
        w("#define SATP_FE_P_MINUS_ORDER_LIMBS %s" % c_array(fe_limbs(lay, p - n)))
        w("#define SATP_MODINV64_N %s" % c_array(signed62(n, limbs)))
        w("#define SATP_MODINV64_N_INV62 0x%016xULL" % (pow(n, -1, 2**62)))
        w("#endif")
        w("")
        w("#define SATP_SC_BITS %d" % Kn)
        w("#define SATP_SC_WORDS %d" % sw)
        w("#define SATP_SC_N %s" % c_array(words(n, sw)))
        w("#define SATP_SC_NC_WORDS %d" % ((nc.bit_length() + 63) // 64))
        w("#define SATP_SC_NC %s /* 2^BITS - n */" % c_array(words(nc, (nc.bit_length() + 63) // 64)))
        # The verification and signing paths work on full-width scalars (no
        # endomorphism). The generator table is split at bit SPLIT_G.
        w("/* The generator scalar is split at this bit (tables for G and 2^SPLIT_G * G). */")
        w("#define SATP_SC_SPLIT_G %d" % split_g)
        w("/* wNAF length for a full scalar (BITS + 1 digits). */")
        w("#define SATP_WNAF_LEN %d" % (Kn + 1))
        w("/* wNAF length for one half of a split generator scalar. */")
        w("#define SATP_WNAF_G_LEN %d" % (max(split_g, Kn - split_g) + 1))
        # Constants for secp256k1_ecmult_const (Hamburg signed-digit comb):
        # for v in [0, 2^l), sum_i (2*v_i - 1) * 2^i = 2v + 1 - 2^l, so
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
            w("#define SATP_ECMULT_CONST_K_%d %s" % (l_bits, c_array(words(k_const, sw))))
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
        text = gen(name, C, LAYOUTS[name], LAYOUTS32[name])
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
