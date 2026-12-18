#!/usr/bin/env python3
"""Generate bk/src/curves/bk_exhaustive_groups.h for EXHAUSTIVE_TEST_ORDER builds.

Finds prime-order subgroups of small prime order r = 1 (mod 3) on sextic twists
y^2 = x^3 + B over the real bk383 and bk511 base fields F_p. Every subgroup
admits the same cube-root-of-unity endomorphism (x, y) -> (beta*x, y) = lambda*(x, y)
as the full curve, enabling true upstream-style EXHAUSTIVE_TEST_ORDER builds.

    python3 bk/tools/gen_exhaustive_groups.py
"""

import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reference as ref  # noqa: E402

OUT = os.path.join(HERE, "..", "src", "curves", "bk_exhaustive_groups.h")


def pt_add(p, P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def pt_mul(p, k, P):
    R = None
    A = P
    while k:
        if k & 1:
            R = pt_add(p, R, A)
        A = pt_add(p, A, A)
        k >>= 1
    return R


def to_limbs(v, n, r, suffix):
    mask = (1 << r) - 1
    w = (r + 3) // 4
    fmt = "0x%%0%dx%s" % (w, suffix)
    return "{" + ", ".join(fmt % ((v >> (r * i)) & mask) for i in range(n)) + "}"


def find_group(C, target_r, B):
    p, n = C.p, C.n
    t = p + 1 - n
    u = math.isqrt((4 * p - t * t) // 3)
    assert t * t + 3 * u * u == 4 * p
    orders = [
        p + 1 - t,
        p + 1 + t,
        p + 1 - (t + 3 * u) // 2,
        p + 1 + (t + 3 * u) // 2,
        p + 1 - (t - 3 * u) // 2,
        p + 1 + (t - 3 * u) // 2,
    ]
    # Find the twist order matching y^2 = x^3 + B and divisible by target_r.
    P = None
    twist_ord = None
    for x in range(1, 200):
        rhs = (x * x * x + B) % p
        if pow(rhs, (p - 1) // 2, p) == 1:
            y = pow(rhs, (p + 1) // 4, p)
            if y & 1:
                y = p - y
            for ord_ in orders:
                if ord_ % target_r == 0 and pt_mul(p, ord_, (x, y)) is None:
                    G = pt_mul(p, ord_ // target_r, (x, y))
                    if G is not None:
                        P = G
                        twist_ord = ord_
                        break
            if P is not None:
                break
    assert P is not None, f"Failed to find order-{target_r} point on {C.name} B={B}"
    assert (P[1] * P[1] - (P[0] ** 3 + B)) % p == 0
    assert pt_mul(p, target_r, P) is None

    # Find lambda in [1, target_r - 1] such that lambda * G == (beta * G.x, G.y).
    end_G = ((C.beta * P[0]) % p, P[1])
    lam = None
    for k in range(1, target_r):
        if pt_mul(p, k, P) == end_G:
            lam = k
            break
    assert lam is not None
    assert (lam * lam + lam + 1) % target_r == 0
    assert twist_ord % target_r == 0
    return P, lam


# satp521d1 (a = -3, no endomorphism): points of exactly these orders on
# y^2 = x^3 - 3x + B over 2^521 - 1. They come from a PARI/GP search (the small
# prime factors of the orders of the curves with small B) recorded in
# bk/doc/satp521d1.md; the generator re-checks the curve equation and the
# order before writing them.
SATP_GROUPS = [
    (7, 5,
     0x0007ADBAF3BE5CBF0DE3A1340FABA0CBCA04BD4F0CC18AD70DF7D6F94FDACBF2F7FFD0B09395C195BA88231A6594470678427451C8BCA065361AAA78EDBBF7DC9341,
     0x0176D6F017771A134323680DD358C849F7F5FBD12057611393B078C6C15E1806FAB4B5309462C061E79CB3F1B2A30E5908020334157A125F82E29DF2081062A47CFC),
    (13, 1,
     0x00592370666ECDC71AF19838651A2FD4347983B2441DCBD6027029D02E4C3D583CDFC7006CA6BC3F687D56A41169FFC7BD1AAC6CD27744E951173AE5679FC5470D1E,
     0x019B5E4AA60FC794AF75E4371889ED05AF540AB026E815F4579EC617E32CA1D5479A3C6C949D49BDBCF08317756E83A66720F0F8C2A115A41D6333E5D9672B971EE6),
    (199, 168,
     0x0018BBEB93BDDF69D86007923BF7C9FF70483B9B75998E1CCB3FA84DBCE94C343421973157F8E2C8C413073A7AED073B07B72E1DB89DD74532B990D72CCB549CE02B,
     0x004109FE76FE37BC78B2BAE171E712E2483C914683E7AE17C846C1A5A5C63033A86E6A6E52DDC13366E2C159FAB1F188F4A115C2AD6A2FF6D1551CAC87974298EDAB),
]


def satp_add(p, pt1, pt2):
    """Affine addition on y^2 = x^3 - 3x + B (B is not needed)."""
    if pt1 is None:
        return pt2
    if pt2 is None:
        return pt1
    (x1, y1), (x2, y2) = pt1, pt2
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if pt1 == pt2:
        m = (3 * x1 * x1 - 3) * pow(2 * y1, -1, p) % p
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (m * m - x1 - x2) % p
    return (x3, (m * (x1 - x3) - y1) % p)


def satp_block(lines, n64, r64, n32, r32):
    p = ref.SATP521D1.p
    lines.append("#elif BK_CURVE == 521")
    lines.append("/* satp521d1: points of exactly the given prime order on y^2 = x^3 - 3x + B")
    lines.append(" * over 2^521 - 1 (B = 5, 1, 168; see bk/doc/satp521d1.md). There is no")
    lines.append(" * endomorphism, so no EXHAUSTIVE_TEST_LAMBDA. */")
    for oidx, (r, B, gx, gy) in enumerate(SATP_GROUPS):
        assert (gy * gy - gx**3 + 3 * gx - B) % p == 0, r
        acc = None
        for i in range(1, r + 1):
            acc = satp_add(p, acc, (gx, gy))
            assert (acc is None) == (i == r), (r, i)
        ocond = "#  if" if oidx == 0 else "#  elif"
        lines.append(f"{ocond} EXHAUSTIVE_TEST_ORDER == {r}")
        lines.append(f"#    define EXHAUSTIVE_B {B}")
        lines.append("#    if defined(SECP256K1_WIDEMUL_INT64)")
        lines.append(f"#      define BK_EX_GX_LIMBS {to_limbs(gx, n32, r32, 'UL')}")
        lines.append(f"#      define BK_EX_GY_LIMBS {to_limbs(gy, n32, r32, 'UL')}")
        lines.append("#    else")
        lines.append(f"#      define BK_EX_GX_LIMBS {to_limbs(gx, n64, r64, 'ULL')}")
        lines.append(f"#      define BK_EX_GY_LIMBS {to_limbs(gy, n64, r64, 'ULL')}")
        lines.append("#    endif")
    lines.append("#  else")
    lines.append('#    error "Unsupported EXHAUSTIVE_TEST_ORDER for SATP521D1"')
    lines.append("#  endif")


def main():
    # (curve, (N64, R64), (N32, R32), [(order, B), ...])
    specs = [
        (ref.BK383, (7, 55), (15, 26), [(7, 1), (19, 7), (97, 7)]),
        (ref.BK511, (9, 57), (20, 26), [(7, 8), (19, 9), (43, 8)]),
    ]
    lines = [
        "/* Generated by bk/tools/gen_exhaustive_groups.py. Do not edit. */",
        "#ifndef BK_EXHAUSTIVE_GROUPS_H",
        "#define BK_EXHAUSTIVE_GROUPS_H",
        "",
        "/* Small prime-order subgroups on a = 0 sextic twists y^2 = x^3 + B over",
        " * the real bk383 / bk511 base fields F_p, each admitting the same",
        " * endomorphism (x, y) -> (beta*x, y) = EXHAUSTIVE_TEST_LAMBDA * (x, y). */",
        "",
    ]
    for idx, (C, (n64, r64), (n32, r32), orders) in enumerate(specs):
        cond = "#if" if idx == 0 else "#elif"
        lines.append(f"{cond} BK_CURVE == {C.bits}")
        for oidx, (r, B) in enumerate(orders):
            G, lam = find_group(C, r, B)
            ocond = "#  if" if oidx == 0 else "#  elif"
            lines.append(f"{ocond} EXHAUSTIVE_TEST_ORDER == {r}")
            lines.append(f"#    define EXHAUSTIVE_B {B}")
            lines.append(f"#    define EXHAUSTIVE_TEST_LAMBDA {lam}U")
            lines.append("#    if defined(SECP256K1_WIDEMUL_INT64)")
            lines.append(f"#      define BK_EX_GX_LIMBS {to_limbs(G[0], n32, r32, 'UL')}")
            lines.append(f"#      define BK_EX_GY_LIMBS {to_limbs(G[1], n32, r32, 'UL')}")
            lines.append("#    else")
            lines.append(f"#      define BK_EX_GX_LIMBS {to_limbs(G[0], n64, r64, 'ULL')}")
            lines.append(f"#      define BK_EX_GY_LIMBS {to_limbs(G[1], n64, r64, 'ULL')}")
            lines.append("#    endif")
        lines.append("#  else")
        lines.append(f'#    error "Unsupported EXHAUSTIVE_TEST_ORDER for {C.name}"')
        lines.append("#  endif")
    import gen_curve
    l64, l32 = gen_curve.LAYOUTS["satp521d1"], gen_curve.LAYOUTS32["satp521d1"]
    satp_block(lines, l64["N"], l64["R"], l32["N"], l32["R"])
    lines.append("#else")
    lines.append('#  error "bk_exhaustive_groups.h requires BK_CURVE 383, 511 or 521"')
    lines.append("#endif")
    lines.append("")
    lines.append("#endif /* BK_EXHAUSTIVE_GROUPS_H */")
    with open(OUT, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
