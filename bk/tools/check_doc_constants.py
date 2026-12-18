#!/usr/bin/env python3
"""Checks every satp521d1 constant written in the documentation against
tools/reference.py, so that a typo in a document cannot go unnoticed.

Files: bk/doc/satp521d1.md, the top-level README.md and
bk/include/satp521d1.h (paths may be given on the command line instead; the
first one must be the specification). Every hexadecimal literal of 16 or more digits and
every decimal literal of 20 or more digits must equal a value derived from
the reference: p, n, b, G, t, (n-1)/2, the twist order, a multiple of G, or a
coordinate of a small-group point. Small-group points (lines "order R: b' = B"
followed by "x = ..." and "y = ...") are also checked to lie on
y^2 = x^3 - 3x + B and to have order exactly R. The table rows for p, a, b
and Gx are checked by label. Exits non-zero on any mismatch.
"""

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reference as ref  # noqa: E402

C = ref.SATP521D1
p, n = C.p, C.n


def known_values():
    k = {
        p: "p", n: "n", C.b: "b", C.gy: "Gy",
        2**521 - n: "t", (n - 1) // 2: "(n-1)/2", 2 * p + 2 - n: "twist order",
        (p + 1) // 4: "(p+1)/4", (n + 1) // 2: "(n+1)/2",
    }
    mults = [2, 3, 4, 2**256, 2**257, 2**520, n - 2, n - 1, (n - 1) // 2,
             0x123456789ABCDEF0FEDCBA987654321000000000000000000000000000000000000000000000000000000000000DEADBEEFCAFEBABE]
    for m in mults:
        P = ref.point_mul(C, ref.G(C), m)
        k.setdefault(P[0], "x(%#x G)" % m)
        k.setdefault(P[1], "y(%#x G)" % m)
    return k


def check_small_groups(text, errors):
    """Small-group points: on y^2 = x^3 - 3x + B, of order exactly R."""
    found = {}
    pat = re.compile(r"order\s+(\d+):\s*b'\s*=\s*(\d+)\s*\n\s*x\s*=\s*(0x[0-9a-fA-F]+)\s*\n\s*y\s*=\s*(0x[0-9a-fA-F]+)")
    for m in pat.finditer(text):
        r, B, x, y = int(m.group(1)), int(m.group(2)), int(m.group(3), 16), int(m.group(4), 16)
        if (y * y - x**3 + 3 * x - B) % p != 0:
            errors.append("order-%d point is not on y^2 = x^3 - 3x + %d" % (r, B))
            continue
        P, acc = (x, y), None
        for i in range(1, r + 1):
            acc = ref.point_add(C, acc, P)  # the addition law does not read b
            if (acc is None) != (i == r):
                errors.append("order-%d point does not have order %d" % (r, r))
                break
        found[x], found[y] = "order-%d x" % r, "order-%d y" % r
    return found


def check_file(path, known, errors):
    text = open(path, encoding="utf-8").read()
    small = check_small_groups(text, errors)
    count = 0
    # A literal may continue on the next line of a C comment (" *  89CB...").
    for m in re.finditer(r"0x[0-9a-fA-F]{16,}(?:[ \t]*\n[ \t]*\*[ \t]*[0-9a-fA-F]{8,}(?![0-9a-zA-Z]))*", text):
        v = int(re.sub(r"[^0-9a-fA-F]", "", m.group(0)[2:]), 16)
        count += 1
        if v not in known and v not in small:
            line = text.count("\n", 0, m.start()) + 1
            errors.append("%s:%d: %s... matches no reference value (%d bits)"
                          % (path, line, m.group(0)[:24], v.bit_length()))
    for m in re.finditer(r"(?<![0-9a-fA-Fx])[0-9]{20,}(?![0-9])", text):
        v = int(m.group(0))
        count += 1
        if v not in known:
            line = text.count("\n", 0, m.start()) + 1
            errors.append("%s:%d: decimal %s... matches no reference value" % (path, line, m.group(0)[:20]))
    # Labelled table rows.
    rows = {
        r"\|\s*`p`\s*\|\s*`2\^521 - 1`": p == 2**521 - 1,
        r"\|\s*`a`\s*\|\s*`-3`": C.a == -3,
        r"\|\s*`b`\s*\|\s*`167884`\s*\(`0x28fcc`\)": C.b == 167884 == 0x28FCC,
        r"\|\s*`Gx`\s*\|\s*`4`": C.gx == 4,
    }
    for pat, ok in rows.items():
        if re.search(pat, text) and not ok:
            errors.append("%s: row %s disagrees with the reference" % (path, pat))
    return count


def main():
    root = os.path.dirname(os.path.dirname(HERE))
    files = sys.argv[1:] or [os.path.join(root, "bk", "doc", "satp521d1.md"), os.path.join(root, "README.md"),
                             os.path.join(root, "bk", "include", "satp521d1.h")]
    known = known_values()
    errors = []
    total = 0
    for f in files:
        total += check_file(f, known, errors)
    # The specification must state the main constants.
    spec = open(files[0], encoding="utf-8").read().lower()
    for name, v in (("n", n), ("Gy", C.gy), ("t", 2**521 - n), ("(n-1)/2", (n - 1) // 2)):
        if ("%x" % v) not in spec:
            errors.append("%s: %s not stated" % (files[0], name))
    if str(2 * p + 2 - n) not in spec:
        errors.append("%s: twist order not stated" % files[0])
    for e in errors:
        print("FAIL:", e)
    print("check_doc_constants: %d long constants in %d files, %d errors" % (total, len(files), len(errors)))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
