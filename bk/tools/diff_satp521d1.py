#!/usr/bin/env python3
"""Differential test of libsatp521d1 against tools/reference.py.

Builds nothing: pass the path of the compiled tools/diff_satp521d1.c driver
(the Makefile target `diff-satp521d1` builds and runs it). For each of scalar
multiplication, ECDSA and Schnorr it runs N cases (default 1000) plus the edge
scalars 0, 1, 2, n-2, n-1, (n-1)/2, 2^260, 2^261, 2^520 and compares every
output byte with the reference.

Scalar multiplication checks k*G (ecmult_gen), k*P (ec_pubkey_tweak_mul, the
Strauss ecmult) and k*P (ECDH, the constant-time ladder). ECDSA checks the
RFC 6979 signature and recovery id, verification, and rejection of the
signature with one bit flipped (the reference judges one flip in 16). Schnorr
checks the bip-bk-schnorr signature, verification and a one-bit flip.

Usage: diff_satp521d1.py DRIVER [-n N] [-j JOBS] [--seed S]
"""

import argparse
import multiprocessing
import os
import random
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reference as ref  # noqa: E402

C = ref.SATP521D1
N = C.n
EDGE = [0, 1, 2, N - 2, N - 1, (N - 1) // 2, 1 << 260, 1 << 261, 1 << 520]
CHUNK = 250


def scalar(rng):
    """A scalar in [1, n): half uniform, half shaped to reach edge cases."""
    kind = rng.randrange(8)
    if kind < 4:
        return rng.randrange(1, N)
    if kind == 4:  # sparse or dense bit patterns
        dens = rng.choice([2, 16])
        v = 0
        for i in range(521):
            if rng.randrange(dens) == 0:
                v |= 1 << i
        if rng.randrange(2):
            v ^= (1 << 521) - 1
        v %= N
    elif kind == 5:  # near n or near 0
        v = rng.choice([N - rng.randrange(1, 1 << 64), rng.randrange(1, 1 << 64)])
    elif kind == 6:  # near a power of two, around the 2^261 table split
        e = rng.choice([259, 260, 261, 262, 263, 520, rng.randrange(1, 521)])
        v = ((1 << e) + rng.randrange(-(1 << 32), 1 << 32)) % N
    else:  # a 261-bit half missing
        v = rng.randrange(1, 1 << 261) << rng.choice([0, 260])
        v %= N
    return v or 1


def random_point(rng):
    while True:
        b = bytearray(rng.randbytes(C.size))
        b[0] &= 0x81
        P = ref.decode_point(C, bytes(b))
        if P is not None:
            return P


def enc(P):
    return ref.encode_point(C, P).hex() if P is not None else "-"


def run_chunk(args):
    driver, seed, idx, n = args
    rng = random.Random("%s/%d" % (seed, idx))
    reqs, expect = [], []
    edge = idx < 0
    ks = list(EDGE) if edge else [scalar(rng) for _ in range(n)]

    # Scalar multiplication.
    for k in ks:
        P = random_point(rng)
        if edge and rng.randrange(2):
            P = ref.G(C)
        reqs.append("M %s %s" % (k.to_bytes(C.size, "big").hex(), enc(P)))
        if 1 <= k < N:
            kG, kP = enc(ref.point_mul(C, ref.G(C), k)), enc(ref.point_mul(C, P, k))
            expect.append(("M", "M %s %s %s %s" % (kG, kP, kP, enc(P)), None))
        else:
            expect.append(("M", "M - - - %s" % enc(P), None))

    # ECDSA.
    for i, k in enumerate(ks):
        msg = rng.randbytes(64)
        bit = rng.randrange(8 * 2 * C.size)
        reqs.append("E %s %s %d" % (k.to_bytes(C.size, "big").hex(), msg.hex(), bit))
        if not 1 <= k < N:
            expect.append(("E", "E - - - -", None))
            continue
        sk = k.to_bytes(C.size, "big")
        sig = ref.ecdsa_sign(C, msg, sk)
        z = ref.bits2int(C, msg) % N
        kn = ref.rfc6979_nonce(C, k, msg)
        R = ref.point_mul(C, ref.G(C), kn)
        # recid: bit 0 = parity of R.y (after low-S negation), bit 1 = R.x >= n.
        s_raw = pow(kn, -1, N) * (z + (R[0] % N) * k) % N
        recid = (R[1] & 1) ^ (1 if s_raw > N // 2 else 0)
        recid |= 2 if R[0] >= N else 0
        flipped = bytearray(sig)
        flipped[(bit >> 3) % (2 * C.size)] ^= 1 << (bit & 7)
        fv = None
        if rng.randrange(16) == 0 or edge:
            fv = int(ref.ecdsa_verify(C, msg, ref.pubkey_gen(C, sk), bytes(flipped)))
        expect.append(("E", "E %s %d 1" % (sig.hex(), recid), fv))

    # Schnorr.
    for k in ks:
        msg = rng.randbytes(32)
        aux = rng.randbytes(32)
        bit = rng.randrange(8 * 2 * C.size)
        reqs.append("S %s %s %s %d" % (k.to_bytes(C.size, "big").hex(), msg.hex(), aux.hex(), bit))
        if not 1 <= k < N:
            expect.append(("S", "S - - -", None))
            continue
        sk = k.to_bytes(C.size, "big")
        sig = ref.sign(C, msg, sk, aux)
        flipped = bytearray(sig)
        flipped[(bit >> 3) % (2 * C.size)] ^= 1 << (bit & 7)
        fv = None
        if rng.randrange(16) == 0 or edge:
            fv = int(ref.verify(C, msg, ref.pubkey_gen(C, sk), bytes(flipped)))
        expect.append(("S", "S %s 1" % sig.hex(), fv))

    out = subprocess.run([driver], input="\n".join(reqs) + "\n", capture_output=True, text=True, check=True).stdout
    got = out.splitlines()
    assert len(got) == len(reqs), "driver returned %d lines for %d requests" % (len(got), len(reqs))
    counts = {"M": 0, "E": 0, "S": 0}
    fails = []
    for req, g, (kind, want, fv) in zip(reqs, got, expect):
        counts[kind] += 1
        if kind == "M":
            ok = g == want
        else:
            gp = g.split()
            # Everything but the flipped-signature verdict must match exactly.
            ok = " ".join(gp[:-1]) == want if want.split()[1] != "-" else g == want
            if ok and want.split()[1] != "-":
                ok = gp[-1] == (str(fv) if fv is not None else "0")
        if not ok:
            fails.append((req, g, want, fv))
    return counts, fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("driver")
    ap.add_argument("-n", type=int, default=1000)
    ap.add_argument("-j", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--seed", default="satp521d1-diff")
    a = ap.parse_args()
    driver = os.path.abspath(a.driver)
    jobs = [(driver, a.seed, -1, 0)]
    left, idx = a.n, 0
    while left > 0:
        jobs.append((driver, a.seed, idx, min(CHUNK, left)))
        left -= CHUNK
        idx += 1
    totals = {"M": 0, "E": 0, "S": 0}
    fails = []
    with multiprocessing.Pool(a.j) as pool:
        for done, (counts, f) in enumerate(pool.imap_unordered(run_chunk, jobs), 1):
            for key in totals:
                totals[key] += counts[key]
            fails.extend(f)
            if done % 40 == 0:
                print("  %d/%d chunks, %d failures" % (done, len(jobs), len(fails)), flush=True)
    for req, g, want, fv in fails[:10]:
        print("FAIL\n  req  %s\n  got  %s\n  want %s (flip verdict %s)" % (req, g, want, fv))
    print("diff_satp521d1: %d scalar multiplications (x3 code paths), %d ECDSA, %d Schnorr cases "
          "(each including %d edge scalars): %d failures" % (totals["M"], totals["E"], totals["S"], len(EDGE), len(fails)))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
