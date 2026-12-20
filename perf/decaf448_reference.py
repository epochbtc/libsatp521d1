#!/usr/bin/env python3
# Reference implementation of bip-decaf448-schnorr (Schnorr over decaf448,
# RFC 9496, with BIP340 tagged SHA-256 as in bip-bk-schnorr). Copied from the
# draft at epochbtc/bips branch four-schemes. For testing only: not constant time.
# License: BSD-2-Clause.
import hashlib

p = 2**448 - 2**224 - 1
l = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
D = (-39081) % p
ONE_MINUS_D = 39082
SQRT_MINUS_D = 98944233647732219769177004876929019128417576295529901074099889598043702116001257856802131563896515373927712232092845883226922417596214
INVSQRT_MINUS_D = 315019913931389607337177038330951043522456072897266928557328499619017160722351061360252776265186336876723201881398623946864393857820716
L = 56  # bytes in an encoded element or scalar
NAME = "DECAF448"

# edwards448 base point (RFC 8032); the decaf448 generator is 2*B (RFC 9496 sec. 5).
BX = 224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710
BY = 298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660

def inv(x): return pow(x, p - 2, p)
def is_negative(x): return (x % p) & 1
def ct_abs(x): x %= p; return (p - x) % p if is_negative(x) else x

def sqrt_ratio_m1(u, v):
    u %= p; v %= p
    r = u * pow(u * v % p, (p - 3) // 4, p) % p
    was_square = (v * r * r - u) % p == 0
    return was_square, ct_abs(r)

# Extended coordinates (X, Y, Z, T) on x^2 + y^2 = 1 + d x^2 y^2 (a = 1).
def pt_add(P, Q):
    X1, Y1, Z1, T1 = P; X2, Y2, Z2, T2 = Q
    A = X1 * X2 % p; B_ = Y1 * Y2 % p; C = T1 * D % p * T2 % p; Dd = Z1 * Z2 % p
    E = ((X1 + Y1) * (X2 + Y2) - A - B_) % p
    F = (Dd - C) % p; G = (Dd + C) % p; H = (B_ - A) % p
    return (E * F % p, G * H % p, F * G % p, E * H % p)

def pt_neg(P): X, Y, Z, T = P; return ((-X) % p, Y, Z, (-T) % p)
IDENTITY = (0, 1, 1, 0)

def pt_mul(k, P):
    R = IDENTITY
    while k:
        if k & 1: R = pt_add(R, P)
        P = pt_add(P, P); k >>= 1
    return R

assert (BX * BX + BY * BY - 1 - D * BX * BX % p * BY * BY) % p == 0
G = pt_mul(2, (BX, BY, 1, BX * BY % p))

def pt_eq(P, Q):  # RFC 9496 sec. 5.3.3
    return (P[0] * Q[1] - P[1] * Q[0]) % p == 0

def is_identity(P): return pt_eq(P, IDENTITY)

def encode(P):  # RFC 9496 sec. 5.3.2
    x0, y0, z0, t0 = P
    u1 = (x0 + t0) * (x0 - t0) % p
    _, invsqrt = sqrt_ratio_m1(1, u1 * ONE_MINUS_D % p * x0 % p * x0)
    ratio = ct_abs(invsqrt * u1 % p * SQRT_MINUS_D)
    u2 = (INVSQRT_MINUS_D * ratio % p * z0 - t0) % p
    s = ct_abs(ONE_MINUS_D * invsqrt % p * x0 % p * u2)
    return s.to_bytes(L, "little")

def decode(b):  # RFC 9496 sec. 5.3.1; returns None on failure
    if len(b) != L: return None
    s = int.from_bytes(b, "little")
    if s >= p or is_negative(s): return None
    ss = s * s % p
    u1 = (1 + ss) % p
    u2 = (u1 * u1 - 4 * D * ss) % p
    was_square, invsqrt = sqrt_ratio_m1(1, u2 * u1 % p * u1)
    if not was_square: return None
    u3 = ct_abs(2 * s * invsqrt % p * u1 % p * SQRT_MINUS_D)
    x = u3 * invsqrt % p * u2 % p * INVSQRT_MINUS_D % p
    y = (1 - ss) * invsqrt % p * u1 % p
    return (x, y, 1, x * y % p)

# decode_point / encode_point as used by the signature scheme: the identity
# (56 zero bytes) is rejected, exactly as no bip-bk-schnorr encoding names
# the point at infinity.
def decode_point(b):
    P = decode(b)
    if P is None or is_identity(P): return None
    return P
def encode_point(P):
    assert not is_identity(P)
    return encode(P)

def int_(b): return int.from_bytes(b, "little")
def bytes_(x): return x.to_bytes(L, "little")

def tagged_hash(tag, x):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + x).digest()

def hash_wide(tag, x):
    return (tagged_hash(NAME + "/" + tag + "/0", x) + tagged_hash(NAME + "/" + tag + "/1", x))[:L]

def hash_to_scalar(tag, x):
    return (int_(hash_wide(tag, x)) % 2**446) % l

def pubkey_gen(sk):
    d = int_(sk)
    if len(sk) != L or not (0 < d < l): raise ValueError("bad secret key")
    return encode_point(pt_mul(d, G))

def sign(sk, m, a):
    d = int_(sk)
    if len(sk) != L or not (0 < d < l): raise ValueError("bad secret key")
    if len(a) != 32: raise ValueError("aux must be 32 bytes")
    pk = encode_point(pt_mul(d, G))
    t = bytes(x ^ y for x, y in zip(sk, hash_wide("aux", a)))
    k = hash_to_scalar("nonce", t + pk + m)
    if k == 0: raise RuntimeError("k = 0")
    r = encode_point(pt_mul(k, G))
    e = hash_to_scalar("challenge", r + pk + m)
    sig = r + bytes_((k + e * d) % l)
    assert verify(pk, m, sig)
    return sig

def verify(pk, m, sig):
    if len(pk) != L or len(sig) != 2 * L: return False
    P = decode_point(pk)
    if P is None: return False
    r = sig[:L]
    s = int_(sig[L:])
    if s >= l: return False
    e = hash_to_scalar("challenge", r + pk + m)
    R = pt_add(pt_mul(s, G), pt_neg(pt_mul(e, P)))
    if is_identity(R): return False
    return encode(R) == r
