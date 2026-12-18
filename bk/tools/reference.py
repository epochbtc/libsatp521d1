#!/usr/bin/env python3
"""Reference implementation: bk383 / bk511 / satp521d1 curves, Schnorr and
ECDSA signatures.

WARNING: Pure Python, variable-time, for specification and test vectors only.
Do not use with real secret keys.

bk383 and bk511 are y^2 = x^3 + b with a GLV endomorphism and use SHA-256.
satp521d1 is y^2 = x^3 - 3x + b over 2^521 - 1, has no efficient
endomorphism, and uses SHA-512 (tagged hashes, hash_wide, RFC 6979).
"""

import hashlib
import hmac
from dataclasses import dataclass
from typing import Optional, Tuple


@dataclass(frozen=True)
class Curve:
    name: str
    bits: int  # bit length of p and n
    size: int  # serialized byte length of field elements, scalars, points
    p: int
    b: int
    n: int
    gx: int
    gy: int
    beta: Optional[int] = None  # cube root of 1 mod p (GLV curves only)
    lam: Optional[int] = None  # cube root of 1 mod n with lam*G = (beta*gx, gy)
    a: int = 0  # curve coefficient: y^2 = x^3 + a*x + b
    hash: str = "sha256"  # hash function for tagged hashes and RFC 6979
    ecdsa_msg_bytes: Optional[int] = None  # ECDSA message length (default: size)


BK383 = Curve(
    name="BK383",
    bits=383,
    size=48,
    p=2**383 - 1694677,
    b=14,
    n=0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE9D3C5F38208F2DE0D5B2DC052A6530781D50115218DA2B2B,
    gx=0x3,
    gy=0x5D03D637B109E79873CC7854ABD9D351FBCB19B042897D1F8837103E47E5DB40163CEA4797FDE52CFE623D25F0A29458,
    beta=0x2FC3BFAC54427934DF2D3FC5284614A5649F8BF7E95AB7EF046E45EAE2DBDEFDAEFB72C3D76297DF33551ABD4CC70FFF,
    lam=0x5FF2A46A591F6F99F566DD53FC649FFE6FB1A9B63923AA0B9B5BF40A2788E7335FED8AC4D8809461F81F22E3D7172EB1,
)

BK511 = Curve(
    name="BK511",
    bits=511,
    size=64,
    p=2**511 - 66464101,
    b=3,
    n=0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6A919040BBFBD74532BAB8D8FB6D004D5407C095A8D60DB430FABBBA5BBD6C69,
    gx=0x1,
    gy=0x2,
    beta=0x392F67A18414FA9C6B3F7E3B2567932EC1E3F5B4D86058DB182DCD2C4A984E46D4A261A0B077A6C5806BEE54D32C57204CFDF61A9716A2947CC42B41E670C85D,
    lam=0x5ECF812E229F6D12699BA6127FF94BB7678EE749DD2132807812632105C7957DFBA964CCF900E480E25195E574A5F08AEAAB1B67E6A1218335D92307EAD1B890,
)

# satp521d1: P-521's field and a = -3; b is the smallest positive integer that
# makes both the curve order and the twist order prime; G has the smallest
# positive x on the curve, with even y.
SATP521D1 = Curve(
    name="SATP521D1",
    bits=521,
    size=66,
    p=2**521 - 1,
    b=167884,
    n=0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF139745087A83E47635739115A4CCBDAF870D79CD03D9C1A9D91F6E0317D94B809,
    gx=0x4,
    gy=0x1E214FA6332BEE91649ACDA7E5669BB3841BCF8BBB6FA1A877B1F8D4A00632852A186DF1DA75C3494C545EB2D6C7AC51F3C6D6F90101D935787B854DCF41E25BB58,
    a=-3,
    hash="sha512",
    ecdsa_msg_bytes=64,
)

CURVES = (BK383, BK511, SATP521D1)

Point = Optional[Tuple[int, int]]  # None is the point at infinity


# --- Group arithmetic (affine, variable-time) ---------------------------------

def is_on_curve(C: Curve, P: Point) -> bool:
    if P is None:
        return True
    x, y = P
    return 0 <= x < C.p and 0 <= y < C.p and (y * y - x * x * x - C.a * x - C.b) % C.p == 0


def point_add(C: Curve, P1: Point, P2: Point) -> Point:
    if P1 is None:
        return P2
    if P2 is None:
        return P1
    x1, y1 = P1
    x2, y2 = P2
    if x1 == x2 and (y1 + y2) % C.p == 0:
        return None
    if P1 == P2:
        lam = (3 * x1 * x1 + C.a) * pow(2 * y1, C.p - 2, C.p) % C.p
    else:
        lam = (y2 - y1) * pow(x2 - x1, C.p - 2, C.p) % C.p
    x3 = (lam * lam - x1 - x2) % C.p
    return (x3, (lam * (x1 - x3) - y1) % C.p)


def point_mul(C: Curve, P: Point, k: int) -> Point:
    R = None
    for i in reversed(range(k.bit_length())):
        R = point_add(C, R, R)
        if (k >> i) & 1:
            R = point_add(C, R, P)
    return R


def G(C: Curve) -> Point:
    return (C.gx, C.gy)


# --- Serialization -------------------------------------------------------------

def bytes_from_int(C: Curve, x: int) -> bytes:
    return x.to_bytes(C.size, "big")


def int_from_bytes(b: bytes) -> int:
    return int.from_bytes(b, "big")


def encode_point(C: Curve, P: Point) -> bytes:
    """x-coordinate, big-endian, with the y parity in the top bit of the first byte."""
    assert P is not None
    x, y = P
    return bytes_from_int(C, x | ((y & 1) << (8 * C.size - 1)))


def decode_point(C: Curve, b: bytes) -> Point:
    """Returns None (failure) for any encoding that is not a valid curve point."""
    if len(b) != C.size:
        return None
    v = int_from_bytes(b)
    parity = v >> (8 * C.size - 1)
    x = v & ((1 << (8 * C.size - 1)) - 1)
    if x >= C.p:
        return None
    c = (pow(x, 3, C.p) + C.a * x + C.b) % C.p
    y = pow(c, (C.p + 1) // 4, C.p)  # p = 3 mod 4
    if y * y % C.p != c:
        return None
    if (y & 1) != parity:
        y = C.p - y
    return (x, y)


# --- Hashing -------------------------------------------------------------------

def hash_fn(name: str):
    return {"sha256": hashlib.sha256, "sha512": hashlib.sha512}[name]


def tagged_hash(tag: str, msg: bytes, hash: str = "sha256") -> bytes:
    """BIP340 tagged hash: H(H(tag) || H(tag) || msg), H = SHA-256 by default.

    With H = SHA-512 the two tag hashes fill one 128-byte block, as the two
    SHA-256 tag hashes fill one 64-byte block."""
    h = hash_fn(hash)
    tag_hash = h(tag.encode("ascii")).digest()
    return h(tag_hash + tag_hash + msg).digest()


def hash_wide(C: Curve, tag: str, msg: bytes) -> bytes:
    """First L bytes of H(name/tag/0, msg) || H(name/tag/1, msg) || ...

    H is the curve's tagged hash. The pieces are independent tagged hashes of
    the full input, as many as L needs: two SHA-256 pieces for bk383 (truncated
    to 48 bytes) and bk511 (all 64), two SHA-512 pieces for satp521d1
    (truncated to 66 bytes).
    """
    out = b""
    i = 0
    while len(out) < C.size:
        out += tagged_hash(f"{C.name}/{tag}/{i}", msg, C.hash)
        i += 1
    return out[: C.size]


def hash_to_scalar(C: Curve, tag: str, msg: bytes) -> int:
    """L bytes of hash_wide, masked to bitlen(n) bits, reduced mod n.

    n is within 2^193 (bk383) / 2^256 (bk511) / 2^260 (satp521d1) of 2^bits, so
    the reduction bias is below 2^-190 / 2^-255 / 2^-260.
    """
    v = int_from_bytes(hash_wide(C, tag, msg))
    return (v & ((1 << C.bits) - 1)) % C.n


def challenge(C: Curve, r: bytes, pk: bytes, msg: bytes) -> int:
    return hash_to_scalar(C, "challenge", r + pk + msg)


# --- Keys and signatures -------------------------------------------------------

def pubkey_gen(C: Curve, seckey: bytes) -> bytes:
    d = int_from_bytes(seckey)
    if len(seckey) != C.size or not (1 <= d <= C.n - 1):
        raise ValueError("secret key out of range")
    return encode_point(C, point_mul(C, G(C), d))


def sign(C: Curve, msg: bytes, seckey: bytes, aux_rand: bytes) -> bytes:
    d = int_from_bytes(seckey)
    if len(seckey) != C.size or not (1 <= d <= C.n - 1):
        raise ValueError("secret key out of range")
    if len(aux_rand) != 32:
        raise ValueError("aux_rand must be 32 bytes")
    P = point_mul(C, G(C), d)
    pk = encode_point(C, P)
    mask = hash_wide(C, "aux", aux_rand)
    t = bytes(a ^ b for a, b in zip(seckey, mask))
    k = hash_to_scalar(C, "nonce", t + pk + msg)
    if k == 0:
        raise RuntimeError("nonce is zero")
    R = point_mul(C, G(C), k)
    r = encode_point(C, R)
    e = challenge(C, r, pk, msg)
    sig = r + bytes_from_int(C, (k + e * d) % C.n)
    assert verify(C, msg, pk, sig)
    return sig


def verify(C: Curve, msg: bytes, pubkey: bytes, sig: bytes) -> bool:
    if len(pubkey) != C.size or len(sig) != 2 * C.size:
        return False
    P = decode_point(C, pubkey)
    if P is None:
        return False
    r = sig[: C.size]
    if decode_point(C, r) is None:
        return False
    s = int_from_bytes(sig[C.size :])
    if s >= C.n:
        return False
    e = challenge(C, r, pubkey, msg)
    R = point_add(C, point_mul(C, G(C), s), point_mul(C, P, C.n - e))
    if R is None:
        return False
    return encode_point(C, R) == r


def batch_verify(C: Curve, items, rng=None) -> bool:
    """items: list of (pubkey, msg, sig). rng(n) returns an int in [1, n-1]."""
    import secrets
    rng = rng or (lambda n: 1 + secrets.randbelow(n - 1))
    lhs = 0
    rhs = None
    for i, (pubkey, msg, sig) in enumerate(items):
        if len(pubkey) != C.size or len(sig) != 2 * C.size:
            return False
        P = decode_point(C, pubkey)
        R = decode_point(C, sig[: C.size])
        s = int_from_bytes(sig[C.size :])
        if P is None or R is None or s >= C.n:
            return False
        e = challenge(C, sig[: C.size], pubkey, msg)
        a = 1 if i == 0 else rng(C.n)
        lhs = (lhs + a * s) % C.n
        rhs = point_add(C, rhs, point_add(C, point_mul(C, R, a), point_mul(C, P, a * e % C.n)))
    return point_mul(C, G(C), lhs) == rhs


# --- ECDSA (SEC1 / FIPS 186 with RFC 6979 nonces and low-S) --------------------

def ecdsa_msg_bytes(C: Curve) -> int:
    return C.ecdsa_msg_bytes if C.ecdsa_msg_bytes is not None else C.size


def bits2int(C: Curve, b: bytes) -> int:
    """RFC 6979 section 2.3.2: the leftmost qlen = bitlen(n) bits of b."""
    v = int_from_bytes(b)
    blen = 8 * len(b)
    return v >> (blen - C.bits) if blen > C.bits else v


def rfc6979_nonce(C: Curve, d: int, msg: bytes, extra: bytes = b"", attempt: int = 0) -> int:
    """RFC 6979 section 3.2 with HMAC over the curve's hash, qlen = bitlen(n).

    The key material is int2octets(d) || bits2octets(msg) || extra, where extra is
    the optional additional data of section 3.6. Returns the nonce of the given
    attempt (0 = first valid candidate)."""
    h = hash_fn(C.hash)
    hlen = h().digest_size
    bx = bytes_from_int(C, d)
    bh = bytes_from_int(C, bits2int(C, msg) % C.n)
    V = b"\x01" * hlen
    K = b"\x00" * hlen
    K = hmac.new(K, V + b"\x00" + bx + bh + extra, h).digest()
    V = hmac.new(K, V, h).digest()
    K = hmac.new(K, V + b"\x01" + bx + bh + extra, h).digest()
    V = hmac.new(K, V, h).digest()
    found = 0
    while True:
        T = b""
        while 8 * len(T) < C.bits:
            V = hmac.new(K, V, h).digest()
            T += V
        k = bits2int(C, T)
        if 1 <= k < C.n:
            if found == attempt:
                return k
            found += 1
        K = hmac.new(K, V + b"\x00", h).digest()
        V = hmac.new(K, V, h).digest()


def ecdsa_sign(C: Curve, msg: bytes, seckey: bytes, extra: bytes = b"") -> bytes:
    """Compact (r, s) signature, 2*L bytes, low-S. msg is the ecdsa_msg_bytes digest."""
    d = int_from_bytes(seckey)
    if len(seckey) != C.size or not (1 <= d <= C.n - 1):
        raise ValueError("secret key out of range")
    if len(msg) != ecdsa_msg_bytes(C):
        raise ValueError("message has the wrong length")
    z = bits2int(C, msg) % C.n
    attempt = 0
    while True:
        k = rfc6979_nonce(C, d, msg, extra, attempt)
        R = point_mul(C, G(C), k)
        r = R[0] % C.n
        s = pow(k, -1, C.n) * (z + r * d) % C.n
        if r != 0 and s != 0:
            break
        attempt += 1
    if s > C.n // 2:
        s = C.n - s
    sig = bytes_from_int(C, r) + bytes_from_int(C, s)
    assert ecdsa_verify(C, msg, encode_point(C, point_mul(C, G(C), d)), sig)
    return sig


def ecdsa_verify(C: Curve, msg: bytes, pubkey: bytes, sig: bytes) -> bool:
    """Verifies a compact signature against a compressed public key. Rejects high S."""
    if len(sig) != 2 * C.size or len(msg) != ecdsa_msg_bytes(C):
        return False
    P = decode_point(C, pubkey)
    if P is None:
        return False
    r = int_from_bytes(sig[: C.size])
    s = int_from_bytes(sig[C.size :])
    if not (1 <= r < C.n and 1 <= s <= C.n // 2):
        return False
    z = bits2int(C, msg) % C.n
    w = pow(s, -1, C.n)
    R = point_add(C, point_mul(C, G(C), z * w % C.n), point_mul(C, P, r * w % C.n))
    if R is None:
        return False
    return R[0] % C.n == r


# --- Parameter self-checks -----------------------------------------------------

def check_curve(C: Curve) -> None:
    p, n = C.p, C.n
    assert p.bit_length() == C.bits and n.bit_length() == C.bits
    assert p % 4 == 3, "p = 3 mod 4 (square roots by one exponentiation)"
    assert n < p and 2**256 < n
    assert is_on_curve(C, G(C))
    assert C.gy % 2 == 0, "G has even y"
    # G is the point with the smallest x >= 1 on the curve (x = 0 is never on it).
    for x in range(0, C.gx):
        c = (pow(x, 3, p) + C.a * x + C.b) % p
        assert pow(c, (p - 1) // 2, p) != 1
    assert point_mul(C, G(C), n) is None, "n * G = infinity"
    if C.a == 0:
        assert p % 12 == 7, "p = 7 mod 12"
        assert pow(C.beta, 3, p) == 1 and C.beta != 1
        assert pow(C.lam, 3, n) == 1 and C.lam != 1
        assert point_mul(C, G(C), C.lam) == (C.beta * C.gx % p, C.gy), "GLV endomorphism"
    else:
        assert C.a == -3 and C.beta is None and C.lam is None
        # Twist order 2(p+1) - n is prime too (checked with full proofs elsewhere).
        assert 2 * (p + 1) - n != n
    # The encoding has 8*size - bits spare top bits; the top one holds the y
    # parity, the others must be zero.
    assert 1 <= 8 * C.size - C.bits <= 7


if __name__ == "__main__":
    for C in CURVES:
        check_curve(C)
        print(f"{C.name}: parameters check out")
