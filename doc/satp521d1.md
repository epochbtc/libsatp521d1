# satp521d1

This document specifies the curve `satp521d1` and the encodings, hashes and
signature schemes this library implements for it. `tools/reference.py` is the
executable form of the same rules; every known-answer test in the C tests is
generated from it.

> Research code. Not audited. Do not use it to protect real funds.

## 1. Curve

Short Weierstrass curve `y^2 = x^3 + a*x + b` over `F_p`.

| | value |
|---|---|
| `p` | `2^521 - 1` |
| `a` | `-3` |
| `b` | `167884` (`0x28fcc`) |
| `n` (order of `G`, prime) | `0x1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff139745087a83e47635739115a4ccbdaf870d79cd03d9c1a9d91f6e0317d94b809` |
| cofactor | 1 |
| `Gx` | `4` |
| `Gy` | `0x1e214fa6332bee91649acda7e5669bb3841bcf8bbb6fa1a877b1f8d4a00632852a186df1da75c3494c545eb2d6c7ac51f3c6d6f90101d935787b854dcf41e25bb58` |

Derived values:

```
t = 2^521 - n = p + 1 - n   = 0xec68baf7857c1b89ca8c6eea5b33425078f28632fc263e5626e091fce826b47f7  (260 bits; trace of Frobenius)
(n-1)/2                      = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff89cba2843d41f23b1ab9c88ad2665ed7c386bce681ece0d4ec8fb7018beca5c04
square root exponent (p+1)/4 = 2^519
twist order (prime)          = 6864797660130609714981900799081393217269435300143305409394463459185543183397657763016555774625280841462564689094289975732191070905582505676569218014310516727
```

### 1.1 How the curve was chosen

- `p` is the Mersenne prime used by NIST P-521. `p = 3 (mod 4)`.
- `a = -3`, as for the NIST curves, which allows the cheaper doubling formula.
  The curve has no efficient endomorphism.
- `b` is the smallest positive integer for which both the curve order and the
  order of the quadratic twist are prime. Every `b` from 1 to 167884 was
  tested.
- `G` is the point with the smallest positive `x` on the curve (`x = 0, 1, 2,
  3` are not on it), with the even `y`.

Checks made with PARI/GP 2.17.4: `n` and the twist order are proved prime;
`n*P = O` for random points on the curve and on the twist; `n != p` and
`n < p`; `p^k != 1 (mod n)` for all `k <= 10^6`, and likewise for the twist
order; `t^2 - 4p` (523 bits) has no square factor below `2^26` (it was not
fully factored). The same tool reproduces the published order of NIST P-521.

### 1.2 Prior appearance

The curve was derived independently from the requirements in 1.1. A search
for prior art afterwards found that it is not new: Microsoft Research's
"NUMS" curve-selection work used the same rule (the field and equation of
the NIST curve, smallest `b` with prime curve and twist orders), and a table
in talks from that work lists `b = 167884` for `2^521 - 1`:

- Michael Naehrig, "Selecting Elliptic Curves for Cryptography: 'Real World'
  Issues", University of Washington number theory seminar, 2015-04-28
  (<https://cryptosith.org/michael/data/talks/2015-04-28-UWNumberTheorySeminar.pdf>).
- Craig Costello, "Selecting Elliptic Curves for Cryptography: an Efficiency
  and Security Analysis", ECC 2014.

The underlying work is Joppe W. Bos, Craig Costello, Patrick Longa and
Michael Naehrig, "Selecting Elliptic Curves for Cryptography: An Efficiency
and Security Analysis", Journal of Cryptographic Engineering 6 (2016); IACR
ePrint 2014/130 (<https://eprint.iacr.org/2014/130>). The selection rule and
the first listing of `b = 167884` are theirs.

It is not one of the published NUMS curves (those use the primes
`2^256 - 189`, `2^384 - 317` and `2^512 - 569`), and no generator, order,
name or implementation for it was found. The agreement on `b` is an
independent check of the search. The generator, the name and the
implementation are new here; the constants above were computed for this
library.

The name follows `secp256k1` in shape; `d1` follows the NUMS Weierstrass
curve names.

## 2. Sizes and encodings

`L = 66` bytes. All integers are big-endian. 521 of the 528 bits are used, so
byte 0 has seven spare bits.

| Object | bytes |
|---|---|
| field element, scalar, secret key | 66 |
| public key, compressed | 66 |
| public key, uncompressed (`04 || x || y`) | 133 |
| ECDSA compact signature `r || s` | 132 |
| ECDSA DER signature, maximum | 139 |
| recoverable signature (compact + recovery id) | 133 (in the API: 132 bytes and an int) |
| Schnorr signature `encode(R) || s` | 132 |
| ECDSA message digest | 64 |
| keypair (opaque) | 198 |

**Compressed point.** The 66-byte big-endian `x`, with bit 7 of byte 0 set
when `y` is odd. There are no x-only keys.

**Decoding.** Take bit 7 of byte 0 as the parity and clear it. Reject unless
the remaining value is below `p` (this rejects any of bits 6 to 1 of byte 0
being set). Reject if `x^3 - 3x + b` is not a square. Otherwise take the
square root `c^(2^519)` with the given parity.

**Scalars** (secret keys, tweaks, `r` and `s`) are 66 bytes and must be below
`n`. Functions that report overflow report it for any value `>= n`.

**DER.** A signature longer than 127 content bytes uses the long length form
`30 81 xx`. `r` and `s` never need a leading zero byte, because the top byte
of a 521-bit value is at most `0x01`.

## 3. Hashes

The Schnorr, MuSig2 and Silent Payments hashes are BIP340 tagged SHA-256
hashes, as in `bip-bk-schnorr`, extended to 66-byte scalars. ECDSA and ECDH
use SHA-512 (sections 4 and 6).

- **Tagged hash**: `TaggedSHA256(tag, m) = SHA256(SHA256(tag) || SHA256(tag) || m)`
  (BIP340). The two tag hashes fill one 64-byte block, so a tag's midstate
  can be precomputed.
- **hash_wide(tag, m)**: the first 66 bytes of `H_0 || H_1 || H_2`, where
  `H_i = TaggedSHA256("SATP521D1/" tag "/" i, m)` and `i` is the ASCII digit
  `0`, `1` or `2`.
- **hash_to_scalar(tag, m)**: `hash_wide(tag, m)` with bits 7 to 1 of byte 0
  cleared (521 bits), reduced mod `n`. Since `2^521 - n < 2^260`, the bias is
  below `2^-260`. Callers that need a nonzero scalar treat 0 as failure.
- **MuSig key list**: `TaggedSHA256("SATP521D1/KeyAgg list", pk_1 || ... ||
  pk_u)`, 32 bytes.
- **ECDH** (default hash): `SHA512(compressed shared point)`, 64 bytes.

`hash_wide` uses three tagged hashes of the full input, not one hash
stretched, so its 66 bytes are not a function of any single 256-bit value.
The nonce argument in `bip-bk-schnorr` ("Why two tagged hashes") needs at
least `bitlen(n) = 521` bits of output that an attacker cannot reach through
a smaller intermediate; with 32-byte pieces that takes three.

The tags used: `SATP521D1/aux`, `SATP521D1/nonce`, `SATP521D1/challenge`
(Schnorr); `SATP521D1/KeyAgg list`, `SATP521D1/KeyAgg coefficient`,
`SATP521D1/MuSig/aux`, `SATP521D1/MuSig/nonce`, `SATP521D1/MuSig/noncecoef`
(MuSig2); `SATP521D1/SilentPayments/Inputs`,
`SATP521D1/SilentPayments/SharedSecret`, `SATP521D1/SilentPayments/Label`
(Silent Payments). Each scalar-valued use goes through `hash_wide`, so the
actual SHA-256 tags carry a further `/0`, `/1` or `/2`; only `KeyAgg list`
is used as a single tagged hash. The library keeps precomputed midstates for
the nine Schnorr tags (`aux`, `nonce` and `challenge`, each with `/0`, `/1`
and `/2`).

The signing context's blinding of `G` multiplication seeds its generator
with HMAC-SHA256 (RFC 6979 construction), as upstream does. It is internal
and its output never appears in a signature.

## 4. ECDSA

Standard ECDSA over `G` with a 64-byte message digest.

- `e` is the 64-byte digest read as an integer. It is below `2^512 < n`, so
  it is used whole, with no truncation.
- `r = x(kG) mod n`. Since `n < p`, `x(kG) >= n` can happen (probability
  about `2^-261`); the recovery id carries that case in bit 1.
- `s = k^-1 (e + r d) mod n`, then low-S: if `s > (n-1)/2`, `s = n - s`.
  Verification rejects high `s`.
- Recovery id: bit 0 is the parity of `y(kG)` (flipped when `s` was negated),
  bit 1 is set when `x(kG) >= n`.

### 4.1 Default nonce: RFC 6979 with HMAC-SHA512

RFC 6979 section 3.2 with `H = SHA-512` (`hlen = 512`) and `qlen = 521`.

- Key material: `int2octets(d) || bits2octets(e) || extra`, that is
  `seckey (66 bytes) || 00 00 || msg (64 bytes)`, followed by the optional
  32 bytes of extra data and the optional 16-byte algorithm name, as
  upstream appends them.
- Each candidate takes two HMAC outputs (128 bytes). The nonce is
  `bits2int` of them: the leftmost 521 bits, that is the first 66 bytes
  shifted right by 7 bits. A candidate that is 0 or not below `n` is
  replaced by the next one (RFC 6979 step h.3).

The test suite checks the C generator against RFC 6979 appendix A.2.7
(P-521 with SHA-512 uses the same `hlen` and `qlen`, so its nonces apply
directly), and `tools/check_rfc6979.py` recomputes every exported ECDSA vector
with an RFC 6979 implementation that does not share code with
`reference.py`.

## 5. Schnorr signatures (bip-bk-schnorr)

Full public keys, no negation of keys or nonces. With secret key `d`, public
key `P = dG` (encoded as `pk`), message `m` and 32 bytes of auxiliary data
`a`:

```
t   = bytes(d) XOR hash_wide("aux", a)
k   = hash_to_scalar("nonce", t || pk || m)        (fail if k = 0)
R   = kG
e   = hash_to_scalar("challenge", encode(R) || pk || m)
sig = encode(R) || bytes((k + e d) mod n)
```

Verification: decode `P` and `R` (reject if either fails), reject `s >= n`,
compute `e`, and accept if `sG - eP` is not infinity and encodes to the same
66 bytes as `R`. Messages may have any length.

`hash_wide` and `hash_to_scalar` are the tagged SHA-256 constructions of
section 3, so every hash in a Schnorr signature is a BIP340 tagged SHA-256
hash, as in `bip-bk-schnorr` for its other key types; only the number of
pieces (three, for 66-byte scalars) differs.

## 6. Modules

| Module | satp521d1 |
|---|---|
| ecdh | yes, SHA-512 default hash (64 bytes) |
| recovery | yes, 64-byte message |
| extrakeys | yes (full keys; `keypair_tweak_add`) |
| schnorrsig | yes (bip-bk-schnorr, section 5) |
| musig | yes (MuSig2 with full keys, tagged SHA-256 hashes; keyagg cache 366 bytes) |
| silentpayments | yes (tagged SHA-256 hashes) |
| ellswift | no: the ElligatorSwift map in this tree assumes `a = 0` |

## 7. Test vectors

- `vectors/satp521d1-schnorr.csv`: 33 bip-bk-schnorr cases (signatures and
  rejections), in the column layout of the `bip-bk-schnorr` test vectors.
- `vectors/satp521d1-ecdsa.csv`: 12 RFC 6979 signatures (compact, DER and
  recovery id) and 7 rejections.

Both are written by `tools/gen_satp521d1_vectors.py` from `reference.py` and
are compiled into `test_verify_521`. `tools/gen_sigdata.py` also writes one
`hash_wide("challenge", m)` known answer computed with Python's `hashlib`
directly, without `reference.py`.

Multiples of `G` for checking an implementation (from the brief the curve was
built to):

```
2G.x       = 0x001a84e0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7ce0c7c6
2G.y       = 0x00f2063dc8fd1a01ffdb63365e58f3b319db919328fc576cd71a8f9dba9c1b852a43dff76c4f49685b3775f18b493e00e7410327b533737a98dd6fb3c9d46025fdce
2^520 G .x = 0x01d9ed419223b7dec4f5acf386c428aba8ae18ae2f1619c236aebb1d90c6bf006d3620fa7b041c703718767a988f1ef284b0ad76b9ef9de820e248fe0f272805cabb
2^520 G .y = 0x011393d743242ce2cb65f5b268319931f035332b4b0f0cf0ea8283a91cc7a1424a7b3d1beb601d155b06adc7b7f45c884c5d39c6420f2c84973e000460b7151f45ff
```

`2G` has a repeating `x` because it is a small rational number reduced mod
`p`: with `x(G) = 4`, the doubling slope is `45 / (2 y)` and
`y^2 = 167936`, so `x(2G) = 2025/671744 - 8 = -5371927/671744`. Division
by a small number modulo a Mersenne prime gives a repeating bit pattern.

### 7.1 Small groups for the exhaustive tests

The exhaustive tests run the group law over every pair of points in small
prime-order subgroups. With `a = -3` there are no sextic twists to borrow
them from, so three curves `y^2 = x^3 - 3x + b'` over the same field were
searched for points of small prime order; the formulas never read `b`, so
they exercise exactly the code used for satp521d1:

```
order 7:   b' = 5
  x = 0x0007adbaf3be5cbf0de3a1340faba0cbca04bd4f0cc18ad70df7d6f94fdacbf2f7ffd0b09395c195ba88231a6594470678427451c8bca065361aaa78edbbf7dc9341
  y = 0x0176d6f017771a134323680dd358c849f7f5fbd12057611393b078c6c15e1806fab4b5309462c061e79cb3f1b2a30e5908020334157a125f82e29df2081062a47cfc
order 13:  b' = 1
  x = 0x00592370666ecdc71af19838651a2fd4347983b2441dcbd6027029d02e4c3d583cdfc7006ca6bc3f687d56a41169ffc7bd1aac6cd27744e951173ae5679fc5470d1e
  y = 0x019b5e4aa60fc794af75e4371889ed05af540ab026e815f4579ec617e32ca1d5479a3c6c949d49bdbcf08317756e83a66720f0f8c2a115a41d6333e5d9672b971ee6
order 199: b' = 168
  x = 0x0018bbeb93bddf69d86007923bf7c9ff70483b9b75998e1ccb3fa84dbce94c343421973157f8e2c8c413073a7aed073b07b72e1db89dd74532b990d72ccb549ce02b
  y = 0x004109fe76fe37bc78b2bae171e712e2483c914683e7ae17c846c1a5a5c63033a86e6a6e52ddc13366e2c159fab1f188f4a115c2ad6a2ff6d1551cac87974298edab
```

They are in `src/curves/exhaustive_groups.h` (generated by
`tools/gen_exhaustive_groups.py`, which checks each point's order).

## 8. Implementation notes

- Field: 9 limbs of 58 bits (64-bit builds) or 21 limbs of 25 bits
  (`int64` builds); reduction folds with `2^521 = 1`. Square root is 519
  squarings. Inversion is safegcd with 1201 divsteps (21 rounds of 59, or 41
  of 30).
- Group law: Jacobian doubling for `a = -3`,
  `L = (3/2)(X - Z^2)(X + Z^2)`, `Z3 = Y Z` in the halved form the tree uses;
  the constant-time unified addition carries the `a Z^4` term.
- No endomorphism. Verification uses one 521-bit wNAF (window 6) for the
  public key and tables for `G` and `2^261 G`; constant-time multiplication
  uses a signed-digit comb over 525 bits; signing uses a comb of 22 blocks of
  6 teeth with spacing 4. Tables that the `a = 0` code puts on an isomorphic
  curve (a common `Z`) are converted to true affine coordinates instead,
  because doublings on the scaled curve would need `a' = -3 Z^4`.
