# libsatp521d1

A C library for the elliptic curve **satp521d1**, with the API of
[libsecp256k1](https://github.com/bitcoin-core/secp256k1): keys, ECDSA,
Schnorr signatures, ECDH, public key recovery, MuSig2 and Silent Payments.

> **Research code. It has not been audited. Do not use it to protect real
> funds or in consensus code.**

This library implements satp521d1 only. It is derived from
[libbkcurves](https://github.com/rbitcoin-org/libbkcurves) by reardencode,
which adapts libsecp256k1 to larger curves and implements his `bk383` and
`bk511` curves, and through it from
[libsecp256k1](https://github.com/bitcoin-core/secp256k1) by the Bitcoin Core
developers. The git history of both is kept; bk383 and bk511 themselves were
removed from this repository (use libbkcurves for them).
[doc/PROVENANCE.md](doc/PROVENANCE.md) says what came from where. All code is
under the MIT license ([COPYING](COPYING)).

## The curve

`y^2 = x^3 - 3x + 167884` over the Mersenne prime field `p = 2^521 - 1`.
The group has prime order `n` (cofactor 1, `n < p`, about `2^521`), and the
quadratic twist also has prime order. `b = 167884` is the smallest positive
`b` with both properties; the generator is the point with the smallest `x`
(`x = 4`) and even `y`. It has no efficient endomorphism.

The full specification, with constants, encodings, hash tags and the
signature schemes, is in [doc/satp521d1.md](doc/satp521d1.md). A comparison
with NIST P-521 for Bitcoin usage is in
[doc/comparison-p521.md](doc/comparison-p521.md).

### Prior art

The curve was derived independently from these requirements: P-521's field
and `a = -3`, cofactor 1, the smallest positive `b` that makes both the curve
order and the twist order prime, and the generator with the smallest `x` and
even `y`.

A search for prior art afterwards found this exact curve (`b = 167884` over
`2^521 - 1`) in a table in talks from Microsoft Research's NUMS
curve-selection work, which used the same selection rule:

- Michael Naehrig, "Selecting Elliptic Curves for Cryptography: 'Real World'
  Issues", University of Washington number theory seminar, 2015-04-28:
  <https://cryptosith.org/michael/data/talks/2015-04-28-UWNumberTheorySeminar.pdf>
- The underlying work: Joppe W. Bos, Craig Costello, Patrick Longa, Michael
  Naehrig, "Selecting Elliptic Curves for Cryptography: An Efficiency and
  Security Analysis", Journal of Cryptographic Engineering 6 (2016); IACR
  ePrint 2014/130: <https://eprint.iacr.org/2014/130>

The selection rule and the first listing of `b = 167884` are theirs. The
curve was not among the published NUMS curves, and no generator, name or
implementation for it was found, so the generator, the name and the
implementation here are new.

| | bytes |
|---|---|
| secret key, scalar, field element | 66 |
| public key (compressed; `y` parity in the top bit of byte 0) | 66 |
| ECDSA signature (compact) / DER maximum | 132 / 139 |
| Schnorr signature | 132 |
| ECDSA message digest | 64 |

Schnorr signatures follow `bip-bk-schnorr` with full public keys (no x-only
keys) and BIP340 tagged SHA-256 hashes; nonces and challenges take 521 bits
from the first 66 bytes of three tagged SHA-256 outputs. MuSig2 and Silent
Payments use the same tagged SHA-256 hashes. ECDSA signs a 64-byte digest
without truncation, with RFC 6979 nonces over HMAC-SHA512; ECDH hashes with
SHA-512.

## Building and testing

A C89 compiler and GNU make are enough; Python 3 is needed only to
regenerate files and for the differential test. The library is in
`include/` and `src/`; `secp256k1/` holds the few unmodified upstream
libsecp256k1 files it uses. [doc/DEVELOPMENT.md](doc/DEVELOPMENT.md)
describes the layout, the tests and how to regenerate the generated files.

```sh
make -j4 check                  # all tests, plus a cross-check of the generic field code at secp256k1's size
make check-exhaustive-orders    # whole-group tests on small subgroups (orders 7, 13, 199)
make check-fuzz                 # standalone fuzz targets
make check-ctime                # constant-time tests (needs valgrind)
make diff-satp521d1 DIFF_N=2000 # compare with the Python reference, tools/reference.py
make bench                      # benchmarks
```

`make` builds `build/libsatp521d1.a`. Link it with the headers in
`include/satp521d1*.h`. All symbols carry the `satp521d1_` prefix, so the
library links next to libsecp256k1.

```c
#include "satp521d1.h"
#include "satp521d1_schnorrsig.h"

satp521d1_context *ctx = satp521d1_context_create(SATP521D1_CONTEXT_NONE);
satp521d1_keypair kp;
unsigned char sig[132];
/* seckey: 66 bytes, below n; msg32: 32 bytes; aux32: 32 random bytes */
satp521d1_keypair_create(ctx, &kp, seckey);
satp521d1_schnorrsig_sign32(ctx, sig, msg32, &kp, aux32);
```

Test vectors are in `vectors/satp521d1-schnorr.csv` and
`vectors/satp521d1-ecdsa.csv`. They are generated from
`tools/reference.py` and compiled into the C tests.

## Performance

`make bench` prints these. One run on an x86-64 machine, gcc -O2,
microseconds per operation from `ops_bench`, the best of 5 rounds:

| | secp256k1 | satp521d1 | satp521d1 / secp256k1 |
|---|---:|---:|---:|
| key generation | 17.8 | 73.7 | 4.1 |
| ECDSA sign | 24.9 | 88.9 | 3.6 |
| ECDSA verify | 32.3 | 226.5 | 7.0 |
| Schnorr sign | 18.9 | 77.8 | 4.1 |
| Schnorr verify | 32.2 | 221.9 | 6.9 |
| ECDH | 36.8 | 239.3 | 6.5 |

The machine was shared and busy, and repeated runs moved individual numbers
by up to a third, so read the ratios, not the times.

Verification costs more than on secp256k1 because the scalars are twice as
long, field elements are 9 limbs instead of 5, and there is no endomorphism
to halve the scalar.

## Status

- No audit, no formal verification of the new code, no stable API.
- ElligatorSwift is not available for this curve: the map in this tree
  needs `a = 0`.
- Hand-optimised assembly from libsecp256k1 does not apply; the field code is
  generated C.

Report problems with the satp521d1 code in this repository's issue tracker,
not to libbkcurves or libsecp256k1.
