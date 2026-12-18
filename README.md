# libsatp521d1

A C library for the elliptic curve **satp521d1**, with the API of
[libsecp256k1](https://github.com/bitcoin-core/secp256k1): keys, ECDSA,
Schnorr signatures, ECDH, public key recovery, MuSig2 and Silent Payments.

> **Research code. It has not been audited. Do not use it to protect real
> funds or in consensus code.**

This library is derived from
[libbkcurves](https://github.com/rbitcoin-org/libbkcurves) by reardencode,
which is itself derived from libsecp256k1 by the Bitcoin Core developers. It
adds satp521d1 as a third curve next to libbkcurves' `bk383` and `bk511`, which
are kept and still tested. The original README of libbkcurves and
libsecp256k1 is in [doc/README-libbkcurves.md](doc/README-libbkcurves.md).
All code is under the MIT license ([COPYING](COPYING)).

## The curve

`y^2 = x^3 - 3x + 167884` over the Mersenne prime field `p = 2^521 - 1`.
The group has prime order `n` (cofactor 1, `n < p`, about `2^521`), and the
quadratic twist also has prime order. `b = 167884` is the smallest positive
`b` with both properties; the generator is the point with the smallest `x`
(`x = 4`) and even `y`. It is the curve listed as "(NEW) Curve P-521" in
Microsoft Research's NUMS curve-selection talks, with a generator and a name
added here. It has no efficient endomorphism.

The full specification, with constants, encodings, hash tags and the
signature schemes, is in [bk/doc/satp521d1.md](bk/doc/satp521d1.md).

| | bytes |
|---|---|
| secret key, scalar, field element | 66 |
| public key (compressed; `y` parity in the top bit of byte 0) | 66 |
| ECDSA signature (compact) / DER maximum | 132 / 139 |
| Schnorr signature | 132 |
| ECDSA message digest | 64 |

satp521d1 uses SHA-512 for its tagged hashes, RFC 6979 nonces
(HMAC-SHA512), ECDH and the MuSig key-list hash. ECDSA signs a 64-byte digest
without truncation. Schnorr signatures follow `bip-bk-schnorr` with full
public keys (no x-only keys); nonces and challenges take 521 bits from two
SHA-512 outputs.

## Building and testing

Everything is under `bk/`. A C89 compiler and GNU make are enough; Python 3
is needed only to regenerate files and for the differential test.

```sh
cd bk
make -j4 check                  # tests for satp521d1, bk383, bk511 and the secp256k1 cross-check
make check-exhaustive-orders    # whole-group tests on small subgroups (orders 7, 13, 199 for satp521d1)
make check-fuzz                 # standalone fuzz targets
make check-ctime                # constant-time tests (needs valgrind)
make diff-satp521d1 DIFF_N=2000 # compare with the Python reference, tools/reference.py
make bench                      # benchmarks
```

`make` builds `bk/build/libsatp521d1.a`. Link it with the headers in
`bk/include/satp521d1*.h`. All symbols carry the `satp521d1_` prefix, so the
library links next to libsecp256k1 and the bk curves.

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

Test vectors are in `bk/vectors/satp521d1-schnorr.csv` and
`bk/vectors/satp521d1-ecdsa.csv`. They are generated from
`bk/tools/reference.py` and compiled into the C tests.

## Performance

`make bench` (in `bk/`) prints these. One run on an x86-64 machine, gcc -O2,
microseconds per operation from `ops_bench`, the best of 7 rounds:

| | secp256k1 | bk511 | satp521d1 | satp521d1 / secp256k1 |
|---|---:|---:|---:|---:|
| key generation | 17.5 | 76.4 | 90.1 | 5.2 |
| ECDSA sign | 24.5 | 87.9 | 112.6 | 4.6 |
| ECDSA verify | 31.8 | 147.6 | 296.7 | 9.3 |
| Schnorr sign | 18.8 | 82.5 | 113.6 | 6.1 |
| Schnorr verify | 31.8 | 124.9 | 284.4 | 8.9 |
| ECDH | 36.6 | 160.3 | 294.4 | 8.0 |

The machine was shared and busy, and repeated runs moved individual numbers
by up to a third, so read the ratios, not the times. Signing and key
generation cost about the same as on bk511; verification and ECDH cost about
twice as much.

Verification costs more than on secp256k1 because the scalars are twice as
long, field elements are 9 limbs instead of 5, and there is no endomorphism
to halve the scalar (bk511 has one).

## Status

- No audit, no formal verification of the new code, no stable API.
- ElligatorSwift is not available for this curve: the map in this tree
  needs `a = 0`.
- Hand-optimised assembly from libsecp256k1 does not apply; the field code is
  generated C.

Report problems with the satp521d1 code in this repository's issue tracker,
not to libbkcurves or libsecp256k1.
