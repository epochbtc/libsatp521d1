# Provenance

libsatp521d1 has three layers. Each keeps the MIT license of the one before
it ([COPYING](../COPYING)).

1. **libsecp256k1** by the Bitcoin Core developers
   (<https://github.com/bitcoin-core/secp256k1>), at commit `813a75e`
   (v0.8.0 plus 144 commits). `secp256k1/` keeps, unmodified, only the
   upstream files the library uses (hashing, utilities, int128) and those
   the comparison builds against upstream need, with upstream's `COPYING`;
   the rest of upstream's tree (build system, tests, examples, tools,
   documentation, CI) was removed, and its own README is in the upstream
   repository. `doc/UPSTREAM.md` lists the vendored files and the upstream
   files the library code was adapted from, with their git blob hashes, and
   `tools/check_upstream_sync.py` checks the vendored ones.

2. **libbkcurves** by reardencode
   (<https://github.com/rbitcoin-org/libbkcurves>). It added a `bk/`
   directory: a copy of libsecp256k1 made generic over the curve (a
   generated field of N limbs for primes `2^K - c`, generic scalars,
   safegcd with generated constants, curve-prefixed symbols, full `(x, y)`
   public keys and the `bip-bk-schnorr` signature scheme, a Python
   reference, exhaustive small-group tests, constant-time tests and
   differential fuzzing), for his curves bk383 and bk511. libsatp521d1 was
   forked from libbkcurves at commit `9dd8ecc` and keeps its git history.

3. **libsatp521d1**. It added the curve satp521d1 (`doc/satp521d1.md`):
   the `a = -3` group law, scalar multiplication without an endomorphism,
   SHA-512 throughout, ECDSA with RFC 6979 over HMAC-SHA512, and the tests
   and tools for them. It then removed bk383 and bk511 (their headers,
   tables, test data, vectors, field emitters and CI) and the ElligatorSwift
   module, which only those `a = 0` curves could use, and then the code
   paths for curves with an endomorphism, `a = 0` and SHA-256. The library
   moved from `bk/` to the repository root, its internal `bk_` names became
   `satp_`, and upstream's tree was reduced to the files in `secp256k1/`.
   Later its Schnorr, MuSig2 and Silent Payments hashes moved from tagged
   SHA-512 to BIP340 tagged SHA-256 (three per 66-byte scalar), to match
   `bip-bk-schnorr`; ECDSA and ECDH kept SHA-512.

For bk383, bk511 and their specifications, use libbkcurves.
