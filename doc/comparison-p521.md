# Comparison: satp521d1 vs. NIST P-521 (`secp521r1`) for Bitcoin

Both **satp521d1** and **NIST P-521 (`secp521r1`)** are cofactor-1 short Weierstrass
curves of the form `y^2 = x^3 - 3x + b` over the Mersenne prime field
`p = 2^521 - 1`. Because they share the same prime field, `a = -3` curve form,
and scalar bit length, they have identical structural trade-offs for Bitcoin,
while differing in parameter rigidity, twist security, edge-case encodings, and
existing standardization.

## Side-by-side comparison

| Property | `satp521d1` | NIST P-521 (`secp521r1`) | Impact on Bitcoin |
|---|---|---|---|
| **Field & equation** | `p = 2^521 - 1`, `y^2 = x^3 - 3x + 167884` | `p = 2^521 - 1`, `y^2 = x^3 - 3x + b_NIST` (519-bit `b`) | Identical field arithmetic and performance ceiling |
| **Quantum resistance** | Broken by Shor (~4,700 logical qubits) | Broken by Shor (~4,700 logical qubits) | **Same:** buys only a ~2x qubit / ~8x gate constant factor over `secp256k1`, not post-quantum |
| **Key & signature sizes** | 66B pubkey, 132B Schnorr, <=139B DER | 66B pubkey (or 67B SEC1), 132B Schnorr, <=139B DER | **Same:** ~2x witness and UTXO bloat vs `secp256k1` |
| **GLV endomorphism** | None (`a = -3`) | None (`a = -3`) | **Same:** full 521-bit scalars; both libraries verify Schnorr with the 2D half-GCD method, ~5x the cost of `secp256k1` |
| **Effective-affine tables & ElligatorSwift** | No (`a = -3`) | No (`a = -3`) | **Same:** needs field inversion for tables; incompatible with `a = 0` BIP 324 ElligatorSwift |
| **32-byte sighash mismatch** | Caps collision security at 128 bits unless sighash -> 64B | Caps collision security at 128 bits unless sighash -> 64B | **Same:** full ~256-bit security requires upgrading Bitcoin's 32-byte sighash to SHA-512 |
| **Parameter rigidity (NUMS)** | **Fully rigid:** smallest `b > 0` with prime curve & twist order; smallest `Gx = 4` | **Opaque:** 519-bit `b` from SHA-1 of an unexplained seed (`d09e8800291cb85396cc6717393284aaa0da64ba`); unexplained `G` | **`satp521d1` wins** — the same reason Bitcoin chose `secp256k1` over NIST P-256 |
| **Quadratic twist security** | **Prime order** (twist-secure) | **Composite** (divisible by `5`, `7`, and a composite 516-bit cofactor) | **`satp521d1` wins** — immune to small-subgroup twist attacks |
| **`x = 0` on curve?** | **No** (`b` is a quadratic non-residue mod `p`) | **Yes** (`b` is a quadratic residue mod `p`) | **`satp521d1` wins** — all-zero 66B encoding is guaranteed invalid, simplifying sentinel/infinity encodings (e.g., MuSig2) |
| **Constant `b` size** | 18-bit integer (`167884`) | 519-bit full field element | **`satp521d1` wins** slightly in point validation (`x^3 - 3x + b`) |
| **Standards & ecosystem** | New, unaudited, no HSM/hardware support | FIPS 186-4 / SEC 2; OpenSSL, BoringSSL, NSS, some HSMs | **P-521 wins** — already implemented and audited in major crypto libraries |

## Shared drawbacks for Bitcoin

Every major structural drawback of a 521-bit short Weierstrass curve applies
equally to `satp521d1` and P-521:

1. **Not post-quantum:** Neither curve resists Shor's algorithm. Raising
   classical ECDLP security from ~128 bits (`secp256k1`) to ~260 bits buys only
   a constant factor in quantum resources while paying permanent bandwidth,
   storage, and verification costs.
2. **~2x blockspace and UTXO footprint:** 66-byte compressed public keys and
   132-byte Schnorr signatures (or up to 139-byte DER ECDSA signatures using
   ASN.1 long-form length `30 81 xx`) roughly halve signature-heavy transaction
   capacity compared to `secp256k1` (32-byte BIP 340 x-only keys, 64-byte
   Schnorr signatures).
3. **No GLV endomorphism and `a = -3`:** Both curves require full 521-bit
   scalar multiplication (4x the 128-bit GLV halves of `secp256k1`), cannot use
   `libsecp256k1`'s inversion-free effective-affine (`common-Z`) tables because
   doubling on the scaled curve changes `a` to `-3 Z^4`, and cannot use
   `libsecp256k1`'s `a = 0` ElligatorSwift map for BIP 324 v2 P2P transport.
4. **32-byte sighash collision ceiling:** Bitcoin's 32-byte sighashes (and
   32-byte `msg32` APIs such as MuSig2) cap collision resistance at 128 bits,
   negating the 256-bit classical security target unless sighashes are also
   upgraded to 64-byte SHA-512 digests.

## Where `satp521d1` is strictly better than P-521

- **Nothing-up-my-sleeve rigidity:** `b = 167884` is the smallest positive `b`
  yielding both prime curve order and prime twist order, and `Gx = 4` (even `y`)
  is the smallest valid `x` on the curve. P-521's 519-bit `b` is derived from an
  unexplained SHA-1 seed, failing SafeCurves rigidity.
- **Twist security:** `satp521d1`'s quadratic twist has prime order, whereas
  P-521's twist order is composite (divisible by `5`, `7`, and a composite
  516-bit factor).
- **Disjoint all-zero encoding:** Because `b = 167884` is a quadratic
  non-residue mod `2^521 - 1`, `x = 0` is never on `satp521d1`, so an all-zero
  66-byte buffer is never a valid compressed point. On P-521, `b` is a quadratic
  residue and two valid points have `x = 0`.
- **Full `(x, y)` encoding in 66 bytes:** Packing `y`-parity into bit 7 of byte
  0 (since 521 bits leave 7 spare bits in 66 bytes) avoids BIP 340's x-only
  even-`y` negation rules at zero byte cost (though a P-521 Bitcoin BIP could
  adopt the same encoding).

## Where P-521 is better than `satp521d1`

- **Standardization, audit history, and existing implementations:** P-521 is
  standardized in FIPS 186-4 / SEC 2 and implemented in audited libraries
  (OpenSSL, BoringSSL, NSS) and some HSMs. Note, however, that consumer secure
  elements (such as Apple Secure Enclave and WebAuthn/Passkeys) overwhelmingly
  support P-256 rather than P-521, so P-521's consumer-hardware advantage is
  more limited than P-256's.
