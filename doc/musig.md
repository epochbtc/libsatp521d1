Notes on the satp521d1 musig module API
=======================================

The following sections contain additional notes on the API of the `musig`
module (`include/satp521d1_musig.h`).

## Differences from secp256k1 (BIP 327)

Because satp521d1 uses full `(x, y)` public keys and `bip-bk-schnorr`
signatures (66-byte compressed points carrying y-parity in bit 7 of byte 0)
rather than BIP 340 x-only keys, and 66-byte scalars:

- `satp521d1_musig_pubkey_agg` outputs a full `satp521d1_pubkey` (no even-y negation).
- Only plain EC tweaking (`satp521d1_musig_pubkey_ec_tweak_add`) is provided; there
  is no x-only tweaking.
- Neither the aggregate key nor the final nonce `R` is ever negated for y-parity.
- `KeyAgg list` uses BIP340 tagged SHA-256 with `"SATP521D1/KeyAgg list"`,
  producing a 32-byte `pks_hash`, as in BIP 327.
- All scalar hashes (`KeyAgg coefficient`, `MuSig/nonce`, `MuSig/noncecoef`,
  `challenge`) use three BIP340 tagged SHA-256 hashes (first `L` bytes of
  `TaggedSHA256(tag "/0", msg) || TaggedSHA256(tag "/1", msg) ||
  TaggedSHA256(tag "/2", msg)`), the base tags `SATP521D1/...`, and masking
  to 521 bits (bits 7 to 1 of byte 0 cleared) before reduction modulo `n`,
  matching `bip-bk-schnorr`.
- `MuSig/aux` uses the same three tagged SHA-256 hashes
  (`"SATP521D1/MuSig/aux/0"`, `"/1"` and `"/2"`) to produce an `L`-byte mask
  that is XORed with the secret key (no masking or mod-`n` reduction).
- `satp521d1_musig_nonce_gen` takes 66 bytes of session randomness
  (`session_secrand66`) so nonce entropy matches the curve width even when no
  `seckey` is supplied.
- In aggregate nonce serialization, the point at infinity is encoded as `L`
  (66) zero bytes, which is disjoint from all valid curve points because `b`
  is a non-square modulo `p` (so `x = 0` is never on the curve).

## Byte-level hash inputs

Let `L = 66` and `NAME = "SATP521D1"`, let `ser(P)` be
the `L`-byte compressed point encoding (y-parity in bit 7 of byte 0), let
`ser_ext(P)` be `0x00^L` if `P` is infinity and `ser(P)` otherwise, let
`hash_wide(tag, msg)` be the first `L` bytes of
`TaggedSHA256(tag "/0", msg) || TaggedSHA256(tag "/1", msg) || TaggedSHA256(tag "/2", msg)`
(BIP340 tagged SHA-256), and let
`hash_to_scalar(tag, msg)` take `hash_wide(tag, msg)`, clear bits 7 to 1 of
byte 0 (`buf[0] &= 0x01`), and reduce modulo `n`.

- `pks_hash` (32 bytes): `TaggedSHA256(NAME "/KeyAgg list", ser(P_0) || ... || ser(P_{m-1}))`.
- `second_pk`: the first `P_j` in `P_1, ..., P_{m-1}` with `ser(P_j) != ser(P_0)`,
  or none (infinity) if all keys are equal.
- `KeyAggCoef(pks_hash, P)`: `1` if `P == second_pk`, otherwise
  `hash_to_scalar(NAME "/KeyAgg coefficient", pks_hash || ser(P))`.
- `NonceGen`:
  - For `musig_nonce_gen_counter`, set `session_secrand = be64(nonrepeating_cnt) || 0x00^(L-8)`
    (`L` bytes) and take `seckey` and `pk` from `keypair`.
  - If `seckey` (`L` bytes) is provided:
    `rand = hash_wide(NAME "/MuSig/aux", session_secrand) XOR seckey`
    (`L` bytes). Otherwise `rand = session_secrand` (`L` bytes).
  - Input message `M(i)` for `i in {0, 1}`:
    `rand || len1(ser(pk)) || ser(pk) || len1(aggpk) || aggpk || msg_flag || [be64(32) || msg32 if msg_flag==1] || be32(len(extra)) || extra || byte(i)`
    where `rand` is `L` bytes raw (matching BIP 327), `len1(x)` is the 1-byte
    length of `x` (`L` for `ser(pk)`, `L` or `0` for `aggpk`), `aggpk` is
    `ser(Q)` (`L` bytes) if `keyagg_cache != NULL` else empty, `msg_flag` is
    `1` if `msg32 != NULL` else `0`, and `extra` is `extra_input32` (32 bytes)
    if non-NULL else empty.
  - `k[i] = hash_to_scalar(NAME "/MuSig/nonce", M(i))`.
- `noncecoef` `b`:
  `hash_to_scalar(NAME "/MuSig/noncecoef", ser_ext(R_agg[0]) || ser_ext(R_agg[1]) || ser(Q) || msg32)`.
- `challenge` `e`:
  `hash_to_scalar(NAME "/challenge", ser(R) || ser(Q) || msg32)` (identical to
  `bip-bk-schnorr`, where `R = R_agg[0] + b * R_agg[1]`, falling back to `G`
  if `R` is infinity).

## API misuse

As with BIP 327 MuSig2 on secp256k1, interactive signing introduces failure
modes not present in single-party Schnorr signing. Users must ensure:

1. A unique `session_secrand66` (or unique
   `nonrepeating_cnt` with `musig_nonce_gen_counter`) is used for every signing
   session.
2. The `satp521d1_musig_secnonce` structure is never copied or serialized.
3. Opaque data structures are never read from or written to directly; use only
   the provided accessor, serialization, and parsing functions.

## Signing flow

1. Generate a keypair with `satp521d1_keypair_create` and obtain its public key with
   `satp521d1_keypair_pub`.
2. Call `satp521d1_musig_pubkey_agg` with the pubkeys of all participants (optionally
   sorted first with `satp521d1_ec_pubkey_sort`).
3. Optionally apply one or more plain EC tweaks with
   `satp521d1_musig_pubkey_ec_tweak_add`.
4. Generate `(secnonce, pubnonce)` with `satp521d1_musig_nonce_gen` or
   `satp521d1_musig_nonce_gen_counter` and send `pubnonce` to the other signers.
5. Aggregate all public nonces with `satp521d1_musig_nonce_agg`.
6. Create the signing session with `satp521d1_musig_nonce_process`.
7. Create a partial signature with `satp521d1_musig_partial_sign`.
8. Optionally verify individual partial signatures with
   `satp521d1_musig_partial_sig_verify`.
9. Aggregate partial signatures with `satp521d1_musig_partial_sig_agg` and verify the
   resulting `bip-bk-schnorr` signature with `satp521d1_schnorrsig_verify`.
