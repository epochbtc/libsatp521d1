Silent Payments for satp521d1
=============================

The `silentpayments` module (`include/satp521d1_silentpayments.h`) adapts
upstream libsecp256k1's BIP 352 Silent Payments implementation to satp521d1
(`L = 66`, BIP340 tagged SHA-256 hashes).

## Full `(x, y)` public keys

Because satp521d1 uses full `(x, y)` public keys (`satp521d1_pubkey`,
serialized in `L` bytes with y-parity in bit 7 of byte 0) rather than x-only
keys:

- **Sender inputs**: both `keypairs` and `seckeys` correspond directly to
  their full public keys (`sk * G`); no parity negation is applied.
- **Generated & scanned outputs**: `generated_outputs` and `tx_outputs` are
  full `satp521d1_pubkey` values (`spend_pubkey + t_k * G`); no parity negation is
  applied.
- **Prevouts summaries**: `satp521d1_silentpayments_recipient_prevouts_summary_create`
  takes a single array of `satp521d1_pubkey` pointers.
- **Label scanning**: each non-matching transaction output has a single unique
  label candidate `tx_output - unlabeled_output` (no `+/-y` parity ambiguity),
  batched in groups of `8` with Montgomery batch inversion.

## Domain-separated scalar hashing

All scalar hashes use three BIP340 tagged SHA-256 hashes (matching
`bip-bk-schnorr`): take the first `L` bytes of
`TaggedSHA256(tag "/0", msg) || TaggedSHA256(tag "/1", msg) || TaggedSHA256(tag "/2", msg)`,
clear bits 7 to 1 of byte 0 (so the integer lies in `[0, 2^521)`), and
reject `0` or values `>= n` (same rejection rule as BIP 352, adapted to full
xy keys and `L`-byte hashes; rejection probability `< 2^-260`):

- **Inputs hash**: base tag `SATP_NAME "/SilentPayments/Inputs"`, message
  `outpoint_smallest36 || ser_compressed(A_sum)`.
- **Output tweak `t_k`**: base tag `SATP_NAME "/SilentPayments/SharedSecret"`,
  message `ser_compressed(shared_secret) || be32(k)` (where `shared_secret` is
  the `L`-byte compressed point).
- **Label tweak for integer `m`**: base tag `SATP_NAME "/SilentPayments/Label"`,
  message `scan_secret_key (L bytes) || be32(m)`.

where `SATP_NAME` is `"SATP521D1"` and `ser_compressed(P)` is the
`L`-byte compressed point serialization.

## Spending found outputs

For each entry in `found_outputs[0..n_found_outputs-1]`, `tweak` already
includes the label tweak when `found_with_label != 0`:

- Add `tweak` to the recipient's unlabeled `spend_seckey` using
  `satp521d1_ec_seckey_tweak_add` (which accepts an all-zero tweak as a no-op, so
  even the degenerate case where `label_tweak == -t_k` produces an all-zero
  `tweak` and works seamlessly with the same code path).
- The resulting secret key matches `found_outputs[i]->output` directly and can
  sign directly with `satp521d1_schnorrsig_sign32` / `satp521d1_schnorrsig_sign_custom`.
