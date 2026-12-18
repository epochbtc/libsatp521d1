# `bk/fuzz` — Differential libFuzzer Harnesses for satp521d1

Coverage-guided `libFuzzer` / OSS-Fuzz harnesses exercising the public
parsers, protocols, and differential invariants of `satp521d1`.

## Targets

| Target | Coverage |
|--------|----------|
| `fuzz_ecdsa_der.c` | DER, compact, and recoverable ECDSA parsing, normalization, round-trips, recovery, and verification |
| `fuzz_pubkey.c` | Pubkey parsing (compressed/uncompressed/hybrid), serialization, negation, combination, tweaking, keypair ops, and ECDH symmetry |
| `fuzz_schnorr_diff.c` | Differential Schnorr verification: the library's verifier against a separate 2D reference (`bk_schnorr_verify_2d`) |
| `fuzz_musig.c` | MuSig2 parsers (`pubnonce`, `aggnonce`, `partial_sig`) and 2–3 signer KeyAgg/Nonce/PartialSign/Agg flows |
| `fuzz_silentpayments.c` | Silent Payments label parsing, tampered `prevouts_summary` non-aborting rejection, and sender/recipient/label flows |
| `fuzz_arith_diff.c` | Bit-for-bit differential `int128` vs `int64` field and scalar arithmetic bytecode evaluator |

## Building & Running

### Standalone smoke-fuzz (any C compiler, GCC or Clang)

```sh
make -C bk check-fuzz
```

Each harness is linked with `fuzz_standalone_main.c` and executed across
boundary sizes (`0..512` bytes) and deterministic pseudo-random inputs, or
against explicit corpus files passed on the command line.

### Coverage-guided `libFuzzer` + ASan + UBSan (Clang)

```sh
make -C bk fuzz-libfuzzer CC=clang
./bk/build/fuzz-lf/fuzz_schnorr_diff -max_total_time=60
```

Set `FUZZ_CFLAGS` (default `-O2 -g -fsanitize=fuzzer,address,undefined`) to
customize sanitizers or `-DVERIFY`.
