# Benchmarking libsatp521d1

The benchmarks compare satp521d1 with upstream libsecp256k1, both built from
this repository with the same compiler, flags and timing harness.

## Run it

```sh
cd bk
./bench.sh
```

The script builds everything, runs every test (and stops without timings if
one fails), runs the benchmarks, and writes the results with the CPU, OS,
compiler, flags and commit to `bench-results-<hostname>.txt`. Close busy
programs first and plug in a laptop. Other settings:

```sh
CC=clang ./bench.sh
CFLAGS="-O3 -march=native" ./bench.sh
```

## What the three programs print

- `verify_bench`: Schnorr verification, in microseconds per signature: key
  parsing (which includes a square root), verification with a parsed key, and
  both together, for secp256k1 (BIP 340) and satp521d1 (bip-bk-schnorr), with
  the ratio to secp256k1. The satp521d1 signatures come from
  `tools/reference.py` (`tools/gen_sigdata.py`) and are the ones the tests
  check.
- `fe_bench`: single field operations in nanoseconds. It also runs the
  generic field code at secp256k1's size next to upstream's own field code,
  which shows how close the generic code gets.
- `ops_bench`: key generation, ECDSA sign and verify, Schnorr sign and
  verify, and ECDH, in microseconds, for secp256k1 and satp521d1, with the
  ratio.

satp521d1's field is portable generated C (9×58 limbs; 21×25 with
`-DUSE_FORCE_WIDEMUL_INT64`). On x86-64, upstream libsecp256k1 is built with
`USE_ASM_X86_64`, as its configure script does by default. Each figure is the
best of several rounds; on Linux, `taskset` pins the run to one core. Shared
or busy machines move the numbers: compare ratios within one run.

## Doing it by hand

```sh
make check                      # tests only
make bench                      # tests, then the benchmarks
make bench CC=clang CFLAGS=-O3  # other settings; run `make clean` first
./build/verify_bench 100 9      # more iterations and rounds
./build/ops_bench 40 9
```
