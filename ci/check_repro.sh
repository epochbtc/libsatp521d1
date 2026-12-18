#!/bin/sh
# Verifies that every generated file and precomputed table is current, the
# public headers' style and the static archive's exported symbols, C89/C++
# co-inclusion with upstream libsecp256k1, and (when valgrind is installed)
# the constant-time tests on all three widemul back ends.
set -eux

export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

cleanup() {
    rm -rf "$ROOT_DIR/build-pre" "$ROOT_DIR/build-hdr" "$ROOT_DIR/build-bench" \
           "$ROOT_DIR/build-ctime64" "$ROOT_DIR/build-ctime-struct" "$ROOT_DIR/build-ctime32"
}
trap cleanup EXIT
cleanup

python3 tools/check_upstream_sync.py
python3 tools/check_doc_constants.py

# 1. Precomputed tables and generated files are reproducible.
make B=build-pre CFLAGS="-O2" precompute-ecmult precompute-ecmult-gen
python3 tools/gen_curve.py
python3 tools/gen_exhaustive_groups.py
python3 tools/gen_testdata.py
python3 tools/gen_sigdata.py
python3 tools/gen_moduledata.py
python3 tools/gen_satp521d1_vectors.py
python3 tools/check_headers.py
git diff --exit-code src/ vectors/
dirty="$(git status --porcelain src/ vectors/)"
if [ -n "$dirty" ]; then
    printf 'Unexpected dirty/untracked files under src/ or vectors/:\n%s\n' "$dirty" >&2
    exit 1
fi

# 2. Static archive symbols, exported API, and C89/C++ links with libsecp256k1.
make B=build-hdr CFLAGS="-O2" \
    build-hdr/libsatp521d1.a \
    build-hdr/secp256k1.o build-hdr/precomputed_ecmult.o build-hdr/precomputed_ecmult_gen.o
NM521="$(nm -g --defined-only build-hdr/libsatp521d1.a)"
BAD521="$(printf '%s\n' "$NM521" | awk '$2 ~ /^[A-Z]$/ { print $3 }' | grep -v '^satp521d1_' || true)"
if [ -n "$BAD521" ]; then
    echo "Unexpected libsatp521d1.a symbols: $BAD521" >&2
    exit 1
fi
python3 tools/check_headers.py --check-exports nm build-hdr/libsatp521d1.a

ALL_MODS="-DENABLE_MODULE_ECDH -DENABLE_MODULE_RECOVERY -DENABLE_MODULE_EXTRAKEYS -DENABLE_MODULE_SCHNORRSIG -DENABLE_MODULE_MUSIG -DENABLE_MODULE_SILENTPAYMENTS"
gcc -std=c89 -pedantic -Wall -Wextra -Werror $ALL_MODS -DTEST_LINK_SECP256K1 -DSATP521D1_STATIC \
    -Isecp256k1/include -Iinclude src/test_link.c build-hdr/libsatp521d1.a \
    build-hdr/secp256k1.o build-hdr/precomputed_ecmult.o build-hdr/precomputed_ecmult_gen.o \
    -o build-hdr/test_link_c89
./build-hdr/test_link_c89
g++ -Wall -Wextra -Werror $ALL_MODS -DTEST_LINK_SECP256K1 -DSATP521D1_STATIC \
    -Isecp256k1/include -Iinclude -x c++ src/test_link.c -x none build-hdr/libsatp521d1.a \
    build-hdr/secp256k1.o build-hdr/precomputed_ecmult.o build-hdr/precomputed_ecmult_gen.o \
    -o build-hdr/test_link_cpp
./build-hdr/test_link_cpp

# Core-only (MODULES="") archive + link check.
make B=build-core MODULES="" CFLAGS="-O2" build-core/libsatp521d1.a build-core/test_link
./build-core/test_link

# Benchmarks build.
make B=build-bench CFLAGS="-O2" build-bench/verify_bench build-bench/fe_bench build-bench/ops_bench

# 3. Constant-time tests under Valgrind across all 3 widemul back ends.
if command -v valgrind >/dev/null 2>&1; then
    make B=build-ctime64 CFLAGS="-O2" check-ctime
    make B=build-ctime-struct CFLAGS="-O2 -DUSE_FORCE_WIDEMUL_INT128_STRUCT" check-ctime
    make B=build-ctime32 CFLAGS="-O2 -DUSE_FORCE_WIDEMUL_INT64" check-ctime
fi
echo "check_repro: OK"
