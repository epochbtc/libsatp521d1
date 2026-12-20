# libsatp521d1: build, test and benchmark with a C compiler and GNU make
# (gmake on the BSDs).
#
#   make            build libsatp521d1.a, the tests and the benchmarks
#   make check      run every test (field, scalar, group, hash, verify, exhaustive)
#   make check-ctime  run constant-time tests under Valgrind
#   make bench      run the tests, then the benchmarks
#   ./bench.sh      the same, plus machine details, into one file to share
#
# Override CC, CFLAGS or ECMULT_WINDOW_SIZE on the command line, for example
#   make bench CC=clang CFLAGS="-O3 -march=native"
# The same CC and CFLAGS build the vendored upstream libsecp256k1 ($(SECP)) for
# comparison.

CC ?= cc
AR ?= ar
CFLAGS ?= -O2
ECMULT_WINDOW_SIZE ?= 15
B = build
# Vendored upstream libsecp256k1 (pruned; see UPSTREAM.md).
SECP = secp256k1

WARN = -std=c89 -pedantic -Wall -Wextra -Wno-long-long -Wno-unused-function
# ElligatorSwift is not available: the map in this tree needs a = 0.
MODULES ?= -DENABLE_MODULE_ECDH -DENABLE_MODULE_RECOVERY -DENABLE_MODULE_EXTRAKEYS -DENABLE_MODULE_SCHNORRSIG -DENABLE_MODULE_MUSIG -DENABLE_MODULE_SILENTPAYMENTS
DEFS = -DECMULT_WINDOW_SIZE=$(ECMULT_WINDOW_SIZE) $(MODULES)
LIBINC = -Isrc -I$(SECP)/src
SECPFLAGS = -DENABLE_MODULE_EXTRAKEYS -DENABLE_MODULE_SCHNORRSIG -I$(SECP)/include -I$(SECP)/src

# On x86-64, upstream libsecp256k1 is built with its x86-64 assembly, as its
# own configure does by default. ARCH=portable or forced widemul disables it.
ARCH := $(shell uname -m)
ifneq ($(filter x86_64 amd64,$(ARCH)),)
ifeq ($(findstring USE_FORCE_WIDEMUL_,$(CFLAGS)),)
SECPFLAGS += -DUSE_ASM_X86_64
endif
endif

LIB_DEPS = src/*.h src/curves/*.h src/testdata/*.h src/modules/*/*.h include/*.h $(SECP)/src/*.h
SECP_DEPS = $(SECP)/include/*.h $(SECP)/src/*.h $(SECP)/src/modules/*/*.h
# test_field_256 runs the generic field and scalar code at secp256k1's
# parameters, as a cross-check against upstream's own implementation.
TESTS = $(B)/test_field_521 $(B)/test_field_256 \
        $(B)/test_field_521_verify $(B)/test_field_256_verify \
        $(B)/test_verify_521 $(B)/test_verify_521_verify \
        $(B)/test_exhaustive_521 $(B)/test_exhaustive_521_verify \
        $(B)/test_exhaustive_order_521 $(B)/test_exhaustive_order_521_verify \
        $(B)/test_link

all: $(B)/libsatp521d1.a $(TESTS) $(B)/verify_bench $(B)/fe_bench $(B)/ops_bench

$(B)/.dir:
	mkdir -p $(B)
	touch $@

# Track compiler and flag overrides so changing CC/CFLAGS/DEFS rebuilds cleanly.
BUILD_FLAGS := $(strip $(CC) | $(CFLAGS) | $(CPPFLAGS) | $(DEFS) | $(SECPFLAGS))
OLD_FLAGS := $(shell cat $(B)/.flags 2>/dev/null)
ifneq ($(BUILD_FLAGS),$(OLD_FLAGS))
$(B)/.flags: FORCE
endif
SQUOTE := '
$(B)/.flags: $(B)/.dir
	@printf '%s\n' '$(subst $(SQUOTE),$(SQUOTE)\$(SQUOTE)$(SQUOTE),$(BUILD_FLAGS))' > $@

# ---- Library -----------------------------------------------------------------

$(B)/satp521d1.o: src/satp521d1.c $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) $(LIBINC) -c src/satp521d1.c -o $@
$(B)/precomputed_ecmult_satp521d1.o: src/precomputed_ecmult_satp521d1.c $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) $(LIBINC) -c src/precomputed_ecmult_satp521d1.c -o $@
$(B)/precomputed_ecmult_gen_satp521d1.o: src/precomputed_ecmult_gen_satp521d1.c $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) $(LIBINC) -c src/precomputed_ecmult_gen_satp521d1.c -o $@
SATP_PRE_OBJS = $(B)/precomputed_ecmult_satp521d1.o $(B)/precomputed_ecmult_gen_satp521d1.o

$(B)/libsatp521d1.a: $(B)/satp521d1.o $(SATP_PRE_OBJS)
	rm -f $@
	$(AR) rcs $@ $(B)/satp521d1.o $(SATP_PRE_OBJS)

$(B)/precompute_ecmult_521: src/precompute_ecmult.c $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DSATP_CURVE=521 $(LIBINC) src/precompute_ecmult.c -o $@
$(B)/precompute_ecmult_gen_521: src/precompute_ecmult_gen.c $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DSATP_CURVE=521 $(LIBINC) src/precompute_ecmult_gen.c -o $@

precompute-ecmult: $(B)/precompute_ecmult_521
	./$(B)/precompute_ecmult_521

precompute-ecmult-gen: $(B)/precompute_ecmult_gen_521
	./$(B)/precompute_ecmult_gen_521

$(B)/secp256k1.o: $(SECP)/src/secp256k1.c $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SECPFLAGS) -DECMULT_WINDOW_SIZE=15 -c $(SECP)/src/secp256k1.c -o $@
$(B)/precomputed_ecmult.o: $(SECP)/src/precomputed_ecmult.c $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SECPFLAGS) -DECMULT_WINDOW_SIZE=15 -c $(SECP)/src/precomputed_ecmult.c -o $@
$(B)/precomputed_ecmult_gen.o: $(SECP)/src/precomputed_ecmult_gen.c $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SECPFLAGS) -c $(SECP)/src/precomputed_ecmult_gen.c -o $@
SECP_OBJS = $(B)/secp256k1.o $(B)/precomputed_ecmult.o $(B)/precomputed_ecmult_gen.o

# ---- Tests -----------------------------------------------------------------

$(B)/test_field_521: src/tests.c $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DSATP_CURVE=521 $(LIBINC) src/tests.c -o $@
$(B)/test_field_521_verify: src/tests.c $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DVERIFY -DSATP_CURVE=521 $(LIBINC) src/tests.c -o $@
$(B)/test_field_256: src/tests.c $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DSATP_CURVE=256 $(LIBINC) src/tests.c -o $@
$(B)/test_field_256_verify: src/tests.c $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DVERIFY -DSATP_CURVE=256 $(LIBINC) src/tests.c -o $@

$(B)/test_verify_521: src/test_verify.c $(SATP_PRE_OBJS) $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DSATP_CURVE=521 $(LIBINC) src/test_verify.c $(SATP_PRE_OBJS) -o $@
$(B)/test_verify_521_verify: src/test_verify.c $(SATP_PRE_OBJS) $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DSATP_CURVE=521 $(LIBINC) src/test_verify.c $(SATP_PRE_OBJS) -o $@

$(B)/test_exhaustive_521: src/tests_exhaustive.c $(SATP_PRE_OBJS) $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DSATP_CURVE=521 $(LIBINC) src/tests_exhaustive.c $(SATP_PRE_OBJS) -o $@
$(B)/test_exhaustive_521_verify: src/tests_exhaustive.c $(SATP_PRE_OBJS) $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DSATP_CURVE=521 $(LIBINC) src/tests_exhaustive.c $(SATP_PRE_OBJS) -o $@
$(B)/test_exhaustive_order_521: src/tests_exhaustive.c $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DSATP_CURVE=521 -DEXHAUSTIVE_TEST_ORDER=13 $(LIBINC) src/tests_exhaustive.c -o $@
$(B)/test_exhaustive_order_521_verify: src/tests_exhaustive.c $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DSATP_CURVE=521 -DEXHAUSTIVE_TEST_ORDER=13 $(LIBINC) src/tests_exhaustive.c -o $@

# Group orders for check-exhaustive-orders; override to run a subset
# (EX_ORDERS="199").
EX_ORDERS ?= 7 13 199
check-exhaustive-orders: $(B)/.flags
	@for o in $(EX_ORDERS); do \
	  $(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DSATP_CURVE=521 -DEXHAUSTIVE_TEST_ORDER=$$o $(LIBINC) src/tests_exhaustive.c -o $(B)/test_ex_ord_521_$${o} || exit 1; \
	  ./$(B)/test_ex_ord_521_$${o} || exit 1; \
	done
	@echo "check-exhaustive-orders: all small-order exhaustive tests passed"

# ---- Differential fuzzing harnesses (standalone smoke & libFuzzer) ---------

FUZZ_TARGETS = fuzz_ecdsa_der fuzz_pubkey fuzz_schnorr_diff fuzz_musig fuzz_silentpayments
FUZZ_CFLAGS ?= -O2 -g -fsanitize=fuzzer,address,undefined

check-fuzz: $(SATP_PRE_OBJS) $(B)/.flags
	@mkdir -p $(B)/fuzz
	@for t in $(FUZZ_TARGETS); do \
	  echo "check-fuzz: $$t"; \
	  $(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DSATP_CURVE=521 $(LIBINC) fuzz/$$t.c fuzz/fuzz_standalone_main.c $(SATP_PRE_OBJS) -o $(B)/fuzz/$$t || exit 1; \
	  ./$(B)/fuzz/$$t || exit 1; \
	done
	@echo "check-fuzz: fuzz_arith_diff"
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DSATP_CURVE=521 $(LIBINC) -c fuzz/arith_ref_int128.c -o $(B)/fuzz/arith_ref_int128.o
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DSATP_CURVE=521 $(LIBINC) -c fuzz/arith_ref_int64.c -o $(B)/fuzz/arith_ref_int64.o
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DSATP_CURVE=521 fuzz/fuzz_arith_diff.c fuzz/fuzz_standalone_main.c $(B)/fuzz/arith_ref_int128.o $(B)/fuzz/arith_ref_int64.o -o $(B)/fuzz/fuzz_arith_diff
	./$(B)/fuzz/fuzz_arith_diff
	@echo "check-fuzz: all 6 standalone fuzz targets passed"

fuzz-libfuzzer: $(B)/.dir
	@mkdir -p $(B)/fuzz-lf
	@for t in $(FUZZ_TARGETS); do \
	  $(CC) $(FUZZ_CFLAGS) $(WARN) $(DEFS) -DSATP_CURVE=521 $(LIBINC) fuzz/$$t.c src/precomputed_ecmult_satp521d1.c src/precomputed_ecmult_gen_satp521d1.c -o $(B)/fuzz-lf/$$t || exit 1; \
	done
	$(CC) $(FUZZ_CFLAGS) $(WARN) -DSATP_CURVE=521 $(LIBINC) -c fuzz/arith_ref_int128.c -o $(B)/fuzz-lf/arith_ref_int128.o
	$(CC) $(FUZZ_CFLAGS) $(WARN) -DSATP_CURVE=521 $(LIBINC) -c fuzz/arith_ref_int64.c -o $(B)/fuzz-lf/arith_ref_int64.o
	$(CC) $(FUZZ_CFLAGS) $(WARN) -DSATP_CURVE=521 fuzz/fuzz_arith_diff.c $(B)/fuzz-lf/arith_ref_int128.o $(B)/fuzz-lf/arith_ref_int64.o -o $(B)/fuzz-lf/fuzz_arith_diff
	@echo "fuzz-libfuzzer: built 6 libFuzzer targets in $(B)/fuzz-lf/"

# Differential test against tools/reference.py (DIFF_N cases of each of
# scalar multiplication, ECDSA and Schnorr, plus the edge scalars).
DIFF_N ?= 1000
PYTHON ?= python3
$(B)/diff_satp521d1: tools/diff_satp521d1.c include/satp521d1*.h $(B)/libsatp521d1.a $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -Iinclude -I$(SECP)/include tools/diff_satp521d1.c $(B)/libsatp521d1.a -o $@
diff-satp521d1: $(B)/diff_satp521d1
	$(PYTHON) tools/diff_satp521d1.py $(B)/diff_satp521d1 -n $(DIFF_N)

$(B)/test_link: src/test_link.c include/*.h $(SECP)/include/secp256k1.h $(B)/libsatp521d1.a $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(MODULES) -DSATP521D1_STATIC -Iinclude -I$(SECP)/include src/test_link.c $(B)/libsatp521d1.a -o $@

check: $(TESTS)
	@for t in $(TESTS); do ./$$t || exit 1; done
	@echo "check: all tests passed"

$(B)/ctime_tests_521: src/ctime_tests.c $(SATP_PRE_OBJS) $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVALGRIND -DSATP_CURVE=521 $(LIBINC) src/ctime_tests.c $(SATP_PRE_OBJS) -o $@

check-ctime: $(B)/ctime_tests_521
	valgrind --error-exitcode=42 ./$(B)/ctime_tests_521
	@echo "check-ctime: all constant-time tests passed"

# ---- Benchmarks --------------------------------------------------------------

$(B)/vbsecp.o: perf/verify_bench_secp.c perf/bench_timer.h $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -I$(SECP)/include -c perf/verify_bench_secp.c -o $@
$(B)/vb521.o: perf/verify_bench_one.c perf/bench_timer.h $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -DSATP_CURVE=521 -c perf/verify_bench_one.c -o $@
VB_OBJS = $(B)/vb521.o $(B)/vbsecp.o $(B)/satp521d1.o $(SATP_PRE_OBJS)
$(B)/verify_bench: perf/verify_bench_main.c $(VB_OBJS) $(SECP_OBJS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) perf/verify_bench_main.c $(VB_OBJS) $(SECP_OBJS) -o $@

# cross_bench: verify_bench plus Decaf448 through the system libdecaf
# (Debian/Ubuntu libdecaf-dev). Not part of `all`.
# Debian installs the headers under /usr/include/decaf/decaf/.
DECAF_CFLAGS ?= -I/usr/include/decaf
DECAF_LIBS ?= -ldecaf
$(B)/vbdecaf.o: perf/verify_bench_decaf448.c perf/decaf448_sigs.h perf/bench_timer.h $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(DECAF_CFLAGS) -I$(SECP)/include -c perf/verify_bench_decaf448.c -o $@
$(B)/cross_bench: perf/verify_bench_main.c $(VB_OBJS) $(B)/vbdecaf.o $(SECP_OBJS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -DWITH_DECAF448 perf/verify_bench_main.c $(VB_OBJS) $(B)/vbdecaf.o $(SECP_OBJS) $(DECAF_LIBS) -o $@

$(B)/fe_u.o: perf/fe_bench_one.c perf/bench_timer.h $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -Wno-unused-function -DBENCH_UPSTREAM -DBENCH_TAG=upstream -I$(SECP)/src -c perf/fe_bench_one.c -o $@
$(B)/fe_256.o: perf/fe_bench_one.c perf/bench_timer.h $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -Wno-unused-function -DSATP_CURVE=256 -DBENCH_TAG=g256 $(LIBINC) -c perf/fe_bench_one.c -o $@
$(B)/fe_521.o: perf/fe_bench_one.c perf/bench_timer.h $(LIB_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -Wno-unused-function -DSATP_CURVE=521 -DBENCH_TAG=g521 $(LIBINC) -c perf/fe_bench_one.c -o $@
FE_OBJS = $(B)/fe_u.o $(B)/fe_256.o $(B)/fe_521.o
$(B)/fe_bench: perf/fe_bench_main.c $(FE_OBJS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -I$(SECP)/src perf/fe_bench_main.c $(FE_OBJS) -o $@

# Operations bench: needs upstream's ECDH module, so it gets its own object.
$(B)/secp256k1_ops.o: $(SECP)/src/secp256k1.c $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SECPFLAGS) -DENABLE_MODULE_ECDH -DECMULT_WINDOW_SIZE=15 -c $(SECP)/src/secp256k1.c -o $@
OPS_OBJS = $(B)/secp256k1_ops.o $(B)/precomputed_ecmult.o $(B)/precomputed_ecmult_gen.o $(B)/satp521d1.o $(SATP_PRE_OBJS)
$(B)/ops_bench: perf/ops_bench.c perf/bench_timer.h $(OPS_OBJS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -I$(SECP)/include perf/ops_bench.c $(OPS_OBJS) -o $@

bench: check $(B)/verify_bench $(B)/fe_bench $(B)/ops_bench
	./$(B)/verify_bench
	@echo
	./$(B)/fe_bench
	@echo
	./$(B)/ops_bench

clean:
	rm -rf $(B)

.PHONY: all check check-exhaustive-orders check-fuzz fuzz-libfuzzer check-ctime diff-satp521d1 bench precompute-ecmult precompute-ecmult-gen clean FORCE
