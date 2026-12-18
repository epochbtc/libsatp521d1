# libsatp521d1 / libbkcurves: build, test and benchmark with a C compiler and
# GNU make (gmake on the BSDs).
#
#   make            build the satp521d1/bk383/bk511 objects, tests and benchmarks
#   make check      run every test (field, scalar, group, hash, verify, exhaustive)
#   make check-ctime  run constant-time tests under Valgrind
#   make bench      run the tests, then the benchmarks
#   ./bench.sh      the same, plus machine details, into one file to share
#
# Override CC, CFLAGS or ECMULT_WINDOW_SIZE on the command line, for example
#   make bench CC=clang CFLAGS="-O3 -march=native"
# The same CC and CFLAGS build upstream libsecp256k1 (../src) for comparison.

CC ?= cc
AR ?= ar
CFLAGS ?= -O2
ECMULT_WINDOW_SIZE ?= 15
B = build

WARN = -std=c89 -pedantic -Wall -Wextra -Wno-long-long -Wno-unused-function
BK_MODULES ?= -DENABLE_MODULE_ECDH -DENABLE_MODULE_RECOVERY -DENABLE_MODULE_EXTRAKEYS -DENABLE_MODULE_SCHNORRSIG -DENABLE_MODULE_MUSIG -DENABLE_MODULE_ELLSWIFT -DENABLE_MODULE_SILENTPAYMENTS
# satp521d1 has no ellswift module (the ElligatorSwift map needs a = 0).
SATP_MODULES ?= -DENABLE_MODULE_ECDH -DENABLE_MODULE_RECOVERY -DENABLE_MODULE_EXTRAKEYS -DENABLE_MODULE_SCHNORRSIG -DENABLE_MODULE_MUSIG -DENABLE_MODULE_SILENTPAYMENTS
DEFS = -DECMULT_WINDOW_SIZE=$(ECMULT_WINDOW_SIZE) $(BK_MODULES)
SDEFS = -DECMULT_WINDOW_SIZE=$(ECMULT_WINDOW_SIZE) $(SATP_MODULES)
BKINC = -Isrc -I../src
SECPFLAGS = -DENABLE_MODULE_EXTRAKEYS -DENABLE_MODULE_SCHNORRSIG -I../include -I../src

# On x86-64, upstream libsecp256k1 is built with its x86-64 assembly, as its
# own configure does by default. ARCH=portable or forced widemul disables it.
ARCH := $(shell uname -m)
ifneq ($(filter x86_64 amd64,$(ARCH)),)
ifeq ($(findstring USE_FORCE_WIDEMUL_,$(CFLAGS)),)
SECPFLAGS += -DUSE_ASM_X86_64
endif
endif

BK_DEPS = src/*.h src/curves/*.h src/testdata/*.h src/modules/*/*.h include/*.h ../src/*.h
SECP_DEPS = ../include/*.h ../src/*.h ../src/modules/*/*.h
TESTS = $(B)/test_field_383 $(B)/test_field_511 $(B)/test_field_521 $(B)/test_field_256 \
        $(B)/test_field_383_verify $(B)/test_field_511_verify $(B)/test_field_521_verify $(B)/test_field_256_verify \
        $(B)/test_verify_383 $(B)/test_verify_511 $(B)/test_verify_521 \
        $(B)/test_verify_383_verify $(B)/test_verify_511_verify $(B)/test_verify_521_verify \
        $(B)/test_exhaustive_383 $(B)/test_exhaustive_511 $(B)/test_exhaustive_521 \
        $(B)/test_exhaustive_383_verify $(B)/test_exhaustive_511_verify $(B)/test_exhaustive_521_verify \
        $(B)/test_exhaustive_order_383 $(B)/test_exhaustive_order_511 $(B)/test_exhaustive_order_521 \
        $(B)/test_exhaustive_order_383_verify $(B)/test_exhaustive_order_511_verify $(B)/test_exhaustive_order_521_verify \
        $(B)/test_link

all: $(B)/libsatp521d1.a $(B)/libbk383.a $(B)/libbk511.a $(TESTS) $(B)/verify_bench $(B)/fe_bench $(B)/ops_bench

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

# ---- Libraries -------------------------------------------------------------

$(B)/bk383.o: src/bk383.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) $(BKINC) -c src/bk383.c -o $@
$(B)/bk511.o: src/bk511.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) $(BKINC) -c src/bk511.c -o $@
$(B)/precomputed_ecmult_bk383.o: src/precomputed_ecmult_bk383.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) $(BKINC) -c src/precomputed_ecmult_bk383.c -o $@
$(B)/precomputed_ecmult_bk511.o: src/precomputed_ecmult_bk511.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) $(BKINC) -c src/precomputed_ecmult_bk511.c -o $@
$(B)/precomputed_ecmult_gen_bk383.o: src/precomputed_ecmult_gen_bk383.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) $(BKINC) -c src/precomputed_ecmult_gen_bk383.c -o $@
$(B)/precomputed_ecmult_gen_bk511.o: src/precomputed_ecmult_gen_bk511.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) $(BKINC) -c src/precomputed_ecmult_gen_bk511.c -o $@
$(B)/satp521d1.o: src/satp521d1.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SDEFS) $(BKINC) -c src/satp521d1.c -o $@
$(B)/precomputed_ecmult_satp521d1.o: src/precomputed_ecmult_satp521d1.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SDEFS) $(BKINC) -c src/precomputed_ecmult_satp521d1.c -o $@
$(B)/precomputed_ecmult_gen_satp521d1.o: src/precomputed_ecmult_gen_satp521d1.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SDEFS) $(BKINC) -c src/precomputed_ecmult_gen_satp521d1.c -o $@
SATP_PRE_OBJS = $(B)/precomputed_ecmult_satp521d1.o $(B)/precomputed_ecmult_gen_satp521d1.o
BK383_PRE_OBJS = $(B)/precomputed_ecmult_bk383.o $(B)/precomputed_ecmult_gen_bk383.o
BK511_PRE_OBJS = $(B)/precomputed_ecmult_bk511.o $(B)/precomputed_ecmult_gen_bk511.o

$(B)/libbk383.a: $(B)/bk383.o $(BK383_PRE_OBJS)
	rm -f $@
	$(AR) rcs $@ $(B)/bk383.o $(BK383_PRE_OBJS)
$(B)/libbk511.a: $(B)/bk511.o $(BK511_PRE_OBJS)
	rm -f $@
	$(AR) rcs $@ $(B)/bk511.o $(BK511_PRE_OBJS)
$(B)/libsatp521d1.a: $(B)/satp521d1.o $(SATP_PRE_OBJS)
	rm -f $@
	$(AR) rcs $@ $(B)/satp521d1.o $(SATP_PRE_OBJS)

$(B)/precompute_ecmult_383: src/precompute_ecmult.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=383 $(BKINC) src/precompute_ecmult.c -o $@
$(B)/precompute_ecmult_511: src/precompute_ecmult.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=511 $(BKINC) src/precompute_ecmult.c -o $@
$(B)/precompute_ecmult_521: src/precompute_ecmult.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SDEFS) -DVERIFY -DBK_CURVE=521 $(BKINC) src/precompute_ecmult.c -o $@
$(B)/precompute_ecmult_gen_521: src/precompute_ecmult_gen.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SDEFS) -DVERIFY -DBK_CURVE=521 $(BKINC) src/precompute_ecmult_gen.c -o $@
$(B)/precompute_ecmult_gen_383: src/precompute_ecmult_gen.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=383 $(BKINC) src/precompute_ecmult_gen.c -o $@
$(B)/precompute_ecmult_gen_511: src/precompute_ecmult_gen.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=511 $(BKINC) src/precompute_ecmult_gen.c -o $@

precompute-ecmult: $(B)/precompute_ecmult_383 $(B)/precompute_ecmult_511 $(B)/precompute_ecmult_521
	./$(B)/precompute_ecmult_383
	./$(B)/precompute_ecmult_511
	./$(B)/precompute_ecmult_521

precompute-ecmult-gen: $(B)/precompute_ecmult_gen_383 $(B)/precompute_ecmult_gen_511 $(B)/precompute_ecmult_gen_521
	./$(B)/precompute_ecmult_gen_383
	./$(B)/precompute_ecmult_gen_511
	./$(B)/precompute_ecmult_gen_521

$(B)/secp256k1.o: ../src/secp256k1.c $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SECPFLAGS) -DECMULT_WINDOW_SIZE=15 -c ../src/secp256k1.c -o $@
$(B)/precomputed_ecmult.o: ../src/precomputed_ecmult.c $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SECPFLAGS) -DECMULT_WINDOW_SIZE=15 -c ../src/precomputed_ecmult.c -o $@
$(B)/precomputed_ecmult_gen.o: ../src/precomputed_ecmult_gen.c $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SECPFLAGS) -c ../src/precomputed_ecmult_gen.c -o $@
SECP_OBJS = $(B)/secp256k1.o $(B)/precomputed_ecmult.o $(B)/precomputed_ecmult_gen.o

# ---- Tests -----------------------------------------------------------------

$(B)/test_field_383: src/tests.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DBK_CURVE=383 $(BKINC) src/tests.c -o $@
$(B)/test_field_511: src/tests.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DBK_CURVE=511 $(BKINC) src/tests.c -o $@
$(B)/test_field_521: src/tests.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DBK_CURVE=521 $(BKINC) src/tests.c -o $@
$(B)/test_field_521_verify: src/tests.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DVERIFY -DBK_CURVE=521 $(BKINC) src/tests.c -o $@
$(B)/test_field_256: src/tests.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DBK_CURVE=256 $(BKINC) src/tests.c -o $@
$(B)/test_field_383_verify: src/tests.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DVERIFY -DBK_CURVE=383 $(BKINC) src/tests.c -o $@
$(B)/test_field_511_verify: src/tests.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DVERIFY -DBK_CURVE=511 $(BKINC) src/tests.c -o $@
$(B)/test_field_256_verify: src/tests.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DVERIFY -DBK_CURVE=256 $(BKINC) src/tests.c -o $@

$(B)/test_verify_383: src/test_verify.c $(BK383_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DBK_CURVE=383 $(BKINC) src/test_verify.c $(BK383_PRE_OBJS) -o $@
$(B)/test_verify_511: src/test_verify.c $(BK511_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DBK_CURVE=511 $(BKINC) src/test_verify.c $(BK511_PRE_OBJS) -o $@
$(B)/test_verify_383_verify: src/test_verify.c $(BK383_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=383 $(BKINC) src/test_verify.c $(BK383_PRE_OBJS) -o $@
$(B)/test_verify_511_verify: src/test_verify.c $(BK511_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=511 $(BKINC) src/test_verify.c $(BK511_PRE_OBJS) -o $@

$(B)/test_verify_521: src/test_verify.c $(SATP_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SDEFS) -DBK_CURVE=521 $(BKINC) src/test_verify.c $(SATP_PRE_OBJS) -o $@
$(B)/test_verify_521_verify: src/test_verify.c $(SATP_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SDEFS) -DVERIFY -DBK_CURVE=521 $(BKINC) src/test_verify.c $(SATP_PRE_OBJS) -o $@

$(B)/test_exhaustive_521: src/tests_exhaustive.c $(SATP_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SDEFS) -DBK_CURVE=521 $(BKINC) src/tests_exhaustive.c $(SATP_PRE_OBJS) -o $@
$(B)/test_exhaustive_521_verify: src/tests_exhaustive.c $(SATP_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SDEFS) -DVERIFY -DBK_CURVE=521 $(BKINC) src/tests_exhaustive.c $(SATP_PRE_OBJS) -o $@
$(B)/test_exhaustive_order_521: src/tests_exhaustive.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SDEFS) -DBK_CURVE=521 -DEXHAUSTIVE_TEST_ORDER=13 $(BKINC) src/tests_exhaustive.c -o $@
$(B)/test_exhaustive_order_521_verify: src/tests_exhaustive.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SDEFS) -DVERIFY -DBK_CURVE=521 -DEXHAUSTIVE_TEST_ORDER=13 $(BKINC) src/tests_exhaustive.c -o $@

$(B)/test_exhaustive_383: src/tests_exhaustive.c $(BK383_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DBK_CURVE=383 $(BKINC) src/tests_exhaustive.c $(BK383_PRE_OBJS) -o $@
$(B)/test_exhaustive_511: src/tests_exhaustive.c $(BK511_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DBK_CURVE=511 $(BKINC) src/tests_exhaustive.c $(BK511_PRE_OBJS) -o $@
$(B)/test_exhaustive_383_verify: src/tests_exhaustive.c $(BK383_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=383 $(BKINC) src/tests_exhaustive.c $(BK383_PRE_OBJS) -o $@
$(B)/test_exhaustive_511_verify: src/tests_exhaustive.c $(BK511_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=511 $(BKINC) src/tests_exhaustive.c $(BK511_PRE_OBJS) -o $@

$(B)/test_exhaustive_order_383: src/tests_exhaustive.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DBK_CURVE=383 -DEXHAUSTIVE_TEST_ORDER=19 $(BKINC) src/tests_exhaustive.c -o $@
$(B)/test_exhaustive_order_511: src/tests_exhaustive.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DBK_CURVE=511 -DEXHAUSTIVE_TEST_ORDER=19 $(BKINC) src/tests_exhaustive.c -o $@
$(B)/test_exhaustive_order_383_verify: src/tests_exhaustive.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=383 -DEXHAUSTIVE_TEST_ORDER=19 $(BKINC) src/tests_exhaustive.c -o $@
$(B)/test_exhaustive_order_511_verify: src/tests_exhaustive.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=511 -DEXHAUSTIVE_TEST_ORDER=19 $(BKINC) src/tests_exhaustive.c -o $@

# curve:order pairs; override to run a subset (EX_ORDERS="521:199").
EX_ORDERS ?= 383:7 383:19 383:97 511:7 511:19 511:43 521:7 521:13 521:199
check-exhaustive-orders: $(B)/.flags
	@for spec in $(EX_ORDERS); do \
	  c=$${spec%:*}; o=$${spec#*:}; \
	  if [ $$c = 521 ]; then d="$(SDEFS)"; else d="$(DEFS)"; fi; \
	  $(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $$d -DBK_CURVE=$$c -DEXHAUSTIVE_TEST_ORDER=$$o $(BKINC) src/tests_exhaustive.c -o $(B)/test_ex_ord_$${c}_$${o} || exit 1; \
	  ./$(B)/test_ex_ord_$${c}_$${o} || exit 1; \
	done
	@echo "check-exhaustive-orders: all small-order exhaustive tests passed"

# ---- Differential fuzzing harnesses (standalone smoke & libFuzzer) ---------

FUZZ_PROTO_TARGETS = fuzz_ecdsa_der fuzz_pubkey fuzz_schnorr_diff fuzz_musig fuzz_silentpayments fuzz_ellswift
FUZZ_CFLAGS ?= -O2 -g -fsanitize=fuzzer,address,undefined

# Per curve: name of the precomputed tables, module flags, fuzz targets.
fuzz_tab = $(if $(filter 521,$(1)),satp521d1,bk$(1))
fuzz_defs = $(if $(filter 521,$(1)),$(SDEFS),$(DEFS))
fuzz_targets = $(if $(filter 521,$(1)),$(filter-out fuzz_ellswift,$(FUZZ_PROTO_TARGETS)),$(FUZZ_PROTO_TARGETS))

define fuzz_curve
	@for t in $(call fuzz_targets,$(1)); do \
	  echo "check-fuzz: $${t}_$(1)"; \
	  $(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(call fuzz_defs,$(1)) -DBK_CURVE=$(1) $(BKINC) fuzz/$$t.c fuzz/fuzz_standalone_main.c $(B)/precomputed_ecmult_$(call fuzz_tab,$(1)).o $(B)/precomputed_ecmult_gen_$(call fuzz_tab,$(1)).o -o $(B)/fuzz/$${t}_$(1) || exit 1; \
	  ./$(B)/fuzz/$${t}_$(1) || exit 1; \
	done
	@echo "check-fuzz: fuzz_arith_diff_$(1)"
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DBK_CURVE=$(1) $(BKINC) -c fuzz/arith_ref_int128.c -o $(B)/fuzz/arith_ref_int128_$(1).o
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DBK_CURVE=$(1) $(BKINC) -c fuzz/arith_ref_int64.c -o $(B)/fuzz/arith_ref_int64_$(1).o
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DBK_CURVE=$(1) fuzz/fuzz_arith_diff.c fuzz/fuzz_standalone_main.c $(B)/fuzz/arith_ref_int128_$(1).o $(B)/fuzz/arith_ref_int64_$(1).o -o $(B)/fuzz/fuzz_arith_diff_$(1)
	./$(B)/fuzz/fuzz_arith_diff_$(1)
endef

define fuzz_lf_curve
	@for t in $(call fuzz_targets,$(1)); do \
	  $(CC) $(FUZZ_CFLAGS) $(WARN) $(call fuzz_defs,$(1)) -DBK_CURVE=$(1) $(BKINC) fuzz/$$t.c src/precomputed_ecmult_$(call fuzz_tab,$(1)).c src/precomputed_ecmult_gen_$(call fuzz_tab,$(1)).c -o $(B)/fuzz-lf/$${t}_$(1) || exit 1; \
	done
	$(CC) $(FUZZ_CFLAGS) $(WARN) -DBK_CURVE=$(1) $(BKINC) -c fuzz/arith_ref_int128.c -o $(B)/fuzz-lf/arith_ref_int128_$(1).o
	$(CC) $(FUZZ_CFLAGS) $(WARN) -DBK_CURVE=$(1) $(BKINC) -c fuzz/arith_ref_int64.c -o $(B)/fuzz-lf/arith_ref_int64_$(1).o
	$(CC) $(FUZZ_CFLAGS) $(WARN) -DBK_CURVE=$(1) fuzz/fuzz_arith_diff.c $(B)/fuzz-lf/arith_ref_int128_$(1).o $(B)/fuzz-lf/arith_ref_int64_$(1).o -o $(B)/fuzz-lf/fuzz_arith_diff_$(1)
endef

check-fuzz: $(BK383_PRE_OBJS) $(BK511_PRE_OBJS) $(SATP_PRE_OBJS) $(B)/.flags
	@mkdir -p $(B)/fuzz
	$(call fuzz_curve,383)
	$(call fuzz_curve,511)
	$(call fuzz_curve,521)
	@echo "check-fuzz: all 20 standalone fuzz targets passed"

fuzz-libfuzzer: $(B)/.dir
	@mkdir -p $(B)/fuzz-lf
	$(call fuzz_lf_curve,383)
	$(call fuzz_lf_curve,511)
	$(call fuzz_lf_curve,521)
	@echo "fuzz-libfuzzer: built 20 libFuzzer targets in $(B)/fuzz-lf/"

# Differential test of satp521d1 against tools/reference.py (DIFF_N cases of
# each of scalar multiplication, ECDSA and Schnorr, plus the edge scalars).
DIFF_N ?= 1000
PYTHON ?= python3
$(B)/diff_satp521d1: tools/diff_satp521d1.c include/satp521d1*.h $(B)/libsatp521d1.a $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -Iinclude -I../include tools/diff_satp521d1.c $(B)/libsatp521d1.a -o $@
diff-satp521d1: $(B)/diff_satp521d1
	$(PYTHON) tools/diff_satp521d1.py $(B)/diff_satp521d1 -n $(DIFF_N)

$(B)/test_link: src/test_link.c include/*.h ../include/secp256k1.h $(B)/libbk383.a $(B)/libbk511.a $(B)/libsatp521d1.a $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(BK_MODULES) -DBK383_STATIC -DBK511_STATIC -DSATP521D1_STATIC -Iinclude -I../include src/test_link.c $(B)/libbk383.a $(B)/libbk511.a $(B)/libsatp521d1.a -o $@

check: $(TESTS)
	@for t in $(TESTS); do ./$$t || exit 1; done
	@echo "check: all tests passed"

$(B)/ctime_tests_383: src/ctime_tests.c $(BK383_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVALGRIND -DBK_CURVE=383 $(BKINC) src/ctime_tests.c $(BK383_PRE_OBJS) -o $@
$(B)/ctime_tests_511: src/ctime_tests.c $(BK511_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVALGRIND -DBK_CURVE=511 $(BKINC) src/ctime_tests.c $(BK511_PRE_OBJS) -o $@

$(B)/ctime_tests_521: src/ctime_tests.c $(SATP_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SDEFS) -DVALGRIND -DBK_CURVE=521 $(BKINC) src/ctime_tests.c $(SATP_PRE_OBJS) -o $@

check-ctime: $(B)/ctime_tests_383 $(B)/ctime_tests_511 $(B)/ctime_tests_521
	valgrind --error-exitcode=42 ./$(B)/ctime_tests_383
	valgrind --error-exitcode=42 ./$(B)/ctime_tests_511
	valgrind --error-exitcode=42 ./$(B)/ctime_tests_521
	@echo "check-ctime: all constant-time tests passed"

# ---- Benchmarks --------------------------------------------------------------

$(B)/vb383.o: perf/verify_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -DBK_CURVE=383 -c perf/verify_bench_one.c -o $@
$(B)/vb511.o: perf/verify_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -DBK_CURVE=511 -c perf/verify_bench_one.c -o $@
$(B)/vbsecp.o: perf/verify_bench_secp.c perf/bench_timer.h $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -I../include -c perf/verify_bench_secp.c -o $@
$(B)/vb521.o: perf/verify_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -DBK_CURVE=521 -c perf/verify_bench_one.c -o $@
VB_OBJS = $(B)/vb383.o $(B)/vb511.o $(B)/vb521.o $(B)/vbsecp.o $(B)/bk383.o $(B)/bk511.o $(B)/satp521d1.o $(BK383_PRE_OBJS) $(BK511_PRE_OBJS) $(SATP_PRE_OBJS)
$(B)/verify_bench: perf/verify_bench_main.c $(VB_OBJS) $(SECP_OBJS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) perf/verify_bench_main.c $(VB_OBJS) $(SECP_OBJS) -o $@

$(B)/fe_u.o: perf/fe_bench_one.c perf/bench_timer.h $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -Wno-unused-function -DBENCH_UPSTREAM -DBENCH_TAG=upstream -c perf/fe_bench_one.c -o $@
$(B)/fe_256.o: perf/fe_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -Wno-unused-function -DBK_CURVE=256 -DBENCH_TAG=g256 $(BKINC) -c perf/fe_bench_one.c -o $@
$(B)/fe_383.o: perf/fe_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -Wno-unused-function -DBK_CURVE=383 -DBENCH_TAG=g383 $(BKINC) -c perf/fe_bench_one.c -o $@
$(B)/fe_511.o: perf/fe_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -Wno-unused-function -DBK_CURVE=511 -DBENCH_TAG=g511 $(BKINC) -c perf/fe_bench_one.c -o $@
$(B)/fe_521.o: perf/fe_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -Wno-unused-function -DBK_CURVE=521 -DBENCH_TAG=g521 $(BKINC) -c perf/fe_bench_one.c -o $@
FE_OBJS = $(B)/fe_u.o $(B)/fe_256.o $(B)/fe_383.o $(B)/fe_511.o $(B)/fe_521.o
$(B)/fe_bench: perf/fe_bench_main.c $(FE_OBJS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) perf/fe_bench_main.c $(FE_OBJS) -o $@

# Operations bench: needs upstream's ECDH module, so it gets its own object.
$(B)/secp256k1_ops.o: ../src/secp256k1.c $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SECPFLAGS) -DENABLE_MODULE_ECDH -DECMULT_WINDOW_SIZE=15 -c ../src/secp256k1.c -o $@
OPS_OBJS = $(B)/secp256k1_ops.o $(B)/precomputed_ecmult.o $(B)/precomputed_ecmult_gen.o $(B)/bk511.o $(BK511_PRE_OBJS) $(B)/satp521d1.o $(SATP_PRE_OBJS)
$(B)/ops_bench: perf/ops_bench.c perf/bench_timer.h $(OPS_OBJS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) perf/ops_bench.c $(OPS_OBJS) -o $@

bench: check $(B)/verify_bench $(B)/fe_bench $(B)/ops_bench
	./$(B)/verify_bench
	@echo
	./$(B)/fe_bench
	@echo
	./$(B)/ops_bench

clean:
	rm -rf $(B)

.PHONY: all check check-exhaustive-orders check-fuzz fuzz-libfuzzer check-ctime diff-satp521d1 bench precompute-ecmult precompute-ecmult-gen clean FORCE
