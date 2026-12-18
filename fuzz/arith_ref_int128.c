/* 64-bit / int128 backend compilation unit for fuzz_arith_diff. */
#define USE_FORCE_WIDEMUL_INT128
#define SATP_ARITH_REF_FN satp_fuzz_arith_int128
#include "arith_ref_impl.h"
