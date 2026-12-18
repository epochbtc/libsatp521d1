/* libFuzzer target: differential field and scalar arithmetic comparing the
 * 64-bit (int128) backend bit-for-bit against the 32-bit (int64) fallback
 * backend for satp521d1. */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if SATP_CURVE == 521
#define SATP_ARITH_DIFF_OUT_LEN (8 * 66 + 8)
#else
#error "fuzz_arith_diff requires SATP_CURVE 521"
#endif

extern void satp_fuzz_arith_int128(const uint8_t *data, size_t size, uint8_t out[SATP_ARITH_DIFF_OUT_LEN]);
extern void satp_fuzz_arith_int64(const uint8_t *data, size_t size, uint8_t out[SATP_ARITH_DIFF_OUT_LEN]);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uint8_t out128[SATP_ARITH_DIFF_OUT_LEN];
    uint8_t out64[SATP_ARITH_DIFF_OUT_LEN];

    satp_fuzz_arith_int128(data, size, out128);
    satp_fuzz_arith_int64(data, size, out64);

    if (memcmp(out128, out64, sizeof(out128)) != 0) {
        abort();
    }
    return 0;
}
