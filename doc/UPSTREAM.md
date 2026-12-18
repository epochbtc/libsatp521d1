# Upstream Boundary (`bitcoin-core/secp256k1`)

- **Upstream repository:** `https://github.com/bitcoin-core/secp256k1`
- **Base commit:** `813a75ea98aa5fde3956951114bdab0000e7d66d` (`v0.8.0-144-g813a75e`)
- **Upstream files modified:** none. `secp256k1/` keeps only the upstream files this library uses (listed below); upstream's build system, tests, examples, tools, documentation and CI were removed.

Run `python3 tools/check_upstream_sync.py` after any upstream rebase or cherry-pick to detect which upstream blobs changed relative to the ledger below.

## Vendored upstream files (`secp256k1/`, unmodified)

`secp256k1/` holds exactly the upstream files this library uses: the headers
the library's `src/` includes from upstream (hashing, utilities, int128, checkmem,
scratch), and what the secp256k1 comparison builds need (`src/secp256k1.c`
with the extrakeys, schnorrsig and ECDH modules, its precomputed tables,
and the public headers), plus upstream's `COPYING`. The rest of upstream's
tree was removed. Every file is byte-identical to `813a75e`;
`tools/check_upstream_sync.py` checks the hashes, that no other file is
there, and that every upstream header `src` reaches is listed.

| Path | `813a75e` git blob SHA-1 |
|---|---|
| `secp256k1/COPYING` | `4522a5990e2823f2be0db7efcbc4fca139c08025` |
| `secp256k1/include/secp256k1.h` | `03731fff2a2dc845658f8e74f468f04f0f458e79` |
| `secp256k1/include/secp256k1_ecdh.h` | `4d9da3461d224cf3e801abb7416a5f5646da047d` |
| `secp256k1/include/secp256k1_extrakeys.h` | `1a517ded966a2a0f3abefec6dc3b0c3ca894d9ae` |
| `secp256k1/include/secp256k1_preallocated.h` | `f2d95c245e2c556a3b0a1e61d6d97f2e8324936c` |
| `secp256k1/include/secp256k1_schnorrsig.h` | `721b3d2f07a708db280eca458af7dc339e8187c1` |
| `secp256k1/src/assumptions.h` | `c87c74c9cf29e0708b29fd649cf1f818e436b625` |
| `secp256k1/src/checkmem.h` | `88c65c8ebf7d3cdf8dd62a9bee5802de47829a49` |
| `secp256k1/src/ecdsa.h` | `382a9b664d4810d6f794327a1c45772c153c31eb` |
| `secp256k1/src/ecdsa_impl.h` | `433427c4fa27ba544aa59a121ffb1eb475b453c9` |
| `secp256k1/src/eckey.h` | `4a723e8e39435b3991e0158d60cfea9cd5bceff8` |
| `secp256k1/src/eckey_impl.h` | `cc003529db901bc4c17d21e389f269e48d4ac78d` |
| `secp256k1/src/ecmult.h` | `7c369b4655ac0866d9c19fc19b8d194bd66f0715` |
| `secp256k1/src/ecmult_const.h` | `c53a8c412d5f017dfbebaf7d39ffd82ac045643c` |
| `secp256k1/src/ecmult_const_impl.h` | `f0ca406e8a80c96b6cd60cf7ef3d646d1120fd97` |
| `secp256k1/src/ecmult_gen.h` | `be4817cc86d1ffb43fc7ed254aafbf2f1007e622` |
| `secp256k1/src/ecmult_gen_impl.h` | `1f66ac3b344c0983cffb9cef6f587117bb5c5469` |
| `secp256k1/src/ecmult_impl.h` | `70e32f16cf97c24428bdaac9fea01fb9453a3636` |
| `secp256k1/src/field.h` | `46069e0bf616c62cb57f191d9b7c0e5c6d5c489e` |
| `secp256k1/src/field_10x26.h` | `203c10167c3fe47c906d58f568b72d876e98294d` |
| `secp256k1/src/field_10x26_impl.h` | `bdfa6a6a997e4777bf884179a47c74289569a03d` |
| `secp256k1/src/field_5x52.h` | `f20c246fdd517c09f4f3c514b8e66ba933957ee7` |
| `secp256k1/src/field_5x52_impl.h` | `413d042870d27e6a138b2e76e2df0ba117f1999d` |
| `secp256k1/src/field_5x52_int128_impl.h` | `8d1977b2718a3091c2087e8008693c1f7dcbdcca` |
| `secp256k1/src/field_impl.h` | `bb957d39a1665960f95212447bebf57631a59e3a` |
| `secp256k1/src/group.h` | `3c84f0848b690d1f88368f556cbea7edc59f073b` |
| `secp256k1/src/group_impl.h` | `00a475bae1f70ced619b82c3633bada6843c2102` |
| `secp256k1/src/hash.h` | `348e05efaabf3955b595b9b5dea54fb5c0faf8c8` |
| `secp256k1/src/hash_impl.h` | `0ec843bba566cd1a0e64da2da0c5a71c7f935dab` |
| `secp256k1/src/hsort.h` | `d54995caadf0c46db79922313f999b316817b4b0` |
| `secp256k1/src/hsort_impl.h` | `1c674ff1c432735d1f80adcdbad4b692e72b795b` |
| `secp256k1/src/int128.h` | `5355fbfae0fcca1634f184a7cbf3fcdcb0798ab3` |
| `secp256k1/src/int128_impl.h` | `cfc573408a08d60395a28305282c681cd5fb9c15` |
| `secp256k1/src/int128_native.h` | `7c97aafc7491b92b889bbd24eb7a1783a9def296` |
| `secp256k1/src/int128_native_impl.h` | `7f02e1590bbea0c446c57ad11162ebaf7c55ce72` |
| `secp256k1/src/int128_struct.h` | `6156f82cc2d17099f00a367e82c57eaf7b16b960` |
| `secp256k1/src/int128_struct_impl.h` | `962a71d13bc3a15016ce83cf7f1e800ec8d00803` |
| `secp256k1/src/modinv32.h` | `846c642f8c9c34db22c0919e1157e7a9d368b300` |
| `secp256k1/src/modinv32_impl.h` | `33216f8ec7ff528c9af2ba808b7fe7f013d0b7a0` |
| `secp256k1/src/modinv64.h` | `f4208e6c239dfda2303ebd7ddea549689909f8c8` |
| `secp256k1/src/modinv64_impl.h` | `d3251770f0e9c946e91bba777992ebefad208e47` |
| `secp256k1/src/modules/ecdh/main_impl.h` | `f0c5b699c6653a46823117775526544824d18294` |
| `secp256k1/src/modules/extrakeys/main_impl.h` | `d624e22d9f3003033a052ca3fde8d5febe11a33c` |
| `secp256k1/src/modules/schnorrsig/main_impl.h` | `f21728b2bc50e9bd5061b70b3cfad443cb0b1c6c` |
| `secp256k1/src/precomputed_ecmult.c` | `cbd030ce506b0172ce2a120349cd4ae5996bae46` |
| `secp256k1/src/precomputed_ecmult.h` | `e5a85f684f01b98ee83881a1b920100ac325b698` |
| `secp256k1/src/precomputed_ecmult_gen.c` | `248fb077e59f15b7847f422af571a8f2fb0d53ca` |
| `secp256k1/src/precomputed_ecmult_gen.h` | `00ddce108b66a3edfa875ef0df7f7274b47e2340` |
| `secp256k1/src/scalar.h` | `2a5842b4e0734b6102f43b3cf8716da6c9a3d6ee` |
| `secp256k1/src/scalar_4x64.h` | `700964291ee28695e80458c861f322e8698949b7` |
| `secp256k1/src/scalar_4x64_impl.h` | `b914136d5e11920cc8cfe7f37aee4c592ee99540` |
| `secp256k1/src/scalar_8x32.h` | `17863ef93710bd8e6b3df64cf741207ed5452efd` |
| `secp256k1/src/scalar_8x32_impl.h` | `055918ca378a918721364ac22c43ec1ee315679b` |
| `secp256k1/src/scalar_impl.h` | `39a491c5b58532609f7dc4867ce96b7aec577f10` |
| `secp256k1/src/scratch.h` | `6164330b39429e45a7a7e766dbdc5cd2990820cc` |
| `secp256k1/src/scratch_impl.h` | `053de648d55636e9dd431f92b43846b2ca31032c` |
| `secp256k1/src/secp256k1.c` | `bdad19ec8a70af3e18284e48baf0bcf21984b6c4` |
| `secp256k1/src/selftest.h` | `bcbbba4f71564c4393be9393e2863a825b6166da` |
| `secp256k1/src/util.h` | `3a8797debe09271ebc3a9519e16d6a8fba2d48c3` |
| `secp256k1/src/util_local_visibility.h` | `8912a64d1da75c04c831c27170de3161cf5d373b` |

## Library files adapted from upstream

These files were originally derived from upstream `v0.8.0` (`6e2c8bc`) by libbkcurves and adapted for its `bk383` (`L = 48`) and `bk511` (`L = 64`) curves, with post-0.8.0 fixes synced to `813a75e`; libsatp521d1 adapted them to satp521d1 (`L = 66`) and removed bk383 and bk511. The hashes identify the upstream counterpart at `813a75e` for provenance; most counterparts are not vendored:

| Library `src/` path | Upstream counterpart (libsecp256k1) | `813a75e` git blob SHA-1 |
|---|---|---|
| `satp521d1_impl.h`, `satp521d1.c` | `src/secp256k1.c` | `bdad19ec8a70af3e18284e48baf0bcf21984b6c4` |
| `field.h` | `src/field.h` | `46069e0bf616c62cb57f191d9b7c0e5c6d5c489e` |
| `field_impl.h`, `field_nxr*.h` | `src/field_impl.h` | `bb957d39a1665960f95212447bebf57631a59e3a` |
| `scalar.h` | `src/scalar.h` | `2a5842b4e0734b6102f43b3cf8716da6c9a3d6ee` |
| `scalar_impl.h` | `src/scalar_impl.h` | `39a491c5b58532609f7dc4867ce96b7aec577f10` |
| `scalar_low.h` | `src/scalar_low.h` | `2711eb932dc6d51bd518bf4a55690f439b823de5` |
| `scalar_low_impl.h` | `src/scalar_low_impl.h` | `164cda447be13659b99c801e99cb622e249af0a4` |
| `modinv64.h` | `src/modinv64.h` | `f4208e6c239dfda2303ebd7ddea549689909f8c8` |
| `modinv64_impl.h` | `src/modinv64_impl.h` | `d3251770f0e9c946e91bba777992ebefad208e47` |
| `modinv32.h` | `src/modinv32.h` | `846c642f8c9c34db22c0919e1157e7a9d368b300` |
| `modinv32_impl.h` | `src/modinv32_impl.h` | `33216f8ec7ff528c9af2ba808b7fe7f013d0b7a0` |
| `group.h` | `src/group.h` | `3c84f0848b690d1f88368f556cbea7edc59f073b` |
| `group_impl.h` | `src/group_impl.h` | `00a475bae1f70ced619b82c3633bada6843c2102` |
| `ecmult.h` | `src/ecmult.h` | `7c369b4655ac0866d9c19fc19b8d194bd66f0715` |
| `ecmult_impl.h` | `src/ecmult_impl.h` | `70e32f16cf97c24428bdaac9fea01fb9453a3636` |
| `ecmult_const.h` | `src/ecmult_const.h` | `c53a8c412d5f017dfbebaf7d39ffd82ac045643c` |
| `ecmult_const_impl.h` | `src/ecmult_const_impl.h` | `f0ca406e8a80c96b6cd60cf7ef3d646d1120fd97` |
| `ecmult_gen.h` | `src/ecmult_gen.h` | `be4817cc86d1ffb43fc7ed254aafbf2f1007e622` |
| `ecmult_gen_impl.h` | `src/ecmult_gen_impl.h` | `1f66ac3b344c0983cffb9cef6f587117bb5c5469` |
| `ecmult_compute_table.h` | `src/ecmult_compute_table.h` | `665f87ff3d5b5ddbd54c2c58ab066b59f125f674` |
| `ecmult_compute_table_impl.h` | `src/ecmult_compute_table_impl.h` | `09b899b40d656dd38b7644e9d64992e16c80448c` |
| `ecmult_gen_compute_table.h` | `src/ecmult_gen_compute_table.h` | `bd41803a87c15d17abc78948b3b4c60f58998b61` |
| `ecmult_gen_compute_table_impl.h` | `src/ecmult_gen_compute_table_impl.h` | `6aa8d840828c287f0130783c5db53564f04e5f82` |
| `precompute_ecmult.c` | `src/precompute_ecmult.c` | `8579c85f22ca94742393f94487a92da411789151` |
| `precompute_ecmult_gen.c` | `src/precompute_ecmult_gen.c` | `a03abdb5480b65942a64e37eb30f313f79b45ccf` |
| `precomputed_ecmult.h` | `src/precomputed_ecmult.h` | `e5a85f684f01b98ee83881a1b920100ac325b698` |
| `precomputed_ecmult_gen.h` | `src/precomputed_ecmult_gen.h` | `00ddce108b66a3edfa875ef0df7f7274b47e2340` |
| `eckey.h` | `src/eckey.h` | `4a723e8e39435b3991e0158d60cfea9cd5bceff8` |
| `eckey_impl.h` | `src/eckey_impl.h` | `cc003529db901bc4c17d21e389f269e48d4ac78d` |
| `ecdsa.h` | `src/ecdsa.h` | `382a9b664d4810d6f794327a1c45772c153c31eb` |
| `ecdsa_impl.h` | `src/ecdsa_impl.h` | `433427c4fa27ba544aa59a121ffb1eb475b453c9` |
| `scratch.h` | `src/scratch.h` | `6164330b39429e45a7a7e766dbdc5cd2990820cc` |
| `modules/ecdh/main_impl.h` | `src/modules/ecdh/main_impl.h` | `f0c5b699c6653a46823117775526544824d18294` |
| `modules/recovery/main_impl.h` | `src/modules/recovery/main_impl.h` | `76a005e01773032bf8db1b30ad4c9773fa75c86c` |
| `modules/extrakeys/main_impl.h` | `src/modules/extrakeys/main_impl.h` | `d624e22d9f3003033a052ca3fde8d5febe11a33c` |
| `modules/schnorrsig/main_impl.h` | `src/modules/schnorrsig/main_impl.h` | `f21728b2bc50e9bd5061b70b3cfad443cb0b1c6c` |
| `modules/musig/main_impl.h` | `src/modules/musig/main_impl.h` | `a1311e419126dce00bfab366d04f07299e55ebc3` |
| `modules/musig/keyagg.h` | `src/modules/musig/keyagg.h` | `30e77aa951d71df475922a2a80e90539730f0d06` |
| `modules/musig/keyagg_impl.h` | `src/modules/musig/keyagg_impl.h` | `8b5c458cbe6daca3591a0dde557eb3a202fd3fec` |
| `modules/musig/session.h` | `src/modules/musig/session.h` | `d6d76bc6c11d4041e5b285990a841e9e03459acd` |
| `modules/musig/session_impl.h` | `src/modules/musig/session_impl.h` | `dffaeef4c272a1f317d657b9888bc0baf65f429d` |
| `modules/silentpayments/main_impl.h` | `src/modules/silentpayments/main_impl.h` | `88aaaf6ea83e85ae8fd6b999fca48de741c0dcd7` |
| `tests.c`, `test_verify.c` | `src/tests.c` | `de040637d2364307f0fc9e0e979576d0d397f648` |
| `testrand.h` | `src/testrand_impl.h` | `5d7976f16312ac1ca16d35260d5772d3cd166d50` |
| `tests_exhaustive.c` | `src/tests_exhaustive.c` | `5c0bce184fa674f84c8480fcdfd1954e23d9a756` |
| `ctime_tests.c` | `src/ctime_tests.c` | `c8ead130cbc9e4ee02cc807321653f8ee94f8944` |
