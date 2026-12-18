/**********************************************************************
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#ifndef BK_MODULE_MUSIG_MAIN_H
#define BK_MODULE_MUSIG_MAIN_H

#ifndef ENABLE_MODULE_EXTRAKEYS
# error "musig module requires ENABLE_MODULE_EXTRAKEYS"
#endif

#ifndef ENABLE_MODULE_SCHNORRSIG
# error "musig module requires ENABLE_MODULE_SCHNORRSIG"
#endif

#if BK_CURVE == 521
#include "../../../include/satp521d1_musig.h"
#define BK_MUSIG_KEYAGG_CACHE satp521d1_musig_keyagg_cache
#define BK_MUSIG_SECNONCE satp521d1_musig_secnonce
#define BK_MUSIG_PUBNONCE satp521d1_musig_pubnonce
#define BK_MUSIG_AGGNONCE satp521d1_musig_aggnonce
#define BK_MUSIG_SESSION satp521d1_musig_session
#define BK_MUSIG_PARTIAL_SIG satp521d1_musig_partial_sig
#define BK_MUSIG_MAGIC_PREFIX_0 0x52
#define BK_MUSIG_MAGIC_PREFIX_1 0x1d
#else
#error "musig requires BK_CURVE 521"
#endif

#include "keyagg_impl.h"
#include "session_impl.h"

#endif /* BK_MODULE_MUSIG_MAIN_H */
