//
//  DTLS13PSK.h
//
//  TLS 1.3 PSK / session resumption / 0-RTT key schedule helpers
//  (RFC 8446 §4.2.11, §4.6.1, §7.1).
//
//  TLS 1.3 supports two ways of using a Pre-Shared Key (PSK):
//    1. external PSK (out-of-band)
//    2. resumption PSK derived from a NewSessionTicket of a previous
//       session (HKDF-Expand-Label(res_master, "resumption", ticket_nonce))
//
//  Key schedule with PSK (RFC 8446 §7.1):
//
//             0
//             |
//             v
//         PSK -> HKDF-Extract = Early Secret
//             |
//             +-> Derive-Secret(., "ext binder" | "res binder", "")  = binder_key
//             +-> Derive-Secret(., "c e traffic", ClientHello)
//                 = client_early_traffic_secret  (used for 0-RTT data)
//             |
//             v
//        ...rest of schedule continues with (EC)DHE...
//
//  binder_key is used to compute a PSK binder MAC inside the ClientHello.
//  client_early_traffic_secret is used for client→server 0-RTT data sent
//  BEFORE seeing the server's first response.
//
//  This module provides the SHA-256 + SHA-384 variants of these
//  derivations, plus the resumption PSK derivation.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DTLS13PSK
{
public:
    // Derive the PSK binder_key from the early_secret.
    //   early_secret: from EarlySecret_SHA256/384 with the PSK as input
    //   external:     true → "ext binder" label (external PSK)
    //                 false → "res binder" label (resumption PSK)
    //   out:          binder_key, hash_len bytes (32 or 48)
    static DBool BinderKey_SHA256(const DByte early_secret[32], DBool external, DByte out[32]);
    static DBool BinderKey_SHA384(const DByte early_secret[48], DBool external, DByte out[48]);

    // Derive client_early_traffic_secret = Derive-Secret(early_secret,
    //   "c e traffic", transcript_hash_through_clienthello).
    //
    //   tHash: SHA-256(ClientHello) (or SHA-384 variant)
    //   out:   client_early_traffic_secret
    static DBool ClientEarlyTrafficSecret_SHA256(const DByte early_secret[32], const DByte tHash[32], DByte out[32]);
    static DBool ClientEarlyTrafficSecret_SHA384(const DByte early_secret[48], const DByte tHash[48], DByte out[48]);

    // Derive a resumption PSK from a prior session's resumption_master_secret
    // and the ticket's nonce (RFC 8446 §4.6.1):
    //   resumption_psk = HKDF-Expand-Label(resumption_master_secret,
    //                                        "resumption",
    //                                        ticket_nonce,
    //                                        Hash.length)
    static DBool ResumptionPSK_SHA256(const DByte resumption_master[32], const DByte* ticket_nonce, DInt32 nonce_len,
                                      DByte psk_out[32]);
    static DBool ResumptionPSK_SHA384(const DByte resumption_master[48], const DByte* ticket_nonce, DInt32 nonce_len,
                                      DByte psk_out[48]);

    // Derive resumption_master_secret = Derive-Secret(MasterSecret,
    //   "res master", transcript_hash_through_client_finished).
    static DBool ResumptionMasterSecret_SHA256(const DByte master_secret[32], const DByte tHash[32], DByte out[32]);
    static DBool ResumptionMasterSecret_SHA384(const DByte master_secret[48], const DByte tHash[48], DByte out[48]);

    // ---- PR-22: PSK binder MAC ----
    //
    // Compute the PSK binder MAC over a truncated ClientHello transcript
    // hash. The "binder" sits inside ClientHello's pre_shared_key extension
    // and proves the client knows the PSK without leaking it.
    //
    // RFC 8446 §4.2.11.2:
    //   finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)
    //   binder = HMAC-Hash(finished_key, Transcript-Hash-of-truncated-CH)
    //
    // The "truncated CH" = the CH bytes EXCEPT the binders list itself
    // (caller is responsible for hashing only that prefix; the helper
    // hash_truncated_ch_for_binder isn't provided here because it requires
    // construction-aware byte ranges).
    //
    //   binder_key:           from BinderKey_SHA256/384
    //   tHash:                SHA-256(or 384) of truncated ClientHello
    //   binder_out:           hash_len bytes (32 or 48)
    static DBool BinderMAC_SHA256(const DByte binder_key[32], const DByte tHash[32], DByte binder_out[32]);
    static DBool BinderMAC_SHA384(const DByte binder_key[48], const DByte tHash[48], DByte binder_out[48]);

private:
    D_DISALLOW_ALL_DEFAULT(DTLS13PSK);
};
