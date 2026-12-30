//
//  DTLS13Finished.cpp
//
//  TLS 1.3 Finished message (RFC 8446 §4.4.4).
//

#include "DTLS13Finished.h"
#include "DTLS13KS.h"
#include "Crypt/MAC/DHMAC.h"
#include "Crypt/Misc/DSecureCompare.h"
#include "Base/DStdLib.h"

DBool DTLS13Finished::ComputeVerifyData_SHA256(const DByte base_secret[32], const DByte tHash[32],
                                               DByte verify_data[32])
{
    if (!base_secret || !tHash || !verify_data) return false;

    // finished_key = HKDF-Expand-Label(base_secret, "finished", "", 32)
    DByte finished_key[32];
    if (!DTLS13KS::FinishedKey_SHA256(base_secret, finished_key)) return false;

    // verify_data = HMAC-SHA256(finished_key, transcript_hash)
    DHMAC::HMAC_SHA256(finished_key, 32, tHash, 32, verify_data);
    DSecureZero(finished_key, sizeof(finished_key));
    return true;
}

DBool DTLS13Finished::VerifyPeer_SHA256(const DByte base_secret[32], const DByte tHash[32],
                                        const DByte* peer_verify_data, DInt32 vdLen)
{
    if (!base_secret || !tHash || !peer_verify_data) return false;
    if (vdLen != 32) return false;

    DByte expect[32];
    if (!ComputeVerifyData_SHA256(base_secret, tHash, expect)) return false;

    DBool ok = DSecureCompare::Equal(expect, peer_verify_data, 32);
    DSecureZero(expect, sizeof(expect));
    return ok;
}

// ---- SHA-384 (R2.13) ----

DBool DTLS13Finished::ComputeVerifyData_SHA384(const DByte base_secret[48], const DByte tHash[48],
                                               DByte verify_data[48])
{
    if (!base_secret || !tHash || !verify_data) return false;
    DByte finished_key[48];
    if (!DTLS13KS::FinishedKey_SHA384(base_secret, finished_key)) return false;
    DHMAC::HMAC_SHA384(finished_key, 48, tHash, 48, verify_data);
    DSecureZero(finished_key, sizeof(finished_key));
    return true;
}

DBool DTLS13Finished::VerifyPeer_SHA384(const DByte base_secret[48], const DByte tHash[48],
                                        const DByte* peer_verify_data, DInt32 vdLen)
{
    if (!base_secret || !tHash || !peer_verify_data) return false;
    if (vdLen != 48) return false;
    DByte expect[48];
    if (!ComputeVerifyData_SHA384(base_secret, tHash, expect)) return false;
    DBool ok = DSecureCompare::Equal(expect, peer_verify_data, 48);
    DSecureZero(expect, sizeof(expect));
    return ok;
}
