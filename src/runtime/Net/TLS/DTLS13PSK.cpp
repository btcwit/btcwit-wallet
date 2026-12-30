//
//  DTLS13PSK.cpp
//
//  PSK / resumption / 0-RTT helpers (RFC 8446 §4.2.11, §4.6.1, §7.1).
//

#include "DTLS13PSK.h"
#include "DTLS13KS.h"
#include "Crypt/KDF/DHKDF.h"
#include "Crypt/MAC/DHMAC.h"
#include "Crypt/Hash/DDigest.h"
#include "Base/DStdLib.h"

namespace
{

// Empty-input transcript hash helpers (matching DTLS13KS internals).
static DVoid empty_sha256(DByte out[32])
{
    DUInt32 h[8];
    DDigest::sha256_hash((DByte*)"", 0, h);
    const DByte* src = (const DByte*)h;
    for (DInt32 i = 0; i < 32; i++)
        out[i] = src[i];
}

static DVoid empty_sha384(DByte out[48])
{
    DUInt64 h[6];
    DDigest::sha384_hash((DByte*)"", 0, h);
    for (DInt32 w = 0; w < 6; w++)
    {
        DUInt64 v = h[w];
        for (DInt32 b = 0; b < 8; b++)
        {
            out[w * 8 + b] = (DByte)((v >> ((7 - b) * 8)) & 0xFF);
        }
    }
}

}  // namespace

// ============================================================================
// BinderKey
// ============================================================================

DBool DTLS13PSK::BinderKey_SHA256(const DByte early_secret[32], DBool external, DByte out[32])
{
    if (!early_secret || !out) return false;
    DByte emptyHash[32];
    empty_sha256(emptyHash);
    const char* label = external ? "ext binder" : "res binder";
    DInt32 r = DHKDF::ExpandLabel_SHA256(early_secret, label, emptyHash, 32, out, 32);
    return r == 32;
}

DBool DTLS13PSK::BinderKey_SHA384(const DByte early_secret[48], DBool external, DByte out[48])
{
    if (!early_secret || !out) return false;
    DByte emptyHash[48];
    empty_sha384(emptyHash);
    const char* label = external ? "ext binder" : "res binder";
    DInt32 r = DHKDF::ExpandLabel_SHA384(early_secret, label, emptyHash, 48, out, 48);
    return r == 48;
}

// ============================================================================
// ClientEarlyTrafficSecret
// ============================================================================

DBool DTLS13PSK::ClientEarlyTrafficSecret_SHA256(const DByte early_secret[32], const DByte tHash[32], DByte out[32])
{
    if (!early_secret || !tHash || !out) return false;
    DInt32 r = DHKDF::ExpandLabel_SHA256(early_secret, "c e traffic", tHash, 32, out, 32);
    return r == 32;
}

DBool DTLS13PSK::ClientEarlyTrafficSecret_SHA384(const DByte early_secret[48], const DByte tHash[48], DByte out[48])
{
    if (!early_secret || !tHash || !out) return false;
    DInt32 r = DHKDF::ExpandLabel_SHA384(early_secret, "c e traffic", tHash, 48, out, 48);
    return r == 48;
}

// ============================================================================
// ResumptionPSK
// ============================================================================

DBool DTLS13PSK::ResumptionPSK_SHA256(const DByte resumption_master[32], const DByte* ticket_nonce, DInt32 nonce_len,
                                      DByte psk_out[32])
{
    if (!resumption_master || nonce_len < 0 || (nonce_len > 0 && !ticket_nonce) || !psk_out) return false;
    DInt32 r = DHKDF::ExpandLabel_SHA256(resumption_master, "resumption", ticket_nonce, nonce_len, psk_out, 32);
    return r == 32;
}

DBool DTLS13PSK::ResumptionPSK_SHA384(const DByte resumption_master[48], const DByte* ticket_nonce, DInt32 nonce_len,
                                      DByte psk_out[48])
{
    if (!resumption_master || nonce_len < 0 || (nonce_len > 0 && !ticket_nonce) || !psk_out) return false;
    DInt32 r = DHKDF::ExpandLabel_SHA384(resumption_master, "resumption", ticket_nonce, nonce_len, psk_out, 48);
    return r == 48;
}

// ============================================================================
// ResumptionMasterSecret
// ============================================================================

DBool DTLS13PSK::ResumptionMasterSecret_SHA256(const DByte master_secret[32], const DByte tHash[32], DByte out[32])
{
    if (!master_secret || !tHash || !out) return false;
    return DTLS13KS::DeriveSecret_SHA256(master_secret, "res master", tHash, 32, out);
}

DBool DTLS13PSK::ResumptionMasterSecret_SHA384(const DByte master_secret[48], const DByte tHash[48], DByte out[48])
{
    if (!master_secret || !tHash || !out) return false;
    return DTLS13KS::DeriveSecret_SHA384(master_secret, "res master", tHash, 48, out);
}

// ============================================================================
// BinderMAC
// ============================================================================

DBool DTLS13PSK::BinderMAC_SHA256(const DByte binder_key[32], const DByte tHash[32], DByte binder_out[32])
{
    if (!binder_key || !tHash || !binder_out) return false;

    // finished_key = HKDF-Expand-Label(binder_key, "finished", "", 32)
    DByte fk[32];
    DInt32 r = DHKDF::ExpandLabel_SHA256(binder_key, "finished", NULL, 0, fk, 32);
    if (r != 32)
    {
        DSecureZero(fk, sizeof(fk));
        return false;
    }

    DHMAC::HMAC_SHA256(fk, 32, tHash, 32, binder_out);
    DSecureZero(fk, sizeof(fk));
    return true;
}

DBool DTLS13PSK::BinderMAC_SHA384(const DByte binder_key[48], const DByte tHash[48], DByte binder_out[48])
{
    if (!binder_key || !tHash || !binder_out) return false;

    DByte fk[48];
    DInt32 r = DHKDF::ExpandLabel_SHA384(binder_key, "finished", NULL, 0, fk, 48);
    if (r != 48)
    {
        DSecureZero(fk, sizeof(fk));
        return false;
    }

    DHMAC::HMAC_SHA384(fk, 48, tHash, 48, binder_out);
    DSecureZero(fk, sizeof(fk));
    return true;
}
