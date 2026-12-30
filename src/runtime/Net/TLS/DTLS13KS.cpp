//
//  DTLS13KS.cpp
//
//  TLS 1.3 Key Schedule (RFC 8446 §7.1).
//

#include "DTLS13KS.h"
#include "Crypt/KDF/DHKDF.h"
#include "Crypt/Hash/DDigest.h"
#include "Base/DStdLib.h"

namespace
{

// SHA-256: Dream's DDigest stores hash byte-swapped on LE → memory matches BE digest.
static DVoid sha256_be(const DByte* msg, DInt32 msgLen, DByte out[32])
{
    DUInt32 h[8];
    DDigest::sha256_hash((DByte*)msg, msgLen, h);
    const DByte* src = (const DByte*)h;
    for (DInt32 i = 0; i < 32; i++)
        out[i] = src[i];
}

static DVoid sha384_be(const DByte* msg, DInt32 msgLen, DByte out[48])
{
    DUInt64 h[6];
    DDigest::sha384_hash((DByte*)msg, msgLen, h);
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
// Derive-Secret
// ============================================================================

DBool DTLS13KS::DeriveSecret_SHA256(const DByte secret[32], DCStr label, const DByte* tHash, DInt32 tHashLen,
                                    DByte out[32])
{
    if (secret == NULL || label == NULL || out == NULL || (tHashLen > 0 && tHash == NULL) || tHashLen < 0) return false;
    DInt32 r = DHKDF::ExpandLabel_SHA256(secret, label, tHash, tHashLen, out, 32);
    return r == 32;
}

DBool DTLS13KS::DeriveSecret_SHA384(const DByte secret[48], DCStr label, const DByte* tHash, DInt32 tHashLen,
                                    DByte out[48])
{
    if (secret == NULL || label == NULL || out == NULL || (tHashLen > 0 && tHash == NULL) || tHashLen < 0) return false;
    DInt32 r = DHKDF::ExpandLabel_SHA384(secret, label, tHash, tHashLen, out, 48);
    return r == 48;
}

// ============================================================================
// Stage transitions
// ============================================================================

DVoid DTLS13KS::EarlySecret_SHA256(const DByte* psk, DInt32 pskLen, DByte early[32])
{
    if (early == NULL) return;
    DByte zeroSalt[32] = { 0 };
    DByte zeroIKM[32] = { 0 };
    if (psk == NULL || pskLen <= 0)
    {
        DHKDF::Extract_SHA256(zeroSalt, 32, zeroIKM, 32, early);
    }
    else
    {
        DHKDF::Extract_SHA256(zeroSalt, 32, psk, pskLen, early);
    }
}

DVoid DTLS13KS::EarlySecret_SHA384(const DByte* psk, DInt32 pskLen, DByte early[48])
{
    if (early == NULL) return;
    DByte zeroSalt[48] = { 0 };
    DByte zeroIKM[48] = { 0 };
    if (psk == NULL || pskLen <= 0)
    {
        DHKDF::Extract_SHA384(zeroSalt, 48, zeroIKM, 48, early);
    }
    else
    {
        DHKDF::Extract_SHA384(zeroSalt, 48, psk, pskLen, early);
    }
}

DVoid DTLS13KS::HandshakeSecret_SHA256(const DByte early[32], const DByte* dhe, DInt32 dheLen, DByte hs[32])
{
    if (early == NULL || hs == NULL || (dheLen > 0 && dhe == NULL) || dheLen < 0) return;
    DByte emptyHash[32];
    sha256_be((const DByte*)"", 0, emptyHash);
    DByte derived[32];
    DHKDF::ExpandLabel_SHA256(early, "derived", emptyHash, 32, derived, 32);
    DHKDF::Extract_SHA256(derived, 32, dhe, dheLen, hs);
    DSecureZero(derived, sizeof(derived));
}

DVoid DTLS13KS::HandshakeSecret_SHA384(const DByte early[48], const DByte* dhe, DInt32 dheLen, DByte hs[48])
{
    if (early == NULL || hs == NULL || (dheLen > 0 && dhe == NULL) || dheLen < 0) return;
    DByte emptyHash[48];
    sha384_be((const DByte*)"", 0, emptyHash);
    DByte derived[48];
    DHKDF::ExpandLabel_SHA384(early, "derived", emptyHash, 48, derived, 48);
    DHKDF::Extract_SHA384(derived, 48, dhe, dheLen, hs);
    DSecureZero(derived, sizeof(derived));
}

DVoid DTLS13KS::MasterSecret_SHA256(const DByte hs[32], DByte ms[32])
{
    if (hs == NULL || ms == NULL) return;
    DByte emptyHash[32];
    sha256_be((const DByte*)"", 0, emptyHash);
    DByte derived[32];
    DHKDF::ExpandLabel_SHA256(hs, "derived", emptyHash, 32, derived, 32);
    DByte zeroIKM[32] = { 0 };
    DHKDF::Extract_SHA256(derived, 32, zeroIKM, 32, ms);
    DSecureZero(derived, sizeof(derived));
}

DVoid DTLS13KS::MasterSecret_SHA384(const DByte hs[48], DByte ms[48])
{
    if (hs == NULL || ms == NULL) return;
    DByte emptyHash[48];
    sha384_be((const DByte*)"", 0, emptyHash);
    DByte derived[48];
    DHKDF::ExpandLabel_SHA384(hs, "derived", emptyHash, 48, derived, 48);
    DByte zeroIKM[48] = { 0 };
    DHKDF::Extract_SHA384(derived, 48, zeroIKM, 48, ms);
    DSecureZero(derived, sizeof(derived));
}

// ============================================================================
// Traffic key/iv derivation
// ============================================================================

DBool DTLS13KS::TrafficKeyIV_SHA256(const DByte secret[32], DInt32 keyLen, DByte* key, DByte iv[12])
{
    if (secret == NULL || key == NULL || iv == NULL || keyLen <= 0) return false;
    DInt32 r1 = DHKDF::ExpandLabel_SHA256(secret, "key", NULL, 0, key, keyLen);
    DInt32 r2 = DHKDF::ExpandLabel_SHA256(secret, "iv", NULL, 0, iv, 12);
    return r1 == keyLen && r2 == 12;
}

DBool DTLS13KS::TrafficKeyIV_SHA384(const DByte secret[48], DInt32 keyLen, DByte* key, DByte iv[12])
{
    if (secret == NULL || key == NULL || iv == NULL || keyLen <= 0) return false;
    DInt32 r1 = DHKDF::ExpandLabel_SHA384(secret, "key", NULL, 0, key, keyLen);
    DInt32 r2 = DHKDF::ExpandLabel_SHA384(secret, "iv", NULL, 0, iv, 12);
    return r1 == keyLen && r2 == 12;
}

DBool DTLS13KS::FinishedKey_SHA256(const DByte secret[32], DByte fk[32])
{
    if (secret == NULL || fk == NULL) return false;
    DInt32 r = DHKDF::ExpandLabel_SHA256(secret, "finished", NULL, 0, fk, 32);
    return r == 32;
}

DBool DTLS13KS::FinishedKey_SHA384(const DByte secret[48], DByte fk[48])
{
    if (secret == NULL || fk == NULL) return false;
    DInt32 r = DHKDF::ExpandLabel_SHA384(secret, "finished", NULL, 0, fk, 48);
    return r == 48;
}

// ============================================================================
// PR-25: traffic secret rotation
// ============================================================================

DBool DTLS13KS::TrafficSecretUpdate_SHA256(const DByte secret_n[32], DByte secret_n1[32])
{
    if (!secret_n || !secret_n1) return false;
    DInt32 r = DHKDF::ExpandLabel_SHA256(secret_n, "traffic upd", NULL, 0, secret_n1, 32);
    return r == 32;
}

DBool DTLS13KS::TrafficSecretUpdate_SHA384(const DByte secret_n[48], DByte secret_n1[48])
{
    if (!secret_n || !secret_n1) return false;
    DInt32 r = DHKDF::ExpandLabel_SHA384(secret_n, "traffic upd", NULL, 0, secret_n1, 48);
    return r == 48;
}

DBool DTLS13KS::BatchExpandLabel_SHA256(const DByte secret[32], const DByte* context, DInt32 contextLen,
                                        const DCStr* labels, DByte* const* outs, const DInt32* outLens, DInt32 count)
{
    // 简单实装: 逐 label 调 ExpandLabel_SHA256. DHKDF::Expand_SHA256 内部
    // 已复用 HMAC ctx 跨多 N 迭代 (Crypt 衍生 patch), 跨多 ExpandLabel 仍是
    // 新建 ctx — 留 follow-up. 本档至少把 API surface 装好, caller 一次性
    // 派生多个 secret 不用 boilerplate.
    if (secret == NULL || labels == NULL || outs == NULL || outLens == NULL || count < 0) return false;
    for (DInt32 i = 0; i < count; i++)
    {
        if (labels[i] == NULL || outs[i] == NULL || outLens[i] <= 0) return false;
        DInt32 n = DHKDF::ExpandLabel_SHA256(secret, labels[i], context, contextLen, outs[i], outLens[i]);
        if (n != outLens[i]) return false;
    }
    return true;
}
