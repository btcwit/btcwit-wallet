#include "DSecretServiceDH.h"
#include "Base/DBuffer.h"
#include "Base/DByteOrder.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/KDF/DHKDF.h"
#include "Crypt/Misc/DSecureCompare.h"
#include "Math/BigNum/DBigNumHD.h"

namespace
{

static constexpr DByte HexNibble(DChar c) noexcept
{
    return (c >= '0' && c <= '9')   ? (DByte)(c - '0')
           : (c >= 'A' && c <= 'F') ? (DByte)(c - 'A' + 10)
           : (c >= 'a' && c <= 'f') ? (DByte)(c - 'a' + 10)
                                    : (DByte)0;
}

struct OakleyGroup2Table
{
    DByte bytes[128];
    constexpr explicit OakleyGroup2Table(const DChar (&hex)[257]) noexcept : bytes{}
    {
        for (DInt32 i = 0; i < 128; ++i)
        {
            bytes[i] = (DByte)((HexNibble(hex[2 * i]) << 4) | HexNibble(hex[2 * i + 1]));
        }
    }
};

// Compile-time 128-byte RFC 2409 Group 2 prime (zero runtime hex parsing).
static constexpr OakleyGroup2Table kOakleyGroup2(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF");

static const DByte kGen2[1] = { 2 };

static DUInt32 CountTz64(DUInt64 x) noexcept
{
    DUInt32 c = 0;
    while ((x & 1ULL) == 0ULL)
    {
        x >>= 1;
        ++c;
    }
    return c;
}

// Fast 16-limb Binary Jacobi symbol (peer / p) for 1024-bit Oakley Group 2 prime.
static DInt32 BinaryJacobi1024(const DByte peer128[128], const DByte prime128[128]) noexcept
{
    DUInt64 u[16];
    DUInt64 v[16];
    for (DInt32 i = 0; i < 16; ++i)
    {
        DInt32 off = 128 - 8 * (i + 1);
        u[i] = DByteOrder::LoadBE64(peer128 + off);
        v[i] = DByteOrder::LoadBE64(prime128 + off);
    }
    if ((v[0] & 1ULL) == 0ULL) return 0;

    DInt32 top = 16;
    while (top > 1 && u[top - 1] == 0ULL && v[top - 1] == 0ULL)
        --top;

    DInt32 jacobi = 1;
    for (;;)
    {
        DInt32 zeroLimbs = 0;
        while (zeroLimbs < top && u[zeroLimbs] == 0ULL)
            ++zeroLimbs;
        if (zeroLimbs == top) return 0;

        DUInt32 bitShift = CountTz64(u[zeroLimbs]);
        DUInt32 totalTz = (DUInt32)zeroLimbs * 64u + bitShift;
        if (totalTz > 0)
        {
            if (zeroLimbs > 0)
            {
                for (DInt32 i = 0; i < top - zeroLimbs; ++i)
                    u[i] = u[i + zeroLimbs];
                for (DInt32 i = top - zeroLimbs; i < top; ++i)
                    u[i] = 0ULL;
            }
            if (bitShift > 0)
            {
                for (DInt32 i = 0; i < top - 1; ++i)
                    u[i] = (u[i] >> bitShift) | (u[i + 1] << (64u - bitShift));
                u[top - 1] >>= bitShift;
            }
            if ((totalTz & 1u) != 0u)
            {
                DUInt64 vMod8 = v[0] & 7ULL;
                if (vMod8 == 3ULL || vMod8 == 5ULL) jacobi = -jacobi;
            }
        }

        DBool uIsOne = (u[0] == 1ULL);
        for (DInt32 i = 1; i < top; ++i)
        {
            if (u[i] != 0ULL)
            {
                uIsOne = false;
                break;
            }
        }
        if (uIsOne) return jacobi;

        DInt32 cmp = 0;
        for (DInt32 i = top - 1; i >= 0; --i)
        {
            if (u[i] != v[i])
            {
                cmp = (u[i] < v[i]) ? -1 : 1;
                break;
            }
        }
        if (cmp == 0) return 0;

        if (cmp < 0)
        {
            if (((u[0] & 3ULL) == 3ULL) && ((v[0] & 3ULL) == 3ULL)) jacobi = -jacobi;
            for (DInt32 i = 0; i < top; ++i)
            {
                DUInt64 t = u[i];
                u[i] = v[i];
                v[i] = t;
            }
        }

        DUInt64 borrow = 0ULL;
        for (DInt32 i = 0; i < top; ++i)
        {
            DUInt64 ui = u[i];
            DUInt64 vi = v[i];
            DUInt64 s1 = ui - vi;
            DUInt64 b1 = (ui < vi) ? 1ULL : 0ULL;
            DUInt64 s2 = s1 - borrow;
            DUInt64 b2 = (s1 < borrow) ? 1ULL : 0ULL;
            u[i] = s2;
            borrow = b1 | b2;
        }

        while (top > 1 && u[top - 1] == 0ULL && v[top - 1] == 0ULL)
            --top;
    }
}

// Normalize big-endian `peer` (1..256 bytes) into fixed 128-byte buffer and check 2 <= peer <= p-2 + Jacobi == 1.
static DBool NormalizeAndValidatePeer(const DByte* peer, DInt32 peerLen, DByte outPeer128[128]) noexcept
{
    if (peer == NULL || peerLen <= 0 || peerLen > 256) return false;
    if (peerLen > 128)
    {
        DInt32 extra = peerLen - 128;
        if (DSecureCompare::IsZero(peer, extra) == 0) return false;
        DStdLib::memcpy(outPeer128, peer + extra, 128);
    }
    else
    {
        DInt32 pad = 128 - peerLen;
        if (pad > 0) DStdLib::memset(outPeer128, 0, (DSizeT)pad);
        DStdLib::memcpy(outPeer128 + pad, peer, (DSizeT)peerLen);
    }

    // Require 2 <= peer <= p - 2
    DByte hiZero = DSecureCompare::IsZero(outPeer128, 127);
    DUInt32 loMasked = (DUInt32)(outPeer128[127] & 0xFEu);
    DByte loZero = (DByte)(((loMasked | (0u - loMasked)) >> 31) ^ 1u);
    if ((hiZero & loZero) != 0) return false;

    DByte pm1[128];
    DStdLib::memcpy(pm1, kOakleyGroup2.bytes, 128);
    pm1[127] = (DByte)(pm1[127] - 1u);  // 0xFE
    if (DSecureCompare::GreaterOrEqual(outPeer128, pm1, 128) != 0) return false;

    return BinaryJacobi1024(outPeer128, kOakleyGroup2.bytes) == 1;
}

// Constant-time non-trivial check on 128-byte modular exponentiation output.
static DBool CheckDerived128_CT(const DByte val[128]) noexcept
{
    DByte one[128];
    DStdLib::memset(one, 0, 127);
    one[127] = 1u;

    DByte pm1[128];
    DStdLib::memcpy(pm1, kOakleyGroup2.bytes, 128);
    pm1[127] = 0xFEu;

    DByte isZero = DSecureCompare::IsZero(val, 128);
    DByte isOne = DSecureCompare::Equal(val, one, 128) ? 1u : 0u;
    DByte isPm1 = DSecureCompare::Equal(val, pm1, 128) ? 1u : 0u;
    DByte geP = DSecureCompare::GreaterOrEqual(val, kOakleyGroup2.bytes, 128);
    return DSecureCompare::ValueBarrierByte((DByte)(isZero | isOne | isPm1 | geP)) == 0;
}

}  // namespace

const DByte* DSecretServiceDH::GetOakleyGroup2Prime() noexcept
{
    return kOakleyGroup2.bytes;
}

DBool DSecretServiceDH::GenerateKeyPair(DByte exponentOut[32], DByte publicKeyOut[128])
{
    if (exponentOut != NULL) DSecureZero(exponentOut, 32);
    if (publicKeyOut != NULL && publicKeyOut != exponentOut) DSecureZero(publicKeyOut, 128);
    if (exponentOut == NULL || publicKeyOut == NULL || exponentOut == publicKeyOut) return false;

    for (DInt32 attempt = 0; attempt < 32; ++attempt)
    {
        if (!DCSPRNG::GetBytes(exponentOut, 32))
        {
            DSecureZero(exponentOut, 32);
            return false;
        }
        // Ensure exponent >= 2 with full 255+ bits of entropy
        DByte hiZero = DSecureCompare::IsZero(exponentOut, 31);
        DUInt32 loMasked = (DUInt32)(exponentOut[31] & 0xFEu);
        DByte loZero = (DByte)(((loMasked | (0u - loMasked)) >> 31) ^ 1u);
        if (DSecureCompare::ValueBarrierByte((DByte)(hiZero & loZero)) == 0)
        {
            if (_DSecretServiceDhPublic(exponentOut, publicKeyOut))
            {
                return true;
            }
        }
    }

    DSecureZero(exponentOut, 32);
    DSecureZero(publicKeyOut, 128);
    return false;
}

DBool DSecretServiceDH::GenerateKeyPair(DBuffer& exponentOut, DBuffer& publicKeyOut)
{
    exponentOut.SecureWipe();
    publicKeyOut.SecureWipe();
    exponentOut = DBuffer(EXPONENT_SIZE);
    publicKeyOut = DBuffer(PUBLIC_KEY_SIZE);
    if (exponentOut.GetSize() != (DUInt32)EXPONENT_SIZE || publicKeyOut.GetSize() != (DUInt32)PUBLIC_KEY_SIZE)
    {
        exponentOut.SecureWipe();
        publicKeyOut.SecureWipe();
        return false;
    }
    if (!GenerateKeyPair(exponentOut.GetBuf(), publicKeyOut.GetBuf()))
    {
        exponentOut.SecureWipe();
        publicKeyOut.SecureWipe();
        return false;
    }
    return true;
}

DBool DSecretServiceDH::DerivePublicKey(const DByte exponent[32], DByte publicKeyOut[128])
{
    return _DSecretServiceDhPublic(exponent, publicKeyOut);
}

DBool DSecretServiceDH::DerivePublicKey(const DBuffer& exponent, DBuffer& publicKeyOut)
{
    return _DSecretServiceDhPublic(exponent, publicKeyOut);
}

DBool DSecretServiceDH::ComputeSessionKey(const DByte exponent[32], const DByte* peer, DInt32 peerLen, DByte keyOut[16])
{
    return _DSecretServiceDhKey(exponent, peer, peerLen, keyOut);
}

DBool DSecretServiceDH::ComputeSessionKey(const DBuffer& exponent, const DBuffer& peer, DBuffer& keyOut)
{
    return _DSecretServiceDhKey(exponent, peer, keyOut);
}

DBool _DSecretServiceDhPublic(const DByte exponentBytes[32], DByte publicBytes[128])
{
    if (publicBytes && publicBytes != exponentBytes) DSecureZero(publicBytes, 128);
    if (!exponentBytes || !publicBytes) return false;

    // Constant-time reject exponent == 0 (preserves exponent >= 1 for RFC/SecretStore KAT compatibility).
    if (DSecureCompare::IsZero(exponentBytes, 32) != 0)
    {
        DSecureZero(publicBytes, 128);
        return false;
    }

    DByte tmpPub[128];
    if (!DBigNumHD::ModPowFixed_CT(kGen2, 1, exponentBytes, 32, kOakleyGroup2.bytes, 128, tmpPub) ||
        !CheckDerived128_CT(tmpPub))
    {
        DSecureZero(tmpPub, sizeof(tmpPub));
        DSecureZero(publicBytes, 128);
        return false;
    }

    DStdLib::memcpy(publicBytes, tmpPub, 128);
    DSecureZero(tmpPub, sizeof(tmpPub));
    return true;
}

DBool _DSecretServiceDhKey(const DByte exponentBytes[32], const DByte* peer, DInt32 peerLen, DByte key[16])
{
    if (key && key != exponentBytes && key != peer) DSecureZero(key, 16);
    if (!exponentBytes || !peer || peerLen <= 0 || peerLen > 256 || !key)
    {
        if (key) DSecureZero(key, 16);
        return false;
    }

    if (DSecureCompare::IsZero(exponentBytes, 32) != 0)
    {
        DSecureZero(key, 16);
        return false;
    }

    DByte peer128[128];
    if (!NormalizeAndValidatePeer(peer, peerLen, peer128))
    {
        DSecureZero(peer128, sizeof(peer128));
        DSecureZero(key, 16);
        return false;
    }

    // RFC 2631 §2.1.2: shared secret is always fixed 128 bytes with leading zeros preserved.
    DByte sharedBytes[128];
    DBool modOk = DBigNumHD::ModPowFixed_CT(peer128, 128, exponentBytes, 32, kOakleyGroup2.bytes, 128, sharedBytes) &&
                  CheckDerived128_CT(sharedBytes);
    DSecureZero(peer128, sizeof(peer128));
    if (!modOk)
    {
        DSecureZero(sharedBytes, sizeof(sharedBytes));
        DSecureZero(key, 16);
        return false;
    }

    DBool ok = (DHKDF::ExtractAndExpand_SHA256(NULL, 0, sharedBytes, 128, NULL, 0, key, 16) == 16);
    DSecureZero(sharedBytes, sizeof(sharedBytes));
    if (!ok) DSecureZero(key, 16);
    return ok;
}

DBool _DSecretServiceDhPublic(const DBuffer& exponent, DBuffer& outPublicKey)
{
    outPublicKey.SecureWipe();
    if (exponent.GetSize() != 32) return false;
    outPublicKey = DBuffer(128);
    if (outPublicKey.GetSize() != 128)
    {
        outPublicKey.SecureWipe();
        return false;
    }
    DBool ok = _DSecretServiceDhPublic(exponent.GetBuf(), outPublicKey.GetBuf());
    if (!ok)
    {
        outPublicKey.SecureWipe();
    }
    return ok;
}

DBool _DSecretServiceDhKey(const DBuffer& exponent, const DBuffer& peer, DBuffer& outKey)
{
    outKey.SecureWipe();
    if (exponent.GetSize() != 32 || peer.GetSize() == 0 || peer.GetSize() > 256) return false;
    outKey = DBuffer(16);
    if (outKey.GetSize() != 16)
    {
        outKey.SecureWipe();
        return false;
    }
    DBool ok = _DSecretServiceDhKey(exponent.GetBuf(), peer.GetBuf(), (DInt32)peer.GetSize(), outKey.GetBuf());
    if (!ok)
    {
        outKey.SecureWipe();
    }
    return ok;
}
