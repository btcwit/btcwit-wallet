//
//  DAESModes.cpp
//
//  AES ECB / CBC / CFB-128 / OFB + constant-time PKCS#7 padding.
//

#include "DAESModes.h"
#include "DSymCrypt.h"
#include "DAESNI.h"
#include "DAESARM.h"
#include "DCPUFeature.h"
#include "DSecureCompare.h"
#include "Base/DStdLib.h"

namespace
{

static DVoid CFB_StreamEnc(const DByte* key, DInt32 keyLen, DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                           DByte* out)
{
    if (len <= 0 || in == NULL || out == NULL || key == NULL || iv == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DInt32 n = (ivOffset != NULL) ? *ivOffset : 0;
    if (n < 0 || n >= 16) return;

    // Fast hardware full-block prefix when block-aligned at offset 0
    DInt32 pos = 0;
    if (n == 0 && len >= 16)
    {
        const DInt32 fullLen = (len / 16) * 16;
        if (DCPUFeature::HasAESNI())
        {
            if (keyLen == 16)
                DAESNI::AES128_CFB_Encrypt(key, iv, in, fullLen, out);
            else if (keyLen == 24)
                DAESNI::AES192_CFB_Encrypt(key, iv, in, fullLen, out);
            else
                DAESNI::AES256_CFB_Encrypt(key, iv, in, fullLen, out);
            pos = fullLen;
        }
        else if (DCPUFeature::HasARMAES())
        {
            if (keyLen == 16)
                DAESARM::AES128_CFB_Encrypt(key, iv, in, fullLen, out);
            else if (keyLen == 24)
                DAESARM::AES192_CFB_Encrypt(key, iv, in, fullLen, out);
            else
                DAESARM::AES256_CFB_Encrypt(key, iv, in, fullLen, out);
            pos = fullLen;
        }
    }

    if (pos < len)
    {
        DSymCrypt::AESKey ks;
        if (!ks.InitEncrypt(key, keyLen)) return;

        while (pos < len)
        {
            if (n == 0)
            {
                ks.EncryptBlock(iv, iv);
            }
            DByte c = (DByte)(in[pos] ^ iv[n]);
            out[pos] = c;
            iv[n] = c;
            n = (n + 1) & 15;
            pos++;
        }
    }

    if (ivOffset != NULL) *ivOffset = n;
}

static DVoid CFB_StreamDec(const DByte* key, DInt32 keyLen, DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                           DByte* out)
{
    if (len <= 0 || in == NULL || out == NULL || key == NULL || iv == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DInt32 n = (ivOffset != NULL) ? *ivOffset : 0;
    if (n < 0 || n >= 16) return;

    DInt32 pos = 0;
    if (n == 0 && len >= 16)
    {
        const DInt32 fullLen = (len / 16) * 16;
        if (DCPUFeature::HasAESNI())
        {
            if (keyLen == 16)
                DAESNI::AES128_CFB_Decrypt(key, iv, in, fullLen, out);
            else if (keyLen == 24)
                DAESNI::AES192_CFB_Decrypt(key, iv, in, fullLen, out);
            else
                DAESNI::AES256_CFB_Decrypt(key, iv, in, fullLen, out);
            pos = fullLen;
        }
        else if (DCPUFeature::HasARMAES())
        {
            if (keyLen == 16)
                DAESARM::AES128_CFB_Decrypt(key, iv, in, fullLen, out);
            else if (keyLen == 24)
                DAESARM::AES192_CFB_Decrypt(key, iv, in, fullLen, out);
            else
                DAESARM::AES256_CFB_Decrypt(key, iv, in, fullLen, out);
            pos = fullLen;
        }
    }

    if (pos < len)
    {
        DSymCrypt::AESKey ks;
        if (!ks.InitEncrypt(key, keyLen)) return;

        while (pos < len)
        {
            if (n == 0)
            {
                ks.EncryptBlock(iv, iv);
            }
            DByte c = in[pos];
            out[pos] = (DByte)(c ^ iv[n]);
            iv[n] = c;
            n = (n + 1) & 15;
            pos++;
        }
    }

    if (ivOffset != NULL) *ivOffset = n;
}

static DVoid OFB_StreamCrypt(const DByte* key, DInt32 keyLen, DByte iv[16], DInt32* ivOffset, const DByte* in,
                             DInt32 len, DByte* out)
{
    if (len <= 0 || in == NULL || out == NULL || key == NULL || iv == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DInt32 n = (ivOffset != NULL) ? *ivOffset : 0;
    if (n < 0 || n >= 16) return;

    DInt32 pos = 0;
    if (n == 0 && len >= 16)
    {
        const DInt32 fullLen = (len / 16) * 16;
        if (DCPUFeature::HasAESNI())
        {
            if (keyLen == 16)
                DAESNI::AES128_OFB(key, iv, in, fullLen, out);
            else if (keyLen == 24)
                DAESNI::AES192_OFB(key, iv, in, fullLen, out);
            else
                DAESNI::AES256_OFB(key, iv, in, fullLen, out);
            pos = fullLen;
        }
        else if (DCPUFeature::HasARMAES())
        {
            if (keyLen == 16)
                DAESARM::AES128_OFB(key, iv, in, fullLen, out);
            else if (keyLen == 24)
                DAESARM::AES192_OFB(key, iv, in, fullLen, out);
            else
                DAESARM::AES256_OFB(key, iv, in, fullLen, out);
            pos = fullLen;
        }
    }

    if (pos < len)
    {
        DSymCrypt::AESKey ks;
        if (!ks.InitEncrypt(key, keyLen)) return;

        while (pos < len)
        {
            if (n == 0)
            {
                ks.EncryptBlock(iv, iv);
            }
            out[pos] = (DByte)(in[pos] ^ iv[n]);
            n = (n + 1) & 15;
            pos++;
        }
    }

    if (ivOffset != NULL) *ivOffset = n;
}

static DVoid ECB_Enc(const DByte* key, DInt32 keyLen, const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || (len % 16) != 0 || in == NULL || out == NULL || key == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    DSymCrypt::AESKey ks;
    if (!ks.InitEncrypt(key, keyLen)) return;
    ks.EncryptECB(in, len, out);
}

static DVoid ECB_Dec(const DByte* key, DInt32 keyLen, const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || (len % 16) != 0 || in == NULL || out == NULL || key == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    DSymCrypt::AESKey ks;
    if (!ks.InitDecrypt(key, keyLen)) return;
    ks.DecryptECB(in, len, out);
}

static DBuffer CBC_PKCS7_EncGeneric(const DBuffer& key, DInt32 expectedKeyLen, const DByte iv[16], const DBuffer& pt)
{
    if (iv == NULL || key.GetSize() != (DUInt32)expectedKeyLen || pt.GetSize() > (DUInt32)(D_INT_MAX - 16))
        return DBuffer();

    DBuffer padded = DAESModes::PKCS7_Pad(pt, 16);
    if (padded.GetSize() == 0 || (padded.GetSize() % 16) != 0) return DBuffer();

    DBuffer ct(padded.GetSize(), false);
    if (ct.GetSize() != padded.GetSize())
    {
        padded.SecureWipe();
        return DBuffer();
    }

    DByte ivWork[16];
    DMemCopy(ivWork, 16, iv, 16);
    if (expectedKeyLen == 16)
        DAESModes::CBC_Encrypt128(key.GetBuf(), ivWork, padded.GetBuf(), (DInt32)padded.GetSize(), ct.GetBuf());
    else if (expectedKeyLen == 24)
        DAESModes::CBC_Encrypt192(key.GetBuf(), ivWork, padded.GetBuf(), (DInt32)padded.GetSize(), ct.GetBuf());
    else
        DAESModes::CBC_Encrypt256(key.GetBuf(), ivWork, padded.GetBuf(), (DInt32)padded.GetSize(), ct.GetBuf());

    DSecureZero(ivWork, sizeof(ivWork));
    padded.SecureWipe();
    return ct;
}

static DBool CBC_PKCS7_DecGeneric(const DBuffer& key, DInt32 expectedKeyLen, const DByte iv[16], const DBuffer& ct,
                                  DBuffer& ptOut)
{
    ptOut = DBuffer();
    if (iv == NULL || key.GetSize() != (DUInt32)expectedKeyLen || ct.GetSize() < 16 || (ct.GetSize() % 16) != 0 ||
        ct.GetSize() > (DUInt32)D_INT_MAX)
        return false;

    DBuffer raw(ct.GetSize());
    if (raw.GetSize() != ct.GetSize()) return false;

    DByte ivWork[16];
    DMemCopy(ivWork, 16, iv, 16);
    if (expectedKeyLen == 16)
        DAESModes::CBC_Decrypt128(key.GetBuf(), ivWork, ct.GetBuf(), (DInt32)ct.GetSize(), raw.GetBuf());
    else if (expectedKeyLen == 24)
        DAESModes::CBC_Decrypt192(key.GetBuf(), ivWork, ct.GetBuf(), (DInt32)ct.GetSize(), raw.GetBuf());
    else
        DAESModes::CBC_Decrypt256(key.GetBuf(), ivWork, ct.GetBuf(), (DInt32)ct.GetSize(), raw.GetBuf());
    DSecureZero(ivWork, sizeof(ivWork));

    DBool ok = DAESModes::PKCS7_Unpad(raw, ptOut, 16);
    raw.SecureWipe();
    return ok;
}

}  // namespace

// CFB-128 one-shot
DVoid DAESModes::CFB128_Encrypt128(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    CFB_StreamEnc(key, 16, iv, NULL, in, len, out);
}

DVoid DAESModes::CFB128_Decrypt128(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    CFB_StreamDec(key, 16, iv, NULL, in, len, out);
}

DVoid DAESModes::CFB128_Encrypt192(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    CFB_StreamEnc(key, 24, iv, NULL, in, len, out);
}

DVoid DAESModes::CFB128_Decrypt192(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    CFB_StreamDec(key, 24, iv, NULL, in, len, out);
}

DVoid DAESModes::CFB128_Encrypt256(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    CFB_StreamEnc(key, 32, iv, NULL, in, len, out);
}

DVoid DAESModes::CFB128_Decrypt256(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    CFB_StreamDec(key, 32, iv, NULL, in, len, out);
}

// CFB-128 streaming (*ivOffset)
DVoid DAESModes::CFB128_Encrypt128(const DByte key[16], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                   DByte* out)
{
    if (ivOffset == NULL) return;
    CFB_StreamEnc(key, 16, iv, ivOffset, in, len, out);
}

DVoid DAESModes::CFB128_Decrypt128(const DByte key[16], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                   DByte* out)
{
    if (ivOffset == NULL) return;
    CFB_StreamDec(key, 16, iv, ivOffset, in, len, out);
}

DVoid DAESModes::CFB128_Encrypt192(const DByte key[24], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                   DByte* out)
{
    if (ivOffset == NULL) return;
    CFB_StreamEnc(key, 24, iv, ivOffset, in, len, out);
}

DVoid DAESModes::CFB128_Decrypt192(const DByte key[24], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                   DByte* out)
{
    if (ivOffset == NULL) return;
    CFB_StreamDec(key, 24, iv, ivOffset, in, len, out);
}

DVoid DAESModes::CFB128_Encrypt256(const DByte key[32], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                   DByte* out)
{
    if (ivOffset == NULL) return;
    CFB_StreamEnc(key, 32, iv, ivOffset, in, len, out);
}

DVoid DAESModes::CFB128_Decrypt256(const DByte key[32], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                   DByte* out)
{
    if (ivOffset == NULL) return;
    CFB_StreamDec(key, 32, iv, ivOffset, in, len, out);
}

// OFB one-shot & streaming
DVoid DAESModes::OFB_Encrypt128(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    OFB_StreamCrypt(key, 16, iv, NULL, in, len, out);
}

DVoid DAESModes::OFB_Encrypt192(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    OFB_StreamCrypt(key, 24, iv, NULL, in, len, out);
}

DVoid DAESModes::OFB_Encrypt256(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    OFB_StreamCrypt(key, 32, iv, NULL, in, len, out);
}

DVoid DAESModes::OFB_Encrypt128(const DByte key[16], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                DByte* out)
{
    if (ivOffset == NULL) return;
    OFB_StreamCrypt(key, 16, iv, ivOffset, in, len, out);
}

DVoid DAESModes::OFB_Encrypt192(const DByte key[24], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                DByte* out)
{
    if (ivOffset == NULL) return;
    OFB_StreamCrypt(key, 24, iv, ivOffset, in, len, out);
}

DVoid DAESModes::OFB_Encrypt256(const DByte key[32], DByte iv[16], DInt32* ivOffset, const DByte* in, DInt32 len,
                                DByte* out)
{
    if (ivOffset == NULL) return;
    OFB_StreamCrypt(key, 32, iv, ivOffset, in, len, out);
}

// ECB
DVoid DAESModes::ECB_Encrypt128(const DByte key[16], const DByte* in, DInt32 len, DByte* out)
{
    ECB_Enc(key, 16, in, len, out);
}

DVoid DAESModes::ECB_Decrypt128(const DByte key[16], const DByte* in, DInt32 len, DByte* out)
{
    ECB_Dec(key, 16, in, len, out);
}

DVoid DAESModes::ECB_Encrypt192(const DByte key[24], const DByte* in, DInt32 len, DByte* out)
{
    ECB_Enc(key, 24, in, len, out);
}

DVoid DAESModes::ECB_Decrypt192(const DByte key[24], const DByte* in, DInt32 len, DByte* out)
{
    ECB_Dec(key, 24, in, len, out);
}

DVoid DAESModes::ECB_Encrypt256(const DByte key[32], const DByte* in, DInt32 len, DByte* out)
{
    ECB_Enc(key, 32, in, len, out);
}

DVoid DAESModes::ECB_Decrypt256(const DByte key[32], const DByte* in, DInt32 len, DByte* out)
{
    ECB_Dec(key, 32, in, len, out);
}

// CBC
DVoid DAESModes::CBC_Encrypt128(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    DSymCrypt::AES128_Encrypt(in, len, out, iv, key);
}

DVoid DAESModes::CBC_Decrypt128(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    DSymCrypt::AES128_Decrypt(in, len, out, iv, key);
}

DVoid DAESModes::CBC_Encrypt192(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    DSymCrypt::AES192_Encrypt(in, len, out, iv, key);
}

DVoid DAESModes::CBC_Decrypt192(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    DSymCrypt::AES192_Decrypt(in, len, out, iv, key);
}

DVoid DAESModes::CBC_Encrypt256(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    DSymCrypt::AES256_Encrypt(in, len, out, iv, key);
}

DVoid DAESModes::CBC_Decrypt256(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    DSymCrypt::AES256_Decrypt(in, len, out, iv, key);
}

// Constant-Time PKCS#7 Pad / Unpad
DBuffer DAESModes::PKCS7_Pad(const DByte* in, DInt32 len, DInt32 blockSize)
{
    if (blockSize < 1 || blockSize > 255 || len < 0 || (len > 0 && in == NULL) || len > (D_INT_MAX - blockSize))
        return DBuffer();

    const DInt32 padLen = blockSize - (len % blockSize);
    const DUInt32 totalLen = (DUInt32)(len + padLen);
    DBuffer out(totalLen, false);
    if (out.GetSize() != totalLen) return DBuffer();

    if (len > 0) DMemCopy(out.GetBuf(), (DSizeT)len, in, (DSizeT)len);
    DStdLib::memset(out.GetBuf() + len, (DByte)padLen, (DSizeT)padLen);
    return out;
}

DBuffer DAESModes::PKCS7_Pad(const DBuffer& in, DInt32 blockSize)
{
    if (in.GetSize() > (DUInt32)D_INT_MAX) return DBuffer();
    return PKCS7_Pad(in.GetSize() ? in.GetBuf() : NULL, (DInt32)in.GetSize(), blockSize);
}

DBool DAESModes::PKCS7_Unpad(const DByte* in, DInt32 len, DInt32* outUnpaddedLen, DInt32 blockSize)
{
    if (outUnpaddedLen != NULL) *outUnpaddedLen = 0;
    if (in == NULL || outUnpaddedLen == NULL || blockSize < 1 || blockSize > 255 || len < blockSize ||
        (len % blockSize) != 0)
        return false;

    const DUInt32 pad = (DUInt32)in[len - 1];
    // Reject pad == 0 or pad > blockSize in constant time
    DUInt32 bad = ((pad - 1u) >> 31) | (((DUInt32)blockSize - pad) >> 31);

    // Inspect all trailing blockSize bytes unconditionally (prevents Vaudenay timing oracle)
    for (DInt32 i = 0; i < blockSize; i++)
    {
        const DUInt32 b = (DUInt32)in[len - 1 - i];
        const DUInt32 needCheck = DSecureCompare::ValueBarrierU32(((DUInt32)i - pad) >> 31);
        const DUInt32 diff = b ^ pad;
        bad |= needCheck & ((0u - diff) >> 31);
    }

    bad = DSecureCompare::ValueBarrierU32(bad);
    const DUInt32 okMask = 0u - (bad ^ 1u);
    *outUnpaddedLen = (DInt32)(okMask & ((DUInt32)len - pad));
    return (bad == 0u);
}

DBool DAESModes::PKCS7_Unpad(const DBuffer& in, DBuffer& out, DInt32 blockSize)
{
    out = DBuffer();
    if (in.GetSize() == 0 || in.GetSize() > (DUInt32)D_INT_MAX) return false;
    DInt32 unpaddedLen = 0;
    if (!PKCS7_Unpad(in.GetBuf(), (DInt32)in.GetSize(), &unpaddedLen, blockSize)) return false;
    if (unpaddedLen == 0)
    {
        out = DBuffer();
        return true;
    }
    out = DBuffer(in.GetBuf(), (DUInt32)unpaddedLen);
    return (out.GetSize() == (DUInt32)unpaddedLen);
}

DBuffer DAESModes::CBC_PKCS7_Encrypt128(const DBuffer& key, const DByte iv[16], const DBuffer& pt)
{
    return CBC_PKCS7_EncGeneric(key, 16, iv, pt);
}

DBool DAESModes::CBC_PKCS7_Decrypt128(const DBuffer& key, const DByte iv[16], const DBuffer& ct, DBuffer& ptOut)
{
    return CBC_PKCS7_DecGeneric(key, 16, iv, ct, ptOut);
}

DBuffer DAESModes::CBC_PKCS7_Encrypt192(const DBuffer& key, const DByte iv[16], const DBuffer& pt)
{
    return CBC_PKCS7_EncGeneric(key, 24, iv, pt);
}

DBool DAESModes::CBC_PKCS7_Decrypt192(const DBuffer& key, const DByte iv[16], const DBuffer& ct, DBuffer& ptOut)
{
    return CBC_PKCS7_DecGeneric(key, 24, iv, ct, ptOut);
}

DBuffer DAESModes::CBC_PKCS7_Encrypt256(const DBuffer& key, const DByte iv[16], const DBuffer& pt)
{
    return CBC_PKCS7_EncGeneric(key, 32, iv, pt);
}

DBool DAESModes::CBC_PKCS7_Decrypt256(const DBuffer& key, const DByte iv[16], const DBuffer& ct, DBuffer& ptOut)
{
    return CBC_PKCS7_DecGeneric(key, 32, iv, ct, ptOut);
}
