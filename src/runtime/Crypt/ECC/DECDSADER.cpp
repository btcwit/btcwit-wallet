//
//  DECDSADER.cpp
//
//  Strict ASN.1 X.690 DER encoder / decoder for ECDSA-Sig-Value.
//

#include "DECDSADER.h"
#include "Base/DStdLib.h"
#include "Crypt/Misc/DSecureCompare.h"

namespace
{

// Strip leading zero bytes from non-zero big-endian integer; prepend 0x00 if MSB has bit 7 set.
// Returns -1 if the integer is all zeros (r == 0 or s == 0 is invalid in ECDSA).
static DInt32 normalize_positive_int(const DByte* in, DInt32 inLen, DInt32* outLen, DBool* needLeadingZero) noexcept
{
    DInt32 off = 0;
    while (off < inLen && in[off] == 0x00u)
        off++;
    if (off >= inLen) return -1;  // integer == 0
    *needLeadingZero = (in[off] & 0x80u) != 0;
    *outLen = (inLen - off) + (*needLeadingZero ? 1 : 0);
    return off;
}

}  // namespace

DInt32 DECDSADER::Encode(const DByte* r, const DByte* s, DInt32 intLen, DByte* out)
{
    if (r == NULL || s == NULL || out == NULL) return 0;
    if (intLen <= 0 || intLen > 124) return 0;

    DByte rBuf[128] = { 0 };
    DByte sBuf[128] = { 0 };
    DMemCopy(rBuf, intLen, r, intLen);
    DMemCopy(sBuf, intLen, s, intLen);

    DInt32 rLen = 0, sLen = 0;
    DBool rNeedZero = false, sNeedZero = false;
    const DInt32 rOff = normalize_positive_int(rBuf, intLen, &rLen, &rNeedZero);
    const DInt32 sOff = normalize_positive_int(sBuf, intLen, &sLen, &sNeedZero);
    if (rOff < 0 || sOff < 0)
    {
        DSecureZero(rBuf, sizeof(rBuf));
        DSecureZero(sBuf, sizeof(sBuf));
        return 0;
    }

    const DInt32 inner = 2 + rLen + 2 + sLen;
    if (inner > 255)
    {
        DSecureZero(rBuf, sizeof(rBuf));
        DSecureZero(sBuf, sizeof(sBuf));
        return 0;
    }

    DInt32 pos = 0;
    out[pos++] = 0x30u;
    if (inner < 0x80)
    {
        out[pos++] = (DByte)inner;
    }
    else
    {
        out[pos++] = 0x81u;
        out[pos++] = (DByte)inner;
    }

    out[pos++] = 0x02u;
    out[pos++] = (DByte)rLen;
    if (rNeedZero) out[pos++] = 0x00u;
    for (DInt32 i = rOff; i < intLen; i++)
        out[pos++] = rBuf[i];

    out[pos++] = 0x02u;
    out[pos++] = (DByte)sLen;
    if (sNeedZero) out[pos++] = 0x00u;
    for (DInt32 i = sOff; i < intLen; i++)
        out[pos++] = sBuf[i];

    DSecureZero(rBuf, sizeof(rBuf));
    DSecureZero(sBuf, sizeof(sBuf));
    return pos;
}

DInt32 DECDSADER::EncodeRaw(const DByte* raw, DInt32 scalarLen, DByte* out)
{
    if (out == NULL || scalarLen <= 0 || scalarLen > 124) return 0;
    if (raw == NULL) return 0;
    return Encode(raw, raw + scalarLen, scalarLen, out);
}

DInt32 DECDSADER::Encode64(const DByte raw[64], DByte out[DECDSA_DER_MAX_P256])
{
    if (out == NULL) return 0;
    if (raw == NULL)
    {
        DMemZero(out, DECDSA_DER_MAX_P256);
        return 0;
    }
    return Encode(raw, raw + 32, 32, out);
}

DInt32 DECDSADER::Encode48(const DByte raw[96], DByte out[DECDSA_DER_MAX_P384])
{
    if (out == NULL) return 0;
    if (raw == NULL)
    {
        DMemZero(out, DECDSA_DER_MAX_P384);
        return 0;
    }
    return Encode(raw, raw + 48, 48, out);
}

DInt32 DECDSADER::Encode96(const DByte raw[96], DByte out[DECDSA_DER_MAX_P384])
{
    return Encode48(raw, out);
}

DInt32 DECDSADER::Encode66(const DByte raw[132], DByte out[DECDSA_DER_MAX_P521])
{
    if (out == NULL) return 0;
    if (raw == NULL)
    {
        DMemZero(out, DECDSA_DER_MAX_P521);
        return 0;
    }
    return Encode(raw, raw + 66, 66, out);
}

DInt32 DECDSADER::Encode132(const DByte raw[132], DByte out[DECDSA_DER_MAX_P521])
{
    return Encode66(raw, out);
}

DBool DECDSADER::Decode(const DByte* der, DInt32 derLen, DByte* r, DByte* s, DInt32 intLen)
{
    if (der == NULL || r == NULL || s == NULL || intLen <= 0 || intLen > 124)
    {
        if (r != NULL && intLen > 0 && intLen <= 124) DMemZero(r, intLen);
        if (s != NULL && intLen > 0 && intLen <= 124) DMemZero(s, intLen);
        return false;
    }

    auto failClosed = [&]() -> DBool
    {
        DMemZero(r, intLen);
        DMemZero(s, intLen);
        return false;
    };

    if (derLen < 8) return failClosed();

    DInt32 pos = 0;
    if (der[pos++] != 0x30u) return failClosed();
    DInt32 seqLen = der[pos++];
    if ((seqLen & 0x80) != 0)
    {
        if (seqLen != 0x81) return failClosed();
        if (pos >= derLen) return failClosed();
        seqLen = der[pos++];
        if (seqLen < 0x80) return failClosed();
    }
    if (pos + seqLen != derLen) return failClosed();

    // Parse r INTEGER (strictly positive: reject negative, non-minimal 0x00, and zero 02 01 00)
    if (pos >= derLen || der[pos++] != 0x02u) return failClosed();
    if (pos >= derLen) return failClosed();
    const DInt32 rLen = der[pos++];
    if (rLen <= 0 || rLen > 127 || pos + rLen > derLen) return failClosed();
    const DInt32 rStart = pos;
    pos += rLen;

    if ((der[rStart] & 0x80u) != 0) return failClosed();
    if (rLen == 1 && der[rStart] == 0x00u) return failClosed();
    if (rLen > 1 && der[rStart] == 0x00u && (der[rStart + 1] & 0x80u) == 0) return failClosed();

    // Parse s INTEGER (strictly positive + exact end of SEQUENCE)
    if (pos >= derLen || der[pos++] != 0x02u) return failClosed();
    if (pos >= derLen) return failClosed();
    const DInt32 sLen = der[pos++];
    if (sLen <= 0 || sLen > 127 || pos + sLen != derLen) return failClosed();
    const DInt32 sStart = pos;

    if ((der[sStart] & 0x80u) != 0) return failClosed();
    if (sLen == 1 && der[sStart] == 0x00u) return failClosed();
    if (sLen > 1 && der[sStart] == 0x00u && (der[sStart + 1] & 0x80u) == 0) return failClosed();

    DInt32 rEffStart = rStart;
    DInt32 rEffLen = rLen;
    if (rLen > 1 && der[rStart] == 0x00u)
    {
        rEffStart++;
        rEffLen--;
    }

    DInt32 sEffStart = sStart;
    DInt32 sEffLen = sLen;
    if (sLen > 1 && der[sStart] == 0x00u)
    {
        sEffStart++;
        sEffLen--;
    }

    if (rEffLen > intLen || sEffLen > intLen) return failClosed();

    DByte rBuf[128] = { 0 };
    DByte sBuf[128] = { 0 };
    DMemCopy(rBuf + (intLen - rEffLen), rEffLen, der + rEffStart, rEffLen);
    DMemCopy(sBuf + (intLen - sEffLen), sEffLen, der + sEffStart, sEffLen);

    if (DSecureCompare::IsZero(rBuf, intLen) || DSecureCompare::IsZero(sBuf, intLen)) return failClosed();

    DMemCopy(r, intLen, rBuf, intLen);
    DMemCopy(s, intLen, sBuf, intLen);
    DSecureZero(rBuf, sizeof(rBuf));
    DSecureZero(sBuf, sizeof(sBuf));
    return true;
}

DBool DECDSADER::DecodeRaw(const DByte* der, DInt32 derLen, DInt32 scalarLen, DByte* rawOut)
{
    if (rawOut == NULL || scalarLen <= 0 || scalarLen > 124) return false;
    if (der == NULL)
    {
        DMemZero(rawOut, scalarLen * 2);
        return false;
    }
    return Decode(der, derLen, rawOut, rawOut + scalarLen, scalarLen);
}

DBool DECDSADER::Decode64(const DByte* der, DInt32 derLen, DByte raw[64])
{
    return DecodeRaw(der, derLen, 32, raw);
}

DBool DECDSADER::Decode48(const DByte* der, DInt32 derLen, DByte raw[96])
{
    return DecodeRaw(der, derLen, 48, raw);
}

DBool DECDSADER::Decode96(const DByte* der, DInt32 derLen, DByte raw[96])
{
    return DecodeRaw(der, derLen, 48, raw);
}

DBool DECDSADER::Decode66(const DByte* der, DInt32 derLen, DByte raw[132])
{
    return DecodeRaw(der, derLen, 66, raw);
}

DBool DECDSADER::Decode132(const DByte* der, DInt32 derLen, DByte raw[132])
{
    return DecodeRaw(der, derLen, 66, raw);
}

DBuffer DECDSADER::Encode(const DBuffer& rawSig, DInt32 scalarLen)
{
    if (scalarLen <= 0 || scalarLen > 124 || rawSig.GetSize() != (DUInt32)(scalarLen * 2)) return DBuffer();
    DByte tmp[DECDSA_DER_MAX(124)];
    const DInt32 n = EncodeRaw(rawSig.GetBuf(), scalarLen, tmp);
    if (n <= 0) return DBuffer();
    return DBuffer(tmp, (DUInt32)n);
}

DBuffer DECDSADER::Decode(const DBuffer& der, DInt32 scalarLen)
{
    if (scalarLen <= 0 || scalarLen > 124 || der.GetSize() == 0) return DBuffer();
    DBuffer raw((DUInt32)(scalarLen * 2));
    if (raw.GetSize() != (DUInt32)(scalarLen * 2)) return DBuffer();
    if (!DecodeRaw(der.GetBuf(), der.GetSize(), scalarLen, raw.GetBuf())) return DBuffer();
    return raw;
}
