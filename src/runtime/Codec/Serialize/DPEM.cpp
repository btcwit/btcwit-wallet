//
//  DPEM.cpp
//
//  PEM encode / decode (RFC 7468).
//

#include "DPEM.h"
#include "Base/DStdLib.h"

namespace
{

static const DChar B64_TABLE[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static DInt32 b64_char_to_val(DChar c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static DInt32 strLen(const DChar* s)
{
    DInt32 n = 0;
    while (s && s[n])
        n++;
    return n;
}

static DBool matchAt(const DChar* hay, DInt32 hayLen, DInt32 pos, const DChar* needle, DInt32 needleLen)
{
    if (pos < 0 || needleLen < 0 || needleLen > hayLen || pos > hayLen - needleLen) return false;
    for (DInt32 k = 0; k < needleLen; k++)
    {
        if (hay[pos + k] != needle[k]) return false;
    }
    return true;
}

static DBool isValidLabel(const DChar* label, DInt32 lLen)
{
    if (lLen <= 0 || lLen > 64) return false;
    for (DInt32 k = 0; k < lLen; k++)
    {
        DChar c = label[k];
        if (c < 0x20 || c > 0x7E || c == '-') return false;
    }
    return true;
}

}  // namespace

DInt32 DPEM::EncodedMaxSize(const DChar* label, DInt32 derLen)
{
    if (!label || derLen < 0 || derLen > 0x3FFFFFFF) return -1;
    DInt32 lLen = strLen(label);
    if (!isValidLabel(label, lLen)) return -1;
    DInt64 b64Len = (((DInt64)derLen + 2) / 3) * 4;
    DInt64 nLines = (b64Len + 63) / 64;
    DInt64 b64WithNl = b64Len + nLines;
    DInt64 hdr = 11 + (DInt64)lLen + 5 + 1;
    DInt64 ftr = 9 + (DInt64)lLen + 5 + 1;
    DInt64 total = hdr + b64WithNl + ftr + 8;
    if (total > D_INT_MAX) return -1;
    return (DInt32)total;
}

DInt32 DPEM::Encode(const DChar* label, const DByte* der, DInt32 derLen, DChar* out, DInt32 outCap)
{
    if (!label || !der || !out || derLen < 0 || derLen > 0x3FFFFFFF || outCap <= 0) return -1;
    DInt32 lLen = strLen(label);
    if (!isValidLabel(label, lLen)) return -1;

    DInt32 maxSz = EncodedMaxSize(label, derLen);
    if (maxSz < 0 || outCap < maxSz) return -1;

    DInt32 pos = 0;

    // Header
    const DChar* hdrPrefix = "-----BEGIN ";
    for (DInt32 i = 0; hdrPrefix[i]; i++)
        out[pos++] = hdrPrefix[i];
    for (DInt32 i = 0; i < lLen; i++)
        out[pos++] = label[i];
    const DChar* dashes = "-----";
    for (DInt32 i = 0; dashes[i]; i++)
        out[pos++] = dashes[i];
    out[pos++] = '\n';

    // Base64 encode in 4-char groups, line wrap every 64 chars
    DInt32 colCount = 0;
    DInt32 i = 0;

    auto emit_b64 = [&](DChar c)
    {
        out[pos++] = c;
        colCount++;
        if (colCount == 64)
        {
            out[pos++] = '\n';
            colCount = 0;
        }
    };

    while (i + 3 <= derLen)
    {
        DUInt32 v = ((DUInt32)der[i] << 16) | ((DUInt32)der[i + 1] << 8) | der[i + 2];
        emit_b64(B64_TABLE[(v >> 18) & 0x3F]);
        emit_b64(B64_TABLE[(v >> 12) & 0x3F]);
        emit_b64(B64_TABLE[(v >> 6) & 0x3F]);
        emit_b64(B64_TABLE[(v) & 0x3F]);
        i += 3;
    }
    DInt32 rem = derLen - i;
    if (rem == 1)
    {
        DUInt32 v = (DUInt32)der[i] << 16;
        emit_b64(B64_TABLE[(v >> 18) & 0x3F]);
        emit_b64(B64_TABLE[(v >> 12) & 0x3F]);
        emit_b64('=');
        emit_b64('=');
    }
    else if (rem == 2)
    {
        DUInt32 v = ((DUInt32)der[i] << 16) | ((DUInt32)der[i + 1] << 8);
        emit_b64(B64_TABLE[(v >> 18) & 0x3F]);
        emit_b64(B64_TABLE[(v >> 12) & 0x3F]);
        emit_b64(B64_TABLE[(v >> 6) & 0x3F]);
        emit_b64('=');
    }
    if (colCount != 0) out[pos++] = '\n';

    // Footer
    const DChar* ftrPrefix = "-----END ";
    for (DInt32 j = 0; ftrPrefix[j]; j++)
        out[pos++] = ftrPrefix[j];
    for (DInt32 j = 0; j < lLen; j++)
        out[pos++] = label[j];
    for (DInt32 j = 0; dashes[j]; j++)
        out[pos++] = dashes[j];
    out[pos++] = '\n';

    return pos;
}

DInt32 DPEM::Decode(const DChar* pem, DInt32 pemLen, const DChar* expectedLabel, DByte* der, DInt32 derCap)
{
    if (!pem || !der || pemLen < 0 || derCap < 0) return -1;

    const DChar* BEGIN_MK = "-----BEGIN ";
    const DChar* END_MK = "-----END ";
    const DChar* DASHES = "-----";
    DInt32 BEGIN_LEN = 11;
    DInt32 END_LEN = 9;

    // 1. Find -----BEGIN
    DInt32 i = 0;
    while (i < pemLen && !matchAt(pem, pemLen, i, BEGIN_MK, BEGIN_LEN))
        i++;
    if (i >= pemLen) return -1;
    i += BEGIN_LEN;

    // 2. Read label until -----
    DInt32 labelStart = i;
    while (i < pemLen && !matchAt(pem, pemLen, i, DASHES, 5))
        i++;
    if (i >= pemLen) return -1;
    DInt32 labelLen = i - labelStart;
    i += 5;

    if (!isValidLabel(pem + labelStart, labelLen)) return -1;

    if (expectedLabel)
    {
        DInt32 expLen = strLen(expectedLabel);
        if (expLen != labelLen) return -1;
        for (DInt32 k = 0; k < labelLen; k++)
        {
            if (pem[labelStart + k] != expectedLabel[k]) return -1;
        }
    }

    // 3. Parse base64 until -----END
    DInt32 quad[4];
    DInt32 quadCount = 0;
    DInt32 padCount = 0;
    DInt32 outPos = 0;
    auto failDecode = [&]() -> DInt32
    {
        DSecureZero(quad, sizeof(quad));
        if (der != NULL && outPos > 0) DSecureZero(der, (DSizeT)outPos);
        return -1;
    };

    while (i < pemLen)
    {
        if (matchAt(pem, pemLen, i, END_MK, END_LEN)) break;
        DChar c = pem[i++];
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        if (c == '=')
        {
            if (quadCount < 2 || quadCount > 3) return failDecode();  // padding only after 2/3 chars
            quad[quadCount++] = -1;
            padCount++;
        }
        else
        {
            if (padCount > 0) return failDecode();
            DInt32 v = b64_char_to_val(c);
            if (v < 0) return failDecode();
            quad[quadCount++] = v;
        }

        if (quadCount == 4)
        {
            DUInt32 buf = 0;
            for (DInt32 k = 0; k < 4; k++)
            {
                DInt32 vv = (quad[k] >= 0) ? quad[k] : 0;
                buf = (buf << 6) | (DUInt32)vv;
            }
            DInt32 nBytes = 3 - padCount;
            if (nBytes < 1 || outPos > derCap - nBytes)
            {
                DSecureZero(&buf, sizeof(buf));
                return failDecode();
            }
            // RFC 7468 §5.3 / RFC 4648 §3.5: verify unused padding bits are zero
            if ((padCount == 1 && ((buf >> 6) & 0x03) != 0) || (padCount == 2 && ((buf >> 12) & 0x0F) != 0))
            {
                DSecureZero(&buf, sizeof(buf));
                return failDecode();
            }

            if (nBytes >= 1) der[outPos++] = (DByte)((buf >> 16) & 0xFF);
            if (nBytes >= 2) der[outPos++] = (DByte)((buf >> 8) & 0xFF);
            if (nBytes >= 3) der[outPos++] = (DByte)(buf & 0xFF);
            DSecureZero(&buf, sizeof(buf));
            quadCount = 0;
            // After pad, no more chars allowed (we'll error on next non-ws)
        }
    }

    DSecureZero(quad, sizeof(quad));
    if (quadCount != 0) return failDecode();
    if (i >= pemLen || !matchAt(pem, pemLen, i, END_MK, END_LEN)) return failDecode();

    // Optional: verify END label matches
    DInt32 endLabelStart = i + END_LEN;
    DInt32 j = endLabelStart;
    while (j < pemLen && !matchAt(pem, pemLen, j, DASHES, 5))
        j++;
    if (j >= pemLen) return failDecode();
    DInt32 endLabelLen = j - endLabelStart;
    if (endLabelLen != labelLen) return failDecode();
    for (DInt32 k = 0; k < labelLen; k++)
    {
        if (pem[endLabelStart + k] != pem[labelStart + k]) return failDecode();
    }

    return outPos;
}
