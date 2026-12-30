//
//  DUTF16.cpp — Minimal UTF-16 / UCS-4 helpers (UTF-8 native runtime)
//

#include "DUTF16.h"

DInt32 DUTF16::GetUCS2CharCount(DCWStr pWStr, DUInt32 nStrLen)
{
    if (pWStr == NULL || nStrLen == 0) return 0;
    DUInt32 i = 0;
    while (i < nStrLen && pWStr[i] != 0)
        ++i;
    return (DInt32)i;
}

DInt32 DUTF16::GetUTF16CharCount(DCWStr pWStr, DUInt32 nStrLen)
{
    if (pWStr == NULL || nStrLen == 0) return 0;
    DUInt32 i = 0;
    DInt32 count = 0;
    while (i < nStrLen && pWStr[i] != 0)
    {
        const DUInt16 w = (DUInt16)pWStr[i];
        if (w >= 0xD800u && w <= 0xDBFFu && (i + 1) < nStrLen)
        {
            const DUInt16 w2 = (DUInt16)pWStr[i + 1];
            if (w2 >= 0xDC00u && w2 <= 0xDFFFu)
            {
                i += 2;
                ++count;
                continue;
            }
        }
        ++i;
        ++count;
    }
    return count;
}

DUInt32* DUTF16::UTF16ToUCS4(const DWChar* pUTF16Str, DUInt32 nUnitLen, DUInt32* pDest, DUInt32 nDestCap)
{
    if (pUTF16Str == NULL || pDest == NULL || nUnitLen == 0 || nDestCap == 0) return pDest;
    DUInt32 i = 0;
    DUInt32 out = 0;
    while (i < nUnitLen && out < nDestCap)
    {
        const DUInt16 w = (DUInt16)pUTF16Str[i++];
        if (w >= 0xD800u && w <= 0xDBFFu)
        {
            if (i < nUnitLen)
            {
                const DUInt16 w2 = (DUInt16)pUTF16Str[i];
                if (w2 >= 0xDC00u && w2 <= 0xDFFFu)
                {
                    ++i;
                    pDest[out++] = 0x10000u + (((DUInt32)(w - 0xD800u) << 10) | (DUInt32)(w2 - 0xDC00u));
                    continue;
                }
            }
            pDest[out++] = 0xFFFDu;
        }
        else if (w >= 0xDC00u && w <= 0xDFFFu)
        {
            pDest[out++] = 0xFFFDu;
        }
        else
        {
            pDest[out++] = (DUInt32)w;
        }
    }
    return pDest + out;
}

DWChar* DUTF16::UCS4ToUTF16(const DUInt32* pUCS4Str, DUInt32 nCount, DWChar* pDest, DUInt32 nDestCap)
{
    if (pUCS4Str == NULL || pDest == NULL || nCount == 0 || nDestCap == 0) return pDest;
    DUInt32 out = 0;
    for (DUInt32 i = 0; i < nCount && out < nDestCap; ++i)
    {
        DUInt32 cp = pUCS4Str[i];
        if (cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) cp = 0xFFFDu;
        if (cp <= 0xFFFFu)
        {
            pDest[out++] = (DWChar)cp;
        }
        else
        {
            if (out + 2 > nDestCap) break;
            cp -= 0x10000u;
            pDest[out++] = (DWChar)(0xD800u | (cp >> 10));
            pDest[out++] = (DWChar)(0xDC00u | (cp & 0x3FFu));
        }
    }
    return pDest + out;
}

DBool DUTF16::IsTextUCS2(const DVoid* pUnicodeStr, DUInt32 nStrLen)
{
    if (pUnicodeStr == NULL || nStrLen < 2u || (nStrLen & 1u) != 0u) return false;
    const DByte* b = (const DByte*)pUnicodeStr;
    const DBool leBom = (b[0] == 0xFFu && b[1] == 0xFEu);
    const DBool beBom = (b[0] == 0xFEu && b[1] == 0xFFu);
    if (leBom || beBom)
    {
        for (DUInt32 off = 2u; off < nStrLen; off += 2u)
        {
            const DUInt16 w = leBom ? (DUInt16)((DUInt16)b[off] | ((DUInt16)b[off + 1] << 8))
                                    : (DUInt16)(((DUInt16)b[off] << 8) | (DUInt16)b[off + 1]);
            if (w >= 0xD800u && w <= 0xDBFFu)
            {
                if (off + 2u >= nStrLen) return false;
                off += 2u;
                const DUInt16 w2 = leBom ? (DUInt16)((DUInt16)b[off] | ((DUInt16)b[off + 1] << 8))
                                         : (DUInt16)(((DUInt16)b[off] << 8) | (DUInt16)b[off + 1]);
                if (w2 < 0xDC00u || w2 > 0xDFFFu) return false;
            }
            else if (w >= 0xDC00u && w <= 0xDFFFu)
            {
                return false;
            }
        }
        return true;
    }
    // Without BOM: accept little-endian UTF-16 pure ASCII only
    for (DUInt32 off = 0; off < nStrLen; off += 2u)
    {
        if (b[off + 1] != 0u || b[off] == 0u || b[off] > 0x7Fu) return false;
    }
    return true;
}
