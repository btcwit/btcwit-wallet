//
//  DUTF16.h — Minimal UTF-16 / UCS-4 helpers (UTF-8 native runtime, no legacy CJK codepage tables)
//
#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

class DAPI DUTF16
{
public:
    static DInt32 GetUCS2CharCount(DCWStr pWStr, DUInt32 nStrLen);
    static DInt32 GetUTF16CharCount(DCWStr pWStr, DUInt32 nStrLen);
    static DInt32 GetUTF16CodePointCount(DCWStr pWStr, DUInt32 nStrLen)
    {
        return GetUTF16CharCount(pWStr, nStrLen);
    }

    static DUInt32* UTF16ToUCS4(const DWChar* pUTF16Str, DUInt32 nUnitLen, DUInt32* pDest, DUInt32 nDestCap);
    static DWChar* UCS4ToUTF16(const DUInt32* pUCS4Str, DUInt32 nCount, DWChar* pDest, DUInt32 nDestCap);
    static DBool IsTextUCS2(const DVoid* pUnicodeStr, DUInt32 nStrLen);

    D_DISALLOW_ALL_DEFAULT(DUTF16)
};
