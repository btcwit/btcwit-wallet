//
//  DUTF8.cpp
//
//  Created by BTCWit Contributors on 03/18/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#include "DUTF8.h"
#include "Base/DUnicodeNorm.h"

#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define D_UTF8_ASAN_ACTIVE 1
#endif
#endif
#if (defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)) && !defined(D_UTF8_ASAN_ACTIVE)
#define D_UTF8_ASAN_ACTIVE 1
#endif

#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <emmintrin.h>
#define D_UTF8_HAS_SSE2 1
#elif defined(__aarch64__) || defined(_M_ARM64) || defined(_M_ARM64EC)
#include <arm_neon.h>
#define D_UTF8_HAS_NEON 1
#endif

////////////////////////////////////////////////////////////////////
//
// RFC 3629
// https://tools.ietf.org/html/rfc3629
// Ken Thompson 1992
// 0000 ~ 007F	0~7		0XXXXXXX 1
// 0080 ~ 07FF	8~11	110XXXXX 10XXXXXX 2
// 0800 ~ FFFF	12~16	1110XXXX 10XXXXXX 10XXXXXX 3		   for Basic
//
// 10000~1FFFFF	17~21	11110XXX 10XXXXXX 10XXXXXX 10XXXXXX 4  for Unicode 6.1
// Unicode6.1 0~10FFFF
//
// For UCS-4
// 200000~3FFFFFF 22~26 111110XX 10XXXXXX 10XXXXXX 10XXXXXX 10XXXXXX 5
// 4000000~7FFFFFFF 27~31 1111110X 10XXXXXX 10XXXXXX 10XXXXXX 10XXXXXX 10XXXXXX 6
//

// 前置声明: 这两个 file-static 定义在文件靠后 (挨着 isUTF8), 但 UTF8ToUTF16 等在前面就要用 (台账 §5.6)。
static DUInt32 _Utf8SeqLen(const DByte* p, DUInt32 avail);
static DUInt32 _Utf8NextCp(const DByte* p, DUInt32 avail, DUInt32* outCp);

static DUInt64 _UTF8Length16U64(const DUInt16* pUnicode, DSizeT uBufSize, DSizeT* pOutElems = NULL)
{
    if (pUnicode == NULL || uBufSize == 0)
    {
        if (pOutElems) *pOutElems = 0;
        return 0;
    }
    DUInt64 nCount = 0;
    DSizeT maxElems = uBufSize / 2;
    DSizeT i = 0;
    for (; i < maxElems; ++i)
    {
        DUInt16 c = pUnicode[i];
        if (c == 0) break;
        if (c <= 0x7F)
            nCount += 1;
        else if (c <= 0x7FF)
            nCount += 2;
        else
            nCount += 3;
    }
    if (pOutElems) *pOutElems = i;
    return nCount;
}

static DUInt64 _UTF8Length32U64(const DUInt32* pUnicode6, DSizeT uBufSize)
{
    if (pUnicode6 == NULL || uBufSize == 0) return 0;
    DUInt64 nCount = 0;
    DSizeT maxElems = uBufSize / 4;
    for (DSizeT i = 0; i < maxElems; ++i)
    {
        DUInt32 c = pUnicode6[i];
        if (c == 0) break;
        if (c <= 0x7F)
            nCount += 1;
        else if (c <= 0x7FF)
            nCount += 2;
        else if (c >= 0xD800 && c <= 0xDFFF)
            continue;  // RFC 3629: UTF-16 surrogates are ill-formed scalar values
        else if (c <= 0xFFFF)
            nCount += 3;
        else if (c <= 0x10FFFF)
            nCount += 4;
        // > U+10FFFF: rejected per RFC 3629 (0 bytes)
    }
    return nCount;
}

DSizeT DUTF8::UTF8Length16Ex(const DUInt16* pUnicode, DSizeT uBufSize)
{
    DUInt64 n = _UTF8Length16U64(pUnicode, uBufSize);
    const DUInt64 kMaxSizeT = (DUInt64)(~(DSizeT)0);
    return (n > kMaxSizeT) ? (DSizeT)kMaxSizeT : (DSizeT)n;
}

DUInt32 DUTF8::UTF8Length16(const DUInt16* pUnicode, DUInt32 uBufSize)
{
    DUInt64 n = _UTF8Length16U64(pUnicode, (DSizeT)uBufSize);
    return (n > (DUInt64)D_UINT_MAX) ? D_UINT_MAX : (DUInt32)n;
}

DSizeT DUTF8::UTF8Length32Ex(const DUInt32* pUnicode6, DSizeT uBufSize)
{
    DUInt64 n = _UTF8Length32U64(pUnicode6, uBufSize);
    const DUInt64 kMaxSizeT = (DUInt64)(~(DSizeT)0);
    return (n > kMaxSizeT) ? (DSizeT)kMaxSizeT : (DSizeT)n;
}

DUInt32 DUTF8::UTF8Length32(const DUInt32* pUnicode6, DUInt32 uBufSize)
{
    DUInt64 n = _UTF8Length32U64(pUnicode6, (DSizeT)uBufSize);
    return (n > (DUInt64)D_UINT_MAX) ? D_UINT_MAX : (DUInt32)n;
}

DStringA DUTF8::UCS2ToUTF8(const DUInt16* pUnicode, DUInt32 uBufSize)
{
    DStringA strRet;
    if (pUnicode == NULL || uBufSize == 0) return strRet;
    // 用 64 位无符号累加防止大输入在 DUInt32 上溢出回绕后击穿 D_INT_MAX - 1 守卫。
    DSizeT actualElems = 0;
    DUInt64 cap64 = _UTF8Length16U64(pUnicode, (DSizeT)uBufSize, &actualElems);
    if (cap64 == 0) return strRet;
    if (cap64 > (DUInt64)(D_INT_MAX - 1) || strRet.GetBufferSetLength((DInt32)cap64) == NULL) return DStringA();
    DByte* pStrDest = (DByte*)strRet.GetStr();
    DByte* p0 = pStrDest;
    DUInt32 maxElems = (DUInt32)actualElems;
    DUInt32 i = 0;

#if defined(D_UTF8_HAS_SSE2)
    const __m128i vZero = _mm_setzero_si128();
    const __m128i vHiMask = _mm_set1_epi16((short)-128);
#endif

    while (i < maxElems)
    {
#if defined(D_UTF8_HAS_SSE2)
        if (maxElems - i >= 16)
        {
            __m128i w0 = _mm_loadu_si128((const __m128i*)(pUnicode + i));
            __m128i w1 = _mm_loadu_si128((const __m128i*)(pUnicode + i + 8));
            __m128i hiBits = _mm_and_si128(_mm_or_si128(w0, w1), vHiMask);
            if (_mm_movemask_epi8(_mm_cmpeq_epi16(hiBits, vZero)) == 0xFFFF)
            {
                __m128i packed = _mm_packus_epi16(w0, w1);
                if (_mm_movemask_epi8(_mm_cmpeq_epi8(packed, vZero)) == 0)
                {
                    _mm_storeu_si128((__m128i*)pStrDest, packed);
                    pStrDest += 16;
                    i += 16;
                    continue;
                }
            }
        }
#elif defined(D_UTF8_HAS_NEON)
        if (maxElems - i >= 16)
        {
            uint16x8_t w0 = vld1q_u16((const uint16_t*)(pUnicode + i));
            uint16x8_t w1 = vld1q_u16((const uint16_t*)(pUnicode + i + 8));
            if (vmaxvq_u16(vorrq_u16(w0, w1)) <= 0x7Fu && vminvq_u16(vminq_u16(w0, w1)) != 0u)
            {
                uint8x16_t packed = vcombine_u8(vmovn_u16(w0), vmovn_u16(w1));
                vst1q_u8(pStrDest, packed);
                pStrDest += 16;
                i += 16;
                continue;
            }
        }
#endif
        DUInt16 c = pUnicode[i];
        if (c == 0) break;
        if (c <= 0x7F)  // ASCII 快路径
        {
            *pStrDest++ = (DByte)c;
            i++;
            continue;
        }
        DUInt32 cp;
        if (c >= 0xD800 && c <= 0xDBFF && i + 1 < maxElems && pUnicode[i + 1] >= 0xDC00 && pUnicode[i + 1] <= 0xDFFF)
        {
            cp = 0x10000 + (((DUInt32)(c - 0xD800)) << 10) + (pUnicode[i + 1] - 0xDC00);  // 合法代理对
            i += 2;
        }
        else if (c >= 0xD800 && c <= 0xDFFF)
        {
            cp = 0xFFFD;  // 孤立代理 (高无低 / 低在前)
            i += 1;
        }
        else
        {
            cp = c;
            i += 1;
        }
        pStrDest += UTF8Encode32(cp, pStrDest);  // cp <= 0x10FFFF, 出 1..4 字节
    }
    strRet.GetBufferSetLength((DInt32)(pStrDest - p0));  // 按实际写入长度 trim (代理对预留 6 用 4)
    return strRet;
}

DString DUTF8::UTF8ToUCS2(const DByte* pUTF8Str, DUInt32 uBufSize)
{
    return UTF8ToUTF16(pUTF8Str, uBufSize);
}

DString DUTF8::UTF8ToUTF16(const DByte* pUTF8Str, DUInt32 uBufSize)
{
    DString strRet;
    if (pUTF8Str == NULL || uBufSize == 0) return strRet;

    if (uBufSize > (DUInt32)D_INT_MAX - 1) return strRet;
    DWChar* pDest = strRet.GetBufferSetLength((DInt32)uBufSize);
    if (pDest == NULL) return strRet;

    DUInt32 nOut = 0;
    DUInt32 nPos = 0;

#if defined(D_UTF8_HAS_SSE2)
    const __m128i vZero = _mm_setzero_si128();
#endif

    while (nPos < uBufSize)
    {
#if defined(D_UTF8_HAS_SSE2) && defined(D_LITTLE_ENDIAN)
        if (uBufSize - nPos >= 16)
        {
            __m128i v = _mm_loadu_si128((const __m128i*)(pUTF8Str + nPos));
            if (_mm_movemask_epi8(v) == 0 && _mm_movemask_epi8(_mm_cmpeq_epi8(v, vZero)) == 0)
            {
                __m128i lo = _mm_unpacklo_epi8(v, vZero);
                __m128i hi = _mm_unpackhi_epi8(v, vZero);
                _mm_storeu_si128((__m128i*)(pDest + nOut), lo);
                _mm_storeu_si128((__m128i*)(pDest + nOut + 8), hi);
                nPos += 16;
                nOut += 16;
                continue;
            }
        }
#elif defined(D_UTF8_HAS_NEON)
        if (uBufSize - nPos >= 16)
        {
            uint8x16_t v = vld1q_u8(pUTF8Str + nPos);
            if (vmaxvq_u8(v) < 0x80u && vminvq_u8(v) != 0u)
            {
                uint16x8_t lo = vmovl_u8(vget_low_u8(v));
                uint16x8_t hi = vmovl_u8(vget_high_u8(v));
                vst1q_u16((uint16_t*)(pDest + nOut), lo);
                vst1q_u16((uint16_t*)(pDest + nOut + 8), hi);
                nPos += 16;
                nOut += 16;
                continue;
            }
        }
#endif
        if (pUTF8Str[nPos] == 0) break;
        if (pUTF8Str[nPos] < 0x80)
        {
            pDest[nOut++] = (DWChar)pUTF8Str[nPos++];
            continue;
        }
        DUInt32 c = 0;
        DUInt32 adv = _Utf8NextCp(pUTF8Str + nPos, uBufSize - nPos, &c);
        if (c >= 0x10000)
        {
            DUInt32 v = c - 0x10000;
            pDest[nOut++] = (DWChar)(0xD800 + (v >> 10));
            pDest[nOut++] = (DWChar)(0xDC00 + (v & 0x3FF));
        }
        else
        {
            pDest[nOut++] = (DWChar)c;
        }
        nPos += adv;
    }
    strRet.GetBufferSetLength((DInt32)nOut);
    return strRet;
}

DStringA DUTF8::UCS4ToUTF8(const DUInt32* pUnicode61, DUInt32 uBufSize)
{
    DStringA strRet;
    DUInt64 nCount64 = _UTF8Length32U64(pUnicode61, (DSizeT)uBufSize);
    if (nCount64 > 0)
    {
        if (nCount64 > (DUInt64)(D_INT_MAX - 1) || strRet.GetBufferSetLength((DInt32)nCount64) == NULL)
            return DStringA();
        DByte* pStrDest = (DByte*)strRet.GetStr();
        DByte* pStart = pStrDest;
        const DUInt32* pStrSrc = pUnicode61;
        DUInt32 maxElems = uBufSize / 4;
        for (DUInt32 i = 0; i < maxElems; ++i)
        {
            DUInt32 c = pStrSrc[i];
            if (c == 0) break;
            DUInt32 nLen = UTF8Encode32(c, pStrDest);
            pStrDest += nLen;
        }
        strRet.GetBufferSetLength((DInt32)(pStrDest - pStart));
    }
    return strRet;
}

DUInt32* DUTF8::UTF8ToUCS4(const DByte* pUTF8Str, DUInt32 uBufSize, DUInt32* pDest, DUInt32 nDestCap)
{
    // 整串 UTF-8 → UCS-4. 镜像 UTF8ToUCS2, 但每码点出 1 个 DUInt32 (含 supplementary
    // plane, 不像 UCS-2 受 surrogate 限制)。返回写入终点 (调用方按 end - pDest 计数)。
    if (pUTF8Str == NULL || pDest == NULL || uBufSize == 0 || nDestCap == 0) return pDest;
    DUInt32 nPos = 0;
    DUInt32 nIndex = 0;
    // 同时按 uBufSize / nDestCap 设界; nCharLen==0 (非法 lead) break 防死循环;
    // 截断的多字节序列 (跨过 uBufSize) 不解。
    while (nPos < uBufSize && pUTF8Str[nPos] != 0 && nIndex < nDestCap)
    {
        DByte b = pUTF8Str[nPos];
        // ASCII 快路径
        if (b < 0x80)
        {
            pDest[nIndex++] = (DUInt32)b;
            nPos++;
            continue;
        }
        // 同 UTF8ToUTF16: 先按 RFC 3629 校验良构性 (拒掉 overlong / 代理区 / > U+10FFFF / 截断), 再解码。
        DUInt32 nCharLen = _Utf8SeqLen(pUTF8Str + nPos, uBufSize - nPos);
        if (nCharLen == 0) break;
        DUInt32 c = 0;
        UTF8Decode32(pUTF8Str + nPos, &c);
        pDest[nIndex++] = c;
        nPos += nCharLen;
    }
    return pDest + nIndex;
}

DUInt32 DUTF8::UTF8Encode16(DUInt16 c, DByte* pStr)
{
    if (pStr == NULL) return 0;
    if (c <= 0x7F)
    {
        *pStr = (DByte)c;
        return 1;
    }
    else if (c >= 0x80 && c <= 0x7FF)
    {
        *pStr = ((DByte)(c >> 6)) | 0xC0;
        *(pStr + 1) = ((DByte)(c & 0x3F)) | 0x80;
        return 2;
    }
    else if (c >= 0xD800 && c <= 0xDFFF)  //UTF-16 Surrogate Codec
    {
        *pStr = 0xEF;
        *(pStr + 1) = 0xBF;
        *(pStr + 2) = 0xBD;
        return 3;
    }
    else
    {
        *pStr = ((DByte)(c >> 12)) | 0xE0;
        *(pStr + 1) = ((DByte)((c & 0xFC0) >> 6)) | 0x80;
        *(pStr + 2) = ((DByte)(c & 0x3F)) | 0x80;
        return 3;
    }
}

DUInt32 DUTF8::UTF8Encode32(DUInt32 c, DByte* pStr)
{
    if (pStr == NULL) return 0;
    if (c <= 0x7F)
    {
        // 包含 U+0000 → 1 字节 0x00, 返 1
        *pStr = (DByte)c;
        return 1;
    }
    else if (c <= 0x7FF)
    {
        pStr[0] = (DByte)((c >> 6) | 0xC0u);
        pStr[1] = (DByte)((c & 0x3Fu) | 0x80u);
        return 2;
    }
    else if (c >= 0xD800 && c <= 0xDFFF)
    {
        // RFC 3629: 拒绝 UTF-16 代理区码点
        *pStr = 0;
        return 0;
    }
    else if (c <= 0xFFFF)
    {
        pStr[0] = (DByte)((c >> 12) | 0xE0u);
        pStr[1] = (DByte)(((c >> 6) & 0x3Fu) | 0x80u);
        pStr[2] = (DByte)((c & 0x3Fu) | 0x80u);
        return 3;
    }
    else if (c <= 0x10FFFF)
    {
        pStr[0] = (DByte)((c >> 18) | 0xF0u);
        pStr[1] = (DByte)(((c >> 12) & 0x3Fu) | 0x80u);
        pStr[2] = (DByte)(((c >> 6) & 0x3Fu) | 0x80u);
        pStr[3] = (DByte)((c & 0x3Fu) | 0x80u);
        return 4;
    }
    *pStr = 0;
    return 0;
}

DUInt32 DUTF8::UTF8Decode16(const DByte* pUTF8Str, DSizeT uAvail, DUInt16* c)
{
    if (pUTF8Str == NULL || uAvail == 0)
    {
        if (c) *c = 0;
        return 0;
    }
    DByte b0 = pUTF8Str[0];
    if (b0 <= 0x7F)
    {
        if (c) *c = (DUInt16)b0;
        return 1;
    }
    if (b0 < 0xC2 || b0 > 0xEF)
    {
        if (c) *c = 0;
        return 0;
    }
    if (b0 <= 0xDF)
    {
        if (uAvail < 2)
        {
            if (c) *c = 0;
            return 0;
        }
        DByte b1 = pUTF8Str[1];
        if ((b1 & 0xC0u) != 0x80u)
        {
            if (c) *c = 0;
            return 0;
        }
        if (c) *c = (DUInt16)(((DUInt16)(b0 & 0x1Fu) << 6) | (DUInt16)(b1 & 0x3Fu));
        return 2;
    }
    // 0xE0..0xEF (3-byte BMP)
    if (uAvail < 2)
    {
        if (c) *c = 0;
        return 0;
    }
    DByte lo = (b0 == 0xE0) ? 0xA0 : 0x80;
    DByte hi = (b0 == 0xED) ? 0x9F : 0xBF;
    DByte b1 = pUTF8Str[1];
    if (b1 < lo || b1 > hi || uAvail < 3)
    {
        if (c) *c = 0;
        return 0;
    }
    DByte b2 = pUTF8Str[2];
    if ((b2 & 0xC0u) != 0x80u)
    {
        if (c) *c = 0;
        return 0;
    }
    if (c) *c = (DUInt16)(((DUInt16)(b0 & 0x0Fu) << 12) | ((DUInt16)(b1 & 0x3Fu) << 6) | (DUInt16)(b2 & 0x3Fu));
    return 3;
}

DUInt32 DUTF8::UTF8Decode16(const DByte* pUTF8Str, DUInt16* c)
{
    // 逐字节短路校验: 绝不在验证前序字节非 0 且满足 Table 3-7 前偷读后续字节!
    return UTF8Decode16(pUTF8Str, (DSizeT)4, c);
}

DUInt32 DUTF8::UTF8Decode32(const DByte* pUTF8Str, DSizeT uAvail, DUInt32* c)
{
    if (pUTF8Str == NULL || uAvail == 0)
    {
        if (c) *c = 0;
        return 0;
    }
    DByte b0 = pUTF8Str[0];
    if (b0 <= 0x7F)
    {
        if (c) *c = (DUInt32)b0;
        return 1;
    }
    if (b0 < 0xC2 || b0 > 0xF4)
    {
        if (c) *c = 0;
        return 0;
    }
    if (b0 <= 0xDF)
    {
        if (uAvail < 2)
        {
            if (c) *c = 0;
            return 0;
        }
        DByte b1 = pUTF8Str[1];
        if ((b1 & 0xC0u) != 0x80u)
        {
            if (c) *c = 0;
            return 0;
        }
        if (c) *c = ((DUInt32)(b0 & 0x1Fu) << 6) | (DUInt32)(b1 & 0x3Fu);
        return 2;
    }
    if (b0 <= 0xEF)
    {
        if (uAvail < 2)
        {
            if (c) *c = 0;
            return 0;
        }
        DByte lo = (b0 == 0xE0) ? 0xA0 : 0x80;
        DByte hi = (b0 == 0xED) ? 0x9F : 0xBF;
        DByte b1 = pUTF8Str[1];
        if (b1 < lo || b1 > hi || uAvail < 3)
        {
            if (c) *c = 0;
            return 0;
        }
        DByte b2 = pUTF8Str[2];
        if ((b2 & 0xC0u) != 0x80u)
        {
            if (c) *c = 0;
            return 0;
        }
        if (c) *c = ((DUInt32)(b0 & 0x0Fu) << 12) | ((DUInt32)(b1 & 0x3Fu) << 6) | (DUInt32)(b2 & 0x3Fu);
        return 3;
    }
    // 0xF0..0xF4 (4-byte supplementary plane)
    if (uAvail < 2)
    {
        if (c) *c = 0;
        return 0;
    }
    DByte lo = (b0 == 0xF0) ? 0x90 : 0x80;
    DByte hi = (b0 == 0xF4) ? 0x8F : 0xBF;
    DByte b1 = pUTF8Str[1];
    if (b1 < lo || b1 > hi || uAvail < 3)
    {
        if (c) *c = 0;
        return 0;
    }
    DByte b2 = pUTF8Str[2];
    if ((b2 & 0xC0u) != 0x80u || uAvail < 4)
    {
        if (c) *c = 0;
        return 0;
    }
    DByte b3 = pUTF8Str[3];
    if ((b3 & 0xC0u) != 0x80u)
    {
        if (c) *c = 0;
        return 0;
    }
    if (c)
    {
        *c = ((DUInt32)(b0 & 0x07u) << 18) | ((DUInt32)(b1 & 0x3Fu) << 12) | ((DUInt32)(b2 & 0x3Fu) << 6) |
             (DUInt32)(b3 & 0x3Fu);
    }
    return 4;
}

DUInt32 DUTF8::UTF8Decode32(const DByte* pUTF8Str, DUInt32* c)
{
    // 逐字节短路校验: 先验 b0, 再读 b1 验非零续字节区间, 再读 b2, 再读 b3 —— 绝不越过 '\0' 偷读!
    return UTF8Decode32(pUTF8Str, (DSizeT)4, c);
}

// UTF-8 lead-byte -> 序列长度查表 (优化): 取代每码点的位掩码 if 阶梯, O(1) 无分支。
// 与原位掩码判定逐字节等价: 0x00-0x7F=1, 0x80-0xBF=续字节(0), 0xC0-0xDF=2,
// 0xE0-0xEF=3, 0xF0-0xF7=4, 0xF8-0xFB=5, 0xFC-0xFD=6, 0xFE-0xFF=非法(0)。
static const DByte kUTF8LeadLen[256] = {
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 0, 0
};

DUInt32 DUTF8::isUTF8Lead16(DByte c)
{
    DUInt32 len = kUTF8LeadLen[c];
    return (len <= 3) ? len : 0;  // 16-bit 路径不接受 4/5/6 字节序列
}

DUInt32 DUTF8::isUTF8Lead32(DByte c)
{
    return kUTF8LeadLen[c];
}

DBool DUTF8::isUTF8Tail(DByte c)
{
    if ((c & 0xC0) == 0x80)
    {
        return true;
    }
    return false;
}

// 一个 UTF-8 序列是否良构 (Unicode 6.3 Table 3-7): 返回 1..4 = 良构且完整落在 avail 字节内;
// 0 = 非法首字节 / 截断 / overlong / 编码的代理 (U+D800..DFFF) / > U+10FFFF / 5-6 字节形式。
// 第二字节的合法区间依首字节而定 —— 这正是拒掉 overlong 与代理的地方 (只查 80..BF 配对拦不住):
//   E0 的第二字节必须 >= A0 (否则 overlong), ED 必须 <= 9F (否则落进代理区),
//   F0 必须 >= 90 (否则 overlong), F4 必须 <= 8F (否则 > U+10FFFF)。
static DUInt32 _Utf8SeqLen(const DByte* p, DUInt32 avail)
{
    if (avail == 0) return 0;
    DByte b0 = p[0];
    if (b0 <= 0x7F) return 1;
    if (b0 < 0xC2) return 0;  // 80..BF = 续字节; C0/C1 = 2 字节 overlong
    if (b0 <= 0xDF)
    {
        if (avail < 2 || (p[1] & 0xC0) != 0x80) return 0;
        return 2;
    }
    if (b0 <= 0xEF)
    {
        if (avail < 3) return 0;
        DByte lo = (b0 == 0xE0) ? 0xA0 : 0x80;
        DByte hi = (b0 == 0xED) ? 0x9F : 0xBF;
        if (p[1] < lo || p[1] > hi) return 0;
        if ((p[2] & 0xC0) != 0x80) return 0;
        return 3;
    }
    if (b0 <= 0xF4)
    {
        if (avail < 4) return 0;
        DByte lo = (b0 == 0xF0) ? 0x90 : 0x80;
        DByte hi = (b0 == 0xF4) ? 0x8F : 0xBF;
        if (p[1] < lo || p[1] > hi) return 0;
        if ((p[2] & 0xC0) != 0x80 || (p[3] & 0xC0) != 0x80) return 0;
        return 4;
    }
    return 0;  // F5..FF
}

// 解码一步: 从 p[0..avail) 读下一个码点。良构 → *outCp = 码点, 返消耗字节数 (1..4);
// 非法 → *outCp = 0xFFFD, 返该"极大非法子序列 (maximal subpart)"的字节数 (>=1) —— 与 Unicode 推荐的
// U+FFFD 替换 (Python bytes.decode('replace') 同款) 一致: 吃掉首字节 + 在各自允许区间内的后续字节,
// 碰到第一个不在区间内 / 缺失的字节就停。这样"坏一个字节"只丢那一小段, 而不是整串。
static DUInt32 _Utf8NextCp(const DByte* p, DUInt32 avail, DUInt32* outCp)
{
    DUInt32 n = _Utf8SeqLen(p, avail);
    if (n > 0)
    {
        DUInt32 c = 0;
        if (n == 1)
            c = p[0];
        else if (n == 2)
            c = ((DUInt32)(p[0] & 0x1F) << 6) | (DUInt32)(p[1] & 0x3F);
        else if (n == 3)
            c = ((DUInt32)(p[0] & 0x0F) << 12) | ((DUInt32)(p[1] & 0x3F) << 6) | (DUInt32)(p[2] & 0x3F);
        else
            c = ((DUInt32)(p[0] & 0x07) << 18) | ((DUInt32)(p[1] & 0x3F) << 12) | ((DUInt32)(p[2] & 0x3F) << 6) |
                (DUInt32)(p[3] & 0x3F);
        *outCp = c;
        return n;
    }
    *outCp = 0xFFFD;
    DByte b0 = p[0];
    DUInt32 L;
    DByte lo, hi;
    if (b0 >= 0xC2 && b0 <= 0xDF)
    {
        L = 2;
        lo = 0x80;
        hi = 0xBF;
    }
    else if (b0 >= 0xE0 && b0 <= 0xEF)
    {
        L = 3;
        lo = (b0 == 0xE0) ? 0xA0 : 0x80;
        hi = (b0 == 0xED) ? 0x9F : 0xBF;
    }
    else if (b0 >= 0xF0 && b0 <= 0xF4)
    {
        L = 4;
        lo = (b0 == 0xF0) ? 0x90 : 0x80;
        hi = (b0 == 0xF4) ? 0x8F : 0xBF;
    }
    else
    {
        return 1;  // 续字节 / C0/C1 / F5..FF: 单字节
    }
    DUInt32 k = 1;
    if (k < avail && p[k] >= lo && p[k] <= hi)
    {
        k++;
        while (k < L && k < avail && p[k] >= 0x80 && p[k] <= 0xBF)
            k++;
    }
    return k;
}

// ASCII 快路径: 从 pos 起一次吞 8 个"纯 ASCII 且非 NUL"的字节 (高位全 0 且无零字节), 返回跳过的字节数
// (8 的整倍数)。遇到非 ASCII / NUL / 不足 8 字节立即停, 由调用方的逐码点校验接手 —— 所以不改变任何
// 校验结论, 只把大段 ASCII 文本 (日志、JSON、源码) 从逐字节状态机变成每 8 字节一次判断。
// 前提 pos <= size。
[[maybe_unused]] static inline DUInt64 _Utf8Load64(const DByte* p)
{
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64) || defined(_M_ARM))
    return *(__unaligned const DUInt64*)p;
#elif defined(_MSC_VER)  // x86: 原生支持非对齐访问, __unaligned 触发 C4235
    return *(const DUInt64*)p;
#else
    DUInt64 v;
    __builtin_memcpy(&v, p, 8);
    return v;
#endif
}

// Unicode Table 3-7 无分支 DFA (Bjoern Hoehrmann): state=0 为合法接收态, state=12 为粘滞拒绝态。
static const DByte kUtf8Dfa[364] = {
    0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  9,
    9,  9,  9,  9,  9,  9,  9,  9,  9,  9,  9,  9,  9,  9,  9,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,
    7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  8,  8,  2,  2,  2,  2,  2,  2,  2,  2,  2,
    2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  10, 3,  3,  3,  3,  3,  3,  3,
    3,  3,  3,  3,  3,  4,  3,  3,  11, 6,  6,  6,  5,  8,  8,  8,  8,  8,  8,  8,  8,  8,  8,  8,

    0,  12, 24, 36, 60, 96, 84, 12, 12, 12, 48, 72, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 0,  12, 12, 12,
    12, 12, 0,  12, 0,  12, 12, 12, 24, 12, 12, 12, 12, 12, 24, 12, 24, 12, 12, 12, 12, 12, 12, 12, 12, 12, 24, 12, 12,
    12, 12, 12, 24, 12, 12, 12, 12, 12, 12, 12, 24, 12, 12, 12, 12, 12, 12, 12, 12, 12, 36, 12, 36, 12, 12, 12, 36, 12,
    12, 12, 12, 12, 36, 12, 36, 12, 12, 12, 36, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12
};

static D_FORCE_INLINE DUInt32 _Utf8DfaStep16(DUInt32 state, const DByte* p)
{
    state = kUtf8Dfa[256 + state + kUtf8Dfa[p[0]]];
    state = kUtf8Dfa[256 + state + kUtf8Dfa[p[1]]];
    state = kUtf8Dfa[256 + state + kUtf8Dfa[p[2]]];
    state = kUtf8Dfa[256 + state + kUtf8Dfa[p[3]]];
    state = kUtf8Dfa[256 + state + kUtf8Dfa[p[4]]];
    state = kUtf8Dfa[256 + state + kUtf8Dfa[p[5]]];
    state = kUtf8Dfa[256 + state + kUtf8Dfa[p[6]]];
    state = kUtf8Dfa[256 + state + kUtf8Dfa[p[7]]];
    state = kUtf8Dfa[256 + state + kUtf8Dfa[p[8]]];
    state = kUtf8Dfa[256 + state + kUtf8Dfa[p[9]]];
    state = kUtf8Dfa[256 + state + kUtf8Dfa[p[10]]];
    state = kUtf8Dfa[256 + state + kUtf8Dfa[p[11]]];
    state = kUtf8Dfa[256 + state + kUtf8Dfa[p[12]]];
    state = kUtf8Dfa[256 + state + kUtf8Dfa[p[13]]];
    state = kUtf8Dfa[256 + state + kUtf8Dfa[p[14]]];
    state = kUtf8Dfa[256 + state + kUtf8Dfa[p[15]]];
    return state;
}

static DUInt32 _Utf8SkipAscii(const DByte* p, DUInt32 pos, DUInt32 size)
{
    const DUInt32 start = pos;
#if !defined(D_UTF8_ASAN_ACTIVE)
#if defined(D_UTF8_HAS_SSE2)
    const __m128i vZero = _mm_setzero_si128();
    while (size - pos >= 16 && (((DSizeT)(p + pos)) & 4095u) <= 4096u - 16u)
    {
        __m128i v = _mm_loadu_si128((const __m128i*)(p + pos));
        if (_mm_movemask_epi8(v) != 0 || _mm_movemask_epi8(_mm_cmpeq_epi8(v, vZero)) != 0) break;
        pos += 16;
    }
#elif defined(D_UTF8_HAS_NEON)
    while (size - pos >= 16 && (((DSizeT)(p + pos)) & 4095u) <= 4096u - 16u)
    {
        uint8x16_t v = vld1q_u8(p + pos);
        if (vmaxvq_u8(v) >= 0x80u || vminvq_u8(v) == 0u) break;
        pos += 16;
    }
#endif
    while (size - pos >= 8 && (((DSizeT)(p + pos)) & 4095u) <= 4096u - 8u)
    {
        const DUInt64 v = _Utf8Load64(p + pos);
        if ((v & 0x8080808080808080ULL) != 0) break;                            // 含非 ASCII
        if (((v - 0x0101010101010101ULL) & 0x8080808080808080ULL) != 0) break;  // 含 NUL (此时无高位, 判定精确)
        pos += 8;
    }
#else
    (void)p;
    (void)size;
#endif
    return pos - start;
}

DBool DUTF8::isUTF8(const DByte* pUTF8Str, DUInt32 uSize)
{
    if (pUTF8Str == NULL) return false;
    DUInt32 nPos = 0;
    while (nPos < uSize && pUTF8Str[nPos] != 0)
    {
        DUInt32 n = _Utf8SeqLen(pUTF8Str + nPos, uSize - nPos);
        if (n == 0) return false;
        nPos += n;
        if (n == 1) nPos += _Utf8SkipAscii(pUTF8Str, nPos, uSize);
    }
    return true;
}

DBool DUTF8::isUTF8(const DByte* pUTF8Str, DInt32 nSize)
{
    if (pUTF8Str == NULL) return false;
    if (nSize <= 0) return nSize == 0;
    return isUTF8(pUTF8Str, (DUInt32)nSize);
}

DBool DUTF8::isUTF8(const DVoid* pBuffer, DSizeT size)
{
    if (pBuffer == NULL) return false;
    if (size == 0) return true;

    const DByte* p = (const DByte*)pBuffer;
    DSizeT pos = 0;
    DUInt32 state = 0;

    while (size - pos >= 16)
    {
#if defined(D_UTF8_HAS_SSE2)
        if (state == 0 && size - pos >= 32)
        {
            __m128i b0 = _mm_loadu_si128((const __m128i*)(p + pos));
            __m128i b1 = _mm_loadu_si128((const __m128i*)(p + pos + 16));
            if (_mm_movemask_epi8(_mm_or_si128(b0, b1)) == 0)
            {
                pos += 32;
                continue;
            }
        }
        __m128i v = _mm_loadu_si128((const __m128i*)(p + pos));
        if (state == 0 && _mm_movemask_epi8(v) == 0)
        {
            pos += 16;
            continue;
        }
#elif defined(D_UTF8_HAS_NEON)
        if (state == 0 && size - pos >= 32)
        {
            uint8x16_t b0 = vld1q_u8(p + pos);
            uint8x16_t b1 = vld1q_u8(p + pos + 16);
            if (vmaxvq_u8(vorrq_u8(b0, b1)) < 0x80u)
            {
                pos += 32;
                continue;
            }
        }
        uint8x16_t v = vld1q_u8(p + pos);
        if (state == 0 && vmaxvq_u8(v) < 0x80u)
        {
            pos += 16;
            continue;
        }
#else
        if (state == 0 && (_Utf8Load64(p + pos) & 0x8080808080808080ULL) == 0 &&
            (_Utf8Load64(p + pos + 8) & 0x8080808080808080ULL) == 0)
        {
            pos += 16;
            continue;
        }
#endif
        state = _Utf8DfaStep16(state, p + pos);
        if (state == 12) return false;
        pos += 16;
    }

    for (; pos < size; ++pos)
    {
        state = kUtf8Dfa[256 + state + kUtf8Dfa[p[pos]]];
    }
    return state == 0;
}

DBool DUTF8::isUTF8(DStringRefA str)
{
    if (str.GetLength() < 0) return false;
    if (str.GetStr() == NULL) return false;
    return isUTF8((const DVoid*)str.GetStr(), (DSizeT)str.GetLength());
}

DUInt32 DUTF8::GetUTF8CharCount(const DByte* pUTF8Str, DUInt32 uBufSize)
{
    if (pUTF8Str == NULL || uBufSize == 0) return 0;
    DUInt32 nCount = 0;
    DUInt32 nPos = 0;
    while (nPos < uBufSize && pUTF8Str[nPos] != 0)
    {
        DUInt32 n = _Utf8SeqLen(pUTF8Str + nPos, uBufSize - nPos);
        if (n == 0 || n > 3) return 0;
        nPos += n;
        nCount++;
        if (n == 1)
        {
            const DUInt32 k = _Utf8SkipAscii(pUTF8Str, nPos, uBufSize);
            nPos += k;
            nCount += k;
        }
    }
    return nCount;
}

DSizeT DUTF8::GetUTF8CharCount32Span(const DVoid* pBuffer, DSizeT size, DBool* pOutValid)
{
    if (pBuffer == NULL)
    {
        if (pOutValid) *pOutValid = false;
        return 0;
    }
    if (size == 0)
    {
        if (pOutValid) *pOutValid = true;
        return 0;
    }

    const DByte* p = (const DByte*)pBuffer;
    DSizeT pos = 0;
    DSizeT count = 0;
    DUInt32 state = 0;

#if defined(D_UTF8_HAS_SSE2)
    const __m128i vZero = _mm_setzero_si128();
    const __m128i vMinus65 = _mm_set1_epi8((char)-65);
    __m128i vAcc = _mm_setzero_si128();
    DUInt32 batch = 0;
    while (size - pos >= 16)
    {
        __m128i v = _mm_loadu_si128((const __m128i*)(p + pos));
        if (state == 0 && _mm_movemask_epi8(v) == 0)
        {
            count += 16;
            pos += 16;
            continue;
        }
        vAcc = _mm_sub_epi8(vAcc, _mm_cmpgt_epi8(v, vMinus65));
        if (++batch == 255u)
        {
            __m128i sad = _mm_sad_epu8(vAcc, vZero);
            count +=
                (DSizeT)(DUInt32)_mm_cvtsi128_si32(sad) + (DSizeT)(DUInt32)_mm_cvtsi128_si32(_mm_srli_si128(sad, 8));
            vAcc = _mm_setzero_si128();
            batch = 0;
        }
        state = _Utf8DfaStep16(state, p + pos);
        if (state == 12)
        {
            if (pOutValid) *pOutValid = false;
            return 0;
        }
        pos += 16;
    }
    if (batch > 0)
    {
        __m128i sad = _mm_sad_epu8(vAcc, vZero);
        count += (DSizeT)(DUInt32)_mm_cvtsi128_si32(sad) + (DSizeT)(DUInt32)_mm_cvtsi128_si32(_mm_srli_si128(sad, 8));
    }
#elif defined(D_UTF8_HAS_NEON)
    const int8x16_t vMinus64 = vdupq_n_s8(-64);
    const uint8x16_t vZero = vdupq_n_u8(0);
    while (size - pos >= 16)
    {
        uint8x16_t v = vld1q_u8(p + pos);
        if (state == 0 && vmaxvq_u8(v) < 0x80u)
        {
            count += 16;
            pos += 16;
            continue;
        }
        uint8x16_t isLead = vcgeq_s8(vreinterpretq_s8_u8(v), vMinus64);
        count += (DSizeT)vaddlvq_u8(vsubq_u8(vZero, isLead));
        state = _Utf8DfaStep16(state, p + pos);
        if (state == 12)
        {
            if (pOutValid) *pOutValid = false;
            return 0;
        }
        pos += 16;
    }
#endif

    for (; pos < size; ++pos)
    {
        DByte b = p[pos];
        if ((DInt8)b >= -64) count++;
        state = kUtf8Dfa[256 + state + kUtf8Dfa[b]];
        if (state == 12)
        {
            if (pOutValid) *pOutValid = false;
            return 0;
        }
    }

    if (state != 0)
    {
        if (pOutValid) *pOutValid = false;
        return 0;
    }
    if (pOutValid) *pOutValid = true;
    return count;
}

DUInt32 DUTF8::GetUTF8CharCount32(const DByte* pUTF8Str, DUInt32 uBufSize)
{
    if (pUTF8Str == NULL || uBufSize == 0) return 0;

    DUInt32 nCount = 0;
    DUInt32 nPos = 0;
    DUInt32 state = 0;

#if !defined(D_UTF8_ASAN_ACTIVE) && defined(D_UTF8_HAS_SSE2)
    const __m128i vZero = _mm_setzero_si128();
    const __m128i vMinus65 = _mm_set1_epi8((char)-65);
    __m128i vAcc = _mm_setzero_si128();
    DUInt32 batch = 0;
    while (uBufSize - nPos >= 16 && (((DSizeT)(pUTF8Str + nPos)) & 4095u) <= 4096u - 16u)
    {
        __m128i v = _mm_loadu_si128((const __m128i*)(pUTF8Str + nPos));
        if (_mm_movemask_epi8(_mm_cmpeq_epi8(v, vZero)) != 0) break;  // 含 NUL, 交尾循环停在 NUL 处
        if (state == 0 && _mm_movemask_epi8(v) == 0)
        {
            nCount += 16;
            nPos += 16;
            continue;
        }
        vAcc = _mm_sub_epi8(vAcc, _mm_cmpgt_epi8(v, vMinus65));
        if (++batch == 255u)
        {
            __m128i sad = _mm_sad_epu8(vAcc, vZero);
            nCount += (DUInt32)_mm_cvtsi128_si32(sad) + (DUInt32)_mm_cvtsi128_si32(_mm_srli_si128(sad, 8));
            vAcc = _mm_setzero_si128();
            batch = 0;
        }
        state = _Utf8DfaStep16(state, pUTF8Str + nPos);
        if (state == 12) return 0;
        nPos += 16;
    }
    if (batch > 0)
    {
        __m128i sad = _mm_sad_epu8(vAcc, vZero);
        nCount += (DUInt32)_mm_cvtsi128_si32(sad) + (DUInt32)_mm_cvtsi128_si32(_mm_srli_si128(sad, 8));
    }
#elif !defined(D_UTF8_ASAN_ACTIVE) && defined(D_UTF8_HAS_NEON)
    const int8x16_t vMinus64 = vdupq_n_s8(-64);
    const uint8x16_t vZero = vdupq_n_u8(0);
    while (uBufSize - nPos >= 16 && (((DSizeT)(pUTF8Str + nPos)) & 4095u) <= 4096u - 16u)
    {
        uint8x16_t v = vld1q_u8(pUTF8Str + nPos);
        if (vminvq_u8(v) == 0u) break;
        if (state == 0 && vmaxvq_u8(v) < 0x80u)
        {
            nCount += 16;
            nPos += 16;
            continue;
        }
        uint8x16_t isLead = vcgeq_s8(vreinterpretq_s8_u8(v), vMinus64);
        nCount += (DUInt32)vaddlvq_u8(vsubq_u8(vZero, isLead));
        state = _Utf8DfaStep16(state, pUTF8Str + nPos);
        if (state == 12) return 0;
        nPos += 16;
    }
#endif

    for (; nPos < uBufSize && pUTF8Str[nPos] != 0; ++nPos)
    {
        DByte b = pUTF8Str[nPos];
        if ((DInt8)b >= -64) nCount++;
        state = kUtf8Dfa[256 + state + kUtf8Dfa[b]];
        if (state == 12) return 0;
    }
    return (state == 0) ? nCount : 0u;
}

//End with \0 — 按 WHATWG 最大合法前缀前进, 残缺首字节后绝不吞食紧邻的合法 ASCII/首字节
DByte* DUTF8::UTF8CharNext(DByte* pUTF8Str)
{
    if (pUTF8Str == NULL || *pUTF8Str == 0) return pUTF8Str;
    DByte b0 = pUTF8Str[0];
    if (b0 <= 0x7F) return pUTF8Str + 1;
    if ((b0 & 0xC0u) == 0x80u)
    {
        DByte* p = pUTF8Str + 1;
        while ((*p & 0xC0u) == 0x80u)
            p++;
        return p;
    }
    if (b0 >= 0xC2 && b0 <= 0xDF)
    {
        return ((pUTF8Str[1] & 0xC0u) == 0x80u) ? (pUTF8Str + 2) : (pUTF8Str + 1);
    }
    if (b0 >= 0xE0 && b0 <= 0xEF)
    {
        DByte lo = (b0 == 0xE0) ? 0xA0 : 0x80;
        DByte hi = (b0 == 0xED) ? 0x9F : 0xBF;
        if (pUTF8Str[1] < lo || pUTF8Str[1] > hi) return pUTF8Str + 1;
        return ((pUTF8Str[2] & 0xC0u) == 0x80u) ? (pUTF8Str + 3) : (pUTF8Str + 2);
    }
    if (b0 >= 0xF0 && b0 <= 0xF4)
    {
        DByte lo = (b0 == 0xF0) ? 0x90 : 0x80;
        DByte hi = (b0 == 0xF4) ? 0x8F : 0xBF;
        if (pUTF8Str[1] < lo || pUTF8Str[1] > hi) return pUTF8Str + 1;
        if ((pUTF8Str[2] & 0xC0u) != 0x80u) return pUTF8Str + 2;
        return ((pUTF8Str[3] & 0xC0u) == 0x80u) ? (pUTF8Str + 4) : (pUTF8Str + 3);
    }
    return pUTF8Str + 1;
}

DByte* DUTF8::UTF8CharPrev(DByte* pUTF8Str, DByte* pBegin)
{
    if (pUTF8Str <= pBegin) return pUTF8Str;
    DByte* pStr = pUTF8Str - 1;
    DByte c = *pStr;
    DUInt32 nLen = DUTF8::isUTF8Lead32(c);
    // 条件是 pStr > pBegin 而不是 >= (2026-09 Base review §2.7): 用 >= 时, pStr 已经
    // 等于 pBegin 还会再 pStr-- 走到 pBegin-1 并解引用 —— 既是越界读, 指针本身退到
    // 数组起点之前也是 UB。整串都是续字节时, 现在停在 pBegin。
    while (nLen == 0 && pStr > pBegin)
    {
        pStr--;
        c = *pStr;
        nLen = DUTF8::isUTF8Lead32(c);
    }
    return pStr;
}

DInt32 DUTF8::UTF8DecodeBounded(const DByte* p, DInt32 maxLen, DUInt32* outCp)
{
    if (p == NULL || maxLen <= 0)
    {
        if (outCp) *outCp = 0;
        return 0;
    }
    DByte b0 = p[0];
    if (b0 < 0x80)
    {
        if (outCp) *outCp = b0;
        return 1;
    }
    if ((b0 & 0xE0) == 0xC0 && maxLen >= 2 && (p[1] & 0xC0) == 0x80)
    {
        DUInt32 cp = ((DUInt32)(b0 & 0x1F) << 6) | (DUInt32)(p[1] & 0x3F);
        if (cp >= 0x80)
        {
            if (outCp) *outCp = cp;
            return 2;
        }
    }
    if ((b0 & 0xF0) == 0xE0 && maxLen >= 3 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80)
    {
        DUInt32 cp = ((DUInt32)(b0 & 0x0F) << 12) | ((DUInt32)(p[1] & 0x3F) << 6) | (DUInt32)(p[2] & 0x3F);
        if (cp >= 0x800 && (cp < 0xD800 || cp > 0xDFFF))
        {
            if (outCp) *outCp = cp;
            return 3;
        }
    }
    if ((b0 & 0xF8) == 0xF0 && maxLen >= 4 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80)
    {
        DUInt32 cp = ((DUInt32)(b0 & 0x07) << 18) | ((DUInt32)(p[1] & 0x3F) << 12) | ((DUInt32)(p[2] & 0x3F) << 6) |
                     (DUInt32)(p[3] & 0x3F);
        if (cp >= 0x10000 && cp <= 0x10FFFF)
        {
            if (outCp) *outCp = cp;
            return 4;
        }
    }
    if (outCp) *outCp = 0xFFFD;  // 非法 / 截断: 跳 1 字节
    return 1;
}

DUInt32 DUTF8::UTF8DecodeStrict(const DByte* p, DUInt32 avail, DUInt32* outCp)
{
    if (p == NULL) return 0;
    DUInt32 n = _Utf8SeqLen(p, avail);  // 0 = 非法 / 截断 (只看 avail 以内的字节, 不越界)
    if (n == 0) return 0;
    DUInt32 cp = 0;
    _Utf8NextCp(p, avail, &cp);
    if (outCp) *outCp = cp;
    return n;
}

DUInt32 DUTF8::CopyTruncated(DChar* dst, DInt32 cap, DCStr src)
{
    if (dst == NULL || cap <= 0) return 0;
    DUInt32 limit = (DUInt32)cap - 1;  // 留一个字节给 NUL
    DUInt32 n = 0;
    if (src != NULL)
    {
        while (n < limit && src[n] != 0)
            n++;
        // 没拷完 (src[n] 不是结尾) 而截断点是续字节 = 正切在一个多字节序列中间: 退回到这个序列的首字节之前
        if (src[n] != 0)
        {
            while (n > 0 && isUTF8Tail((DByte)src[n]))
                n--;
        }
        for (DUInt32 i = 0; i < n; i++)
            dst[i] = src[i];
    }
    dst[n] = 0;
    return n;
}

// ----------------------------------------------------------------------------
// UAX #29 扩展字形簇 (Extended Grapheme Cluster) 边界 (GB1..GB999, 台账 §2.19)
// ----------------------------------------------------------------------------

namespace
{
enum _DGcbClass
{
    kGcbOther = 0,
    kGcbCR,
    kGcbLF,
    kGcbControl,
    kGcbExtend,
    kGcbZWJ,
    kGcbRI,
    kGcbPrepend,
    kGcbSpacingMark,
    kGcbL,
    kGcbV,
    kGcbT,
    kGcbLV,
    kGcbLVT
};

static DBool _IsExtendedPictographic(DUInt32 cp)
{
    if (cp < 0x00A9) return false;
    if (cp == 0x00A9 || cp == 0x00AE || cp == 0x203C || cp == 0x2049 || cp == 0x2122 || cp == 0x2139) return true;
    if ((cp >= 0x2194 && cp <= 0x2199) || (cp >= 0x21A9 && cp <= 0x21AA)) return true;
    if ((cp >= 0x231A && cp <= 0x231B) || cp == 0x2328 || cp == 0x23CF || (cp >= 0x23E9 && cp <= 0x23F3) ||
        (cp >= 0x23F8 && cp <= 0x23FA) || cp == 0x24C2 || (cp >= 0x25AA && cp <= 0x25AB) || cp == 0x25B6 ||
        cp == 0x25C0 || (cp >= 0x25FB && cp <= 0x25FE))
        return true;
    if (cp >= 0x2600 && cp <= 0x27BF) return true;
    if ((cp >= 0x2934 && cp <= 0x2935) || (cp >= 0x2B05 && cp <= 0x2B07) || (cp >= 0x2B1B && cp <= 0x2B1C) ||
        cp == 0x2B50 || cp == 0x2B55 || cp == 0x3030 || cp == 0x303D || cp == 0x3297 || cp == 0x3299)
        return true;
    if (cp >= 0x1F000 && cp <= 0x1FAFF)
    {
        if (cp >= 0x1F1E6 && cp <= 0x1F1FF) return false;  // Regional_Indicator
        if (cp >= 0x1F3FB && cp <= 0x1F3FF) return false;  // Emoji_Modifier (GCB=Extend)
        return true;
    }
    return false;
}

static _DGcbClass _GcbClass(DUInt32 cp)
{
    if (cp == 0x000D) return kGcbCR;
    if (cp == 0x000A) return kGcbLF;
    if (cp < 0x0020 || (cp >= 0x007F && cp <= 0x009F)) return kGcbControl;
    if (cp < 0x007F) return kGcbOther;  // ASCII 可见字符快路径

    if (cp == 0x200D) return kGcbZWJ;
    if (cp >= 0x1F1E6 && cp <= 0x1F1FF) return kGcbRI;

    // Hangul Jamo & Syllables (GB6..GB8)
    if ((cp >= 0x1100 && cp <= 0x115F) || (cp >= 0xA960 && cp <= 0xA97C)) return kGcbL;
    if ((cp >= 0x1160 && cp <= 0x11A7) || (cp >= 0xD7B0 && cp <= 0xD7C6)) return kGcbV;
    if ((cp >= 0x11A8 && cp <= 0x11FF) || (cp >= 0xD7CB && cp <= 0xD7FB)) return kGcbT;
    if (cp >= 0xAC00 && cp <= 0xD7A3) return ((cp - 0xAC00) % 28 == 0) ? kGcbLV : kGcbLVT;

    // Control / Format (GB4..GB5)
    if (cp == 0x00AD || cp == 0x061C || cp == 0x180E || cp == 0x200B || (cp >= 0x200E && cp <= 0x200F) ||
        (cp >= 0x2028 && cp <= 0x202E) || (cp >= 0x2060 && cp <= 0x206F) || cp == 0xFEFF ||
        (cp >= 0xFFF0 && cp <= 0xFFFB) || (cp >= 0x1BCA0 && cp <= 0x1BCA3) || (cp >= 0x1D173 && cp <= 0x1D17A) ||
        (cp >= 0xE0000 && cp <= 0xE001F) || (cp >= 0xE0080 && cp <= 0xE00FF))
        return kGcbControl;

    // Prepend (GB9b)
    if ((cp >= 0x0600 && cp <= 0x0605) || cp == 0x06DD || cp == 0x070F || (cp >= 0x0890 && cp <= 0x0891) ||
        cp == 0x08E2 || cp == 0x0D4E || cp == 0x110BD || cp == 0x110CD || (cp >= 0x111C2 && cp <= 0x111C3) ||
        cp == 0x1193F || cp == 0x11941 || cp == 0x11A3A || (cp >= 0x11A84 && cp <= 0x11A89) || cp == 0x11D46 ||
        cp == 0x11F02)
        return kGcbPrepend;

    // Extend (GB9): 所有非零规范组合类 (Mn/Mc) + 零组合类附加符/变体选择符/肤色修饰/键帽外框/Tag
    if (DUnicodeNorm::CombiningClass(cp) != 0) return kGcbExtend;
    if (cp == 0x200C || (cp >= 0x0300 && cp <= 0x036F) || (cp >= 0x0483 && cp <= 0x0489) ||
        (cp >= 0x0591 && cp <= 0x05BD) || cp == 0x05BF || (cp >= 0x05C1 && cp <= 0x05C2) ||
        (cp >= 0x05C4 && cp <= 0x05C5) || cp == 0x05C7 || (cp >= 0x0610 && cp <= 0x061A) ||
        (cp >= 0x064B && cp <= 0x065F) || cp == 0x0670 || (cp >= 0x06D6 && cp <= 0x06DC) ||
        (cp >= 0x06DF && cp <= 0x06E4) || (cp >= 0x06E7 && cp <= 0x06E8) || (cp >= 0x06EA && cp <= 0x06ED) ||
        cp == 0x0711 || (cp >= 0x0730 && cp <= 0x074A) || (cp >= 0x07A6 && cp <= 0x07B0) ||
        (cp >= 0x07EB && cp <= 0x07F3) || cp == 0x07FD || (cp >= 0x0816 && cp <= 0x0819) ||
        (cp >= 0x081B && cp <= 0x0823) || (cp >= 0x0825 && cp <= 0x0827) || (cp >= 0x0829 && cp <= 0x082D) ||
        (cp >= 0x0859 && cp <= 0x085B) || (cp >= 0x0898 && cp <= 0x089F) || (cp >= 0x08CA && cp <= 0x0902) ||
        cp == 0x093A || cp == 0x093C || (cp >= 0x0941 && cp <= 0x0948) || cp == 0x094D ||
        (cp >= 0x0951 && cp <= 0x0957) || (cp >= 0x0962 && cp <= 0x0963) || cp == 0x0981 || cp == 0x09BC ||
        cp == 0x09BE || (cp >= 0x09C1 && cp <= 0x09C4) || cp == 0x09CD || cp == 0x09D7 ||
        (cp >= 0x09E2 && cp <= 0x09E3) || cp == 0x09FE || (cp >= 0x0E31 && cp <= 0x0E31) ||
        (cp >= 0x0E34 && cp <= 0x0E3A) || (cp >= 0x0E47 && cp <= 0x0E4E) || cp == 0x0EB1 ||
        (cp >= 0x0EB4 && cp <= 0x0EBC) || (cp >= 0x0EC8 && cp <= 0x0ECE) || (cp >= 0x180B && cp <= 0x180D) ||
        cp == 0x180F || (cp >= 0x1AB0 && cp <= 0x1ACE) || (cp >= 0x1DC0 && cp <= 0x1DFF) ||
        (cp >= 0x20D0 && cp <= 0x20FF) || (cp >= 0x2DE0 && cp <= 0x2DFF) || (cp >= 0x302A && cp <= 0x302F) ||
        (cp >= 0x3099 && cp <= 0x309A) || (cp >= 0xA66F && cp <= 0xA67D) || (cp >= 0xFE00 && cp <= 0xFE0F) ||
        (cp >= 0xFE20 && cp <= 0xFE2F) || (cp >= 0xFF9E && cp <= 0xFF9F) || (cp >= 0x1F3FB && cp <= 0x1F3FF) ||
        (cp >= 0xE0020 && cp <= 0xE007F) || (cp >= 0xE0100 && cp <= 0xE01EF))
        return kGcbExtend;

    // SpacingMark (GB9a)
    if (cp == 0x0903 || cp == 0x093B || (cp >= 0x093E && cp <= 0x0940) || (cp >= 0x0949 && cp <= 0x094C) ||
        (cp >= 0x094E && cp <= 0x094F) || (cp >= 0x0982 && cp <= 0x0983) || (cp >= 0x09BF && cp <= 0x09C0) ||
        (cp >= 0x09C7 && cp <= 0x09C8) || (cp >= 0x09CB && cp <= 0x09CC) || cp == 0x0E33 || cp == 0x0EB3)
        return kGcbSpacingMark;

    return kGcbOther;
}

static DBool _CanContinueCluster(_DGcbClass prevGcb, _DGcbClass nextGcb, DBool afterExtPicZwj, DBool nextExtPic,
                                 DInt32 riCount)
{
    // GB3: CR × LF
    if (prevGcb == kGcbCR && nextGcb == kGcbLF) return true;
    // GB4..GB5: (Control | CR | LF) ÷  且  ÷ (Control | CR | LF)
    if (prevGcb == kGcbCR || prevGcb == kGcbLF || prevGcb == kGcbControl) return false;
    if (nextGcb == kGcbCR || nextGcb == kGcbLF || nextGcb == kGcbControl) return false;
    // GB6: L × (L | V | LV | LVT)
    if (prevGcb == kGcbL && (nextGcb == kGcbL || nextGcb == kGcbV || nextGcb == kGcbLV || nextGcb == kGcbLVT))
        return true;
    // GB7: (LV | V) × (V | T)
    if ((prevGcb == kGcbLV || prevGcb == kGcbV) && (nextGcb == kGcbV || nextGcb == kGcbT)) return true;
    // GB8: (LVT | T) × T
    if ((prevGcb == kGcbLVT || prevGcb == kGcbT) && nextGcb == kGcbT) return true;
    // GB9: × (Extend | ZWJ)
    if (nextGcb == kGcbExtend || nextGcb == kGcbZWJ) return true;
    // GB9a: × SpacingMark
    if (nextGcb == kGcbSpacingMark) return true;
    // GB9b: Prepend ×
    if (prevGcb == kGcbPrepend) return true;
    // GB11: \p{Extended_Pictographic} Extend* ZWJ × \p{Extended_Pictographic}
    if (afterExtPicZwj && nextExtPic) return true;
    // GB12..GB13: Regional_Indicator 成对结合 (奇数个 RI 后接 RI 才连, 第 3 个重起新对)
    if (prevGcb == kGcbRI && nextGcb == kGcbRI && (riCount % 2 == 1)) return true;
    // GB999: Any ÷ Any
    return false;
}

// 从字节偏移 pos (0 < pos <= n) 往前退一个良构码点 (或 1 个非法字节), 返回其起始偏移。
static DInt32 _PrevCodePointStart(const DByte* p, DInt32 pos, DInt32 n, DUInt32* outCp, DBool* outValid)
{
    for (DInt32 k = 1; k <= 4 && k <= pos; ++k)
    {
        DInt32 cand = pos - k;
        if ((p[cand] & 0xC0) == 0x80) continue;
        DUInt32 cp = 0;
        DUInt32 step = DUTF8::UTF8DecodeStrict(p + cand, (DUInt32)(n - cand), &cp);
        if (step == (DUInt32)k)
        {
            if (outCp) *outCp = cp;
            if (outValid) *outValid = true;
            return cand;
        }
        break;
    }
    if (outCp) *outCp = 0xFFFD;
    if (outValid) *outValid = false;
    return pos - 1;
}
}  // namespace

DInt32 DUTF8::GraphemeNext(const DByte* p, DInt32 i, DInt32 n)
{
    if (p == NULL || n <= 0) return 0;
    if (i < 0) i = 0;
    if (i >= n) return n;

    DUInt32 cp = 0;
    DUInt32 step = UTF8DecodeStrict(p + i, (DUInt32)(n - i), &cp);
    if (step == 0) return i + 1;  // 非法字节单步前进 1 字节, 不吞相邻字节

    DInt32 cur = i + (DInt32)step;
    _DGcbClass prevGcb = _GcbClass(cp);
    if (prevGcb == kGcbCR)
    {
        if (cur < n && p[cur] == 0x0A) return cur + 1;  // GB3: CR × LF
        return cur;
    }
    if (prevGcb == kGcbLF || prevGcb == kGcbControl) return cur;  // GB4

    DBool extPicSeq = _IsExtendedPictographic(cp);
    DBool afterExtPicZwj = false;
    DInt32 riCount = 0;
    if (prevGcb == kGcbRI)
    {
        riCount = 1;
        DInt32 scan = i;
        while (scan > 0)
        {
            DUInt32 bCp = 0;
            DBool bValid = false;
            DInt32 prevScan = _PrevCodePointStart(p, scan, n, &bCp, &bValid);
            if (!bValid || _GcbClass(bCp) != kGcbRI) break;
            riCount++;
            scan = prevScan;
        }
    }

    while (cur < n)
    {
        DUInt32 nextCp = 0;
        DUInt32 nextStep = UTF8DecodeStrict(p + cur, (DUInt32)(n - cur), &nextCp);
        if (nextStep == 0) break;  // 下一个是坏字节: 在此断开

        _DGcbClass nextGcb = _GcbClass(nextCp);
        DBool nextExtPic = _IsExtendedPictographic(nextCp);
        if (!_CanContinueCluster(prevGcb, nextGcb, afterExtPicZwj, nextExtPic, riCount)) break;

        cur += (DInt32)nextStep;
        if (nextGcb == kGcbExtend)
        {
            afterExtPicZwj = false;
        }
        else if (nextGcb == kGcbZWJ)
        {
            afterExtPicZwj = extPicSeq;
            extPicSeq = false;
        }
        else
        {
            extPicSeq = nextExtPic;
            afterExtPicZwj = false;
        }
        riCount = (nextGcb == kGcbRI) ? (riCount + 1) : 0;
        prevGcb = nextGcb;
    }
    return cur;
}

DInt32 DUTF8::GraphemePrev(const DByte* p, DInt32 i, DInt32 n)
{
    if (p == NULL || n <= 0 || i <= 0) return 0;
    if (i > n) i = n;

    // 若 i 落在一个良构多字节序列内部 (非码点边界), 先退到该码点起点再找它所在的簇起点。
    DInt32 anchor = i;
    for (DInt32 k = 1; k <= 3 && k <= anchor; ++k)
    {
        if ((p[anchor - k] & 0xC0) != 0x80)
        {
            DUInt32 dummy = 0;
            DUInt32 len = UTF8DecodeStrict(p + anchor - k, (DUInt32)(n - (anchor - k)), &dummy);
            if (len > (DUInt32)k) anchor -= k;
            break;
        }
    }
    if (anchor < i)
    {
        // i 原本在多字节字符内部: anchor 所在的簇就覆盖 i, 改找覆盖 i 的簇起点 (即 <= anchor 的簇边界)
        i = anchor + 1;
    }

    // 往前回退到必为簇边界的安全起点 pos (< i):
    // 当 pos 处的码点 curCp 不是 (Extend | ZWJ | SpacingMark | LF), 且其前一个码点 prevCp 是普通基底
    // (kGcbOther 且非 Extended_Pictographic) 或 Control/LF/非法字节时, prevCp ÷ curCp 恒成立。
    DUInt32 curCp = 0;
    DBool curValid = false;
    DInt32 pos = _PrevCodePointStart(p, i, n, &curCp, &curValid);
    while (pos > 0)
    {
        if (!curValid) break;  // 非法字节自身独立成簇, pos 必是边界
        _DGcbClass curGcb = _GcbClass(curCp);
        if (curGcb == kGcbControl) break;

        DUInt32 prevCp = 0;
        DBool prevValid = false;
        DInt32 prevPos = _PrevCodePointStart(p, pos, n, &prevCp, &prevValid);
        if (!prevValid) break;  // 前一个是坏字节: 在 pos 必断开

        _DGcbClass prevGcb = _GcbClass(prevCp);
        if (prevGcb == kGcbControl || prevGcb == kGcbLF) break;  // GB4: (Control | LF) ÷
        if (prevGcb == kGcbOther && !_IsExtendedPictographic(prevCp) && curGcb != kGcbExtend && curGcb != kGcbZWJ &&
            curGcb != kGcbSpacingMark && curGcb != kGcbLF)
        {
            break;  // 两个普通字符之间必断开
        }
        pos = prevPos;
        curCp = prevCp;
        curValid = prevValid;
    }

    // 从安全簇起点 pos 用 GraphemeNext 正向走到最后一个 < i 的簇起点 —— 保证正反向边界 100% 一致 (含国旗奇偶配对)。
    DInt32 clusterStart = pos;
    while (true)
    {
        DInt32 next = GraphemeNext(p, clusterStart, n);
        if (next >= i || next <= clusterStart) return clusterStart;
        clusterStart = next;
    }
}
