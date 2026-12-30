//
//  DString.cpp
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#include "DString.h"
#include "Base/DMemAlloc.h"
#include "Base/DUTF16.h"
#include "Base/DStdLib.h"
#include "Base/DStrFmt.h"
#include "Base/DBuffer.h"
#include "Base/DNumConv.h"
#include "Base/DUTF8.h"

#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <emmintrin.h>
#define D_STR_HAS_SSE2 1
#elif defined(__aarch64__) || defined(_M_ARM64) || defined(_M_ARM64EC)
#include <arm_neon.h>
#define D_STR_HAS_NEON 1
#endif
// 不再 include DAPI.h: DString::Format(wchar_t) 改走 DStdLib::vswprintf
// (Dream native, 无 UCRT 依赖); DStdLib.h 已 include 在前面.

//For Null DString
//[Ref:4 DataLen:4 AllocLen:4 StrPoDInt32er:4/8]
const DInt32 nNullString[] = { -1, 0, 0, 0, 0 };  //add 1 more 0 to fit 64 bit;

//ANSI NULL
const DStringDataA* _nullDataA = (DStringDataA*)&nNullString;
const DChar* _nullStringA = (const DChar*)(((DChar*)&nNullString) + sizeof(DStringDataA));

//Unicode NULL
const DStringData* _nullData = (DStringData*)&nNullString;
const DWChar* _nullString = (DWChar*)(((DChar*)&nNullString) + sizeof(DStringData));

// 上面两个哨兵在只读数据段: 任何写 (哪怕写的是同样的 0) 都是访问违例。所以原地修改的成员在空串上一律
// 直接返回, CopyBeforeWrite / AllocBeforeWrite 遇到哨兵也先分配一块真的空块 (Base review 2026-09-25 A1/A2)。

// DStringA 按 UTF-8 走字符 (Base review 2026-09-25 A4): 旧实现用 DStdLib::CharNextA —— 那是 GBK 规则,
// 0x81..0xFE 一律当双字节首字节跳 2, 既不看下一个字节是不是 NUL (UTF-8 串尾会越过结尾), 也把三字节的
// UTF-8 字符切歪。这里: 合法的多字节首字节 + 足量续字节算一个字符, 其余 (ASCII / 孤立续字节 / 截断的
// 序列) 按 1 字节。续字节必须是 10xxxxxx, NUL 不是, 所以永远不会越过结尾。
static DInt32 _U8CharLen(const DChar* p)
{
    DByte c = (DByte)p[0];
    DInt32 n = 1;
    if (c >= 0xC2 && c <= 0xDF)
        n = 2;
    else if (c >= 0xE0 && c <= 0xEF)
        n = 3;
    else if (c >= 0xF0 && c <= 0xF4)
        n = 4;
    for (DInt32 i = 1; i < n; i++)
    {
        if (((DByte)p[i] & 0xC0) != 0x80) return 1;
    }
    return n;
}

// p 开头这 len 个字节 (一个字符) 是否出现在 lpszSet 里 —— lpszSet 同样按 _U8CharLen 切成字符, 逐个整体比较,
// 所以 "　" (U+3000) 这种多字节目标只会匹配完整的 U+3000, 不会拿它的某个字节去削别的字符。
static DBool _U8InSet(const DChar* lpszSet, const DChar* p, DInt32 len)
{
    while (*lpszSet != 0)
    {
        DInt32 n = _U8CharLen(lpszSet);
        if (n == len && DStdLib::memcmp(lpszSet, p, (DSizeT)len) == 0) return true;
        lpszSet += n;
    }
    return false;
}

static D_FORCE_INLINE DByte _AsciiLowerByte(DByte c)
{
    return (c >= 'A' && c <= 'Z') ? (DByte)(c + ('a' - 'A')) : c;
}

static D_FORCE_INLINE DWChar _AsciiLowerWChar(DWChar c)
{
    return (c >= (DWChar)'A' && c <= (DWChar)'Z') ? (DWChar)(c + ('a' - 'A')) : c;
}

[[maybe_unused]] static D_FORCE_INLINE DInt32 _Ctz32NonZero(DUInt32 x)
{
#if defined(__GNUC__) || defined(__clang__)
    return (DInt32)__builtin_ctz(x);
#else
    static const DByte kDeBruijn[32] = { 0,  1,  28, 2,  29, 14, 24, 3, 30, 22, 20, 15, 25, 17, 4,  8,
                                         31, 27, 13, 23, 21, 19, 16, 7, 26, 12, 18, 6,  11, 5,  10, 9 };
    return (DInt32)kDeBruijn[((DUInt32)((x & (0u - x)) * 0x077CB531u)) >> 27];
#endif
}

// Crochemore-Perrin Two-Way maximal suffix decomposition — O(M) preprocessing, O(1) space.
static DVoid _TwoWayCritFactor(const DByte* needle, DInt32 m, DBool revOrder, DInt32* outCrit, DInt32* outPeriod)
{
    DInt32 maxSuf = -1;
    DInt32 j = 0;
    DInt32 k = 1;
    DInt32 p = 1;
    while (j + k < m)
    {
        DByte a = needle[j + k];
        DByte b = needle[maxSuf + k];
        DBool lt = revOrder ? (b < a) : (a < b);
        if (lt)
        {
            j += k;
            k = 1;
            p = j - maxSuf;
        }
        else if (a == b)
        {
            if (k != p)
                k++;
            else
            {
                j += p;
                k = 1;
            }
        }
        else
        {
            maxSuf = j++;
            k = 1;
            p = 1;
        }
    }
    *outCrit = maxSuf;
    *outPeriod = p;
}

// Guaranteed O(N + M) worst-case, O(1) space Two-Way substring search fallback for periodic inputs.
static DInt32 _TwoWaySearchBytes(const DByte* hay, DInt32 n, const DByte* needle, DInt32 m)
{
    DInt32 crit1 = 0, p1 = 1, crit2 = 0, p2 = 1;
    _TwoWayCritFactor(needle, m, false, &crit1, &p1);
    _TwoWayCritFactor(needle, m, true, &crit2, &p2);
    DInt32 ell = (crit1 > crit2) ? crit1 : crit2;
    DInt32 per = (crit1 > crit2) ? p1 : p2;

    DBool periodic = (ell + 1 <= m - per) && (DStdLib::memcmp(needle, needle + per, (DSizeT)(ell + 1)) == 0);
    if (periodic)
    {
        DInt32 pos = 0;
        DInt32 mem = -1;
        while (pos <= n - m)
        {
            DInt32 i = ((ell > mem) ? ell : mem) + 1;
            while (i < m && needle[i] == hay[pos + i])
                i++;
            if (i < m)
            {
                pos += (i - ell);
                mem = -1;
            }
            else
            {
                DInt32 j = ell;
                while (j > mem && needle[j] == hay[pos + j])
                    j--;
                if (j <= mem) return pos;
                pos += per;
                mem = m - per - 1;
            }
        }
    }
    else
    {
        per = ((ell + 1) > (m - ell - 1) ? (ell + 1) : (m - ell - 1)) + 1;
        DInt32 pos = 0;
        while (pos <= n - m)
        {
            DInt32 i = ell + 1;
            while (i < m && needle[i] == hay[pos + i])
                i++;
            if (i < m)
            {
                pos += (i - ell);
            }
            else
            {
                DInt32 j = ell;
                while (j >= 0 && needle[j] == hay[pos + j])
                    j--;
                if (j < 0) return pos;
                pos += per;
            }
        }
    }
    return -1;
}

// Fast bounded substring search (memmem): SIMD first+last byte filter + Two-Way O(N) anti-DoS fallback.
static DInt32 _MemMem(const DChar* hay, DInt32 hayLen, const DChar* needle, DInt32 needleLen)
{
    if (needleLen <= 0) return 0;
    if (hay == NULL || needle == NULL || hayLen < needleLen) return -1;

    if (needleLen == 1)
    {
        const DVoid* p = DStdLib::memchr(hay, (DByte)needle[0], (DSizeT)hayLen);
        return (p == NULL) ? -1 : (DInt32)((const DChar*)p - hay);
    }

    const DInt32 limit = hayLen - needleLen;
    const DByte first = (DByte)needle[0];
    const DByte last = (DByte)needle[needleLen - 1];
    DInt32 i = 0;
    DInt32 falseHits = 0;

#if defined(D_STR_HAS_SSE2)
    if (limit >= 15)
    {
        const __m128i vFirst = _mm_set1_epi8((char)first);
        const __m128i vLast = _mm_set1_epi8((char)last);
        while (i + 15 <= limit)
        {
            const __m128i b0 = _mm_loadu_si128((const __m128i*)(hay + i));
            const __m128i b1 = _mm_loadu_si128((const __m128i*)(hay + i + needleLen - 1));
            const __m128i eq = _mm_and_si128(_mm_cmpeq_epi8(b0, vFirst), _mm_cmpeq_epi8(b1, vLast));
            DUInt32 mask = (DUInt32)_mm_movemask_epi8(eq);
            while (mask != 0u)
            {
                DInt32 bit = _Ctz32NonZero(mask);
                if (needleLen == 2 || DStdLib::memcmp(hay + i + bit + 1, needle + 1, (DSizeT)(needleLen - 2)) == 0)
                {
                    return i + bit;
                }
                if (++falseHits > 64 && needleLen >= 8)
                {
                    DInt32 r = _TwoWaySearchBytes((const DByte*)(hay + i + bit + 1), hayLen - (i + bit + 1),
                                                  (const DByte*)needle, needleLen);
                    return (r < 0) ? -1 : (i + bit + 1 + r);
                }
                mask &= (mask - 1u);
            }
            i += 16;
        }
    }
#elif defined(D_STR_HAS_NEON)
    if (limit >= 15)
    {
        const uint8x16_t vFirst = vdupq_n_u8(first);
        const uint8x16_t vLast = vdupq_n_u8(last);
        while (i + 15 <= limit)
        {
            const uint8x16_t b0 = vld1q_u8((const DByte*)(hay + i));
            const uint8x16_t b1 = vld1q_u8((const DByte*)(hay + i + needleLen - 1));
            const uint8x16_t eq = vandq_u8(vceqq_u8(b0, vFirst), vceqq_u8(b1, vLast));
            if (vmaxvq_u8(eq) != 0)
            {
                DByte lanes[16];
                vst1q_u8(lanes, eq);
                for (DInt32 bit = 0; bit < 16; bit++)
                {
                    if (lanes[bit] != 0)
                    {
                        if (needleLen == 2 ||
                            DStdLib::memcmp(hay + i + bit + 1, needle + 1, (DSizeT)(needleLen - 2)) == 0)
                        {
                            return i + bit;
                        }
                        if (++falseHits > 64 && needleLen >= 8)
                        {
                            DInt32 r = _TwoWaySearchBytes((const DByte*)(hay + i + bit + 1), hayLen - (i + bit + 1),
                                                          (const DByte*)needle, needleLen);
                            return (r < 0) ? -1 : (i + bit + 1 + r);
                        }
                    }
                }
            }
            i += 16;
        }
    }
#endif

    for (; i <= limit; i++)
    {
        if ((DByte)hay[i] == first && (DByte)hay[i + needleLen - 1] == last)
        {
            if (needleLen == 2 || DStdLib::memcmp(hay + i + 1, needle + 1, (DSizeT)(needleLen - 2)) == 0)
            {
                return i;
            }
            if (++falseHits > 64 && needleLen >= 8)
            {
                DInt32 r =
                    _TwoWaySearchBytes((const DByte*)(hay + i + 1), hayLen - (i + 1), (const DByte*)needle, needleLen);
                return (r < 0) ? -1 : (i + 1 + r);
            }
        }
    }
    return -1;
}

static DInt32 _MemMemNoCase(const DChar* hay, DInt32 hayLen, const DChar* needle, DInt32 needleLen)
{
    if (needleLen <= 0) return 0;
    if (hay == NULL || needle == NULL || hayLen < needleLen) return -1;

    const DInt32 limit = hayLen - needleLen;
    const DByte first = _AsciiLowerByte((DByte)needle[0]);
    const DByte last = _AsciiLowerByte((DByte)needle[needleLen - 1]);
    for (DInt32 i = 0; i <= limit; i++)
    {
        if (_AsciiLowerByte((DByte)hay[i]) == first && _AsciiLowerByte((DByte)hay[i + needleLen - 1]) == last)
        {
            DInt32 j = 1;
            while (j < needleLen - 1 && _AsciiLowerByte((DByte)hay[i + j]) == _AsciiLowerByte((DByte)needle[j]))
            {
                j++;
            }
            if (j >= needleLen - 1) return i;
        }
    }
    return -1;
}

static DInt32 _WMemMem(const DWChar* hay, DInt32 hayLen, const DWChar* needle, DInt32 needleLen)
{
    if (needleLen <= 0) return 0;
    if (hay == NULL || needle == NULL || hayLen < needleLen) return -1;

    const DInt32 limit = hayLen - needleLen;
    const DWChar first = needle[0];
    const DWChar last = needle[needleLen - 1];
    for (DInt32 i = 0; i <= limit; i++)
    {
        if (hay[i] == first && hay[i + needleLen - 1] == last)
        {
            if (needleLen <= 2 ||
                DStdLib::memcmp(hay + i + 1, needle + 1, (DSizeT)(needleLen - 2) * sizeof(DWChar)) == 0)
            {
                return i;
            }
        }
    }
    return -1;
}

static DInt32 _WMemMemNoCase(const DWChar* hay, DInt32 hayLen, const DWChar* needle, DInt32 needleLen)
{
    if (needleLen <= 0) return 0;
    if (hay == NULL || needle == NULL || hayLen < needleLen) return -1;

    const DInt32 limit = hayLen - needleLen;
    const DWChar first = _AsciiLowerWChar(needle[0]);
    const DWChar last = _AsciiLowerWChar(needle[needleLen - 1]);
    for (DInt32 i = 0; i <= limit; i++)
    {
        if (_AsciiLowerWChar(hay[i]) == first && _AsciiLowerWChar(hay[i + needleLen - 1]) == last)
        {
            DInt32 j = 1;
            while (j < needleLen - 1 && _AsciiLowerWChar(hay[i + j]) == _AsciiLowerWChar(needle[j]))
            {
                j++;
            }
            if (j >= needleLen - 1) return i;
        }
    }
    return -1;
}


/////////////////////////////////////////////////////////////////////////////////////////////
// DStringA

DStringA::DStringA()
{
    Init();
}

DStringA::~DStringA()
{
    if (GetData() != _nullDataA)
    {
        // 用 fetch_sub 返回值 (旧值) 判最后持有者 — dec 后再读 nRefs 的话,
        // 两线程从 refs=2 并发释放可都读到 0 → double-free (审计).
        if (DAtomDec32(&GetData()->nRefs) <= 1)
        {
            DFREE((void*)GetData());
        }
    }
}

DStringA::DStringA(DCStr lpsz)
{
    if (lpsz == NULL)
    {
        Init();
    }
    else
    {
        DInt32 nSrcLen = (DInt32)DStdLib::strlen(lpsz);
        if (AllocBuffer(nSrcLen))
        {
            DMemCopy(m_pchData, nSrcLen, lpsz, nSrcLen);
            ReleaseBuffer(nSrcLen);
        }
        else
        {
            Init();
        }
    }
}

DStringA::DStringA(DCStr lpsz, DInt32 len)
{
    if (lpsz == NULL || len < 0)
    {
        Init();
    }
    else
    {
        if (AllocBuffer(len))
        {
            DMemCopy(m_pchData, len, lpsz, len);
            ReleaseBuffer(len);
        }
        else
        {
            Init();
        }
    }
}

DStringA::DStringA(DChar ch, DInt32 nRepeat)
{
    Init();
    if (nRepeat >= 1)
    {
        if (AllocBuffer(nRepeat))
        {
            for (DInt32 i = 0; i < nRepeat; i++)
                m_pchData[i] = ch;
            m_pchData[nRepeat] = '\0';
        }
    }
}

DStringA::DStringA(const DStringA& stringSrc)
{
    // 共享引用计数的读取也必须为原子操作, 与其它实例的增减配对。
    DInt32 refs = DAtomLoad32(&stringSrc.GetData()->nRefs);
    DAssert(refs != 0);

    if (refs > 0)
    {
        DAssert(stringSrc.GetData() != _nullDataA);
        m_pchData = stringSrc.m_pchData;
        DAtomInc32(&GetData()->nRefs);
    }
    else if (stringSrc.GetData() == _nullDataA)
    {
        Init();
    }
    else
    {
        Init();
        AssignCopy(stringSrc.GetData()->nDataLength, stringSrc.m_pchData);
    }
}

// === 来源经验 ===
// C++11 引入 rvalue reference + move semantics（N2027/N2243），libstdc++ 自
// gcc 5、libc++ 自 LLVM 3.4 起所有标准容器都加了 noexcept move 函数。Howard
// Hinnant 的"What does it mean to move an object?"（2011）+ Scott Meyers
// Item 25 / 31 是教科书。folly::fbstring 也走这套。
//
// 为何必须 noexcept：std::vector::push_back 在容器需要扩容时，只在 move
// 函数被标记 noexcept 时才会调它，否则退化到 copy 保证 strong exception
// guarantee（参 [vector.modifiers]/p2 + std::move_if_noexcept）。漏标
// noexcept 等于这个优化白做。
//
// === 解决的问题 ===
// 在没有 move ctor 时：函数返回 DStringA、放进 DList、std::swap 都走 copy
// ctor → DAtomInc32(refs) 一次 + 临时析构里 DAtomDec32 一次。x86 lock
// cmpxchg 单次 ~10-20 cycles，热路径上累计可观。move ctor 直接接管指针，
// 把 src 落到 null sentinel（refs=-1，析构 noop），全程零原子操作。
DStringA::DStringA(DStringA&& stringSrc) noexcept
{
    m_pchData = stringSrc.m_pchData;
    stringSrc.m_pchData = GetNullString().m_pchData;
}


DInt32 DStringA::GetRefCount() const
{
    return (DInt32)DAtomLoad32(&GetData()->nRefs);
}

DInt32 DStringA::GetDataLength() const
{
    return GetData()->nDataLength;
}

DInt32 DStringA::GetAllocLength() const
{
    return GetData()->nAllocLength;
}

DChar* DStringA::GetStr() const
{
    return m_pchData;
}

DStringA::operator const DChar*() const
{
    return m_pchData;
}


DStringA& DStringA::operator=(DChar c)
{
    if (AllocBeforeWrite(1))
    {
        m_pchData[0] = c;
        ReleaseBuffer(1);
    }
    return *this;
}

DStringA& DStringA::operator=(DChar* lpsz)
{
    return *this = (const DChar*)lpsz;
}

DStringA& DStringA::operator=(const DChar* lpsz)
{
    if (lpsz == NULL)
    {
        if (m_pchData != _nullStringA)
        {
            Release();
        }
        Init();
    }
    else
    {
        DUInt32 nSrcLen = DStdLib::strlen(lpsz);
        if (m_pchData == _nullStringA && nSrcLen == 0)
        {
            AllocBuffer(0);
            return *this;
        }
        if (_PointsIntoBuffer(lpsz))
        {
            if (GetData() != _nullDataA && DAtomLoad32(&GetData()->nRefs) < 0)
            {
                DMemMove(m_pchData, (DSizeT)(GetData()->nAllocLength + 1), lpsz, nSrcLen + 1);
                GetData()->nDataLength = (DInt32)nSrcLen;
                return *this;
            }
            DStringA tmp(lpsz, (DInt32)nSrcLen);
            if (nSrcLen > 0 && (DUInt32)tmp.GetDataLength() != nSrcLen) return *this;
            *this = static_cast<DStringA&&>(tmp);
            return *this;
        }

        if (AllocBeforeWrite(nSrcLen))
        {
            DMemCopy(m_pchData, nSrcLen + 1, lpsz, nSrcLen + 1);
            ReleaseBuffer(nSrcLen);
        }
    }
    return *this;
}

DStringA& DStringA::operator=(const DStringA& stringSrc)
{
    if (m_pchData != stringSrc.m_pchData)
    {
        if ((DAtomLoad32(&GetData()->nRefs) < 0 && GetData() != _nullDataA) ||
            DAtomLoad32(&stringSrc.GetData()->nRefs) < 0)
        {
            AssignCopy(stringSrc.GetData()->nDataLength, stringSrc.m_pchData);
        }
        else
        {
            Release();
            DAssert(stringSrc.GetData() != _nullDataA);
            m_pchData = stringSrc.m_pchData;
            DAtomInc32(&GetData()->nRefs);
        }
    }
    return *this;
}

// 同 move ctor 的来源（C++11 + Hinnant 教科书）。这里走 swap-and-let-src-
// destruct 风格（Sean Parent 在 GotW 中也强调过这个 idiom）：把两边指针对
// 调，让 src 析构时把我们的旧数据 release 掉。零原子操作（除了 src 析构
// 里那一次必须的 dec）。比传统的"先 release this 再接管 src"少一次原子
// inc，且 self-move 安全。
DStringA& DStringA::operator=(DStringA&& stringSrc) noexcept
{
    if (this != &stringSrc)
    {
        DChar* tmp = m_pchData;
        m_pchData = stringSrc.m_pchData;
        stringSrc.m_pchData = tmp;
    }
    return *this;
}


DVoid DStringA::Init()
{
    m_pchData = GetNullString().m_pchData;
}

DVoid DStringA::AddRef()
{
    if (GetData() != _nullDataA)
    {
        DAtomInc32(&(GetData()->nRefs));
    }
}

DVoid DStringA::Release()
{
    if (GetData() != _nullDataA)
    {
        DAssert(DAtomLoad32(&GetData()->nRefs) != 0);
        // fetch_sub 旧值判最后持有者, 防并发 double-free (同析构, 审计).
        if (DAtomDec32(&GetData()->nRefs) <= 1)
        {
            DFREE((void*)GetData());
        }
        Init();
    }
}

DVoid DStringA::Attach(DChar* pStr)
{
    DAssert(m_pchData == _nullStringA);
    if (m_pchData != _nullStringA) Release();
    if (pStr != NULL) m_pchData = pStr;
}

DVoid DStringA::Detach()
{
    Init();
}

DBool DStringA::IsNull() const
{
    return (m_pchData == _nullStringA);
}

DVoid DStringA::Null()
{
    if (m_pchData == _nullStringA) return;

    if (DAtomLoad32(&GetData()->nRefs) >= 0)
        Release();
    else
        Init();
}


DVoid DStringA::Print() const
{
    DPrintf("%s\n", m_pchData);
}

DVoid DStringA::PrintIt() const
{
    DPrintf("%s", m_pchData);
}

DVoid DStringA::Dump() const
{
    DPrintf("RefCount:%d DataLen:%d AllocLen:%d\n", GetRefCount(), GetDataLength(), GetAllocLength());
    if (IsEmpty())
    {
        DPrintf("Empty DStringA(%p)\n", GetData());
    }
    else
    {
        DPrintf("DStringA:%s(%p)\n", m_pchData, GetData());
    }
}


DChar DStringA::GetAt(DInt32 nIndex) const
{
    // PR-G：Release 下 DAssert 被 strip，旧实现对越界 index 直接 OOB 读返回
    // 垃圾。同 PR #28 给 DArray::GetXxx 加运行时兜底（返回 0）的做法，公共
    // API 不能依赖 caller 总是传合法 index。
    if (nIndex < 0 || nIndex >= GetData()->nDataLength) return 0;
    return m_pchData[nIndex];
}

DChar DStringA::operator[](DInt32 nIndex) const
{
    if (nIndex < 0 || nIndex >= GetData()->nDataLength) return 0;
    return m_pchData[nIndex];
}

DVoid DStringA::SetAt(DInt32 nIndex, DChar ch)
{
    // PR-G：越界静默 no-op（移除 Debug DAssert，Debug/Release 行为一致）。
    if (nIndex < 0 || nIndex >= GetData()->nDataLength) return;
    if (!CopyBeforeWrite()) return;
    m_pchData[nIndex] = ch;
}

DVoid DStringA::SetStr(const DChar* lpsz, DInt32 len)
{
    if (!IsValidString(m_pchData))
    {
        Init();
    }
    if (lpsz == NULL || len <= 0)
    {
        Empty();
        return;
    }
    if (_PointsIntoBuffer(lpsz))
    {
        DBool bLocked = (GetData() != _nullDataA && DAtomLoad32(&GetData()->nRefs) < 0);
        if (bLocked && len <= GetData()->nAllocLength)
        {
            DMemMove(m_pchData, (DSizeT)(GetData()->nAllocLength + 1), lpsz, (DSizeT)len);
            m_pchData[len] = '\0';
            GetData()->nDataLength = len;
            return;
        }
        DUInt32 nSrcLen = (DUInt32)len;
        DStringA tmp(lpsz, (DInt32)nSrcLen);
        if (nSrcLen > 0 && (DUInt32)tmp.GetDataLength() != nSrcLen) return;
        *this = static_cast<DStringA&&>(tmp);
        if (bLocked && GetData() != _nullDataA) DAtomStore32(&GetData()->nRefs, -1);
        return;
    }
    if (AllocBeforeWrite(len))
    {
        DMemCopy(m_pchData, len + 1, lpsz, len);
        ReleaseBuffer(len);
    }
}

DUInt32 DStringA::CalStrLen() const
{
    return DStdLib::strlen(m_pchData);
}

DBool DStringA::IsEmpty() const
{
    // O(1): 直接看缓存的 nDataLength, 不再走 CalStrLen() 整段 strlen (优化)。
    // 与宽字符版 DString::IsEmpty 对齐 — 二者都以 nDataLength==0 为"空"的定义。
    return GetData()->nDataLength == 0;
}

DVoid DStringA::Empty()
{
    if (GetData()->nDataLength == 0) return;

    if (DAtomLoad32(&GetData()->nRefs) >= 0)
        Release();
    else
        *this = "";

    DAssert(GetData()->nDataLength == 0);
    DAssert(DAtomLoad32(&GetData()->nRefs) < 0 || GetData()->nAllocLength == 0);
}


DBool DStringA::StartWith(DCStr lpStr) const
{
    // 旧实现没有验证 lpStr 长度 ≤ 自身长度就 memcmp，会越界读自身 buffer。
    // 改成 forward 给 StartsWith(DStringRefA) — 那里有正确的长度检查。
    return StartsWith(DStringRefA(lpStr));
}

DStringRefA DStringA::AsRef() const
{
    return DStringRefA(m_pchData, GetData()->nDataLength);
}

DBool DStringA::StartsWith(DStringRefA prefix) const
{
    return AsRef().StartsWith(prefix);
}

DBool DStringA::EndsWith(DStringRefA suffix) const
{
    return AsRef().EndsWith(suffix);
}

DBool DStringA::Contains(DStringRefA needle) const
{
    return AsRef().Contains(needle);
}

DBool DStringA::Split(DChar c, DStringA& part1, DStringA& part2) const
{
    DInt32 strIndex = Find(c, 0);
    if (strIndex == -1)
    {
        DStringA selfCopy(*this);
        part1 = selfCopy;
        part2.Empty();
        return false;
    }
    else
    {
        DStringA leftPart = Left(strIndex);
        DStringA rightPart = Right(GetDataLength() - strIndex - 1);
        part1 = leftPart;
        part2 = rightPart;
        return true;
    }
}


DStringA DStringA::Left(DInt32 nCount) const
{
    if (nCount < 0)
        nCount = 0;
    else if (nCount > GetData()->nDataLength)
        nCount = GetData()->nDataLength;

    DStringA dest;
    AllocCopy(dest, nCount, 0, 0);
    return dest;
}

DStringA DStringA::Mid(DInt32 nFirst, DInt32 nCount) const
{
    // 钳位全用减法 (Base review 2026-09-25 A6): 旧写法 nFirst + nCount 在 Mid(1, 0x7FFFFFFF) 这种
    // "取到末尾" 的常见写法上有符号溢出, 回绕成负数后钳位被绕过 (结果返回空串, 更大的 nCount 会越界读)。
    DInt32 nLength = GetData()->nDataLength;
    if (nFirst < 0) nFirst = 0;
    if (nCount < 0) nCount = 0;
    if (nFirst > nLength) nFirst = nLength;
    if (nCount > nLength - nFirst) nCount = nLength - nFirst;

    DStringA dest;
    AllocCopy(dest, nCount, nFirst, 0);
    return dest;
}

DStringA DStringA::Mid(DInt32 nFirst) const
{
    if (nFirst < 0) nFirst = 0;  // 先钳, 否则 nDataLength - nFirst 对很负的 nFirst 溢出
    return Mid(nFirst, GetData()->nDataLength - nFirst);
}

DStringA DStringA::Right(DInt32 nCount) const
{
    if (nCount < 0)
        nCount = 0;
    else if (nCount > GetData()->nDataLength)
        nCount = GetData()->nDataLength;

    DStringA dest;
    AllocCopy(dest, nCount, GetData()->nDataLength - nCount, 0);
    return dest;
}

DStringA DStringA::SpanIncluding(const DChar* lpszCharSet) const
{
    if (lpszCharSet == NULL) return DStringA();
    return Left((DUInt32)DStdLib::strspn(m_pchData, lpszCharSet));
}

DStringA DStringA::SpanExcluding(const DChar* lpszCharSet) const
{
    if (lpszCharSet == NULL) return Left((DUInt32)DStdLib::strlen(m_pchData));
    return Left((DUInt32)DStdLib::strcspn(m_pchData, lpszCharSet));
}


DVoid DStringA::MakeUpper()
{
    if (GetData()->nDataLength == 0) return;
    if (!CopyBeforeWrite()) return;
    DStdLib::MakeUpperA(m_pchData);
}

DVoid DStringA::MakeLower()
{
    if (GetData()->nDataLength == 0) return;
    if (!CopyBeforeWrite()) return;
    DStdLib::MakeLowerA(m_pchData);
}

DVoid DStringA::MakeReverse()
{
    if (GetData()->nDataLength == 0) return;
    if (!CopyBeforeWrite()) return;
    DStdLib::strrev(m_pchData);
}

DInt32 DStringA::Find(DChar ch) const
{
    return Find(ch, 0);
}

DInt32 DStringA::ReverseFind(DChar ch) const
{
    DChar* lpsz = DStdLib::strrchr(m_pchData, ch);
    return (lpsz == NULL) ? -1 : (DInt32)(lpsz - m_pchData);
}

DInt32 DStringA::Find(DChar ch, DInt32 nStart) const
{
    DInt32 nLength = GetData()->nDataLength;
    if (nStart < 0 || nStart >= nLength) return -1;

    DChar* lpsz = DStdLib::strchr(m_pchData + nStart, ch);
    return (lpsz == NULL) ? -1 : (DInt32)(lpsz - m_pchData);
}

DInt32 DStringA::FindOneOf(const DChar* lpszCharSet) const
{
    if (lpszCharSet == NULL) return -1;
    DChar* lpsz = DStdLib::strpbrk(m_pchData, lpszCharSet);
    return (lpsz == NULL) ? -1 : (DInt32)(lpsz - m_pchData);
}

DInt32 DStringA::Find(const DChar* lpszSub) const
{
    return Find(lpszSub, 0);
}

DInt32 DStringA::Find(const DChar* lpszSub, DInt32 nStart) const
{
    if (lpszSub == NULL) return -1;

    DInt32 nLength = GetData()->nDataLength;
    if (nStart < 0 || nStart > nLength) return -1;

    DInt32 nSubLen = (DInt32)DStdLib::strlen(lpszSub);
    if (nSubLen == 0) return nStart;

    // Preserve C-string NUL-stopping contract on const DChar* overload (TestEmbeddedNul),
    // while accelerating search with SIMD first+last byte + Two-Way _MemMem.
    const DChar* pBase = m_pchData + nStart;
    DInt32 nRem = nLength - nStart;
    const DVoid* pNul = DStdLib::memchr(pBase, 0, (DSizeT)nRem);
    DInt32 nHayLen = (pNul != NULL) ? (DInt32)((const DChar*)pNul - pBase) : nRem;
    DInt32 pos = _MemMem(pBase, nHayLen, lpszSub, nSubLen);
    return (pos < 0) ? -1 : (nStart + pos);
}

DInt32 DStringA::Find(const DStringA& sub, DInt32 nStart) const
{
    return Find(sub.AsRef(), nStart);
}

DInt32 DStringA::Find(DStringRefA sub, DInt32 nStart) const
{
    return AsRef().Find(sub, nStart);
}

DInt32 DStringA::FindNoCase(const DChar* lpszSub, DInt32 nStart) const
{
    if (lpszSub == NULL) return -1;
    DInt32 nLength = GetData()->nDataLength;
    if (nStart < 0 || nStart > nLength) return -1;

    DInt32 nSubLen = (DInt32)DStdLib::strlen(lpszSub);
    if (nSubLen == 0) return nStart;

    const DChar* pBase = m_pchData + nStart;
    DInt32 nRem = nLength - nStart;
    const DVoid* pNul = DStdLib::memchr(pBase, 0, (DSizeT)nRem);
    DInt32 nHayLen = (pNul != NULL) ? (DInt32)((const DChar*)pNul - pBase) : nRem;
    DInt32 pos = _MemMemNoCase(pBase, nHayLen, lpszSub, nSubLen);
    return (pos < 0) ? -1 : (nStart + pos);
}

DInt32 DStringA::FindNoCase(const DStringA& sub, DInt32 nStart) const
{
    return FindNoCase(sub.AsRef(), nStart);
}

DInt32 DStringA::FindNoCase(DStringRefA sub, DInt32 nStart) const
{
    return AsRef().FindNoCase(sub, nStart);
}


DInt32 DStringA::Replace(DChar chOld, DChar chNew)
{
    DInt32 nCount = 0;
    if (chOld != chNew && GetData()->nDataLength > 0)
    {
        if (!CopyBeforeWrite()) return 0;
        // 逐字节 (Base review 2026-09-25 A4): 旧版按 GBK 双字节步进, UTF-8 路径 "D:\新建文件夹\a.jpg" 的
        // Replace('\\','/') 只换了第一个。UTF-8 多字节序列的每个字节都 >= 0x80, 不会被 ASCII 的 chOld 误中。
        DChar* psz = m_pchData;
        DChar* pszEnd = psz + GetData()->nDataLength;
        for (; psz < pszEnd; psz++)
        {
            if (*psz == chOld)
            {
                *psz = chNew;
                nCount++;
            }
        }
    }
    return nCount;
}

DInt32 DStringA::Replace(const DChar* lpszOld, const DChar* lpszNew)
{
    if (lpszOld == NULL) return 0;
    if (lpszNew == NULL) lpszNew = "";

    // 自替换 (s.Replace(s.GetStr(), ...) 这类) 必须先把两个源拷出来 (台账 2.13, 同 Insert §2.9):
    //   - 需要扩容时 AllocBuffer 换块 + Release(pOldData) 释放旧块, 之后 DMemCopy 还要从
    //     指进旧块的指针读 → use-after-free;
    //   - 原地路径的 DMemMove 挪数据也会覆写指进本串的区间。
    DStringA strOldCopy, strNewCopy;
    if (_PointsIntoBuffer(lpszOld))
    {
        strOldCopy = lpszOld;
        if (strOldCopy.GetDataLength() != (DInt32)DStrlen(lpszOld)) return -1;
        lpszOld = strOldCopy.GetStr();
    }
    if (_PointsIntoBuffer(lpszNew))
    {
        strNewCopy = lpszNew;
        if (strNewCopy.GetDataLength() != (DInt32)DStrlen(lpszNew)) return -1;
        lpszNew = strNewCopy.GetStr();
    }

    DInt32 nSourceLen = DStrlen(lpszOld);
    if (nSourceLen == 0) return 0;
    DInt32 nReplacementLen = DStrlen(lpszNew);

    DInt32 nCount = 0;
    DChar* lpszStart = m_pchData;
    DChar* lpszEnd = m_pchData + GetData()->nDataLength;
    DChar* lpszTarget = NULL;
    while (lpszStart < lpszEnd)
    {
        while ((lpszTarget = DStdLib::strstr(lpszStart, lpszOld)) != NULL)
        {
            nCount++;
            lpszStart = lpszTarget + nSourceLen;
        }
        lpszStart += DStdLib::strlen(lpszStart) + 1;
    }

    if (nCount > 0)
    {
        if (!CopyBeforeWrite()) return -1;

        DInt32 nCurLength = GetData()->nDataLength;
        // 防止 (nReplacementLen - nSourceLen) * nCount 溢出 DInt32 —— 长串 + 大量
        // "短换长" 替换会把 nNewLength 算成负/小值, 分配过小缓冲后写穿 (审计发现)。
        DInt64 newLen64 = (DInt64)nCurLength + (DInt64)(nReplacementLen - nSourceLen) * (DInt64)nCount;
        if (newLen64 < 0 || newLen64 > 0x7FFFFFFE) return -1;
        DInt32 nNewLength = (DInt32)newLen64;
        if (GetData()->nAllocLength < nNewLength || DAtomLoad32(&GetData()->nRefs) > 1)
        {
            DStringDataA* pOldData = GetData();
            DChar* pstr = m_pchData;
            if (!AllocBuffer(nNewLength)) return -1;
            DMemCopy(m_pchData, GetData()->nAllocLength + 1, pstr, pOldData->nDataLength + 1);
            DStringA::Release(pOldData);
        }

        // 缓冲实际容量是 nAllocLength+1 字节 (含 NUL 槽); 作为后续每次写入的硬上界,
        // 取代原来未定义的 cchBuffLen。
        DChar* bufEnd = m_pchData + GetData()->nAllocLength + 1;

        m_pchData[nCurLength] = '\0';
        lpszStart = m_pchData;
        lpszEnd = m_pchData + nCurLength;

        while (lpszStart < lpszEnd)
        {
            while ((lpszTarget = DStdLib::strstr(lpszStart, lpszOld)) != NULL)
            {
                DInt32 nBalance = nCurLength - ((DInt32)(lpszTarget - m_pchData) + nSourceLen);
                DMemMove(lpszTarget + nReplacementLen, (DSizeT)(bufEnd - (lpszTarget + nReplacementLen)),
                         lpszTarget + nSourceLen, nBalance);
                DMemCopy(lpszTarget, (DSizeT)(bufEnd - lpszTarget), lpszNew, nReplacementLen);
                lpszStart = lpszTarget + nReplacementLen;
                lpszStart[nBalance] = '\0';
                nCurLength += (nReplacementLen - nSourceLen);
                lpszEnd = m_pchData + nCurLength;
            }
            lpszStart += DStdLib::strlen(lpszStart) + 1;
        }
        m_pchData[nNewLength] = '\0';
        GetData()->nDataLength = nNewLength;
    }
    return nCount;
}

DInt32 DStringA::Remove(DChar chRemove)
{
    // 空串 (含 null 哨兵) 直接返回: 旧版照样写 *pstrDest 和 nDataLength, 写的是只读哨兵 (A1)。
    if (GetData()->nDataLength == 0) return 0;
    if (!CopyBeforeWrite()) return 0;

    // 逐字节 (A4): 旧版按 GBK 步进, 只拷 1 个字节却让 dest 前进 2 个, "上 海".Remove(' ') 一个都删不掉,
    // 串尾的 UTF-8 首字节还会让游标越过 NUL。
    DChar* pstrSource = m_pchData;
    DChar* pstrDest = m_pchData;
    DChar* pstrEnd = m_pchData + GetData()->nDataLength;

    for (; pstrSource < pstrEnd; pstrSource++)
    {
        if (*pstrSource != chRemove) *pstrDest++ = *pstrSource;
    }
    *pstrDest = '\0';
    DInt32 nCount = (DInt32)(pstrSource - pstrDest);
    GetData()->nDataLength -= nCount;

    return nCount;
}


DInt32 DStringA::Insert(DInt32 nIndex, DChar ch)
{
    if (!CopyBeforeWrite()) return -1;

    if (nIndex < 0) nIndex = 0;

    DInt32 nNewLength = GetData()->nDataLength;
    if (nNewLength >= 0x7FFFFFFE) return -1;
    if (nIndex > nNewLength) nIndex = nNewLength;
    nNewLength++;

    if (GetData()->nAllocLength < nNewLength)
    {
        DStringDataA* pOldData = GetData();
        DChar* pstr = m_pchData;
        if (!AllocBuffer(nNewLength)) return -1;
        DMemCopy(m_pchData, (nNewLength + 1), pstr, (pOldData->nDataLength + 1));
        DStringA::Release(pOldData);
    }

    DMemMove(m_pchData + nIndex + 1, GetData()->nAllocLength - nIndex, m_pchData + nIndex, nNewLength - nIndex);
    m_pchData[nIndex] = ch;
    GetData()->nDataLength = nNewLength;

    return nNewLength;
}

DInt32 DStringA::Insert(DInt32 nIndex, const DChar* pstr)
{
    if (nIndex < 0) nIndex = 0;

    DInt32 nInsertLength = DStrlen(pstr);
    DInt32 nNewLength = GetData()->nDataLength;
    if (nInsertLength > 0)
    {
        // 自插入 (s.Insert(0, s.GetStr()) 这类) 必须先把源拷出来 (2026-09 Base review §2.9)。
        // 下面两条路都会毁掉 pstr 指向的字节:
        //   - 需要扩容时 AllocBuffer 换掉 m_pchData, 紧接着 Release(pOldData) 把旧块**释放**,
        //     而最后那次 DMemCopy 还要从 pstr (= 旧块内) 读 → use-after-free;
        //   - 不需要扩容时, 中间那次 DMemMove 在同一块里挪数据, 会覆写 pstr 指向的区间。
        DStringA strSelfCopy;
        if (_PointsIntoBuffer(pstr))
        {
            strSelfCopy = pstr;
            if (*pstr != 0 && strSelfCopy.IsEmpty()) return -1;
            pstr = strSelfCopy.GetStr();
        }

        if (!CopyBeforeWrite()) return -1;
        if (nIndex > nNewLength) nIndex = nNewLength;
        // 两个超大串相加会绕回成负数: nAllocLength < nNewLength 不成立 → 不扩容 → 按负长度野写
        // (台账 2.13, 同 Replace 的 DInt64 界)。
        if ((DInt64)nNewLength + (DInt64)nInsertLength > 0x7FFFFFFE) return -1;
        nNewLength += nInsertLength;

        if (GetData()->nAllocLength < nNewLength)
        {
            DStringDataA* pOldData = GetData();
            DChar* pstrTmp = m_pchData;
            if (!AllocBuffer(nNewLength)) return -1;
            DMemCopy(m_pchData, nNewLength + 1, pstrTmp, pOldData->nDataLength + 1);
            DStringA::Release(pOldData);
        }

        DMemMove(m_pchData + nIndex + nInsertLength, GetData()->nAllocLength + 1 - nIndex - nInsertLength,
                 m_pchData + nIndex, nNewLength - nIndex - nInsertLength + 1);
        DMemCopy(m_pchData + nIndex, GetData()->nAllocLength + 1 - nIndex, pstr, nInsertLength);
        GetData()->nDataLength = nNewLength;
    }

    return nNewLength;
}

DInt32 DStringA::Delete(DInt32 nIndex, DInt32 nCount)
{
    if (nIndex < 0) nIndex = 0;
    DInt32 nLength = GetData()->nDataLength;
    if (nCount > 0 && nIndex < nLength)
    {
        // 减法钳位 (A6): 旧写法 nIndex + nCount 在 Delete(1, 0x7FFFFFFF) ("删到末尾") 上有符号溢出成负数,
        // 钳位被绕过 —— Debug 断言, Release 越界读 + nDataLength 变负。
        if (nCount > nLength - nIndex) nCount = nLength - nIndex;
        if (!CopyBeforeWrite()) return nLength;
        DInt32 nBytesToCopy = nLength - (nIndex + nCount) + 1;

        DMemMove(m_pchData + nIndex, GetData()->nAllocLength + 1 - nIndex, m_pchData + nIndex + nCount, nBytesToCopy);
        nLength -= nCount;
        GetData()->nDataLength = nLength;
    }
    return nLength;
}

DStringA& DStringA::Append(DInt32 n)
{
    // 栈上直转 + ConcatInPlace 一次 (优化, 照宽版 DString::Append(DInt32)):
    // 旧版走 snprintf = 完整 DStrFmt 节点链 + 堆分配. 输出与 "%d" 一致:
    // 负号 + 数字, 无前导 0, 0 输出 "0", INT_MIN 安全.
    DChar tmp[16];
    DInt32 t = 0;
    DUInt32 u = (n < 0) ? (0u - (DUInt32)n) : (DUInt32)n;
    if (u == 0) tmp[t++] = '0';
    while (u)
    {
        tmp[t++] = (DChar)('0' + (u % 10));
        u /= 10;
    }
    DChar buf[16];
    DInt32 len = 0;
    if (n < 0) buf[len++] = '-';
    while (t > 0) buf[len++] = tmp[--t];
    ConcatInPlace(len, buf);
    return *this;
}

DStringA& DStringA::Append(DChar* pStr)
{
    *this += pStr;
    return *this;
}

DStringA& DStringA::Append(const DChar* pStr)
{
    *this += pStr;
    return *this;
}

DStringA& DStringA::Append(const DChar* pStr, DInt32 nLen)
{
    // 定长片段拼接 — 给逐块攒数据的调用方 (如 DInputStream::ReadLine) 用,
    // 走 ConcatInPlace 的几何增长, 不要求 NUL 终止.
    if (pStr != NULL && nLen > 0) ConcatInPlace(nLen, pStr);
    return *this;
}

DStringA& DStringA::Append(const DStringA& str)
{
    ConcatInPlace(str.GetData()->nDataLength, str.m_pchData);
    return *this;
}

DStringA& DStringA::Append(DStringRefA ref)
{
    if (ref.GetStr() != NULL && ref.GetLength() > 0) ConcatInPlace(ref.GetLength(), ref.GetStr());
    return *this;
}

// Trim 系列 (Base review 2026-09-25 A1/A4):
//   - 空串 (含 null 哨兵) 直接返回。旧版照样 DMemMove + 改 nDataLength, 写的是只读哨兵 → 崩;
//     DUpdateHttp (206 且 Content-Range 以 '/' 结尾) 与 DUpdateEvents (队列文件有空行) 都走得到。
//   - 单字节目标 (空白 / chTarget) 逐字节走: 目标是 ASCII 时, UTF-8 多字节序列的字节 (都 >= 0x80) 永远不会
//     被误中; 旧版的 GBK 双字节步进会越过串尾 NUL (ASan 堆越界读) 并切歪三字节的 UTF-8 字符。
//   - 目标集合 (lpszTargets) 按 UTF-8 字符整体匹配, 见 _U8InSet。
DVoid DStringA::TrimLeft()
{
    if (GetData()->nDataLength == 0) return;
    if (!CopyBeforeWrite()) return;

    DChar* lpsz = m_pchData;
    while (DStdLib::isspace(*lpsz))
        lpsz++;

    DInt32 nDataLength = GetData()->nDataLength - (DInt32)(lpsz - m_pchData);
    DMemMove(m_pchData, GetData()->nAllocLength + 1, lpsz, nDataLength + 1);
    GetData()->nDataLength = nDataLength;
}

DVoid DStringA::TrimRight()
{
    if (GetData()->nDataLength == 0) return;
    if (!CopyBeforeWrite()) return;

    DChar* lpsz = m_pchData;
    DChar* lpszLast = NULL;
    for (; *lpsz != 0; lpsz++)
    {
        if (DStdLib::isspace(*lpsz))
        {
            if (lpszLast == NULL) lpszLast = lpsz;
        }
        else
        {
            lpszLast = NULL;
        }
    }

    if (lpszLast != NULL)
    {
        *lpszLast = 0;
        GetData()->nDataLength = (DInt32)(lpszLast - m_pchData);
    }
}

DVoid DStringA::TrimLeft(DChar chTarget)
{
    // chTarget == 0: 旧版在 NUL 上原地打转 (CharNextA 遇 NUL 不前进) —— 死循环; 现在当作无事可做。
    if (GetData()->nDataLength == 0 || chTarget == 0) return;
    if (!CopyBeforeWrite()) return;
    DChar* lpsz = m_pchData;

    while (*lpsz == chTarget)  // chTarget != 0, 到 NUL 必停
        lpsz++;

    if (lpsz != m_pchData)
    {
        DInt32 nDataLength = GetData()->nDataLength - (DInt32)(lpsz - m_pchData);
        DMemMove(m_pchData, GetData()->nAllocLength + 1, lpsz, nDataLength + 1);
        GetData()->nDataLength = nDataLength;
    }
}

DVoid DStringA::TrimLeft(const DChar* lpszTargets)
{
    if (lpszTargets == NULL || lpszTargets[0] == 0 || GetData()->nDataLength == 0) return;

    DStringA strTargetsCopy;
    if (_PointsIntoBuffer(lpszTargets))
    {
        strTargetsCopy = lpszTargets;
        if (strTargetsCopy.IsEmpty()) return;
        lpszTargets = strTargetsCopy.GetStr();
    }

    if (!CopyBeforeWrite()) return;
    DChar* lpsz = m_pchData;

    // 旧版还有一处: 多字节分支拿 strchr_db 的返回值判 NULL, 可它找不到时返回的是指向 NUL 的指针 ——
    // 任何 "双字节字符" 都被当成在集合里删掉, " 上".TrimLeft(" ") 甚至把长度算成 -1。
    while (*lpsz != 0)
    {
        DInt32 n = _U8CharLen(lpsz);
        if (!_U8InSet(lpszTargets, lpsz, n)) break;
        lpsz += n;
    }

    if (lpsz != m_pchData)
    {
        DInt32 nDataLength = GetData()->nDataLength - (DInt32)(lpsz - m_pchData);
        DMemMove(m_pchData, GetData()->nAllocLength + 1, lpsz, nDataLength + 1);
        GetData()->nDataLength = nDataLength;
    }
}

DVoid DStringA::TrimRight(DChar chTarget)
{
    if (GetData()->nDataLength == 0 || chTarget == 0) return;
    if (!CopyBeforeWrite()) return;
    DChar* lpsz = m_pchData;
    DChar* lpszLast = NULL;

    for (; *lpsz != 0; lpsz++)
    {
        if (*lpsz == chTarget)
        {
            if (lpszLast == NULL) lpszLast = lpsz;
        }
        else
        {
            lpszLast = NULL;
        }
    }

    if (lpszLast != NULL)
    {
        *lpszLast = 0;
        GetData()->nDataLength = (DInt32)(lpszLast - m_pchData);
    }
}

DVoid DStringA::TrimRight(const DChar* lpszTargetList)
{
    if (lpszTargetList == NULL || lpszTargetList[0] == 0 || GetData()->nDataLength == 0) return;

    DStringA strTargetsCopy;
    if (_PointsIntoBuffer(lpszTargetList))
    {
        strTargetsCopy = lpszTargetList;
        if (strTargetsCopy.IsEmpty()) return;
        lpszTargetList = strTargetsCopy.GetStr();
    }

    if (!CopyBeforeWrite()) return;
    DChar* lpsz = m_pchData;
    DChar* lpszLast = NULL;

    while (*lpsz != 0)
    {
        DInt32 n = _U8CharLen(lpsz);
        if (_U8InSet(lpszTargetList, lpsz, n))
        {
            if (lpszLast == NULL) lpszLast = lpsz;
        }
        else
        {
            lpszLast = NULL;
        }
        lpsz += n;
    }

    if (lpszLast != NULL)
    {
        *lpszLast = 0;
        GetData()->nDataLength = (DInt32)(lpszLast - m_pchData);
    }
}

// ---- Chain-style Trim helpers ----

DStringA& DStringA::Trim()
{
    TrimLeft();
    TrimRight();
    return *this;
}

DStringA& DStringA::Trim(DChar chTarget)
{
    TrimLeft(chTarget);
    TrimRight(chTarget);
    return *this;
}

DStringA& DStringA::Trim(const DChar* lpszTargets)
{
    DStringA strTargetsCopy;
    if (_PointsIntoBuffer(lpszTargets))
    {
        strTargetsCopy = lpszTargets;
        if (*lpszTargets != 0 && strTargetsCopy.IsEmpty()) return *this;
        lpszTargets = strTargetsCopy.GetStr();
    }
    TrimLeft(lpszTargets);
    TrimRight(lpszTargets);
    return *this;
}

// ---- SplitAll ----
DInt32 DStringA::SplitAll(DChar separator, DStringA* out, DInt32 maxOut) const
{
    if (out == NULL || maxOut <= 0) return 0;

    DStringA selfCopy(*this);
    DInt32 n = selfCopy.GetDataLength();
    DInt32 segCount = 0;
    DInt32 segStart = 0;
    DCStr s = selfCopy.m_pchData;

    for (DInt32 i = 0; i <= n; i++)
    {
        if (i == n || s[i] == separator)
        {
            if (segCount >= maxOut) return maxOut;
            DStringA seg;
            DInt32 segLen = i - segStart;
            if (segLen > 0)
            {
                // 拷贝 segStart..i 区间
                DChar* buf = seg.GetBuffer(segLen);
                if (buf)
                {
                    for (DInt32 k = 0; k < segLen; k++)
                        buf[k] = s[segStart + k];
                    seg.ReleaseBuffer(segLen);
                }
            }
            out[segCount++] = seg;
            segStart = i + 1;
        }
    }
    return segCount;
}

DVoid DStringA::Reserve(DUInt32 charCount)
{
    // === 来源经验 ===
    // C++ STL std::string::reserve(n)（C++98 起的契约）:
    //   1) 保证 capacity() >= n 之后；
    //   2) 不破坏当前 string 的内容；
    //   3) 当前 capacity 已足够时是 noop（C++20 后还允许 shrink，但默认不动）。
    // libstdc++/libc++/MSVC STL 三家全这么实现。
    //
    // === 解决的问题 ===
    // 旧实现 = AllocBuffer(charCount)，会丢掉原字符串数据：AllocBuffer
    // 新分配一块 buffer，并把 nDataLength=nAllocLength 都设成 charCount，
    // m_pchData 直接换指针，老内容没拷过去 → "hello".Reserve(1000) 之后
    // 字符串变成 1000 字节未初始化垃圾。属于真 bug（破坏数据），不只是
    // 性能问题。修后行为对齐 std::string::reserve 契约。
    if (charCount > (DUInt32)(D_INT_MAX - 1)) return;
    DInt32 needLen = (DInt32)charCount;
    DInt32 curDataLen = GetData()->nDataLength;
    if (DAtomLoad32(&GetData()->nRefs) <= 1 && needLen <= GetData()->nAllocLength) return;

    // 至少要装得下当前的 logical length
    DInt32 allocLen = needLen > curDataLen ? needLen : curDataLen;
    DStringDataA* pOldData = GetData();
    if (AllocBuffer(allocLen))
    {
        DMemCopy(m_pchData, allocLen + 1, pOldData->data(), curDataLen);
        m_pchData[curDataLen] = '\0';
        // AllocBuffer 把 nDataLength 也设成了 allocLen，改回原长度
        GetData()->nDataLength = curDataLen;
        Release(pOldData);
    }
}

// 2026-09 Base review §2.9: 补 CopyBeforeWrite。
// 早先直接往 m_pchData 上擦 —— 串被 COW 共享 (refs > 1) 时会把**别人手里的那份**
// 一起清零, 那是别的对象可见状态的破坏, 不是"安全擦除"。
// 补了 COW 之后的语义要说清楚: Zero() 只擦**本实例私有的那块**。若调用时该串正被
// 共享, 会先分家再擦 —— 也就是说共享出去的那份不会被擦掉。要真正抹掉敏感数据,
// 调用方得保证此刻是独占的 (GetRefCount() == 1)。
// p 是否落在本串当前缓冲区里 (含结尾 NUL 的位置)。用于自插入/自赋值检测。
// 指针比较跨对象在标准里是未指定的, 但所有目标平台上都是平坦地址空间, 这是
// 判别名的常规做法 (DDLPoolAllocator::InPool 也是同一路子)。
DBool DStringA::_PointsIntoBuffer(const DChar* p) const
{
    if (p == NULL || m_pchData == NULL) return false;
    const DChar* pBegin = m_pchData;
    const DChar* pEnd = m_pchData + GetData()->nAllocLength;
    return (p >= pBegin && p <= pEnd);
}

DVoid DStringA::Zero()
{
    DStringDataA* pData = GetData();
    if (pData == _nullDataA) return;
    DInt32 refs = DAtomLoad32(&pData->nRefs);
    if (refs > 1)
    {
        // COW 共享态: 绝不调用 CopyBeforeWrite() (否则会在堆上多分配并复制一份明文副本)!
        // 仅安全脱离本引用; 若并发下另一持有者恰好同时释放使本实例成为最后持有者, 先擦除再释放。
        if (DAtomDec32(&pData->nRefs) <= 1)
        {
            DSecureZero(pData->data(), (DSizeT)(pData->nAllocLength + 1));
            DFREE((void*)pData);
        }
        Init();
        return;
    }
    DSecureZero(m_pchData, (DSizeT)(pData->nAllocLength + 1));
    pData->nDataLength = 0;
}

inline DVoid hex2digit(DByte value, DChar* p)
{
    *p++ = hexLetter[(value & 0xF0) >> 4];
    *p++ = hexLetter[(value & 0x0F)];
}

DVoid DStringA::GenGUID()
{
    Empty();

    DBuffer buf(16);
    if (buf.GetSize() < 16) return;
    buf.FillWithRandom();
    DByte* src = buf.GetBuf();
    // RFC 4122 §4.4 UUID v4: version = 4 (0100b), variant = 10xxb
    src[6] = (DByte)((src[6] & 0x0Fu) | 0x40u);
    src[8] = (DByte)((src[8] & 0x3Fu) | 0x80u);

    if (GetBufferSetLength(32) == NULL) return;
    DChar* dst = m_pchData;
    for (DInt32 i = 0; i < 16; ++i)
    {
        hex2digit(*src, dst);
        dst += 2;
        ++src;
    }
}

// 只保留十六进制数字 (0-9A-Fa-f), 其余字符 (空格 / \r\n / 冒号 ...) 一律丢掉。
//
// 2026-09 Base review §2.9: 旧实现**恒返空串**。Reserve 只扩容量不改 nDataLength,
// 而 SetAt 在 nIndex >= nDataLength 时是静默 no-op —— 于是一个字符都没写进去。
// 配套测试自己写着"仅触发不验证", 所以从没被发现。
// 改成先 GetBufferSetLength 拿到可写区直接填, 最后按实际长度截断。
DStringA DStringA::FilterBlanks() const
{
    DStringA strRet;
    const DInt32 nLen = GetDataLength();
    if (nLen <= 0) return strRet;

    DChar* pDest = strRet.GetBufferSetLength(nLen);
    if (pDest == NULL) return strRet;

    DInt32 j = 0;
    for (DInt32 i = 0; i < nLen; i++)
    {
        if (DStdLib::isxdigit(m_pchData[i]))
        {
            pDest[j++] = m_pchData[i];
        }
    }
    strRet.GetBufferSetLength(j);   // 截到实际长度 (内部会补 NUL)
    strRet.FreeExtra();
    return strRet;
}


DInt32 DX86_CCALL DStringA::Format(const DChar* lpszFormat, ...)
{
    DAssert(IsValidString(lpszFormat));

    // 单次解析 (优化): 同 DStdLib::printf — 只构建一次 DStrFmt 节点链表,
    // 取长 → GetBuffer → PList2Buffer 渲染 → 释放. 旧版 fmtlen + vsnprintf
    // 把整个格式引擎完整跑两遍, 格式化成本 ×2.
    DVAList argList;
    D_VA_Start(argList, lpszFormat);
    DPrintNode* pList = DStrFmt::FmtStr2ListVA(lpszFormat, argList);
    D_VA_End(argList);
    if (pList == NULL) return -1;

    DInt32 nLen = pList->nStrLen;
    // 自别名保护: lpszFormat 或 %s 参数可能指进 this->m_pchData, 临时增引一份旧块,
    // 确保 GetBuffer(nLen) 重分配后旧块在 PList2Buffer 读完前不被释放。
    // 注意: LockBuffer 状态下 nRefs == -1, 不能 DAtomInc32 否则变成 0 再 Release 就误释放!
    DStringDataA* pHeldData = GetData();
    DInt32 nHeldRefs = (pHeldData != _nullDataA) ? DAtomLoad32(&pHeldData->nRefs) : 0;
    DBool bHeld = (nHeldRefs > 0);
    DBool bLockedHeld = (nHeldRefs < 0);
    if (bHeld)
        DAtomInc32(&pHeldData->nRefs);
    else if (bLockedHeld)
        DAtomStore32(&pHeldData->nRefs, 2);
    // 空结果 (nLen==0) 且串在 null 哨兵态时, GetBuffer(0) 不分配、返回 _nullStringA
    // (非 NULL, 判空被穿过), 随后写 m_pchData[0] 即写 const 哨兵 (rodata) → 崩溃。
    // Format("%s","") 即触发。与 GetBufferSetLength 的防法一致: 哨兵 = 已是空串, 不写。
    if (GetBuffer(nLen) == NULL)
    {
        if (bHeld)
            DStringA::Release(pHeldData);
        else if (bLockedHeld)
        {
            if (GetData() == pHeldData)
                DAtomStore32(&pHeldData->nRefs, -1);
            else
                DStringA::Release(pHeldData);
        }
        DStrFmt::FreeNodeList(pList);
        return -1;
    }
    if (m_pchData == _nullStringA)
    {
        if (bHeld)
            DStringA::Release(pHeldData);
        else if (bLockedHeld)
        {
            if (GetData() == pHeldData)
                DAtomStore32(&pHeldData->nRefs, -1);
            else
                DStringA::Release(pHeldData);
        }
        DStrFmt::FreeNodeList(pList);
        return 0;
    }
    DStrFmt::PList2Buffer(pList, m_pchData, nLen + 1);
    m_pchData[nLen] = 0;
    if (bHeld)
        DStringA::Release(pHeldData);
    else if (bLockedHeld && GetData() != pHeldData)
        DStringA::Release(pHeldData);
    DStrFmt::FreeNodeList(pList);
    ReleaseBuffer(nLen);
    if (bLockedHeld) DAtomStore32(&GetData()->nRefs, -1);

    return nLen;
}


DChar* DStringA::GetBuffer(DInt32 nMinBufLength)
{
    DAssert(nMinBufLength >= 0);
    if (nMinBufLength < 0) return NULL;

    if (DAtomLoad32(&GetData()->nRefs) > 1 || nMinBufLength > GetData()->nAllocLength)
    {
        DStringDataA* pOldData = GetData();
        DInt32 nOldLen = GetData()->nDataLength;
        if (nMinBufLength < nOldLen) nMinBufLength = nOldLen;

        if (!AllocBuffer(nMinBufLength)) return NULL;

        if (nMinBufLength > 0)
        {
            DMemCopy(m_pchData, nMinBufLength + 1, pOldData->data(), nOldLen + 1);
            GetData()->nDataLength = nOldLen;
        }
        // 旧块必须无条件 Release —— nMinBufLength == 0 且共享空串 (nRefs > 1) 也走到这,
        // Release 包进上面的 if 会漏减引用, 旧块永远少一人释放 (台账 2.13)。
        DStringA::Release(pOldData);
    }

    if (nMinBufLength > 0)
    {
        DAssert(DAtomLoad32(&GetData()->nRefs) <= 1);
        DAssert(m_pchData != NULL);
    }
    return m_pchData;
}

DChar* DStringA::GetBufferSetLength(DInt32 nNewLength)
{
    DAssert(nNewLength >= 0);
    if (nNewLength < 0) return NULL;

    // 分配失败时 GetBuffer 返回的是 NULL, 不是哨兵 —— 旧版只判了哨兵, 失败被当成功: 往哨兵 (只读) 写,
    // 或者在原来的小缓冲里按 nNewLength 野写并把旧指针返回 (Base review 2026-09-25 A3/B1)。两种都要判。
    DChar* p = GetBuffer(nNewLength);
    if (p == NULL || p == _nullStringA) return NULL;

    GetData()->nDataLength = nNewLength;
    m_pchData[nNewLength] = '\0';
    return m_pchData;
}

DVoid DStringA::ReleaseBuffer(DInt32 nNewLength)
{
    if (m_pchData == _nullStringA || GetData() == _nullDataA) return;

    if (!CopyBeforeWrite()) return;

    if (nNewLength == -1) nNewLength = (DInt32)DStdLib::strlen(m_pchData);
    if (nNewLength < 0) nNewLength = 0;
    if (nNewLength > GetData()->nAllocLength) nNewLength = GetData()->nAllocLength;

    DAssert(nNewLength <= GetData()->nAllocLength);
    GetData()->nDataLength = nNewLength;
    m_pchData[nNewLength] = '\0';
}

DVoid DStringA::FreeExtra()
{
    if (m_pchData == _nullStringA) return;

    DAssert(GetData()->nDataLength <= GetData()->nAllocLength);
    if (DAtomLoad32(&GetData()->nRefs) == 1 && GetData()->nDataLength != GetData()->nAllocLength)
    {
        DStringDataA* pOldData = GetData();
        if (AllocBuffer(GetData()->nDataLength))
        {
            DMemCopy(m_pchData, GetData()->nAllocLength + 1, pOldData->data(), pOldData->nDataLength);
            DAssert(m_pchData[GetData()->nDataLength] == '\0');
            DStringA::Release(pOldData);
        }
    }
    DAssert(GetData() != NULL);
}

DChar* DStringA::LockBuffer()
{
    DChar* lpsz = GetBuffer(0);
    if (lpsz != NULL && lpsz != _nullStringA) GetData()->nRefs = -1;
    return lpsz;
}

DVoid DStringA::UnlockBuffer()
{
    DAssert(DAtomLoad32(&GetData()->nRefs) == -1);
    if (GetData() != _nullDataA) GetData()->nRefs = 1;
}


DStringA& DStringA::operator+=(const DStringA& string)
{
    ConcatInPlace(string.GetData()->nDataLength, string.m_pchData);
    return *this;
}

DStringA& DStringA::operator+=(const DChar* lpsz)
{
    DAssert(lpsz == NULL || IsValidString(lpsz));
    ConcatInPlace(DStrlen(lpsz), lpsz);
    return *this;
}

DStringA& DStringA::operator+=(const DChar ch)
{
    ConcatInPlace(1, &ch);
    return *this;
}

DStringA& DStringA::operator+=(DStringRefA ref)
{
    if (ref.GetStr() != NULL && ref.GetLength() > 0) ConcatInPlace(ref.GetLength(), ref.GetStr());
    return *this;
}


DBool DStringA::IsTextUTF8() const
{
    return DUTF8::isUTF8((DByte*)m_pchData, GetDataLength());
}

DInt32 DStringA::GetUTF8CharCount() const
{
    return (DInt32)DUTF8::GetUTF8CharCount32((const DByte*)m_pchData, (DUInt32)GetDataLength());
}

DString DStringA::UTF8ToUnicode() const
{
    DString strRet = DUTF8::UTF8ToUCS2((DByte*)m_pchData, GetDataLength());
    return strRet;
}

DBool DStringA::IsTextUnicode() const
{
    return DUTF16::IsTextUCS2((const DVoid*)m_pchData, (DUInt32)GetDataLength());
}

DString DStringA::ToUnicode() const
{
    if (m_pchData == _nullStringA || GetDataLength() <= 0) return DString();
    return DUTF8::UTF8ToUCS2((const DByte*)m_pchData, (DUInt32)GetDataLength());
}

DBuffer DStringA::ToBuffer() const
{
    DBuffer buf((DByte*)m_pchData, GetData()->nDataLength);
    return buf;
}

DUInt32 DStringA::ToUInt32() const
{
    DUInt32 nVal = DStdLib::atoi(m_pchData);
    return nVal;
}


DInt32 DStringA::Compare(const DChar* lpsz) const
{
    if (lpsz == NULL) return (m_pchData[0] == '\0') ? 0 : 1;
    return DStdLib::strcmp(m_pchData, lpsz);
}

DInt32 DStringA::CompareNoCase(const DChar* lpsz) const
{
    if (lpsz == NULL) return (m_pchData[0] == '\0') ? 0 : 1;
    return DStdLib::stricmp(m_pchData, lpsz);
}

DInt32 DStringA::NaturalCompareNoCase(const DChar* a, const DChar* b)
{
    if (a == b) return 0;
    if (a == NULL) return (b[0] == '\0') ? 0 : -1;
    if (b == NULL) return (a[0] == '\0') ? 0 : 1;

    DInt32 ia = 0;
    DInt32 ib = 0;
    while (a[ia] != '\0' && b[ib] != '\0')
    {
        DByte ca = (DByte)a[ia];
        DByte cb = (DByte)b[ib];
        if (ca >= '0' && ca <= '9' && cb >= '0' && cb <= '9')
        {
            DInt32 za = ia;
            while (a[za] == '0')
                za++;
            DInt32 zb = ib;
            while (b[zb] == '0')
                zb++;
            DInt32 ea = za;
            while (a[ea] >= '0' && a[ea] <= '9')
                ea++;
            DInt32 eb = zb;
            while (b[eb] >= '0' && b[eb] <= '9')
                eb++;
            DInt32 lenA = ea - za;
            DInt32 lenB = eb - zb;
            if (lenA != lenB) return (lenA < lenB) ? -1 : 1;
            for (DInt32 k = 0; k < lenA; ++k)
            {
                if (a[za + k] != b[zb + k]) return ((DByte)a[za + k] < (DByte)b[zb + k]) ? -1 : 1;
            }
            // 数值相等时前导零多者排前 (如 "01" < "1"), 保证严格弱序与确定性排序
            DInt32 leadA = za - ia;
            DInt32 leadB = zb - ib;
            if (leadA != leadB) return (leadA > leadB) ? -1 : 1;
            ia = ea;
            ib = eb;
            continue;
        }
        if (ca >= 'A' && ca <= 'Z') ca = (DByte)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (DByte)(cb + 32);
        if (ca != cb) return (ca < cb) ? -1 : 1;
        ia++;
        ib++;
    }
    if (a[ia] == '\0' && b[ib] == '\0') return 0;
    return (a[ia] == '\0') ? -1 : 1;
}

DInt32 DStringA::CompareNaturalNoCase(const DChar* lpsz) const
{
    return NaturalCompareNoCase(m_pchData, lpsz);
}


DVoid DX86_STDCALL DStringA::Release(DStringDataA* pData)
{
    if (pData != _nullDataA)
    {
        DAssert(DAtomLoad32(&pData->nRefs) != 0);
        // fetch_sub 旧值判最后持有者, 防并发 double-free (同析构, 审计).
        if (DAtomDec32(&pData->nRefs) <= 1)
        {
            DFREE((void*)pData);
        }
    }
}

DUInt32 DX86_STDCALL DStringA::DStrlen(DCStr lpsz)
{
    return (lpsz == NULL) ? 0u : DStdLib::strlen(lpsz);
}

DBool DX86_STDCALL DStringA::IsValidString(DCStr lpsz)
{
    return (lpsz != NULL) ? true : false;
}

const DStringA& DX86_STDCALL DStringA::GetNullString()
{
    return *(DStringA*)&_nullStringA;
}

DStringDataA* DStringA::GetData() const
{
    DAssert(m_pchData != NULL);
    return ((DStringDataA*)m_pchData) - 1;
}


DBool DStringA::AllocBuffer(DInt32 nLen)
{
    DSizeT nAlloc = 0;
    //NULL is diffrent from len=0
    // [SECURITY] DAssert release no-op. nLen<0 让 sizeof+nLen+1 size_t
    // wrap → DALLOC 巨值; 即便 alloc 成 small (overflow + sizeof 抵消),
    // 后续 `pData->data()[nLen] = '\0'` 写到 [-1] OOB. 加 runtime check.
    if (nLen < 0 || nLen > D_INT_MAX - 1) return false;

    nAlloc = sizeof(DStringDataA) + nLen + 1;
    DStringDataA* pData = (DStringDataA*)DALLOC(nAlloc);
    if (pData == NULL)
    {
        return false;
    }
    pData->nRefs = 1;
    pData->data()[nLen] = '\0';
    pData->nDataLength = nLen;
    pData->nAllocLength = nLen;
    m_pchData = pData->data();

    return true;
}

DBool DStringA::AllocCopy(DStringA& dest, DInt32 nCopyLen, DInt32 nCopyIndex, DInt32 nExtraLen) const
{
    DBool bRet = false;
    DInt32 nNewLen = nCopyLen + nExtraLen;
    if (nNewLen == 0)
    {
        dest.Init();
        bRet = true;
    }
    else if (nNewLen >= nCopyLen)
    {
        if (dest.AllocBuffer(nNewLen))
        {
            DMemCopy(dest.m_pchData, nNewLen + 1, m_pchData + nCopyIndex, nCopyLen);
            bRet = true;
        }
    }

    return bRet;
}

DVoid DStringA::AssignCopy(DInt32 nSrcLen, const DChar* lpszSrcData)
{
    if (AllocBeforeWrite(nSrcLen))
    {
        DMemCopy(m_pchData, nSrcLen + 1, lpszSrcData, nSrcLen);
        GetData()->nDataLength = nSrcLen;
        m_pchData[nSrcLen] = '\0';
    }
}

// 写之前调。返回 false = 拿不到可写的独占缓冲 (分配失败), 调用方必须放弃这次写 —— 串此时原样未动, 还指着
// 共享块, 写进去会改到别的持有者手里那份。
//   - 先分配拷贝, 最后才 Release 旧块 (照 DBuffer::Reserve)。旧版先 Release 再从旧块拷: 另一线程上的持有者
//     恰好在这两步之间析构, 就把块释放了, 这边拷的是已释放内存 (Base review 2026-09-25 B4)。
//   - null 哨兵在只读段, 分配一块真的空块再返回, 任何漏网的原地写都落在堆上 (A1/A2)。有内容可改的成员在
//     空串上本来就先返回了, 走到这里的只有 Insert 这类会扩容的。
DBool DStringA::CopyBeforeWrite()
{
    DStringDataA* pData = GetData();
    if (pData == _nullDataA) return AllocBuffer(0);
    if (DAtomLoad32(&pData->nRefs) > 1)
    {
        if (!AllocBuffer(pData->nDataLength)) return false;  // m_pchData 没动, 仍是共享块
        DMemCopy(m_pchData, GetData()->nAllocLength + 1, pData->data(), pData->nDataLength + 1);
        DStringA::Release(pData);
    }
    DAssert(DAtomLoad32(&GetData()->nRefs) <= 1);
    return true;
}

DBool DStringA::AllocBeforeWrite(DInt32 nLen)
{
    DBool bRet = true;
    // 哨兵也要重新分配: 旧版对 nLen == 0 不分配, 调用方 (AssignCopy) 随后写 nDataLength / m_pchData[0] ——
    // 写的是只读哨兵 (A2)。
    if (GetData() == _nullDataA || DAtomLoad32(&GetData()->nRefs) > 1 || nLen > GetData()->nAllocLength)
    {
        Release();
        bRet = AllocBuffer(nLen);
    }
    DAssert(DAtomLoad32(&GetData()->nRefs) <= 1);
    return bRet;
}

DVoid DStringA::ConcatInPlace(DInt32 nSrcLen, const DChar* lpszSrcData)
{
    if (nSrcLen <= 0 || lpszSrcData == NULL) return;

    if (DAtomLoad32(&GetData()->nRefs) > 1 || nSrcLen > GetData()->nAllocLength - GetData()->nDataLength)
    {
        DStringDataA* pOldData = GetData();
        if (ConcatCopy(GetData()->nDataLength, m_pchData, nSrcLen, lpszSrcData))
        {
            DAssert(pOldData != NULL);
            DStringA::Release(pOldData);
        }
    }
    else
    {
        DMemMove(m_pchData + GetData()->nDataLength, GetData()->nAllocLength + 1 - GetData()->nDataLength, lpszSrcData,
                 nSrcLen);
        GetData()->nDataLength += nSrcLen;
        DAssert(GetData()->nDataLength <= GetData()->nAllocLength);
        m_pchData[GetData()->nDataLength] = '\0';
    }
}

DBool DStringA::ConcatCopy(DInt32 nSrc1Len, const DChar* lpszSrc1Data, DInt32 nSrc2Len, const DChar* lpszSrc2Data)
{
    DBool bRet = true;
    // 先查后加: 旧码 `nNewLen=a+b; if(nNewLen<a...)` 是有符号溢出 UB 反模式
    // (溢出本身已是 UB, 优化器有权假定不发生并删掉检查). 负长入参一并拒.
    if (nSrc1Len < 0 || nSrc2Len < 0 || nSrc1Len > D_INT_MAX - nSrc2Len)
    {
        bRet = false;
    }
    else if ((nSrc1Len + nSrc2Len) != 0)
    {
        DInt32 nNewLen = nSrc1Len + nSrc2Len;
        // === 来源经验 ===
        // - libstdc++ basic_string: 2x 增长（_M_create 在容量不足时 std::max
        //   (newSize, capacity*2)）。
        // - libc++ basic_string: __recommend() 也是 ≈ 2x，按 8 对齐。
        // - folly::fbstring: medium 模式起步 2x，超阈值切到 1.5x（参 fbstring
        //   论文 §4 "Growth Policy"）。
        // - Java ArrayList: 1.5x（int newCapacity = oldCapacity + (oldCapacity >> 1)）。
        // - Go runtime growslice: < 1024 时 2x、≥ 1024 时 1.25x。
        // 共识：必须几何增长，否则 push_back 循环退化到 O(N²)。1.5x vs 2x 的
        // 选择是"内存浪费"和"realloc 次数"的折中；fbstring 论文测下来 1.5x 平
        // 均更省，因为 1.5x 留下的空缺有可能被新 alloc 复用，2x 永远不会。
        //
        // === 解决的问题 ===
        // 旧版 AllocBuffer(nNewLen) 是精确分配，循环 `s += "x"` 一千次会触发
        // 一千次 realloc + 总共 O(N²) ≈ 50万 次 byte copy；改成 1.5x 之后
        // realloc 次数降到 log_1.5(1000) ≈ 17 次。1.5x 溢出时退化精确分配。
        const DInt32 kMaxChars = D_INT_MAX - 1;
        if (nNewLen > kMaxChars)
        {
            bRet = false;
        }
        else
        {
            DInt32 nAllocLen = (nNewLen <= kMaxChars - nNewLen / 2) ? (nNewLen + nNewLen / 2) : nNewLen;
            bRet = AllocBuffer(nAllocLen);
            if (!bRet && nAllocLen > nNewLen)
            {
                nAllocLen = nNewLen;
                bRet = AllocBuffer(nAllocLen);
            }
            if (bRet)
            {
                DMemCopy(m_pchData, nAllocLen + 1, lpszSrc1Data, nSrc1Len);
                DMemCopy(m_pchData + nSrc1Len, nAllocLen + 1 - nSrc1Len, lpszSrc2Data, nSrc2Len);
                // AllocBuffer 默认把 nDataLength 设为 nAllocLen（= 物理容量），
                // 改回 logical length。
                GetData()->nDataLength = nNewLen;
                m_pchData[nNewLen] = '\0';
            }
        }
    }
    return bRet;
}


/////////////////////////////////////////////////////////////////////////////////////////////
// DStringRefA — 非拥有视图。所有方法都不分配，只看 m_data + m_len。
//
// 来源：std::string_view（C++17）+ llvm::StringRef（2009-）。Compare/Find 用最
// 朴素 byte-wise 实现 — 现代 libc++ 的 std::string_view::find 也是 O(N×M) 的
// 朴素扫描；KMP/Boyer-Moore 在小 needle 上反而更慢。

DInt32 DStringRefA::Compare(DStringRefA other) const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    DInt32 otLen = (other.m_data != NULL && other.m_len > 0) ? other.m_len : 0;
    DInt32 minLen = myLen < otLen ? myLen : otLen;
    if (minLen > 0)
    {
        int cmp = DStdLib::memcmp(m_data, other.m_data, (DSizeT)minLen);
        if (cmp != 0) return (cmp < 0) ? -1 : 1;
    }
    if (myLen == otLen) return 0;
    return myLen < otLen ? -1 : 1;
}

DInt32 DStringRefA::CompareNoCase(DStringRefA other) const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    DInt32 otLen = (other.m_data != NULL && other.m_len > 0) ? other.m_len : 0;
    DInt32 minLen = myLen < otLen ? myLen : otLen;
    for (DInt32 i = 0; i < minLen; i++)
    {
        DByte a = _AsciiLowerByte((DByte)m_data[i]);
        DByte b = _AsciiLowerByte((DByte)other.m_data[i]);
        if (a != b) return (a < b) ? -1 : 1;
    }
    if (myLen == otLen) return 0;
    return myLen < otLen ? -1 : 1;
}

DBool DStringRefA::StartsWith(DStringRefA prefix) const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    DInt32 prLen = (prefix.m_data != NULL && prefix.m_len > 0) ? prefix.m_len : 0;
    if (prLen > myLen) return false;
    return prLen == 0 || DStdLib::memcmp(m_data, prefix.m_data, (DSizeT)prLen) == 0;
}

DBool DStringRefA::EndsWith(DStringRefA suffix) const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    DInt32 sfLen = (suffix.m_data != NULL && suffix.m_len > 0) ? suffix.m_len : 0;
    if (sfLen > myLen) return false;
    return sfLen == 0 || DStdLib::memcmp(m_data + (myLen - sfLen), suffix.m_data, (DSizeT)sfLen) == 0;
}

DInt32 DStringRefA::Find(DChar ch, DInt32 from) const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    if (from < 0) from = 0;
    if (from >= myLen) return -1;
    const DVoid* p = DStdLib::memchr(m_data + from, (DByte)ch, (DSizeT)(myLen - from));
    return (p == NULL) ? -1 : (DInt32)((const DChar*)p - m_data);
}

DInt32 DStringRefA::Find(DStringRefA needle, DInt32 from) const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    DInt32 ndLen = (needle.m_data != NULL && needle.m_len > 0) ? needle.m_len : 0;
    if (from < 0) from = 0;
    if (ndLen == 0) return from <= myLen ? from : -1;
    if (from > myLen || ndLen > myLen - from) return -1;
    DInt32 pos = _MemMem(m_data + from, myLen - from, needle.m_data, ndLen);
    return (pos < 0) ? -1 : (from + pos);
}

DInt32 DStringRefA::FindNoCase(DStringRefA needle, DInt32 from) const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    DInt32 ndLen = (needle.m_data != NULL && needle.m_len > 0) ? needle.m_len : 0;
    if (from < 0) from = 0;
    if (ndLen == 0) return from <= myLen ? from : -1;
    if (from > myLen || ndLen > myLen - from) return -1;
    DInt32 pos = _MemMemNoCase(m_data + from, myLen - from, needle.m_data, ndLen);
    return (pos < 0) ? -1 : (from + pos);
}

DStringRefA DStringRefA::SubStr(DInt32 from, DInt32 len) const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    if (from < 0) from = 0;
    if (from > myLen) from = myLen;
    DInt32 maxLen = myLen - from;
    if (len < 0 || len > maxLen) len = maxLen;
    return DStringRefA(m_data ? m_data + from : NULL, len);
}

DStringRefA DStringRefA::TrimLeft() const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    DInt32 i = 0;
    while (i < myLen && DStdLib::isspace((DByte)m_data[i]))
        i++;
    return DStringRefA(m_data ? m_data + i : NULL, myLen - i);
}

DStringRefA DStringRefA::TrimRight() const
{
    DInt32 j = (m_data != NULL && m_len > 0) ? m_len : 0;
    while (j > 0 && DStdLib::isspace((DByte)m_data[j - 1]))
        j--;
    return DStringRefA(m_data, j);
}

DStringRefA DStringRefA::Trim() const
{
    return TrimLeft().TrimRight();
}

DStringA DStringRefA::ToString() const
{
    // DStringA(ptr, len) ctor 走 AllocBuffer + memcpy，是真拥有的副本。
    return (m_data != NULL && m_len > 0) ? DStringA(m_data, m_len) : DStringA();
}


/////////////////////////////////////////////////////////////////////////////////////////////
// DStringSSOA — 固定容量内联字符串，24B 全栈，零 alloc/refcount。

DStringSSOA::DStringSSOA(DStringRefA src)
{
    DInt32 n = src.GetLength();
    if (n < 0 || src.GetStr() == NULL) n = 0;  // DStringRefA(p, len) 可带负 len 或 NULL: 钳 0 (台账 2.13)
    if (n > kCapacity) n = kCapacity;          // 截断
    if (n > 0) DMemMove(m_data, kCapacity + 1, src.GetStr(), n);
    m_data[n] = '\0';
    m_size = (DByte)n;
}

DBool DStringSSOA::Assign(DStringRefA src)
{
    DInt32 n = src.GetLength();
    if (n < 0) return false;  // fail-fast 同装不下: 拒绝且不做部分写入
    if (n > 0 && src.GetStr() == NULL) return false;
    if (n > kCapacity) return false;  // fail-fast，不做截断
    // 用 DMemMove 支持自切片重叠 (如 s.Assign(s.AsRef().SubStr(2, 5)))
    if (n > 0) DMemMove(m_data, kCapacity + 1, src.GetStr(), n);
    m_data[n] = '\0';
    m_size = (DByte)n;
    return true;
}

DBool DStringSSOA::Append(DChar ch)
{
    if ((DInt32)m_size >= kCapacity) return false;
    m_data[m_size] = ch;
    m_size++;
    m_data[m_size] = '\0';
    return true;
}

DBool DStringSSOA::Append(DStringRefA s)
{
    DInt32 n = s.GetLength();
    if (n <= 0) return n == 0;
    if (s.GetStr() == NULL) return false;
    if (n > kCapacity - (DInt32)m_size) return false;
    DMemMove(m_data + m_size, kCapacity + 1 - (DInt32)m_size, s.GetStr(), n);
    m_size = (DByte)((DInt32)m_size + n);
    m_data[m_size] = '\0';
    return true;
}

DStringA DStringSSOA::ToDStringA() const
{
    return m_size > 0 ? DStringA(m_data, (DInt32)m_size) : DStringA();
}


/////////////////////////////////////////////////////////////////////////////////////////////
// DString

DString::DString()
{
    Init();
}

DString::~DString()
{
    if (GetData() != _nullData)
    {
        // fetch_sub 旧值判最后持有者, 防并发 double-free (同窄版, 审计).
        if (DAtomDec32(&GetData()->nRefs) <= 1)
        {
            DFREE((void*)GetData());
        }
    }
}

DString::DString(DCWStr lpsz)
{
    if (lpsz == NULL)
    {
        Init();
    }
    else
    {
        DInt32 nLen = DStdLib::wcslen(lpsz);
        if (AllocBuffer(nLen))
        {
            DMemCopy(m_pchData, (nLen + 1) * sizeof(DWChar), lpsz, nLen * sizeof(DWChar));
            ReleaseBuffer(nLen);
        }
        else
        {
            Init();
        }
    }
}

DString::DString(const DWChar* lpch, DInt32 nLength)
{
    if (lpch == NULL || nLength < 0)
    {
        Init();
    }
    else
    {
        if (AllocBuffer(nLength))
        {
            DMemCopy(m_pchData, nLength * sizeof(DWChar), lpch, nLength * sizeof(DWChar));
            ReleaseBuffer(nLength);
        }
        else
        {
            Init();
        }
    }
}

DString::DString(DWChar ch, DInt32 nRepeat)
{
    Init();
    if (nRepeat >= 1)
    {
        if (AllocBuffer(nRepeat))
        {
            for (DInt32 i = 0; i < nRepeat; i++)
                m_pchData[i] = ch;
            m_pchData[nRepeat] = 0;
        }
    }
}

#if defined(BUILD_FOR_WINDOWS)
DString::DString(const wchar_t* lpsz)
{
    if (lpsz == NULL)
    {
        Init();
    }
    else
    {
        DInt32 nLen = DStdLib::wcslen((DWChar*)lpsz);
        if (AllocBuffer(nLen))
        {
            DMemCopy(m_pchData, (nLen + 1) * sizeof(DWChar), lpsz, nLen * sizeof(DWChar));
            ReleaseBuffer(nLen);
        }
        else
        {
            Init();
        }
    }
}

DString::DString(const wchar_t* lpch, DInt32 nLength)
{
    if (lpch == NULL || nLength < 0)
    {
        Init();
    }
    else
    {
        if (AllocBuffer(nLength))
        {
            DMemCopy(m_pchData, nLength * sizeof(DWChar), lpch, nLength * sizeof(DWChar));
            ReleaseBuffer(nLength);
        }
        else
        {
            Init();
        }
    }
}

DString::DString(wchar_t ch, DInt32 nRepeat)
{
    Init();
    if (nRepeat >= 1)
    {
        if (AllocBuffer(nRepeat))
        {
            for (DInt32 i = 0; i < nRepeat; i++)
                m_pchData[i] = (DWChar)ch;
            m_pchData[nRepeat] = 0;
        }
    }
}
#endif

DString::DString(const DString& stringSrc)
{
    DInt32 refs = DAtomLoad32(&stringSrc.GetData()->nRefs);
    DAssert(refs != 0);

    if (refs > 0)
    {
        DAssert(stringSrc.GetData() != _nullData);
        m_pchData = stringSrc.m_pchData;
        DAtomInc32(&GetData()->nRefs);
    }
    else if (stringSrc.GetData() == _nullData)
    {
        Init();
    }
    else
    {
        Init();
        AssignCopy(stringSrc.GetData()->nDataLength, stringSrc.m_pchData);
    }
}

// 见 DStringA 的 move ctor 注释：C++11 N2027 + Howard Hinnant 教科书 +
// vector 用 move_if_noexcept 的扩容优化。这里宽字符版本同款。
DString::DString(DString&& stringSrc) noexcept
{
    m_pchData = stringSrc.m_pchData;
    stringSrc.m_pchData = GetEmptyString().m_pchData;
}

DInt32 DString::GetRefCount() const
{
    return (DInt32)DAtomLoad32(&GetData()->nRefs);
}

DInt32 DString::GetDataLength() const
{
    return GetData()->nDataLength;
}

DInt32 DString::GetAllocLength() const
{
    return GetData()->nAllocLength;
}

DWChar* DString::GetStr() const
{
    return m_pchData;
}

DString::operator const DWChar*() const
{
    return m_pchData;
}

#if defined(BUILD_FOR_WINDOWS)
DString::operator const wchar_t*() const
{
    return (wchar_t*)m_pchData;
}
#endif

DString& DString::operator=(DWChar ch)
{
    AssignCopy(1, &ch);
    return *this;
}

DString& DString::operator=(DWChar* lpsz)
{
    return *this = (const DWChar*)lpsz;
}

DString& DString::operator=(const DWChar* lpsz)
{
    if (lpsz == NULL)
    {
        Release();
        return *this;
    }

    DAssert(IsValidString(lpsz));
    DUInt32 nSrcLen = (DUInt32)DStrlen(lpsz);
    if (_PointsIntoBuffer(lpsz))
    {
        if (GetData() != _nullData && DAtomLoad32(&GetData()->nRefs) < 0)
        {
            DMemMove(m_pchData, (DSizeT)(GetData()->nAllocLength + 1) * sizeof(DWChar), lpsz,
                     (DSizeT)(nSrcLen + 1) * sizeof(DWChar));
            GetData()->nDataLength = (DInt32)nSrcLen;
            return *this;
        }
        DString tmp(lpsz, (DInt32)nSrcLen);
        if (nSrcLen > 0 && (DUInt32)tmp.GetDataLength() != nSrcLen) return *this;
        *this = static_cast<DString&&>(tmp);
        return *this;
    }
    AssignCopy((DInt32)nSrcLen, lpsz);
    return *this;
}

#if defined(BUILD_FOR_WINDOWS)
DString& DString::operator=(wchar_t ch)
{
    AssignCopy(1, (DWChar*)&ch);
    return *this;
}

DString& DString::operator=(wchar_t* lpsz)
{
    return *this = (const DWChar*)lpsz;
}

DString& DString::operator=(const wchar_t* lpsz)
{
    return *this = (const DWChar*)lpsz;
}
#endif

DString& DString::operator=(const DString& stringSrc)
{
    if (m_pchData != stringSrc.m_pchData)
    {
        if ((DAtomLoad32(&GetData()->nRefs) < 0 && GetData() != _nullData) ||
            DAtomLoad32(&stringSrc.GetData()->nRefs) < 0)
        {
            AssignCopy(stringSrc.GetData()->nDataLength, stringSrc.m_pchData);
        }
        else
        {
            Release();
            DAssert(stringSrc.GetData() != _nullData);
            m_pchData = stringSrc.m_pchData;
            DAtomInc32(&GetData()->nRefs);
        }
    }
    return *this;
}

// 同 DStringA::operator=(DString&&)：swap-and-let-src-destruct，零原子操作。
DString& DString::operator=(DString&& stringSrc) noexcept
{
    if (this != &stringSrc)
    {
        DWChar* tmp = m_pchData;
        m_pchData = stringSrc.m_pchData;
        stringSrc.m_pchData = tmp;
    }
    return *this;
}

DVoid DString::Init()
{
    m_pchData = GetEmptyString().m_pchData;
}

DVoid DString::AddRef()
{
    if (GetData() != _nullData)
    {
        DAtomInc32(&(GetData()->nRefs));
    }
}

DVoid DString::Release()
{
    if (GetData() != _nullData)
    {
        DAssert(DAtomLoad32(&GetData()->nRefs) != 0);
        // fetch_sub 旧值判最后持有者, 防并发 double-free (同窄版, 审计).
        if (DAtomDec32(&GetData()->nRefs) <= 1)
        {
            DFREE((void*)GetData());
        }
        Init();
    }
}

DVoid DString::Attach(DWChar* pStr)
{
    DAssert(m_pchData == _nullString);
    if (m_pchData != _nullString) Release();
    if (pStr != NULL) m_pchData = pStr;
}

DVoid DString::Detach()
{
    Init();
}

DBool DString::IsNull() const
{
    return (m_pchData == _nullString);
}

DVoid DString::Null()
{
    if (m_pchData == _nullString) return;

    if (DAtomLoad32(&GetData()->nRefs) >= 0)
        Release();
    else
        Init();
}

#if defined(BUILD_FOR_WINDOWS)
DVoid DString::Attach(wchar_t* pStr)
{
    Attach((DWChar*)pStr);
}
#endif

DVoid DString::PrintIt() const
{
    DStringA strA = this->ToAnsi();
    DPrintf("%s", strA.GetStr());
}

DVoid DString::Print() const
{
    DStringA strA = this->ToAnsi();
    DPrintf("%s\n", strA.GetStr());
}

DVoid DString::Dump() const
{
    DPrintf("RefCount:%d DataLen:%d AllocLen:%d\n", GetRefCount(), GetDataLength(), GetAllocLength());
    if (IsEmpty())
    {
        DPrintf("Empty DString\n");
    }
    else
    {
        Print();
    }
}


DWChar DString::GetAt(DInt32 nIndex) const
{
    // PR-G：Release 越界返回 0 兜底，同 DStringA。
    if (nIndex < 0 || nIndex >= GetData()->nDataLength) return 0;
    return m_pchData[nIndex];
}

DWChar DString::operator[](DInt32 nIndex) const
{
    if (nIndex < 0 || nIndex >= GetData()->nDataLength) return 0;
    return m_pchData[nIndex];
}

DVoid DString::SetAt(DInt32 nIndex, DWChar ch)
{
    // PR-G：越界静默 no-op（同 DStringA::SetAt 的兜底语义）。
    if (nIndex < 0 || nIndex >= GetData()->nDataLength) return;
    if (!CopyBeforeWrite()) return;
    m_pchData[nIndex] = ch;
}

DVoid DString::SetStr(const DWChar* lpsz, DInt32 len)
{
    if (!IsValidString(m_pchData))
    {
        Init();
    }
    if (lpsz == NULL || len <= 0)
    {
        Empty();
        return;
    }
    if (_PointsIntoBuffer(lpsz))
    {
        DBool bLocked = (GetData() != _nullData && DAtomLoad32(&GetData()->nRefs) < 0);
        if (bLocked && len <= GetData()->nAllocLength)
        {
            DMemMove(m_pchData, (DSizeT)(GetData()->nAllocLength + 1) * sizeof(DWChar), lpsz,
                     (DSizeT)len * sizeof(DWChar));
            m_pchData[len] = 0;
            GetData()->nDataLength = len;
            return;
        }
        DUInt32 nSrcLen = (DUInt32)len;
        DString tmp(lpsz, (DInt32)nSrcLen);
        if (nSrcLen > 0 && (DUInt32)tmp.GetDataLength() != nSrcLen) return;
        *this = static_cast<DString&&>(tmp);
        if (bLocked && GetData() != _nullData) DAtomStore32(&GetData()->nRefs, -1);
        return;
    }
    if (AllocBeforeWrite(len))
    {
        DMemCopy(m_pchData, (len + 1) * sizeof(DWChar), lpsz, len * sizeof(DWChar));
        ReleaseBuffer(len);
    }
}

DUInt32 DString::CalStrLen() const
{
    return DString::DStrlen(m_pchData);
}

DBool DString::IsEmpty() const
{
    return GetData()->nDataLength == 0;
}

DVoid DString::Empty()
{
    if (GetData()->nDataLength == 0) return;

    if (DAtomLoad32(&GetData()->nRefs) >= 0)
        Release();
    else
        *this = u"";

    DAssert(GetData()->nDataLength == 0);
    DAssert(DAtomLoad32(&GetData()->nRefs) < 0 || GetData()->nAllocLength == 0);
}

DBool DString::StartWith(const DWChar* lpStr) const
{
    // 同 DStringA::StartWith：旧 impl 不验证 prefix 长度 ≤ self.length 就 memcmp
    // 越界读 self buffer。改成 forward 给 StartsWith(DStringRef) — 那里有正确的
    // 长度检查。
    return StartsWith(DStringRef(lpStr));
}

DStringRef DString::AsRef() const
{
    return DStringRef(m_pchData, GetData()->nDataLength);
}

DBool DString::StartsWith(DStringRef prefix) const
{
    return AsRef().StartsWith(prefix);
}

DBool DString::EndsWith(DStringRef suffix) const
{
    return AsRef().EndsWith(suffix);
}

DBool DString::Contains(DStringRef needle) const
{
    return AsRef().Contains(needle);
}

DBool DString::Split(DWChar wc, DString& part1, DString& part2) const
{
    DInt32 strIndex = Find(wc, 0);
    if (strIndex == -1)
    {
        DString selfCopy(*this);
        part1 = selfCopy;
        part2.Empty();
        return false;
    }
    else
    {
        DString leftPart = Left(strIndex);
        DString rightPart = Right(GetDataLength() - strIndex - 1);
        part1 = leftPart;
        part2 = rightPart;
        return true;
    }
}

#if defined(BUILD_FOR_WINDOWS)
DVoid DString::SetAt(DInt32 nIndex, wchar_t ch)
{
    SetAt(nIndex, (DWChar)ch);
}

DVoid DString::SetStr(const wchar_t* lpsz, DInt32 len)
{
    SetStr((const DWChar*)lpsz, len);
}

DBool DString::StartWith(const wchar_t* lpStr) const
{
    return StartWith((const DWChar*)lpStr);
}

DBool DString::Split(wchar_t wc, DString& part1, DString& part2) const
{
    return Split((DWChar)wc, part1, part2);
}
#endif

DString DString::Left(DInt32 nCount) const
{
    if (nCount < 0)
        nCount = 0;
    else if (nCount > GetData()->nDataLength)
        nCount = GetData()->nDataLength;

    DString dest;
    AllocCopy(dest, nCount, 0, 0);
    return dest;
}

DString DString::Mid(DInt32 nFirst, DInt32 nCount) const
{
    // 减法钳位, 同 DStringA::Mid (Base review 2026-09-25 A6)。
    DInt32 nLength = GetData()->nDataLength;
    if (nFirst < 0) nFirst = 0;
    if (nCount < 0) nCount = 0;
    if (nFirst > nLength) nFirst = nLength;
    if (nCount > nLength - nFirst) nCount = nLength - nFirst;

    DString dest;
    AllocCopy(dest, nCount, nFirst, 0);
    return dest;
}

DString DString::Mid(DInt32 nFirst) const
{
    if (nFirst < 0) nFirst = 0;
    return Mid(nFirst, GetData()->nDataLength - nFirst);
}

DString DString::Right(DInt32 nCount) const
{
    if (nCount < 0)
        nCount = 0;
    else if (nCount > GetData()->nDataLength)
        nCount = GetData()->nDataLength;

    DString dest;
    AllocCopy(dest, nCount, GetData()->nDataLength - nCount, 0);
    return dest;
}

DString DString::SpanIncluding(const DWChar* lpszCharSet) const
{
    if (lpszCharSet == NULL) return DString();
    return Left(DStdLib::wcsspn(m_pchData, lpszCharSet));
}

DString DString::SpanExcluding(const DWChar* lpszCharSet) const
{
    if (lpszCharSet == NULL) return Left((DInt32)DStdLib::wcslen(m_pchData));
    return Left(DStdLib::wcscspn(m_pchData, lpszCharSet));
}

#if defined(BUILD_FOR_WINDOWS)
DString DString::SpanIncluding(const wchar_t* lpszCharSet) const
{
    return SpanIncluding((const DWChar*)lpszCharSet);
}

DString DString::SpanExcluding(const wchar_t* lpszCharSet) const
{
    return SpanExcluding((const DWChar*)lpszCharSet);
}
#endif

DVoid DString::MakeUpper()
{
    if (GetData()->nDataLength == 0) return;
    if (!CopyBeforeWrite()) return;
    DStdLib::MakeUpperW(m_pchData);
}

DVoid DString::MakeLower()
{
    if (GetData()->nDataLength == 0) return;
    if (!CopyBeforeWrite()) return;
    DStdLib::MakeLowerW(m_pchData);
}

DVoid DString::MakeReverse()
{
    if (GetData()->nDataLength == 0) return;
    if (!CopyBeforeWrite()) return;
    DStdLib::wcsrev(m_pchData);
}


DInt32 DString::Find(DWChar ch) const
{
    return Find(ch, 0);
}

DInt32 DString::ReverseFind(DWChar ch) const
{
    DWChar* lpsz = DStdLib::wcsrchr(m_pchData, ch);
    return (lpsz == NULL) ? -1 : (DInt32)(lpsz - m_pchData);
}

DInt32 DString::Find(DWChar ch, DInt32 nStart) const
{
    DInt32 nLength = GetData()->nDataLength;
    if (nStart < 0 || nStart >= nLength) return -1;

    DWChar* lpsz = DStdLib::wcschr(m_pchData + nStart, ch);
    return (lpsz == NULL) ? -1 : (DInt32)(lpsz - m_pchData);
}

DInt32 DString::FindOneOf(const DWChar* lpszCharSet) const
{
    if (lpszCharSet == NULL) return -1;
    DWChar* lpsz = (DWChar*)DStdLib::wcspbrk(m_pchData, lpszCharSet);
    return (lpsz == NULL) ? -1 : (DInt32)(lpsz - m_pchData);
}

DInt32 DString::Find(const DWChar* lpszSub) const
{
    return Find(lpszSub, 0);
}

DInt32 DString::Find(const DWChar* lpszSub, DInt32 nStart) const
{
    if (lpszSub == NULL) return -1;

    DInt32 nLength = GetData()->nDataLength;
    if (nStart < 0 || nStart > nLength) return -1;

    DInt32 nSubLen = (DInt32)DStdLib::wcslen(lpszSub);
    if (nSubLen == 0) return nStart;

    const DWChar* pBase = m_pchData + nStart;
    DInt32 nHayLen = (DInt32)DStdLib::wcslen(pBase);
    if (nHayLen > nLength - nStart) nHayLen = nLength - nStart;
    DInt32 pos = _WMemMem(pBase, nHayLen, lpszSub, nSubLen);
    return (pos < 0) ? -1 : (nStart + pos);
}

DInt32 DString::Find(const DString& sub, DInt32 nStart) const
{
    return Find(sub.AsRef(), nStart);
}

DInt32 DString::Find(DStringRef sub, DInt32 nStart) const
{
    return AsRef().Find(sub, nStart);
}

DInt32 DString::FindNoCase(const DWChar* lpszSub, DInt32 nStart) const
{
    if (lpszSub == NULL) return -1;

    DInt32 nLength = GetData()->nDataLength;
    if (nStart < 0 || nStart > nLength) return -1;

    DInt32 nSubLen = (DInt32)DStdLib::wcslen(lpszSub);
    if (nSubLen == 0) return nStart;

    const DWChar* pBase = m_pchData + nStart;
    DInt32 nHayLen = (DInt32)DStdLib::wcslen(pBase);
    if (nHayLen > nLength - nStart) nHayLen = nLength - nStart;
    DInt32 pos = _WMemMemNoCase(pBase, nHayLen, lpszSub, nSubLen);
    return (pos < 0) ? -1 : (nStart + pos);
}

DInt32 DString::FindNoCase(const DString& sub, DInt32 nStart) const
{
    return FindNoCase(sub.AsRef(), nStart);
}

DInt32 DString::FindNoCase(DStringRef sub, DInt32 nStart) const
{
    return AsRef().FindNoCase(sub, nStart);
}

#if defined(BUILD_FOR_WINDOWS)
DInt32 DString::Find(wchar_t ch) const
{
    return Find((DWChar)ch);
}

DInt32 DString::ReverseFind(wchar_t ch) const
{
    return ReverseFind((DWChar)ch);
}

DInt32 DString::Find(wchar_t ch, DInt32 nStart) const
{
    return Find((DWChar)ch, nStart);
}

DInt32 DString::FindOneOf(const wchar_t* lpszCharSet) const
{
    return FindOneOf((const DWChar*)lpszCharSet);
}

DInt32 DString::Find(const wchar_t* lpszSub) const
{
    return Find((const DWChar*)lpszSub);
}

DInt32 DString::Find(const wchar_t* lpszSub, DInt32 nStart) const
{
    return Find((const DWChar*)lpszSub, nStart);
}

DInt32 DString::FindNoCase(const wchar_t* lpszSub, DInt32 nStart) const
{
    return FindNoCase((const DWChar*)lpszSub, nStart);
}
#endif

DInt32 DString::Replace(DWChar chOld, DWChar chNew)
{
    DInt32 nCount = 0;
    if (chOld != chNew && GetData()->nDataLength > 0)
    {
        if (!CopyBeforeWrite()) return 0;
        DWChar* psz = m_pchData;
        DWChar* pszEnd = psz + GetData()->nDataLength;
        for (; psz < pszEnd; psz++)
        {
            if (*psz == chOld)
            {
                *psz = chNew;
                nCount++;
            }
        }
    }
    return nCount;
}

DInt32 DString::Replace(const DWChar* lpszOld, const DWChar* lpszNew)
{
    if (lpszOld == NULL) return 0;
    if (lpszNew == NULL) lpszNew = u"";

    // 自替换保护, 同 DStringA::Replace (台账 2.13)。
    DString strOldCopy, strNewCopy;
    if (_PointsIntoBuffer(lpszOld))
    {
        strOldCopy = lpszOld;
        if (strOldCopy.GetDataLength() != (DInt32)DStrlen(lpszOld)) return -1;
        lpszOld = strOldCopy.GetStr();
    }
    if (_PointsIntoBuffer(lpszNew))
    {
        strNewCopy = lpszNew;
        if (strNewCopy.GetDataLength() != (DInt32)DStrlen(lpszNew)) return -1;
        lpszNew = strNewCopy.GetStr();
    }

    DInt32 nSourceLen = DStrlen(lpszOld);
    if (nSourceLen == 0) return 0;
    DInt32 nReplacementLen = DStrlen(lpszNew);

    // loop once to figure out the size of the result string
    DInt32 nCount = 0;
    DWChar* lpszStart = m_pchData;
    DWChar* lpszEnd = m_pchData + GetData()->nDataLength;
    DWChar* lpszTarget = NULL;
    while (lpszStart < lpszEnd)
    {
        while ((lpszTarget = (DWChar*)DStdLib::wcsstr(lpszStart, lpszOld)) != NULL)
        {
            nCount++;
            lpszStart = lpszTarget + nSourceLen;
        }
        lpszStart += DStdLib::wcslen(lpszStart) + 1;
    }

    // if any changes were made, make them
    if (nCount > 0)
    {
        if (!CopyBeforeWrite()) return -1;

        DInt32 nCurLength = GetData()->nDataLength;
        // 防 (nReplacementLen - nSourceLen) * nCount 溢出 DInt32 (同窄字符版本)。
        DInt64 newLen64 = (DInt64)nCurLength + (DInt64)(nReplacementLen - nSourceLen) * (DInt64)nCount;
        if (newLen64 < 0 || newLen64 > 0x7FFFFFFE) return -1;
        DInt32 nNewLength = (DInt32)newLen64;
        if (GetData()->nAllocLength < nNewLength || DAtomLoad32(&GetData()->nRefs) > 1)
        {
            DStringData* pOldData = GetData();
            DWChar* pstr = m_pchData;
            if (!AllocBuffer(nNewLength)) return -1;
            DMemCopy(m_pchData, (DSizeT)(GetData()->nAllocLength + 1) * sizeof(DWChar), pstr,
                     (DSizeT)(pOldData->nDataLength + 1) * sizeof(DWChar));
            DString::Release(pOldData);
        }
        // 缓冲实际容量 nAllocLength+1 个宽字符 (含 NUL 槽), 作为写入硬上界, 取代未定义的 cchBuffLen。
        DWChar* bufEnd = m_pchData + GetData()->nAllocLength + 1;
        m_pchData[nCurLength] = 0;
        lpszStart = m_pchData;
        lpszEnd = m_pchData + nCurLength;

        // loop again to actually do the work
        while (lpszStart < lpszEnd)
        {
            while ((lpszTarget = (DWChar*)DStdLib::wcsstr(lpszStart, lpszOld)) != NULL)
            {
                DInt32 nBalance = nCurLength - ((DInt32)(lpszTarget - m_pchData) + nSourceLen);
                DMemMove(lpszTarget + nReplacementLen,
                         (DSizeT)(bufEnd - (lpszTarget + nReplacementLen)) * sizeof(DWChar),
                         lpszTarget + nSourceLen, nBalance * sizeof(DWChar));
                DMemCopy(lpszTarget, (DSizeT)(bufEnd - lpszTarget) * sizeof(DWChar), lpszNew,
                         nReplacementLen * sizeof(DWChar));
                lpszStart = lpszTarget + nReplacementLen;
                lpszStart[nBalance] = 0;
                nCurLength += (nReplacementLen - nSourceLen);
                lpszEnd = m_pchData + nCurLength;
            }
            lpszStart += DStdLib::wcslen(lpszStart) + 1;
        }
        m_pchData[nNewLength] = 0;
        GetData()->nDataLength = nNewLength;
    }
    return nCount;
}

DInt32 DString::Remove(DWChar chRemove)
{
    if (GetData()->nDataLength == 0) return 0;  // 空串不写只读哨兵 (A1)
    if (!CopyBeforeWrite()) return 0;

    DWChar* pstrSource = m_pchData;
    DWChar* pstrDest = m_pchData;
    DWChar* pstrEnd = m_pchData + GetData()->nDataLength;

    for (; pstrSource < pstrEnd; pstrSource++)
    {
        if (*pstrSource != chRemove)
        {
            *pstrDest++ = *pstrSource;
        }
    }
    *pstrDest = 0;
    DInt32 nCount = (DInt32)(pstrSource - pstrDest);
    GetData()->nDataLength -= nCount;

    return nCount;
}

#if defined(BUILD_FOR_WINDOWS)
DInt32 DString::Replace(wchar_t chOld, wchar_t chNew)
{
    return Replace((DWChar)chOld, (DWChar)chNew);
}

DInt32 DString::Replace(const wchar_t* lpszOld, const wchar_t* lpszNew)
{
    return Replace((const DWChar*)lpszOld, (const DWChar*)lpszNew);
}

DInt32 DString::Remove(wchar_t chRemove)
{
    return Remove((DWChar)chRemove);
}
#endif

// insert DCharacter at zero-based index; concatenates if index is past end of string
DInt32 DString::Insert(DInt32 nIndex, DWChar ch)
{
    if (!CopyBeforeWrite()) return -1;

    if (nIndex < 0) nIndex = 0;

    DInt32 nNewLength = GetData()->nDataLength;
    if (nNewLength >= 0x7FFFFFFE) return -1;
    if (nIndex > nNewLength) nIndex = nNewLength;
    nNewLength++;

    if (GetData()->nAllocLength < nNewLength)
    {
        DStringData* pOldData = GetData();
        DWChar* pstr = m_pchData;
        if (!AllocBuffer(nNewLength)) return -1;
        DMemCopy(m_pchData, (nNewLength + 1) * sizeof(DWChar), pstr, (pOldData->nDataLength + 1) * sizeof(DWChar));
        DString::Release(pOldData);
    }

    // move existing bytes down
    DMemMove(m_pchData + nIndex + 1, (GetData()->nAllocLength - nIndex) * sizeof(DWChar), m_pchData + nIndex,
             (nNewLength - nIndex) * sizeof(DWChar));
    m_pchData[nIndex] = ch;
    GetData()->nDataLength = nNewLength;

    return nNewLength;
}

// insert substring at zero-based index; concatenates if index is past end of string
DInt32 DString::Insert(DInt32 nIndex, const DWChar* pstr)
{
    if (nIndex < 0) nIndex = 0;

    // 自插入保护, 同 DStringA::Insert (2026-09 Base review §2.9)。
    DString strSelfCopy;
    if (_PointsIntoBuffer(pstr))
    {
        strSelfCopy = pstr;
        if (*pstr != 0 && strSelfCopy.IsEmpty()) return -1;
        pstr = strSelfCopy.GetStr();
    }

    DInt32 nInsertLength = DStrlen(pstr);
    DInt32 nNewLength = GetData()->nDataLength;
    if (nInsertLength > 0)
    {
        if (!CopyBeforeWrite()) return -1;
        if (nIndex > nNewLength) nIndex = nNewLength;
        // 溢出界, 同 DStringA::Insert (台账 2.13)
        if ((DInt64)nNewLength + (DInt64)nInsertLength > 0x7FFFFFFE) return -1;
        nNewLength += nInsertLength;

        if (GetData()->nAllocLength < nNewLength)
        {
            DStringData* pOldData = GetData();
            DWChar* pstrTmp = m_pchData;
            if (!AllocBuffer(nNewLength)) return -1;
            DMemCopy(m_pchData, (nNewLength + 1) * sizeof(DWChar), pstrTmp,
                     (pOldData->nDataLength + 1) * sizeof(DWChar));
            DString::Release(pOldData);
        }

        // move existing bytes down
        DMemMove(m_pchData + nIndex + nInsertLength,
                 (GetData()->nAllocLength + 1 - nIndex - nInsertLength) * sizeof(DWChar), m_pchData + nIndex,
                 (nNewLength - nIndex - nInsertLength + 1) * sizeof(DWChar));
        DMemCopy(m_pchData + nIndex, (GetData()->nAllocLength + 1 - nIndex) * sizeof(DWChar), pstr,
                 nInsertLength * sizeof(DWChar));
        GetData()->nDataLength = nNewLength;
    }

    return nNewLength;
}

// delete nCount DCharacters starting at zero-based index
DInt32 DString::Delete(DInt32 nIndex, DInt32 nCount)
{
    if (nIndex < 0) nIndex = 0;
    DInt32 nLength = GetData()->nDataLength;
    if (nCount > 0 && nIndex < nLength)
    {
        if (nCount > nLength - nIndex) nCount = nLength - nIndex;  // 减法钳位, 同 DStringA::Delete (A6)
        if (!CopyBeforeWrite()) return nLength;
        DInt32 nBytesToCopy = nLength - (nIndex + nCount) + 1;

        DMemMove(m_pchData + nIndex, (GetData()->nAllocLength + 1 - nIndex) * sizeof(DWChar),
                 m_pchData + nIndex + nCount, nBytesToCopy * sizeof(DWChar));
        nLength -= nCount;
        GetData()->nDataLength = nLength;
    }
    return nLength;
}

DString& DString::Append(DInt32 n)
{
    // 直接格式化成宽字符 + ConcatInPlace 一次 (优化): 取代
    // DNumConv::Int32toString (1 次 DStringA 分配) + ToUnicode (1 次 DString 分配)。
    // 输出与十进制 "%d" 一致: 负号 + 数字, 无前导 0, 0 输出 "0", INT_MIN 安全。
    DWChar tmp[16];
    DInt32 t = 0;
    DUInt32 u = (n < 0) ? (0u - (DUInt32)n) : (DUInt32)n;
    if (u == 0) tmp[t++] = (DWChar)'0';
    while (u)
    {
        tmp[t++] = (DWChar)('0' + (u % 10));
        u /= 10;
    }
    DWChar buf[16];
    DInt32 len = 0;
    if (n < 0) buf[len++] = (DWChar)'-';
    while (t > 0) buf[len++] = tmp[--t];
    ConcatInPlace(len, buf);
    return *this;
}

DString& DString::Append(DWChar* pStr)
{
    *this += pStr;
    return *this;
}

DString& DString::Append(const DWChar* pStr)
{
    *this += pStr;
    return *this;
}

DString& DString::Append(const DWChar* pStr, DInt32 nLen)
{
    if (pStr != NULL && nLen > 0) ConcatInPlace(nLen, pStr);
    return *this;
}

DString& DString::Append(const DString& str)
{
    ConcatInPlace(str.GetData()->nDataLength, str.m_pchData);
    return *this;
}

DString& DString::Append(DStringRef ref)
{
    if (ref.GetStr() != NULL && ref.GetLength() > 0) ConcatInPlace(ref.GetLength(), ref.GetStr());
    return *this;
}

#if defined(BUILD_FOR_WINDOWS)
DInt32 DString::Insert(DInt32 nIndex, wchar_t ch)
{
    return Insert(nIndex, (DWChar)ch);
}

DInt32 DString::Insert(DInt32 nIndex, const wchar_t* pstr)
{
    return Insert(nIndex, (const DWChar*)pstr);
}

DString& DString::Append(wchar_t* pStr)
{
    return Append((DWChar*)pStr);
}

DString& DString::Append(const wchar_t* pStr)
{
    return Append((const DWChar*)pStr);
}

DString& DString::Append(const wchar_t* pStr, DInt32 nLen)
{
    return Append((const DWChar*)pStr, nLen);
}
#endif

// 宽串 Trim (Base review 2026-09-25 A1/A7): 空串直接返回 (不写只读哨兵); 空白判定走 DStdLib::iswspace ——
// 旧版把 UTF-16 码元直接喂给单字节 ctype 表, 表查的是低 8 位: U+4E0A '上' 的低字节 0x0A 被当成 '\n',
// "上海".TrimLeft() 得 "海", "三/下/不" 等一大批常用字同样会被当空白削掉。
DVoid DString::TrimLeft()
{
    if (GetData()->nDataLength == 0) return;
    if (!CopyBeforeWrite()) return;

    DWChar* lpsz = m_pchData;
    while (DStdLib::iswspace(*lpsz))
    {
        lpsz = DStdLib::CharNextW(lpsz);
    }

    DInt32 nDataLength = GetData()->nDataLength - (DInt32)(lpsz - m_pchData);
    DMemMove(m_pchData, (GetData()->nAllocLength + 1) * sizeof(DWChar), lpsz, (nDataLength + 1) * sizeof(DWChar));
    GetData()->nDataLength = nDataLength;
}

DVoid DString::TrimRight()
{
    if (GetData()->nDataLength == 0) return;
    if (!CopyBeforeWrite()) return;

    DWChar* lpsz = m_pchData;
    DWChar* lpszLast = NULL;
    while (*lpsz != 0)
    {
        if (DStdLib::iswspace(*lpsz))
        {
            if (lpszLast == NULL) lpszLast = lpsz;
        }
        else
        {
            lpszLast = NULL;
        }

        lpsz = DStdLib::CharNextW(lpsz);
    }

    if (lpszLast != NULL)
    {
        // truncate at trailing space start
        *lpszLast = 0;
        GetData()->nDataLength = (DInt32)(lpszLast - m_pchData);
    }
}

DVoid DString::TrimLeft(DWChar chTarget)
{
    // chTarget == 0: 旧版在 NUL 上原地打转 (CharNextW 遇 NUL 不前进) —— 死循环。
    if (GetData()->nDataLength == 0 || chTarget == 0) return;
    if (!CopyBeforeWrite()) return;
    DWChar* lpsz = m_pchData;

    while (chTarget == *lpsz)
        lpsz = DStdLib::CharNextW(lpsz);

    if (lpsz != m_pchData)
    {
        DInt32 nDataLength = GetData()->nDataLength - (DInt32)(lpsz - m_pchData);
        DMemMove(m_pchData, (GetData()->nAllocLength + 1) * sizeof(DWChar), lpsz, (nDataLength + 1) * sizeof(DWChar));
        GetData()->nDataLength = nDataLength;
    }
}

DVoid DString::TrimLeft(const DWChar* lpszTargets)
{
    if (DStrlen(lpszTargets) == 0 || GetData()->nDataLength == 0) return;

    DString strTargetsCopy;
    if (_PointsIntoBuffer(lpszTargets))
    {
        strTargetsCopy = lpszTargets;
        if (strTargetsCopy.IsEmpty()) return;
        lpszTargets = strTargetsCopy.GetStr();
    }

    if (!CopyBeforeWrite()) return;
    DWChar* lpsz = m_pchData;

    while (*lpsz != 0)
    {
        DWChar* pNext = DStdLib::CharNextW(lpsz);
        if (pNext > lpsz + 1)
        {
            if (DStdLib::wcschr_db((DWChar*)lpszTargets, *lpsz, *(lpsz + 1)) == NULL) break;
        }
        else
        {
            if (DStdLib::wcschr((DWChar*)lpszTargets, *lpsz) == NULL) break;
        }
        lpsz = pNext;
    }

    if (lpsz != m_pchData)
    {
        DInt32 nDataLength = GetData()->nDataLength - (DInt32)(lpsz - m_pchData);
        DMemMove(m_pchData, (GetData()->nAllocLength + 1) * sizeof(DWChar), lpsz, (nDataLength + 1) * sizeof(DWChar));
        GetData()->nDataLength = nDataLength;
    }
}

DVoid DString::TrimRight(DWChar chTarget)
{
    if (GetData()->nDataLength == 0 || chTarget == 0) return;
    if (!CopyBeforeWrite()) return;
    DWChar* lpsz = m_pchData;
    DWChar* lpszLast = NULL;

    while (*lpsz != 0)
    {
        if (*lpsz == chTarget)
        {
            if (lpszLast == NULL) lpszLast = lpsz;
        }
        else
        {
            lpszLast = NULL;
        }
        lpsz = DStdLib::CharNextW(lpsz);
    }

    if (lpszLast != NULL)
    {
        *lpszLast = 0;
        GetData()->nDataLength = (DInt32)(lpszLast - m_pchData);
    }
}

DVoid DString::TrimRight(const DWChar* lpszTargetList)
{
    if (DStrlen(lpszTargetList) == 0 || GetData()->nDataLength == 0) return;

    DString strTargetsCopy;
    if (_PointsIntoBuffer(lpszTargetList))
    {
        strTargetsCopy = lpszTargetList;
        if (strTargetsCopy.IsEmpty()) return;
        lpszTargetList = strTargetsCopy.GetStr();
    }

    if (!CopyBeforeWrite()) return;
    DWChar* lpsz = m_pchData;
    DWChar* lpszLast = NULL;

    while (*lpsz != 0)
    {
        DWChar* pNext = DStdLib::CharNextW(lpsz);

        if (pNext > lpsz + 1)
        {
            if (DStdLib::wcschr_db((DWChar*)lpszTargetList, *lpsz, *(lpsz + 1)) != NULL)
            {
                if (lpszLast == NULL) lpszLast = lpsz;
            }
            else
            {
                lpszLast = NULL;
            }
        }
        else
        {
            if (DStdLib::wcschr((DWChar*)lpszTargetList, *lpsz) != NULL)
            {
                if (lpszLast == NULL) lpszLast = lpsz;
            }
            else
            {
                lpszLast = NULL;
            }
        }

        lpsz = pNext;
    }

    if (lpszLast != NULL)
    {
        *lpszLast = 0;
        GetData()->nDataLength = (DInt32)(lpszLast - m_pchData);
    }
}

DString& DString::Trim()
{
    TrimLeft();
    TrimRight();
    return *this;
}

DString& DString::Trim(DWChar chTarget)
{
    TrimLeft(chTarget);
    TrimRight(chTarget);
    return *this;
}

DString& DString::Trim(const DWChar* lpszTargets)
{
    DString strTargetsCopy;
    if (_PointsIntoBuffer(lpszTargets))
    {
        strTargetsCopy = lpszTargets;
        if (*lpszTargets != 0 && strTargetsCopy.IsEmpty()) return *this;
        lpszTargets = strTargetsCopy.GetStr();
    }
    TrimLeft(lpszTargets);
    TrimRight(lpszTargets);
    return *this;
}

#if defined(BUILD_FOR_WINDOWS)
DVoid DString::TrimLeft(wchar_t chTarget)
{
    TrimLeft((DWChar)chTarget);
}

DVoid DString::TrimLeft(const wchar_t* lpszTargets)
{
    TrimLeft((const DWChar*)lpszTargets);
}

DVoid DString::TrimRight(wchar_t chTarget)
{
    TrimRight((DWChar)chTarget);
}

DVoid DString::TrimRight(const wchar_t* lpszTargetList)
{
    TrimRight((const DWChar*)lpszTargetList);
}

DString& DString::Trim(wchar_t chTarget)
{
    return Trim((DWChar)chTarget);
}

DString& DString::Trim(const wchar_t* lpszTargets)
{
    return Trim((const DWChar*)lpszTargets);
}
#endif

DVoid DString::Reserve(DUInt32 charCount)
{
    // 来源 + 解决问题见 DStringA::Reserve（std::string::reserve 契约）。
    // 这里宽字符版本同款 fix：保留原数据，仅增大容量。
    if (charCount > (DUInt32)(D_INT_MAX / (DInt32)sizeof(DWChar) - 2)) return;
    DInt32 needLen = (DInt32)charCount;
    DInt32 curDataLen = GetData()->nDataLength;
    if (DAtomLoad32(&GetData()->nRefs) <= 1 && needLen <= GetData()->nAllocLength) return;

    DInt32 allocLen = needLen > curDataLen ? needLen : curDataLen;
    DStringData* pOldData = GetData();
    if (AllocBuffer(allocLen))
    {
        DMemCopy(m_pchData, (allocLen + 1) * sizeof(DWChar), pOldData->data(), curDataLen * sizeof(DWChar));
        m_pchData[curDataLen] = (DWChar)0;
        GetData()->nDataLength = curDataLen;
        Release(pOldData);
    }
}

// 同 DStringA::_PointsIntoBuffer。
DBool DString::_PointsIntoBuffer(const DWChar* p) const
{
    if (p == NULL || m_pchData == NULL) return false;
    const DWChar* pBegin = m_pchData;
    const DWChar* pEnd = m_pchData + GetData()->nAllocLength;
    return (p >= pBegin && p <= pEnd);
}

// 同 DStringA::Zero: 独占缓冲整段擦除并归零长度; 共享态脱离引用且不多拷明文。
DVoid DString::Zero()
{
    DStringData* pData = GetData();
    if (pData == _nullData) return;
    DInt32 refs = DAtomLoad32(&pData->nRefs);
    if (refs > 1)
    {
        if (DAtomDec32(&pData->nRefs) <= 1)
        {
            DSecureZero(pData->data(), (DSizeT)(pData->nAllocLength + 1) * sizeof(DWChar));
            DFREE((void*)pData);
        }
        Init();
        return;
    }
    DSecureZero(m_pchData, (DSizeT)(pData->nAllocLength + 1) * sizeof(DWChar));
    pData->nDataLength = 0;
}

inline DVoid hexw2digit(DByte value, DWChar* p)
{
    *p++ = hexwLetter[(value & 0xF0) >> 4];
    *p++ = hexwLetter[(value & 0x0F)];
}

DVoid DString::GenGUID()
{
    Empty();

    DBuffer buf(16);
    if (buf.GetSize() < 16) return;
    buf.FillWithRandom();
    DByte* src = buf.GetBuf();
    // RFC 4122 §4.4 UUID v4: version = 4 (0100b), variant = 10xxb
    src[6] = (DByte)((src[6] & 0x0Fu) | 0x40u);
    src[8] = (DByte)((src[8] & 0x3Fu) | 0x80u);

    if (GetBufferSetLength(32) == NULL) return;

    DWChar* dst = m_pchData;
    for (DInt32 i = 0; i < 16; ++i)
    {
        hexw2digit(*src, dst);
        dst += 2;
        ++src;
    }
}

// 同 DStringA::FilterBlanks (2026-09 Base review §2.9 同款修复)。
// isxdigit 只认 ASCII, 所以宽版这里先把码点收窄再判 —— 非 ASCII 一律丢掉。
DString DString::FilterBlanks() const
{
    DString strRet;
    const DInt32 nLen = GetDataLength();
    if (nLen <= 0) return strRet;

    DWChar* pDest = strRet.GetBufferSetLength(nLen);
    if (pDest == NULL) return strRet;

    DInt32 j = 0;
    for (DInt32 i = 0; i < nLen; i++)
    {
        DWChar wc = m_pchData[i];
        if (wc < 128 && DStdLib::isxdigit((DChar)wc))
        {
            pDest[j++] = wc;
        }
    }
    strRet.GetBufferSetLength(j);
    strRet.FreeExtra();
    return strRet;
}

DInt32 DX86_CCALL DString::Format(const DWChar* lpszFormat, ...)
{
    if (lpszFormat == NULL) return -1;

    DWChar tmp[256];
    DVAList argList;
    D_VA_Start(argList, lpszFormat);
    DInt32 nLen = DStdLib::vswnprintf(tmp, (DInt32)D_DIM_OF(tmp), lpszFormat, argList);
    D_VA_End(argList);

    if (nLen >= (DInt32)D_DIM_OF(tmp) - 2)
    {
        D_VA_Start(argList, lpszFormat);
        DInt32 nFullLen = DStdLib::vswnprintf(NULL, 0, lpszFormat, argList);
        D_VA_End(argList);
        DStringData* pHeldData = GetData();
        DInt32 nHeldRefs = (pHeldData != _nullData) ? DAtomLoad32(&pHeldData->nRefs) : 0;
        DBool bHeld = (nHeldRefs > 0);
        DBool bLockedHeld = (nHeldRefs < 0);
        if (bHeld)
            DAtomInc32(&pHeldData->nRefs);
        else if (bLockedHeld)
            DAtomStore32(&pHeldData->nRefs, 2);
        if (nFullLen < 0 || GetBuffer(nFullLen) == NULL)
        {
            if (bHeld)
                DString::Release(pHeldData);
            else if (bLockedHeld)
            {
                if (GetData() == pHeldData)
                    DAtomStore32(&pHeldData->nRefs, -1);
                else
                    DString::Release(pHeldData);
            }
            return -1;
        }
        if (m_pchData == _nullString)
        {
            if (bHeld)
                DString::Release(pHeldData);
            else if (bLockedHeld)
            {
                if (GetData() == pHeldData)
                    DAtomStore32(&pHeldData->nRefs, -1);
                else
                    DString::Release(pHeldData);
            }
            return 0;
        }
        D_VA_Start(argList, lpszFormat);
        nLen = DStdLib::vswnprintf(m_pchData, nFullLen + 1, lpszFormat, argList);
        D_VA_End(argList);
        if (bHeld)
            DString::Release(pHeldData);
        else if (bLockedHeld && GetData() != pHeldData)
            DString::Release(pHeldData);
        if (nLen < 0)
        {
            m_pchData[0] = 0;
            ReleaseBuffer(0);
            if (bLockedHeld) DAtomStore32(&GetData()->nRefs, -1);
            return -1;
        }
        ReleaseBuffer(nLen);
        if (bLockedHeld) DAtomStore32(&GetData()->nRefs, -1);
        return nLen;
    }

    DBool bLocked = (GetData() != _nullData && DAtomLoad32(&GetData()->nRefs) < 0);
    if (nLen < 0 || GetBuffer(nLen) == NULL) return -1;
    if (m_pchData == _nullString) return 0;

    for (DInt32 i = 0; i < nLen; i++)
        m_pchData[i] = tmp[i];
    m_pchData[nLen] = 0;
    ReleaseBuffer(nLen);
    if (bLocked && GetData() != _nullData) DAtomStore32(&GetData()->nRefs, -1);
    return nLen;
}

#if defined(BUILD_FOR_WINDOWS)
// Windows-only overload: accept L"..." (wchar_t) literals directly.
// wchar_t and char16_t have identical binary layout on Windows (both 16-bit),
// so it is safe to treat one as the other.
DInt32 DX86_CCALL DString::Format(const wchar_t* lpszFormat, ...)
{
    if (lpszFormat == NULL) return -1;
    DWChar tmp[256];
    DVAList argList;
    D_VA_Start(argList, lpszFormat);
    DInt32 nLen = DStdLib::vswnprintf(tmp, (DInt32)D_DIM_OF(tmp), (DCWStr)lpszFormat, argList);
    D_VA_End(argList);

    if (nLen >= (DInt32)D_DIM_OF(tmp) - 2)
    {
        D_VA_Start(argList, lpszFormat);
        DInt32 nFullLen = DStdLib::vswnprintf(NULL, 0, (DCWStr)lpszFormat, argList);
        D_VA_End(argList);
        DStringData* pHeldData = GetData();
        DInt32 nHeldRefs = (pHeldData != _nullData) ? DAtomLoad32(&pHeldData->nRefs) : 0;
        DBool bHeld = (nHeldRefs > 0);
        DBool bLockedHeld = (nHeldRefs < 0);
        if (bHeld)
            DAtomInc32(&pHeldData->nRefs);
        else if (bLockedHeld)
            DAtomStore32(&pHeldData->nRefs, 2);
        if (nFullLen < 0 || GetBuffer(nFullLen) == NULL)
        {
            if (bHeld)
                DString::Release(pHeldData);
            else if (bLockedHeld)
            {
                if (GetData() == pHeldData)
                    DAtomStore32(&pHeldData->nRefs, -1);
                else
                    DString::Release(pHeldData);
            }
            return -1;
        }
        if (m_pchData == _nullString)
        {
            if (bHeld)
                DString::Release(pHeldData);
            else if (bLockedHeld)
            {
                if (GetData() == pHeldData)
                    DAtomStore32(&pHeldData->nRefs, -1);
                else
                    DString::Release(pHeldData);
            }
            return 0;
        }
        D_VA_Start(argList, lpszFormat);
        nLen = DStdLib::vswnprintf(m_pchData, nFullLen + 1, (DCWStr)lpszFormat, argList);
        D_VA_End(argList);
        if (bHeld)
            DString::Release(pHeldData);
        else if (bLockedHeld && GetData() != pHeldData)
            DString::Release(pHeldData);
        if (nLen < 0)
        {
            m_pchData[0] = 0;
            ReleaseBuffer(0);
            if (bLockedHeld) DAtomStore32(&GetData()->nRefs, -1);
            return -1;
        }
        ReleaseBuffer(nLen);
        if (bLockedHeld) DAtomStore32(&GetData()->nRefs, -1);
        return nLen;
    }

    // nLen == 0 也要走到底 (写 NUL 清掉旧内容), 与窄版 DStringA::Format 一致 —— 旧版直接
    // return 0, s.Format(L"%s", L"") 后旧串残留 (台账 2.13)。哨兵已读-only 且是空串, 不写。
    DBool bLocked = (GetData() != _nullData && DAtomLoad32(&GetData()->nRefs) < 0);
    if (nLen < 0 || GetBuffer(nLen) == NULL) return -1;
    if (m_pchData == _nullString) return 0;

    for (DInt32 i = 0; i < nLen; i++)
        m_pchData[i] = tmp[i];
    m_pchData[nLen] = 0;
    ReleaseBuffer(nLen);
    if (bLocked && GetData() != _nullData) DAtomStore32(&GetData()->nRefs, -1);
    return nLen;
}
#endif

DWChar* DString::GetBuffer(DInt32 nMinBufLength)
{
    DAssert(nMinBufLength >= 0);
    if (nMinBufLength < 0) return NULL;

    if (DAtomLoad32(&GetData()->nRefs) > 1 || nMinBufLength > GetData()->nAllocLength)
    {
        DStringData* pOldData = GetData();
        DInt32 nOldLen = GetData()->nDataLength;
        if (nMinBufLength < nOldLen) nMinBufLength = nOldLen;

        if (!AllocBuffer(nMinBufLength)) return NULL;

        DMemCopy(m_pchData, (nMinBufLength + 1) * sizeof(DWChar), pOldData->data(), (nOldLen + 1) * sizeof(DWChar));
        GetData()->nDataLength = nOldLen;
        DString::Release(pOldData);
    }

    DAssert(DAtomLoad32(&GetData()->nRefs) <= 1);
    DAssert(m_pchData != NULL);
    return m_pchData;
}

DWChar* DString::GetBufferSetLength(DInt32 nNewLength)
{
    DAssert(nNewLength >= 0);
    if (nNewLength < 0) return NULL;

    // 同 DStringA::GetBufferSetLength: 分配失败返回的是 NULL, 两个都判 (A3/B1)。
    DWChar* p = GetBuffer(nNewLength);
    if (p == NULL || p == _nullString) return NULL;

    GetData()->nDataLength = nNewLength;
    m_pchData[nNewLength] = 0;
    return m_pchData;
}

DVoid DString::ReleaseBuffer(DInt32 nNewLength)
{
    if (m_pchData == _nullString || GetData() == _nullData) return;

    if (!CopyBeforeWrite()) return;

    if (nNewLength == -1) nNewLength = (DInt32)DStdLib::wcslen(m_pchData);
    if (nNewLength < 0) nNewLength = 0;
    if (nNewLength > GetData()->nAllocLength) nNewLength = GetData()->nAllocLength;

    DAssert(nNewLength <= GetData()->nAllocLength);
    GetData()->nDataLength = nNewLength;
    m_pchData[nNewLength] = 0;
}

DVoid DString::FreeExtra()
{
    if (m_pchData == _nullString) return;

    DAssert(GetData()->nDataLength <= GetData()->nAllocLength);
    if (DAtomLoad32(&GetData()->nRefs) == 1 && GetData()->nDataLength != GetData()->nAllocLength)
    {
        DStringData* pOldData = GetData();
        if (AllocBuffer(GetData()->nDataLength))
        {
            DMemCopy(m_pchData, (GetData()->nAllocLength + 1) * sizeof(DWChar), pOldData->data(),
                     pOldData->nDataLength * sizeof(DWChar));
            DAssert(m_pchData[GetData()->nDataLength] == 0);
            DString::Release(pOldData);
        }
    }
    DAssert(GetData() != NULL);
}


DWChar* DString::LockBuffer()
{
    DWChar* lpsz = GetBuffer(0);
    if (lpsz != NULL && lpsz != _nullString) GetData()->nRefs = -1;
    return lpsz;
}

DVoid DString::UnlockBuffer()
{
    DAssert(DAtomLoad32(&GetData()->nRefs) == -1);
    if (GetData() != _nullData) GetData()->nRefs = 1;
}


DStringA DString::ToAnsi() const
{
    if (m_pchData == _nullString || GetDataLength() <= 0) return DStringA();
    return DUTF8::UCS2ToUTF8((const DUInt16*)m_pchData, (DUInt32)GetDataLength() * 2u);
}

DStringA DString::ToUTF8() const
{
    DStringA strRet = DUTF8::UCS2ToUTF8((DUInt16*)m_pchData, (DUInt32)GetDataLength() * 2u);
    return strRet;
}

DBuffer DString::ToBuffer() const
{
    DBuffer bufRet(m_pchData, (DUInt32)GetDataLength() * 2u);
    return bufRet;
}

DUInt32 DString::ToUInt32() const
{
    DStringA strA = this->ToAnsi();
    DUInt32 nVal = DStdLib::atoi(strA.GetStr());
    return nVal;
}

DInt32 DString::Compare(const DWChar* lpsz) const
{
    if (lpsz == NULL) return (m_pchData[0] == 0) ? 0 : 1;
    return DStdLib::wcscmp(m_pchData, lpsz);
}

DInt32 DString::CompareNoCase(const DWChar* lpsz) const
{
    if (lpsz == NULL) return (m_pchData[0] == 0) ? 0 : 1;
    return DStdLib::wcsicmp(m_pchData, lpsz);
}

#if defined(BUILD_FOR_WINDOWS)
DInt32 DString::Compare(const wchar_t* lpsz) const
{
    return Compare((const DWChar*)lpsz);
}

DInt32 DString::CompareNoCase(const wchar_t* lpsz) const
{
    return CompareNoCase((const DWChar*)lpsz);
}
#endif

DString& DString::operator+=(DWChar ch)
{
    ConcatInPlace(1, &ch);
    return *this;
}

DString& DString::operator+=(const DWChar* lpsz)
{
    DAssert(lpsz == NULL || IsValidString(lpsz));
    ConcatInPlace(DStrlen(lpsz), lpsz);
    return *this;
}

DString& DString::operator+=(const DString& string)
{
    ConcatInPlace(string.GetData()->nDataLength, string.m_pchData);
    return *this;
}

DString& DString::operator+=(DStringRef ref)
{
    if (ref.GetStr() != NULL && ref.GetLength() > 0) ConcatInPlace(ref.GetLength(), ref.GetStr());
    return *this;
}


DStringData* DString::GetData() const
{
    DAssert(m_pchData != NULL);
    return ((DStringData*)m_pchData) - 1;
}


DBool DString::AllocBuffer(DInt32 nLen)
{
    // [SECURITY] 同 DStringA::AllocBuffer.
    if (nLen < 0 || nLen > (D_INT_MAX / (DInt32)sizeof(DWChar)) - 2) return false;

    // nLen == 0 也真分配一块空块 (同窄版)。旧版这里退回 null 哨兵并返回成功, 而 AssignCopy / GetBuffer /
    // CopyBeforeWrite 随后照常往里写 —— 哨兵在只读段, `DString s; s = u"";` 当场崩 (Base review 2026-09-25 A2)。
    DStringData* pData = (DStringData*)DALLOC(sizeof(DStringData) + (nLen + 1) * sizeof(DWChar));
    if (pData == NULL)
    {
        return false;
    }

    pData->nRefs = 1;
    pData->data()[nLen] = 0;
    pData->nDataLength = nLen;
    pData->nAllocLength = nLen;
    m_pchData = pData->data();

    return true;
}

DBool DString::AllocCopy(DString& dest, DInt32 nCopyLen, DInt32 nCopyIndex, DInt32 nExtraLen) const
{
    DBool bRet = false;
    DInt32 nNewLen = nCopyLen + nExtraLen;
    if (nNewLen == 0)
    {
        dest.Init();
        bRet = true;
    }
    else if (nNewLen >= nCopyLen)
    {
        if (dest.AllocBuffer(nNewLen))
        {
            DMemCopy(dest.m_pchData, (nNewLen + 1) * sizeof(DWChar), m_pchData + nCopyIndex, nCopyLen * sizeof(DWChar));
            bRet = true;
        }
    }

    return bRet;
}

DVoid DString::AssignCopy(DInt32 nSrcLen, const DWChar* lpszSrcData)
{
    if (AllocBeforeWrite(nSrcLen))
    {
        DMemCopy(m_pchData, (nSrcLen + 1) * sizeof(DWChar), lpszSrcData, nSrcLen * sizeof(DWChar));
        GetData()->nDataLength = nSrcLen;
        m_pchData[nSrcLen] = 0;
    }
}

DVoid DString::ConcatInPlace(DInt32 nSrcLen, const DWChar* lpszSrcData)
{
    if (nSrcLen <= 0 || lpszSrcData == NULL) return;

    if (DAtomLoad32(&GetData()->nRefs) > 1 || nSrcLen > GetData()->nAllocLength - GetData()->nDataLength)
    {
        DStringData* pOldData = GetData();
        if (ConcatCopy(GetData()->nDataLength, m_pchData, nSrcLen, (DWChar*)lpszSrcData))
        {
            DAssert(pOldData != NULL);
            DString::Release(pOldData);
        }
    }
    else
    {
        DMemMove(m_pchData + GetData()->nDataLength,
                 (GetData()->nAllocLength + 1 - GetData()->nDataLength) * sizeof(DWChar), lpszSrcData,
                 nSrcLen * sizeof(DWChar));
        GetData()->nDataLength += nSrcLen;
        DAssert(GetData()->nDataLength <= GetData()->nAllocLength);
        m_pchData[GetData()->nDataLength] = 0;
    }
}

DBool DString::ConcatCopy(DInt32 nSrc1Len, const DWChar* lpszSrc1Data, DInt32 nSrc2Len, const DWChar* lpszSrc2Data)
{
    DBool bRet = true;
    // 先查后加 — 同 DStringA::ConcatCopy (旧码先加后查是有符号溢出 UB).
    if (nSrc1Len < 0 || nSrc2Len < 0 || nSrc1Len > D_INT_MAX - nSrc2Len)
    {
        bRet = false;
    }
    else if ((nSrc1Len + nSrc2Len) != 0)
    {
        DInt32 nNewLen = nSrc1Len + nSrc2Len;
        // 来源 + 解决问题见 DStringA::ConcatCopy（libstdc++/libc++/folly 几
        // 何增长经验，避免 += 循环退化为 O(N²)）。1.5x 策略相同, 溢出退化精确分配。
        const DInt32 kMaxChars = (D_INT_MAX / (DInt32)sizeof(DWChar)) - 2;
        if (nNewLen > kMaxChars)
        {
            bRet = false;
        }
        else
        {
            DInt32 nAllocLen = (nNewLen <= kMaxChars - nNewLen / 2) ? (nNewLen + nNewLen / 2) : nNewLen;
            bRet = AllocBuffer(nAllocLen);
            if (!bRet && nAllocLen > nNewLen)
            {
                nAllocLen = nNewLen;
                bRet = AllocBuffer(nAllocLen);
            }
            if (bRet)
            {
                DMemCopy(m_pchData, (nAllocLen + 1) * sizeof(DWChar), lpszSrc1Data, nSrc1Len * sizeof(DWChar));
                DMemCopy(m_pchData + nSrc1Len, (nAllocLen + 1 - nSrc1Len) * sizeof(DWChar), lpszSrc2Data,
                         nSrc2Len * sizeof(DWChar));
                GetData()->nDataLength = nNewLen;
                m_pchData[nNewLen] = (DWChar)0;
            }
        }
    }
    return bRet;
}

// 同 DStringA::CopyBeforeWrite: 返回 false = 拿不到独占缓冲, 调用方放弃写; 先拷后放 (B4); 哨兵先分配 (A1/A2)。
DBool DString::CopyBeforeWrite()
{
    DStringData* pData = GetData();
    if (pData == _nullData) return AllocBuffer(0);
    if (DAtomLoad32(&pData->nRefs) > 1)
    {
        if (!AllocBuffer(pData->nDataLength)) return false;  // m_pchData 没动, 仍是共享块
        DMemCopy(m_pchData, (GetData()->nAllocLength + 1) * sizeof(DWChar), pData->data(),
                 (pData->nDataLength + 1) * sizeof(DWChar));
        DString::Release(pData);
    }
    DAssert(DAtomLoad32(&GetData()->nRefs) <= 1);
    return true;
}

DBool DString::AllocBeforeWrite(DInt32 nLen)
{
    DBool bRet = true;
    // 哨兵也重新分配, 同 DStringA::AllocBeforeWrite (A2)。
    if (GetData() == _nullData || DAtomLoad32(&GetData()->nRefs) > 1 || nLen > GetData()->nAllocLength)
    {
        Release();
        bRet = AllocBuffer(nLen);
    }
    DAssert(DAtomLoad32(&GetData()->nRefs) <= 1);
    return bRet;
}


DBool DX86_STDCALL DString::IsValidString(const DWChar* lpsz)
{
    return (lpsz != NULL) ? true : false;
}

DInt32 DX86_STDCALL DString::DStrlen(const DWChar* lpsz)
{
    return (lpsz == NULL) ? 0 : (DInt32)DStdLib::wcslen(lpsz);
}

DVoid DX86_STDCALL DString::Release(DStringData* pData)
{
    if (pData != _nullData)
    {
        DAssert(DAtomLoad32(&pData->nRefs) != 0);
        // fetch_sub 旧值判最后持有者, 防并发 double-free (同窄版, 审计).
        if (DAtomDec32(&pData->nRefs) <= 1)
        {
            DFREE((void*)pData);
        }
    }
}

const DString& DX86_STDCALL DString::GetEmptyString()
{
    return *(DString*)&_nullString;
}


/////////////////////////////////////////////////////////////////////////////////////////////
// DStringRef — 非拥有的宽字符串视图。不分配，只看 m_data + m_len。
// 来源同 DStringRefA：std::wstring_view (C++17) + llvm::StringRef + Qt QStringView。

DInt32 DStringRef::Compare(DStringRef other) const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    DInt32 otLen = (other.m_data != NULL && other.m_len > 0) ? other.m_len : 0;
    DInt32 minLen = myLen < otLen ? myLen : otLen;
    for (DInt32 i = 0; i < minLen; i++)
    {
        DWChar a = m_data[i];
        DWChar b = other.m_data[i];
        if (a != b) return (a < b) ? -1 : 1;
    }
    if (myLen == otLen) return 0;
    return myLen < otLen ? -1 : 1;
}

DInt32 DStringRef::CompareNoCase(DStringRef other) const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    DInt32 otLen = (other.m_data != NULL && other.m_len > 0) ? other.m_len : 0;
    DInt32 minLen = myLen < otLen ? myLen : otLen;
    for (DInt32 i = 0; i < minLen; i++)
    {
        DWChar a = _AsciiLowerWChar(m_data[i]);
        DWChar b = _AsciiLowerWChar(other.m_data[i]);
        if (a != b) return (a < b) ? -1 : 1;
    }
    if (myLen == otLen) return 0;
    return myLen < otLen ? -1 : 1;
}

DBool DStringRef::StartsWith(DStringRef prefix) const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    DInt32 prLen = (prefix.m_data != NULL && prefix.m_len > 0) ? prefix.m_len : 0;
    if (prLen > myLen) return false;
    return prLen == 0 || DStdLib::memcmp(m_data, prefix.m_data, (DSizeT)prLen * sizeof(DWChar)) == 0;
}

DBool DStringRef::EndsWith(DStringRef suffix) const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    DInt32 sfLen = (suffix.m_data != NULL && suffix.m_len > 0) ? suffix.m_len : 0;
    if (sfLen > myLen) return false;
    return sfLen == 0 || DStdLib::memcmp(m_data + (myLen - sfLen), suffix.m_data, (DSizeT)sfLen * sizeof(DWChar)) == 0;
}

DInt32 DStringRef::Find(DWChar ch, DInt32 from) const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    if (from < 0) from = 0;
    for (DInt32 i = from; i < myLen; i++)
    {
        if (m_data[i] == ch) return i;
    }
    return -1;
}

DInt32 DStringRef::Find(DStringRef needle, DInt32 from) const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    DInt32 ndLen = (needle.m_data != NULL && needle.m_len > 0) ? needle.m_len : 0;
    if (from < 0) from = 0;
    if (ndLen == 0) return from <= myLen ? from : -1;
    if (from > myLen || ndLen > myLen - from) return -1;
    DInt32 pos = _WMemMem(m_data + from, myLen - from, needle.m_data, ndLen);
    return (pos < 0) ? -1 : (from + pos);
}

DInt32 DStringRef::FindNoCase(DStringRef needle, DInt32 from) const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    DInt32 ndLen = (needle.m_data != NULL && needle.m_len > 0) ? needle.m_len : 0;
    if (from < 0) from = 0;
    if (ndLen == 0) return from <= myLen ? from : -1;
    if (from > myLen || ndLen > myLen - from) return -1;
    DInt32 pos = _WMemMemNoCase(m_data + from, myLen - from, needle.m_data, ndLen);
    return (pos < 0) ? -1 : (from + pos);
}

DStringRef DStringRef::SubStr(DInt32 from, DInt32 len) const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    if (from < 0) from = 0;
    if (from > myLen) from = myLen;
    DInt32 maxLen = myLen - from;
    if (len < 0 || len > maxLen) len = maxLen;
    return DStringRef(m_data ? m_data + from : NULL, len);
}

DStringRef DStringRef::TrimLeft() const
{
    DInt32 myLen = (m_data != NULL && m_len > 0) ? m_len : 0;
    DInt32 i = 0;
    while (i < myLen && DStdLib::iswspace(m_data[i]))
        i++;
    return DStringRef(m_data ? m_data + i : NULL, myLen - i);
}

DStringRef DStringRef::TrimRight() const
{
    DInt32 j = (m_data != NULL && m_len > 0) ? m_len : 0;
    while (j > 0 && DStdLib::iswspace(m_data[j - 1]))
        j--;
    return DStringRef(m_data, j);
}

DStringRef DStringRef::Trim() const
{
    return TrimLeft().TrimRight();
}

DString DStringRef::ToString() const
{
    return (m_data != NULL && m_len > 0) ? DString(m_data, m_len) : DString();
}


/////////////////////////////////////////////////////////////////////////////////////////////
// DStringSSO — 32B 内联 wchar 字符串。零 alloc / refcount / COW。
// 来源 + 设计原则同 DStringSSOA：fail-fast 改写、ctor 截断；这一档把 wide-char
// DStringRef 引入了，AsRef() 直接返回 view（inline 实现在头里）。

DStringSSO::DStringSSO(const DWChar* p, DInt32 len)
{
    if (len < 0 || p == NULL) len = 0;
    if (len > kCapacity) len = kCapacity;  // 截断
    if (len > 0) DMemMove(m_data, (kCapacity + 1) * sizeof(DWChar), p, len * sizeof(DWChar));
    m_data[len] = (DWChar)0;
    m_size = (DByte)len;
}

DStringSSO::DStringSSO(DCWStr nullTerm)
{
    DInt32 len = nullTerm ? (DInt32)DStdLib::wcslen(nullTerm) : 0;
    if (len > kCapacity) len = kCapacity;
    if (len > 0) DMemMove(m_data, (kCapacity + 1) * sizeof(DWChar), nullTerm, len * sizeof(DWChar));
    m_data[len] = (DWChar)0;
    m_size = (DByte)len;
}

DBool DStringSSO::Assign(const DWChar* p, DInt32 len)
{
    if (len < 0 || len > kCapacity) return false;  // fail-fast
    if (len > 0 && p == NULL) return false;
    if (len > 0) DMemMove(m_data, (kCapacity + 1) * sizeof(DWChar), p, len * sizeof(DWChar));
    m_data[len] = (DWChar)0;
    m_size = (DByte)len;
    return true;
}

DBool DStringSSO::Assign(DCWStr nullTerm)
{
    DInt32 len = nullTerm ? (DInt32)DStdLib::wcslen(nullTerm) : 0;
    return Assign(nullTerm, len);
}

DBool DStringSSO::Append(DWChar ch)
{
    if ((DInt32)m_size >= kCapacity) return false;
    m_data[m_size] = ch;
    m_size++;
    m_data[m_size] = (DWChar)0;
    return true;
}

DBool DStringSSO::Append(const DWChar* p, DInt32 len)
{
    if (len <= 0) return len == 0;  // 空 noop true，负长度算错
    if (p == NULL) return false;
    if (len > kCapacity - (DInt32)m_size) return false;
    DMemMove(m_data + m_size, (kCapacity + 1 - (DInt32)m_size) * sizeof(DWChar), p, len * sizeof(DWChar));
    m_size = (DByte)((DInt32)m_size + len);
    m_data[m_size] = (DWChar)0;
    return true;
}

DBool DStringSSO::Append(DCWStr nullTerm)
{
    DInt32 len = nullTerm ? (DInt32)DStdLib::wcslen(nullTerm) : 0;
    return Append(nullTerm, len);
}

DString DStringSSO::ToDString() const
{
    return m_size > 0 ? DString(m_data, (DInt32)m_size) : DString();
}

DInt32 DStringSSO::Compare(const DWChar* p, DInt32 len) const
{
    if (len < 0 || p == NULL) len = 0;
    DInt32 minLen = (DInt32)m_size < len ? (DInt32)m_size : len;
    for (DInt32 i = 0; i < minLen; i++)
    {
        if (m_data[i] != p[i]) return m_data[i] < p[i] ? -1 : 1;
    }
    if ((DInt32)m_size == len) return 0;
    return (DInt32)m_size < len ? -1 : 1;
}

DInt32 DStringSSO::Compare(DCWStr nullTerm) const
{
    DInt32 len = nullTerm ? (DInt32)DStdLib::wcslen(nullTerm) : 0;
    return Compare(nullTerm, len);
}

DBool DStringSSO::StartsWith(const DWChar* p, DInt32 len) const
{
    if (len < 0 || len > (DInt32)m_size) return false;
    if (len == 0) return true;
    if (p == NULL) return false;
    for (DInt32 i = 0; i < len; i++)
    {
        if (m_data[i] != p[i]) return false;
    }
    return true;
}

DBool DStringSSO::StartsWith(DCWStr nullTerm) const
{
    DInt32 len = nullTerm ? (DInt32)DStdLib::wcslen(nullTerm) : 0;
    return StartsWith(nullTerm, len);
}

DBool DStringSSO::EndsWith(const DWChar* p, DInt32 len) const
{
    if (len < 0 || len > (DInt32)m_size) return false;
    if (len == 0) return true;
    if (p == NULL) return false;
    DInt32 off = (DInt32)m_size - len;
    for (DInt32 i = 0; i < len; i++)
    {
        if (m_data[off + i] != p[i]) return false;
    }
    return true;
}

DBool DStringSSO::EndsWith(DCWStr nullTerm) const
{
    DInt32 len = nullTerm ? (DInt32)DStdLib::wcslen(nullTerm) : 0;
    return EndsWith(nullTerm, len);
}

DInt32 DStringSSO::Find(DWChar ch, DInt32 from) const
{
    if (from < 0) from = 0;
    for (DInt32 i = from; i < (DInt32)m_size; i++)
    {
        if (m_data[i] == ch) return i;
    }
    return -1;
}
