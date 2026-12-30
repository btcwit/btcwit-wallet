//
//  DUnicodeNorm.cpp — Unicode 归一化 NFC / NFD / NFKC / NFKD (UAX #15)
//
//  BTCWit Contributors
//

#include "DUnicodeNorm.h"
#include "Base/DStdLib.h"
#include "Base/DUTF8.h"
#include "Base/DBuffer.h"

#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#define D_UNINORM_HAS_SSE2 1
#include <emmintrin.h>
#else
#define D_UNINORM_HAS_SSE2 0
#endif

#if defined(__ARM_NEON) || defined(__ARM_NEON__) || defined(_M_ARM64)
#define D_UNINORM_HAS_NEON 1
#include <arm_neon.h>
#else
#define D_UNINORM_HAS_NEON 0
#endif

namespace
{
struct DUniCccEntry
{
    DUInt32 cp;
    DInt32 ccc;
};

struct DUniDecompEntry
{
    DUInt32 cp;
    DInt32 len;
    DUInt32 to[4];
};

struct DUniCompatDecompEntry
{
    DUInt32 cp;
    DUInt16 offset;
    DUInt16 len;
};

struct DUniComposeEntry
{
    DUInt32 a;
    DUInt32 b;
    DUInt32 cp;
};

struct DUniQcRange
{
    DUInt32 lo;
    DUInt32 hi;
    DByte qc;  // 1 = No, 2 = Maybe
};

#include "DUnicodeNormTables.inc"

const DInt32 kCccCount = (DInt32)(sizeof(kUniCcc) / sizeof(kUniCcc[0]));
const DInt32 kDecompCount = (DInt32)(sizeof(kUniDecomp) / sizeof(kUniDecomp[0]));
const DInt32 kCompatDecompCount = (DInt32)(sizeof(kUniCompatDecomp) / sizeof(kUniCompatDecomp[0]));
const DInt32 kComposeCount = (DInt32)(sizeof(kUniCompose) / sizeof(kUniCompose[0]));
const DInt32 kNfcQcCount = (DInt32)(sizeof(kUniNfcQc) / sizeof(kUniNfcQc[0]));
const DInt32 kNfkcQcCount = (DInt32)(sizeof(kUniNfkcQc) / sizeof(kUniNfkcQc[0]));

// 归一化的输入上限 (兼容旧契约 §5.10, 防中间展开与 UTF-8 字节分配溢出 DInt32)
const DInt32 kMaxNormLen = 0x7FFFFFFF / 32;

// Hangul —— UAX #15 §3.12, 算法分解/组合, 不占表 (11172 个音节都靠这几个常数)
const DUInt32 kSBase = 0xAC00;
const DUInt32 kLBase = 0x1100;
const DUInt32 kVBase = 0x1161;
const DUInt32 kTBase = 0x11A7;
const DUInt32 kLCount = 19;
const DUInt32 kVCount = 21;
const DUInt32 kTCount = 28;
const DUInt32 kNCount = kVCount * kTCount;  // 588
const DUInt32 kSCount = kLCount * kNCount;  // 11172

inline DBool _IsValidScalar(DUInt32 cp)
{
    return cp <= 0x10FFFFu && (cp < 0xD800u || cp > 0xDFFFu);
}

inline DBool _IsHangulSyllable(DUInt32 cp)
{
    return cp >= kSBase && cp < kSBase + kSCount;
}

inline DInt32 _Ccc(DUInt32 cp)
{
    // 表首下界 O(1) 快路径 (U+0300 以下全部 ccc=0)
    if (cp < kUniCcc[0].cp || cp > kUniCcc[kCccCount - 1].cp) return 0;

    DInt32 lo = 0, hi = kCccCount - 1;
    while (lo <= hi)
    {
        DInt32 mid = lo + (hi - lo) / 2;
        if (kUniCcc[mid].cp == cp) return kUniCcc[mid].ccc;
        if (kUniCcc[mid].cp < cp)
            lo = mid + 1;
        else
            hi = mid - 1;
    }
    return 0;
}

inline const DUniDecompEntry* _Decomp(DUInt32 cp)
{
    // 表首/表尾 O(1) 快路径 (U+00C0 以下全部无规范分解, 免除 ASCII 11 步二分)
    if (cp < kUniDecomp[0].cp || cp > kUniDecomp[kDecompCount - 1].cp) return NULL;

    DInt32 lo = 0, hi = kDecompCount - 1;
    while (lo <= hi)
    {
        DInt32 mid = lo + (hi - lo) / 2;
        if (kUniDecomp[mid].cp == cp) return &kUniDecomp[mid];
        if (kUniDecomp[mid].cp < cp)
            lo = mid + 1;
        else
            hi = mid - 1;
    }
    return NULL;
}

inline const DUniCompatDecompEntry* _DecompCompat(DUInt32 cp)
{
    // U+00A0 以下全部无兼容/规范分解
    if (cp < kUniCompatDecomp[0].cp || cp > kUniCompatDecomp[kCompatDecompCount - 1].cp) return NULL;

    DInt32 lo = 0, hi = kCompatDecompCount - 1;
    while (lo <= hi)
    {
        DInt32 mid = lo + (hi - lo) / 2;
        if (kUniCompatDecomp[mid].cp == cp) return &kUniCompatDecomp[mid];
        if (kUniCompatDecomp[mid].cp < cp)
            lo = mid + 1;
        else
            hi = mid - 1;
    }
    return NULL;
}

inline DByte _LookupQc(DUInt32 cp, const DUniQcRange* table, DInt32 count)
{
    if (cp < table[0].lo || cp > table[count - 1].hi) return 0;
    DInt32 lo = 0, hi = count - 1;
    while (lo <= hi)
    {
        DInt32 mid = lo + (hi - lo) / 2;
        const DUniQcRange& r = table[mid];
        if (cp < r.lo)
            hi = mid - 1;
        else if (cp > r.hi)
            lo = mid + 1;
        else
            return r.qc;
    }
    return 0;
}

// (a,b) -> 主组合体; 没有返 0。表按 a 再按 b 升序。
inline DUInt32 _Compose(DUInt32 a, DUInt32 b)
{
    if (b < kUniCcc[0].cp && b < 0x0300u) return 0;  // 全部组合后件 >= U+0300 (已剔除 Hangul V/T 算法分支)
    if (a < kUniCompose[0].a || a > kUniCompose[kComposeCount - 1].a) return 0;

    DInt32 lo = 0, hi = kComposeCount - 1;
    while (lo <= hi)
    {
        DInt32 mid = lo + (hi - lo) / 2;
        const DUniComposeEntry& e = kUniCompose[mid];
        if (e.a == a && e.b == b) return e.cp;
        if (e.a < a || (e.a == a && e.b < b))
            lo = mid + 1;
        else
            hi = mid - 1;
    }
    return 0;
}

// 规范排序: 对每段连续非起始符 (ccc > 0) 按 ccc **稳定**升序排列。
// - 已升序段: 单遍扫描 O(K) 直接跳过;
// - 长度 <= 16: 复用扫描期缓存的 smallCcc 做局部插入排序 (0 次重复二分查找);
// - 长度 > 16: 256 桶稳定计数排序 (Counting Sort, 严格 O(K) 线性时间, 彻底免疫 Zalgo 组合记号炸弹)。
DVoid _CanonicalOrder(DUInt32* p, DInt32 n)
{
    DInt32 i = 0;
    while (i < n)
    {
        DInt32 c0 = _Ccc(p[i]);
        if (c0 == 0)
        {
            i++;
            continue;
        }

        DInt32 segStart = i;
        DByte smallCcc[16];
        smallCcc[0] = (DByte)c0;
        DBool sorted = true;
        DInt32 prev = c0;
        i++;
        while (i < n)
        {
            DInt32 c = _Ccc(p[i]);
            if (c == 0) break;
            DInt32 idx = i - segStart;
            if (idx < 16) smallCcc[idx] = (DByte)c;
            if (c < prev) sorted = false;
            prev = c;
            i++;
        }

        DInt32 segLen = i - segStart;
        if (sorted) continue;

        DUInt32* seg = p + segStart;
        if (segLen <= 16)
        {
            for (DInt32 a = 1; a < segLen; a++)
            {
                DUInt32 v = seg[a];
                DByte vc = smallCcc[a];
                DInt32 b = a - 1;
                while (b >= 0 && smallCcc[b] > vc)
                {
                    seg[b + 1] = seg[b];
                    smallCcc[b + 1] = smallCcc[b];
                    b--;
                }
                seg[b + 1] = v;
                smallCcc[b + 1] = vc;
            }
        }
        else
        {
            const DInt32 kStackRun = 256;
            DUInt32 stackTmp[kStackRun];
            DByte stackCcc[kStackRun];
            DUInt32* tmp = stackTmp;
            DByte* cccs = stackCcc;
            DBuffer heap;
            if (segLen > kStackRun)
            {
                DSizeT needBytes = (DSizeT)segLen * (sizeof(DUInt32) + sizeof(DByte));
                if (needBytes <= 0x7FFFFFFFu)
                {
                    heap = DBuffer((DUInt32)needBytes);
                }
                if (heap.GetSize() > 0)
                {
                    tmp = (DUInt32*)heap.GetBuf();
                    cccs = (DByte*)(tmp + segLen);
                }
                else
                {
                    tmp = NULL;
                }
            }

            if (tmp != NULL)
            {
                DInt32 counts[256];
                DStdLib::memset(counts, 0, sizeof(counts));
                for (DInt32 k = 0; k < 16; k++)
                {
                    cccs[k] = smallCcc[k];
                    counts[smallCcc[k]]++;
                }
                for (DInt32 k = 16; k < segLen; k++)
                {
                    DByte c = (DByte)_Ccc(seg[k]);
                    cccs[k] = c;
                    counts[c]++;
                }
                DInt32 sum = 0;
                for (DInt32 b = 1; b < 256; b++)
                {
                    DInt32 cnt = counts[b];
                    counts[b] = sum;
                    sum += cnt;
                }
                for (DInt32 k = 0; k < segLen; k++)
                {
                    tmp[counts[cccs[k]]++] = seg[k];
                }
                DMemCopy(seg, (DSizeT)segLen * sizeof(DUInt32), tmp, (DSizeT)segLen * sizeof(DUInt32));
            }
            else
            {
                for (DInt32 a = 1; a < segLen; a++)
                {
                    DUInt32 v = seg[a];
                    DInt32 vc = _Ccc(v);
                    DInt32 b = a - 1;
                    while (b >= 0 && _Ccc(seg[b]) > vc)
                    {
                        seg[b + 1] = seg[b];
                        b--;
                    }
                    seg[b + 1] = v;
                }
            }
        }
    }
}

// 零分配预扫: 校验全部输入标量合法性并精确计算完全分解后的码点总数。
// 非法标量或长度超上限返 -1。先预扫再写 out, 彻底杜绝有符号加法溢出 UB 与半截脏写!
DInt32 _CalcDecompLen(const DUInt32* in, DInt32 inLen, DBool compat)
{
    DUInt64 total = 0;
    const DUInt64 kMaxOut = (DUInt64)(0x7FFFFFFFu / sizeof(DUInt32));
    for (DInt32 i = 0; i < inLen; i++)
    {
        DUInt32 cp = in[i];
        if (!_IsValidScalar(cp)) return -1;
        if (_IsHangulSyllable(cp))
        {
            DUInt32 s = cp - kSBase;
            total += (s % kTCount) ? 3u : 2u;
        }
        else if (compat)
        {
            const DUniCompatDecompEntry* d = _DecompCompat(cp);
            total += (d != NULL) ? (DUInt64)d->len : 1u;
        }
        else
        {
            const DUniDecompEntry* d = _Decomp(cp);
            total += (d != NULL) ? (DUInt64)d->len : 1u;
        }
        if (total > kMaxOut) return -1;
    }
    return (DInt32)total;
}

// 将已校验的 in[0..inLen) 直接展开并规范排序到不重叠的 dst[0..decompLen)。
DVoid _WriteDecomposedUnchecked(const DUInt32* in, DInt32 inLen, DUInt32* dst, DBool compat)
{
    DInt32 n = 0;
    for (DInt32 i = 0; i < inLen; i++)
    {
        DUInt32 cp = in[i];
        if (_IsHangulSyllable(cp))
        {
            DUInt32 s = cp - kSBase;
            dst[n++] = kLBase + s / kNCount;
            dst[n++] = kVBase + (s % kNCount) / kTCount;
            if (s % kTCount) dst[n++] = kTBase + s % kTCount;
        }
        else if (compat)
        {
            const DUniCompatDecompEntry* d = _DecompCompat(cp);
            if (d == NULL)
            {
                dst[n++] = cp;
            }
            else
            {
                const DUInt32* src = kUniCompatTargets + d->offset;
                for (DUInt32 k = 0; k < d->len; k++)
                    dst[n++] = src[k];
            }
        }
        else
        {
            const DUniDecompEntry* d = _Decomp(cp);
            if (d == NULL)
            {
                dst[n++] = cp;
            }
            else
            {
                for (DInt32 k = 0; k < d->len; k++)
                    dst[n++] = d->to[k];
            }
        }
    }
    _CanonicalOrder(dst, n);
}

inline DBool _BuffersOverlap(const DUInt32* in, DInt32 inLen, const DUInt32* out, DInt32 outWriteLen)
{
    if (in == NULL || out == NULL || inLen <= 0 || outWriteLen <= 0) return false;
    const DByte* a0 = (const DByte*)in;
    const DByte* a1 = a0 + (DSizeT)inLen * sizeof(DUInt32);
    const DByte* b0 = (const DByte*)out;
    const DByte* b1 = b0 + (DSizeT)outWriteLen * sizeof(DUInt32);
    return a0 < b1 && b0 < a1;
}

// 就地规范组合: out[0..n) 已是 NFD / NFKD, 返回组合后的长度 (<= n)。
DInt32 _ComposeInPlace(DUInt32* out, DInt32 n)
{
    if (n <= 0) return n;

    DInt32 starter = -1;
    DInt32 lastCcc = -1;
    DInt32 w = 0;

    for (DInt32 i = 0; i < n; i++)
    {
        DUInt32 c = out[i];
        DInt32 cc = _Ccc(c);

        if (starter >= 0 && (lastCcc < cc || lastCcc == -1))
        {
            DUInt32 comp = 0;
            DUInt32 l = out[starter];
            if (l >= kLBase && l < kLBase + kLCount && c >= kVBase && c < kVBase + kVCount)
            {
                comp = kSBase + ((l - kLBase) * kVCount + (c - kVBase)) * kTCount;
            }
            else if (_IsHangulSyllable(l) && ((l - kSBase) % kTCount) == 0 && c > kTBase && c < kTBase + kTCount)
            {
                comp = l + (c - kTBase);
            }
            else
            {
                comp = _Compose(l, c);
            }
            if (comp != 0)
            {
                out[starter] = comp;
                continue;
            }
        }

        if (cc == 0)
        {
            starter = w;
            lastCcc = -1;
        }
        else if (cc > lastCcc)
        {
            lastCcc = cc;
        }
        out[w++] = c;
    }
    return w;
}

DInt32 _DecomposeImpl(const DUInt32* in, DInt32 inLen, DUInt32* out, DInt32 outCap, DBool compat)
{
    if (inLen < 0 || outCap < 0) return -1;
    if (inLen > kMaxNormLen) return -1;
    if (inLen > 0 && in == NULL) return -1;
    if (outCap > 0 && out == NULL) return -1;
    if (inLen == 0) return 0;

    DInt32 decompLen = _CalcDecompLen(in, inLen, compat);
    if (decompLen < 0 || decompLen > outCap || out == NULL) return -1;

    if (_BuffersOverlap(in, inLen, out, decompLen))
    {
        const DInt32 kStack = 256;
        DUInt32 tmp[kStack];
        DUInt32* buf = tmp;
        DBuffer heap;
        if (decompLen > kStack)
        {
            heap = DBuffer((DUInt32)decompLen * (DUInt32)sizeof(DUInt32));
            if (heap.GetSize() == 0) return -1;
            buf = (DUInt32*)heap.GetBuf();
        }
        _WriteDecomposedUnchecked(in, inLen, buf, compat);
        DMemCopy(out, (DSizeT)outCap * sizeof(DUInt32), buf, (DSizeT)decompLen * sizeof(DUInt32));
        return decompLen;
    }

    _WriteDecomposedUnchecked(in, inLen, out, compat);
    return decompLen;
}

DInt32 _ComposeImpl(const DUInt32* in, DInt32 inLen, DUInt32* out, DInt32 outCap, DBool compat)
{
    if (inLen < 0 || outCap < 0) return -1;
    if (inLen > kMaxNormLen) return -1;
    if (inLen > 0 && in == NULL) return -1;
    if (outCap > 0 && out == NULL) return -1;
    if (inLen == 0) return 0;

    DInt32 decompLen = _CalcDecompLen(in, inLen, compat);
    if (decompLen < 0) return -1;

    // 快路径: out 足以容纳中间分解且与 in 无重叠 -> 直接在 out 内分解并就地组合 (零分配、绝不失败脏写)
    if (decompLen <= outCap && out != NULL && !_BuffersOverlap(in, inLen, out, decompLen))
    {
        _WriteDecomposedUnchecked(in, inLen, out, compat);
        return _ComposeInPlace(out, decompLen);
    }

    // 中间分解超出 outCap 或存在原地重叠: 展开至栈/堆临时缓冲, 组合后仅在 w <= outCap 时拷入 out
    const DInt32 kStack = 256;
    DUInt32 tmp[kStack];
    DUInt32* buf = tmp;
    DBuffer heap;
    if (decompLen > kStack)
    {
        heap = DBuffer((DUInt32)decompLen * (DUInt32)sizeof(DUInt32));
        if (heap.GetSize() == 0) return -1;
        buf = (DUInt32*)heap.GetBuf();
    }
    _WriteDecomposedUnchecked(in, inLen, buf, compat);
    DInt32 w = _ComposeInPlace(buf, decompLen);
    if (w > outCap || (w > 0 && out == NULL)) return -1;
    if (w > 0)
    {
        DMemCopy(out, (DSizeT)outCap * sizeof(DUInt32), buf, (DSizeT)w * sizeof(DUInt32));
    }
    return w;
}

DBool _IsDecomposedImpl(const DUInt32* in, DInt32 inLen, DBool compat)
{
    if (inLen < 0) return false;
    if (inLen == 0) return true;
    if (in == NULL) return false;

    DInt32 prevCcc = 0;
    for (DInt32 i = 0; i < inLen; i++)
    {
        DUInt32 cp = in[i];
        if (!_IsValidScalar(cp)) return false;
        if (_IsHangulSyllable(cp)) return false;
        if (compat)
        {
            if (_DecompCompat(cp) != NULL) return false;
        }
        else
        {
            if (_Decomp(cp) != NULL) return false;
        }
        DInt32 cc = _Ccc(cp);
        if (cc != 0 && prevCcc > cc) return false;
        prevCcc = cc;
    }
    return true;
}

DBool _IsComposedImpl(const DUInt32* in, DInt32 inLen, DBool compat)
{
    if (inLen < 0) return false;
    if (inLen == 0) return true;
    if (in == NULL || inLen > kMaxNormLen) return false;

    const DUniQcRange* qcTable = compat ? kUniNfkcQc : kUniNfcQc;
    const DInt32 qcCount = compat ? kNfkcQcCount : kNfcQcCount;
    const DUInt32 fastBelow = qcTable[0].lo;  // NFC: 0x0300, NFKC: 0x00A0

    DBool hasMaybe = false;
    DInt32 prevCcc = 0;
    for (DInt32 i = 0; i < inLen; i++)
    {
        DUInt32 cp = in[i];
        if (cp < fastBelow)
        {
            prevCcc = 0;
            continue;
        }
        if (!_IsValidScalar(cp)) return false;

        DByte qc = _LookupQc(cp, qcTable, qcCount);
        if (qc == 1) return false;  // Quick_Check == No: 单字符即不处于目标态, 零分配立判 false!
        if (qc == 2) hasMaybe = true;

        DInt32 cc = _Ccc(cp);
        if (cc != 0 && prevCcc > cc) return false;
        prevCcc = cc;
    }

    if (!hasMaybe) return true;  // Quick_Check 全 Yes 且规范有序: 100% 已处于 NFC / NFKC!

    // 含 Maybe 字符: 回退精确归一化比对
    const DInt32 kStack = 256;
    DUInt32 tmp[kStack];
    DUInt32* buf = tmp;
    DBuffer heap;
    if (inLen > kStack)
    {
        heap = DBuffer((DUInt32)inLen * (DUInt32)sizeof(DUInt32));
        if (heap.GetSize() == 0) return false;
        buf = (DUInt32*)heap.GetBuf();
    }
    DInt32 n = _ComposeImpl(in, inLen, buf, inLen, compat);
    if (n != inLen) return false;
    for (DInt32 i = 0; i < n; i++)
    {
        if (buf[i] != in[i]) return false;
    }
    return true;
}

// SIMD / SWAR 全字节 < 0x80 判定: 纯 ASCII 天然合法 UTF-8 且在 NFC/NFD/NFKC/NFKD 四态下恒等不变!
DBool _IsPureAscii(const DByte* p, DSizeT len)
{
    DSizeT i = 0;
#if D_UNINORM_HAS_SSE2
    while (len - i >= 32)
    {
        __m128i v0 = _mm_loadu_si128((const __m128i*)(p + i));
        __m128i v1 = _mm_loadu_si128((const __m128i*)(p + i + 16));
        if (_mm_movemask_epi8(_mm_or_si128(v0, v1)) != 0) return false;
        i += 32;
    }
    if (len - i >= 16)
    {
        __m128i v0 = _mm_loadu_si128((const __m128i*)(p + i));
        if (_mm_movemask_epi8(v0) != 0) return false;
        i += 16;
    }
#elif D_UNINORM_HAS_NEON
    while (len - i >= 16)
    {
        uint8x16_t v = vld1q_u8(p + i);
        if (vmaxvq_u8(v) >= 0x80u) return false;
        i += 16;
    }
#else
    while (len - i >= 8)
    {
        DUInt64 w = 0;
        DMemCopy(&w, sizeof(w), p + i, sizeof(w));
        if ((w & 0x8080808080808080ULL) != 0) return false;
        i += 8;
    }
#endif
    while (i < len)
    {
        if (p[i] >= 0x80u) return false;
        i++;
    }
    return true;
}

enum DNormForm
{
    kFormNFC = 0,
    kFormNFD = 1,
    kFormNFKC = 2,
    kFormNFKD = 3
};

DInt32 _Utf8SpanToCps(const DByte* p, DUInt32 avail, DUInt32* out, DInt32 outCap)
{
    DInt32 n = 0;
    while (avail > 0)
    {
        DUInt32 cp = 0;
        DUInt32 used = DUTF8::UTF8DecodeStrict(p, avail, &cp);
        if (used == 0) return -1;
        if (n >= outCap) return -1;
        out[n++] = cp;
        p += used;
        avail -= used;
    }
    return n;
}

DBool _CpsToUtf8(const DUInt32* cps, DInt32 n, DStringA& out)
{
    if (n < 0) return false;
    DInt32 totalBytes = 0;
    for (DInt32 i = 0; i < n; i++)
    {
        DByte tmp[8];
        DInt32 k = (DInt32)DUTF8::UTF8Encode32(cps[i], tmp);
        if (k <= 0 || totalBytes > D_INT_MAX - 1 - k) return false;
        totalBytes += k;
    }
    if (totalBytes == 0)
    {
        out = DStringA();
        return true;
    }
    DStringA r;
    DChar* p = r.GetBufferSetLength(totalBytes);
    if (p == NULL) return false;
    DInt32 pos = 0;
    for (DInt32 i = 0; i < n; i++)
    {
        DByte tmp[8];
        DInt32 k = (DInt32)DUTF8::UTF8Encode32(cps[i], tmp);
        if (k <= 0 || pos + k > totalBytes) return false;
        DStdLib::memcpy(p + pos, tmp, (DSizeT)k);
        pos += k;
    }
    p[pos] = '\0';
    r.ReleaseBuffer(pos);
    out = static_cast<DStringA&&>(r);
    return true;
}

DBool _AssignAsciiSpan(const char* in, DInt32 len, const DStringA* optSrcObj, DStringA& out)
{
    if (optSrcObj != NULL)
    {
        out = *optSrcObj;  // COW 引用计数 +1, 零堆分配!
        return true;
    }
    if (len == 0)
    {
        out = DStringA();
        return true;
    }
    if (in == out.GetStr() && out.GetDataLength() == len)
    {
        return true;
    }
    DStringA r;
    DChar* p = r.GetBufferSetLength(len);
    if (p == NULL) return false;
    DMemCopy(p, (DSizeT)len, in, (DSizeT)len);
    p[len] = '\0';
    r.ReleaseBuffer(len);
    out = static_cast<DStringA&&>(r);
    return true;
}

DBool _NormalizeUtf8Impl(const char* in, DInt32 len, const DStringA* optSrcObj, DNormForm form, DStringA& out)
{
    if (len < 0 || len > kMaxNormLen) return false;
    if (len > 0 && in == NULL) return false;
    if (len == 0 && in == NULL && optSrcObj == NULL) return false;

    // 1) 纯 ASCII 快路径 (全部字节 < 0x80): 四种归一化形式下 100% 恒等不变, 免解码/查表/重编码!
    if (len == 0 || _IsPureAscii((const DByte*)in, (DSizeT)len))
    {
        return _AssignAsciiSpan(in, len, optSrcObj, out);
    }

    // 2) 解码 UTF-8 至码点缓冲 (<= 256 字节输入全程走栈缓冲, 零中间堆分配!)
    const DInt32 kStackSrc = 256;
    DUInt32 stackSrc[kStackSrc];
    DUInt32* sp = stackSrc;
    DBuffer heapSrc;
    if (len > kStackSrc)
    {
        heapSrc = DBuffer((DUInt32)len * (DUInt32)sizeof(DUInt32));
        if (heapSrc.GetSize() == 0) return false;
        sp = (DUInt32*)heapSrc.GetBuf();
    }
    DInt32 sn = _Utf8SpanToCps((const DByte*)in, (DUInt32)len, sp, len);
    if (sn < 0) return false;

    // 若调用方传入的是现成 DStringA 且经快速判别已处于目标态, 直接 COW 共享返回 (零分配)!
    if (optSrcObj != NULL)
    {
        DBool already = false;
        switch (form)
        {
            case kFormNFC:
                already = _IsComposedImpl(sp, sn, false);
                break;
            case kFormNFD:
                already = _IsDecomposedImpl(sp, sn, false);
                break;
            case kFormNFKC:
                already = _IsComposedImpl(sp, sn, true);
                break;
            case kFormNFKD:
                already = _IsDecomposedImpl(sp, sn, true);
                break;
        }
        if (already)
        {
            out = *optSrcObj;
            return true;
        }
    }

    // 3) 精确计算分解后长度 (兼容分解最长 18 倍, 如 U+FDFA ﷺ), 栈优先分配目标缓冲
    const DBool compat = (form == kFormNFKC || form == kFormNFKD);
    DInt32 decompLen = _CalcDecompLen(sp, sn, compat);
    if (decompLen < 0) return false;

    const DInt32 kStackDst = 256;
    DUInt32 stackDst[kStackDst];
    DUInt32* dp = stackDst;
    DBuffer heapDst;
    if (decompLen > kStackDst)
    {
        heapDst = DBuffer((DUInt32)decompLen * (DUInt32)sizeof(DUInt32));
        if (heapDst.GetSize() == 0) return false;
        dp = (DUInt32*)heapDst.GetBuf();
    }

    _WriteDecomposedUnchecked(sp, sn, dp, compat);
    DInt32 dn = decompLen;
    if (form == kFormNFC || form == kFormNFKC)
    {
        dn = _ComposeInPlace(dp, dn);
    }
    return _CpsToUtf8(dp, dn, out);
}

DBool _IsNormalizedUtf8Impl(const char* in, DInt32 len, DNormForm form)
{
    if (len < 0 || len > kMaxNormLen) return false;
    if (in == NULL) return false;
    if (len == 0 || _IsPureAscii((const DByte*)in, (DSizeT)len)) return true;

    const DInt32 kStackSrc = 256;
    DUInt32 stackSrc[kStackSrc];
    DUInt32* sp = stackSrc;
    DBuffer heapSrc;
    if (len > kStackSrc)
    {
        heapSrc = DBuffer((DUInt32)len * (DUInt32)sizeof(DUInt32));
        if (heapSrc.GetSize() == 0) return false;
        sp = (DUInt32*)heapSrc.GetBuf();
    }
    DInt32 sn = _Utf8SpanToCps((const DByte*)in, (DUInt32)len, sp, len);
    if (sn < 0) return false;

    switch (form)
    {
        case kFormNFC:
            return _IsComposedImpl(sp, sn, false);
        case kFormNFD:
            return _IsDecomposedImpl(sp, sn, false);
        case kFormNFKC:
            return _IsComposedImpl(sp, sn, true);
        case kFormNFKD:
            return _IsDecomposedImpl(sp, sn, true);
    }
    return false;
}
}  // namespace


DInt32 DUnicodeNorm::CombiningClass(DUInt32 cp)
{
    if (!_IsValidScalar(cp)) return 0;
    return _Ccc(cp);
}

DInt32 DUnicodeNorm::ToNFD(const DUInt32* in, DInt32 inLen, DUInt32* out, DInt32 outCap)
{
    return _DecomposeImpl(in, inLen, out, outCap, false);
}

DInt32 DUnicodeNorm::ToNFC(const DUInt32* in, DInt32 inLen, DUInt32* out, DInt32 outCap)
{
    return _ComposeImpl(in, inLen, out, outCap, false);
}

DInt32 DUnicodeNorm::ToNFKD(const DUInt32* in, DInt32 inLen, DUInt32* out, DInt32 outCap)
{
    return _DecomposeImpl(in, inLen, out, outCap, true);
}

DInt32 DUnicodeNorm::ToNFKC(const DUInt32* in, DInt32 inLen, DUInt32* out, DInt32 outCap)
{
    return _ComposeImpl(in, inLen, out, outCap, true);
}

DBool DUnicodeNorm::IsNFD(const DUInt32* in, DInt32 inLen)
{
    return _IsDecomposedImpl(in, inLen, false);
}

DBool DUnicodeNorm::IsNFC(const DUInt32* in, DInt32 inLen)
{
    return _IsComposedImpl(in, inLen, false);
}

DBool DUnicodeNorm::IsNFKD(const DUInt32* in, DInt32 inLen)
{
    return _IsDecomposedImpl(in, inLen, true);
}

DBool DUnicodeNorm::IsNFKC(const DUInt32* in, DInt32 inLen)
{
    return _IsComposedImpl(in, inLen, true);
}

// ---- UTF-8 ToNF* 重载 ----

DBool DUnicodeNorm::ToNFCUtf8(const char* in, DStringA& out)
{
    if (in == NULL) return false;
    DSizeT ulen = DStdLib::strlen(in);
    if (ulen > (DSizeT)kMaxNormLen) return false;
    return _NormalizeUtf8Impl(in, (DInt32)ulen, NULL, kFormNFC, out);
}

DBool DUnicodeNorm::ToNFCUtf8(const char* in, DInt32 inBytes, DStringA& out)
{
    if (in == NULL && inBytes == 0)
    {
        out = DStringA();
        return true;
    }
    return _NormalizeUtf8Impl(in, inBytes, NULL, kFormNFC, out);
}

DBool DUnicodeNorm::ToNFCUtf8(const DStringA& in, DStringA& out)
{
    return _NormalizeUtf8Impl(in.GetStr(), in.GetDataLength(), &in, kFormNFC, out);
}

DBool DUnicodeNorm::ToNFCUtf8(DStringRefA in, DStringA& out)
{
    if (in.GetStr() == NULL)
    {
        if (in.GetLength() < 0) return false;
        if (in.GetLength() == 0)
        {
            out = DStringA();
            return true;
        }
        return false;
    }
    return _NormalizeUtf8Impl(in.GetStr(), in.GetLength(), NULL, kFormNFC, out);
}

DBool DUnicodeNorm::ToNFDUtf8(const char* in, DStringA& out)
{
    if (in == NULL) return false;
    DSizeT ulen = DStdLib::strlen(in);
    if (ulen > (DSizeT)kMaxNormLen) return false;
    return _NormalizeUtf8Impl(in, (DInt32)ulen, NULL, kFormNFD, out);
}

DBool DUnicodeNorm::ToNFDUtf8(const char* in, DInt32 inBytes, DStringA& out)
{
    if (in == NULL && inBytes == 0)
    {
        out = DStringA();
        return true;
    }
    return _NormalizeUtf8Impl(in, inBytes, NULL, kFormNFD, out);
}

DBool DUnicodeNorm::ToNFDUtf8(const DStringA& in, DStringA& out)
{
    return _NormalizeUtf8Impl(in.GetStr(), in.GetDataLength(), &in, kFormNFD, out);
}

DBool DUnicodeNorm::ToNFDUtf8(DStringRefA in, DStringA& out)
{
    if (in.GetStr() == NULL)
    {
        if (in.GetLength() < 0) return false;
        if (in.GetLength() == 0)
        {
            out = DStringA();
            return true;
        }
        return false;
    }
    return _NormalizeUtf8Impl(in.GetStr(), in.GetLength(), NULL, kFormNFD, out);
}

DBool DUnicodeNorm::ToNFKCUtf8(const char* in, DStringA& out)
{
    if (in == NULL) return false;
    DSizeT ulen = DStdLib::strlen(in);
    if (ulen > (DSizeT)kMaxNormLen) return false;
    return _NormalizeUtf8Impl(in, (DInt32)ulen, NULL, kFormNFKC, out);
}

DBool DUnicodeNorm::ToNFKCUtf8(const char* in, DInt32 inBytes, DStringA& out)
{
    if (in == NULL && inBytes == 0)
    {
        out = DStringA();
        return true;
    }
    return _NormalizeUtf8Impl(in, inBytes, NULL, kFormNFKC, out);
}

DBool DUnicodeNorm::ToNFKCUtf8(const DStringA& in, DStringA& out)
{
    return _NormalizeUtf8Impl(in.GetStr(), in.GetDataLength(), &in, kFormNFKC, out);
}

DBool DUnicodeNorm::ToNFKCUtf8(DStringRefA in, DStringA& out)
{
    if (in.GetStr() == NULL)
    {
        if (in.GetLength() < 0) return false;
        if (in.GetLength() == 0)
        {
            out = DStringA();
            return true;
        }
        return false;
    }
    return _NormalizeUtf8Impl(in.GetStr(), in.GetLength(), NULL, kFormNFKC, out);
}

DBool DUnicodeNorm::ToNFKDUtf8(const char* in, DStringA& out)
{
    if (in == NULL) return false;
    DSizeT ulen = DStdLib::strlen(in);
    if (ulen > (DSizeT)kMaxNormLen) return false;
    return _NormalizeUtf8Impl(in, (DInt32)ulen, NULL, kFormNFKD, out);
}

DBool DUnicodeNorm::ToNFKDUtf8(const char* in, DInt32 inBytes, DStringA& out)
{
    if (in == NULL && inBytes == 0)
    {
        out = DStringA();
        return true;
    }
    return _NormalizeUtf8Impl(in, inBytes, NULL, kFormNFKD, out);
}

DBool DUnicodeNorm::ToNFKDUtf8(const DStringA& in, DStringA& out)
{
    return _NormalizeUtf8Impl(in.GetStr(), in.GetDataLength(), &in, kFormNFKD, out);
}

DBool DUnicodeNorm::ToNFKDUtf8(DStringRefA in, DStringA& out)
{
    if (in.GetStr() == NULL)
    {
        if (in.GetLength() < 0) return false;
        if (in.GetLength() == 0)
        {
            out = DStringA();
            return true;
        }
        return false;
    }
    return _NormalizeUtf8Impl(in.GetStr(), in.GetLength(), NULL, kFormNFKD, out);
}

// ---- UTF-8 IsNF* 重载 ----

DBool DUnicodeNorm::IsNFCUtf8(const char* in)
{
    if (in == NULL) return false;
    DSizeT ulen = DStdLib::strlen(in);
    if (ulen > (DSizeT)kMaxNormLen) return false;
    return _IsNormalizedUtf8Impl(in, (DInt32)ulen, kFormNFC);
}

DBool DUnicodeNorm::IsNFCUtf8(const DStringA& in)
{
    return _IsNormalizedUtf8Impl(in.GetStr(), in.GetDataLength(), kFormNFC);
}

DBool DUnicodeNorm::IsNFCUtf8(DStringRefA in)
{
    if (in.GetStr() == NULL) return in.GetLength() == 0;
    return _IsNormalizedUtf8Impl(in.GetStr(), in.GetLength(), kFormNFC);
}

DBool DUnicodeNorm::IsNFDUtf8(const char* in)
{
    if (in == NULL) return false;
    DSizeT ulen = DStdLib::strlen(in);
    if (ulen > (DSizeT)kMaxNormLen) return false;
    return _IsNormalizedUtf8Impl(in, (DInt32)ulen, kFormNFD);
}

DBool DUnicodeNorm::IsNFDUtf8(const DStringA& in)
{
    return _IsNormalizedUtf8Impl(in.GetStr(), in.GetDataLength(), kFormNFD);
}

DBool DUnicodeNorm::IsNFDUtf8(DStringRefA in)
{
    if (in.GetStr() == NULL) return in.GetLength() == 0;
    return _IsNormalizedUtf8Impl(in.GetStr(), in.GetLength(), kFormNFD);
}

DBool DUnicodeNorm::IsNFKCUtf8(const char* in)
{
    if (in == NULL) return false;
    DSizeT ulen = DStdLib::strlen(in);
    if (ulen > (DSizeT)kMaxNormLen) return false;
    return _IsNormalizedUtf8Impl(in, (DInt32)ulen, kFormNFKC);
}

DBool DUnicodeNorm::IsNFKCUtf8(const DStringA& in)
{
    return _IsNormalizedUtf8Impl(in.GetStr(), in.GetDataLength(), kFormNFKC);
}

DBool DUnicodeNorm::IsNFKCUtf8(DStringRefA in)
{
    if (in.GetStr() == NULL) return in.GetLength() == 0;
    return _IsNormalizedUtf8Impl(in.GetStr(), in.GetLength(), kFormNFKC);
}

DBool DUnicodeNorm::IsNFKDUtf8(const char* in)
{
    if (in == NULL) return false;
    DSizeT ulen = DStdLib::strlen(in);
    if (ulen > (DSizeT)kMaxNormLen) return false;
    return _IsNormalizedUtf8Impl(in, (DInt32)ulen, kFormNFKD);
}

DBool DUnicodeNorm::IsNFKDUtf8(const DStringA& in)
{
    return _IsNormalizedUtf8Impl(in.GetStr(), in.GetDataLength(), kFormNFKD);
}

DBool DUnicodeNorm::IsNFKDUtf8(DStringRefA in)
{
    if (in.GetStr() == NULL) return in.GetLength() == 0;
    return _IsNormalizedUtf8Impl(in.GetStr(), in.GetLength(), kFormNFKD);
}
