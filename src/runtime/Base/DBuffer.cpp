//
//  DBuffer.cpp
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#include "DBuffer.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Base/DString.h"
#include "Base/DAPI.h"  // DBaseAPI::HasX86Feature (base64 SSSE3 快路径先查 CPU, 台账 §2.23)

////////////////////////////////////////////////////////////////////////////////////
// DBuffer

const DInt32 nNullBuffer[] = { -1, 0, 0, 0 };
const DBufferData* _nullBufferData = (DBufferData*)&nNullBuffer;
const DByte* _nullBuffer = (const DByte*)(((DChar*)&nNullBuffer) + sizeof(DBufferData));

DBuffer::DBuffer()
{
    Init();
}

DBuffer::DBuffer(DUInt32 nSize)
{
    Init();
    // AllocBuffer 失败时 m_pBuf 仍是只读 null 哨兵; 不检查就 Zero() 会写穿哨兵 (审计)。
    if (AllocBuffer((DInt32)nSize)) DMemZero(m_pBuf, (DSizeT)GetData()->nAllocLength);
}

DBuffer::DBuffer(DUInt32 nSize, DBool bZeroInit)
{
    Init();
    if (AllocBuffer((DInt32)nSize) && bZeroInit) DMemZero(m_pBuf, (DSizeT)GetData()->nAllocLength);
}

DBuffer::DBuffer(const DVoid* pBuf, DUInt32 size)
{
    Init();
    // 同上: 必须确认分配成功再拷贝, 否则写入 null 哨兵 → 堆/全局区破坏 (审计)。
    if (AllocBuffer((DInt32)size))
    {
        if (pBuf != NULL)
            DMemCopy(m_pBuf, size, pBuf, size);
        else
            DMemZero(m_pBuf, size);
    }
}

DBuffer::~DBuffer()
{
    if (GetData() != _nullBufferData)
    {
        // 用 fetch_sub 返回值 (旧值) 判最后持有者 — dec 后再读 nRefs 的话,
        // 两线程从 refs=2 并发释放可都读到 0 → double-free (审计).
        if (DAtomDec32(&GetData()->nRefs) <= 1)
        {
            DFREE((DVoidPtr)GetData());
            Init();
        }
    }
}

DVoid DBuffer::Init()
{
    m_pBuf = GetNullBuffer().m_pBuf;
}


DBuffer::DBuffer(const DBuffer& buffer)
{
    // 原子读一次 refcount 再判分支。此前这里是**普通读** —— 与其它线程在
    // `DAtomInc32(&GetData()->nRefs)` 上的原子写构成 data race (TSan 实测 11 条
    // warning 全出自本行与下一行的 DAssert; 2026-09 Base review 第二批发现)。
    // x86/ARM 上对齐 4 字节读不会撕裂, 所以一直"能跑", 但形式上是 C++ 数据竞争 (UB),
    // 编译器有权重载/合并这次读; 也挡住了把 Buffer 组接进 CI TSan 门禁。
    DInt32 refs = DAtomLoad32(&buffer.GetData()->nRefs);
    DAssert(refs != 0);

    if (refs > 0)
    {
        DAssert(buffer.GetData() != _nullBufferData);
        m_pBuf = buffer.m_pBuf;
        DAtomInc32(&GetData()->nRefs);
    }
    else
    {
        Init();
        if (AllocBuffer(buffer.GetSize())) DMemCopy(m_pBuf, buffer.GetSize(), buffer.GetBuf(), buffer.GetSize());
    }
}

// 来源：C++11 move semantics（N2027）+ Howard Hinnant 教科书。详细见
// DStringA::DStringA(DStringA&&) 注释。DBuffer 也走 COW + 原子 refcount，
// 所以同款 noexcept move 接管指针：函数返回 / push_back / std::swap 不再
// 走 DAtomInc32 一对，热路径上零原子。
DBuffer::DBuffer(DBuffer&& buffer) noexcept
{
    m_pBuf = buffer.m_pBuf;
    buffer.m_pBuf = GetNullBuffer().m_pBuf;
}

DBuffer& DBuffer::operator=(const DBuffer& bufSrc)
{
    if (m_pBuf == bufSrc.m_pBuf) return *this;

    // 空源哨兵特判: _nullBufferData->nRefs 为 -1, 绝不可对其做 DAtomInc32, 也不能让独占大缓冲误走原地分支滞留旧内存!
    if (bufSrc.GetData() == _nullBufferData || bufSrc.GetSize() == 0)
    {
        if (GetData() != _nullBufferData && DAtomLoad32(&GetData()->nRefs) < 0)
        {
            GetData()->nAllocLength = 0;
        }
        else
        {
            Release();
            Init();
        }
        return *this;
    }

    const DBool thisLocked = (GetData() != _nullBufferData && DAtomLoad32(&GetData()->nRefs) < 0);
    const DBool srcLocked = (DAtomLoad32(&bufSrc.GetData()->nRefs) < 0);
    if (thisLocked || srcLocked)
    {
        if (AllocBeforeWrite((DInt32)bufSrc.GetSize()))
        {
            DMemCopy(m_pBuf, bufSrc.GetSize(), bufSrc.GetBuf(), bufSrc.GetSize());
            if (GetData() != _nullBufferData)
            {
                GetData()->nAllocLength = (DInt32)bufSrc.GetSize();
                if (thisLocked) DAtomStore32(&GetData()->nRefs, -1);
            }
        }
    }
    else
    {
        Release();
        DAssert(bufSrc.GetData() != _nullBufferData);
        m_pBuf = bufSrc.m_pBuf;
        DAtomInc32(&GetData()->nRefs);
    }
    return *this;
}

// 同 DBuffer 的 move ctor：C++11 + Hinnant idiom。swap-and-let-src-destruct
// 风格（参 Sean Parent GotW），self-move 自然安全。
DBuffer& DBuffer::operator=(DBuffer&& bufSrc) noexcept
{
    if (this != &bufSrc)
    {
        DByte* tmp = m_pBuf;
        m_pBuf = bufSrc.m_pBuf;
        bufSrc.m_pBuf = tmp;
    }
    return *this;
}


DBool DBuffer::Reserve(DInt32 nLen)
{
    // 语义 (2026-09 修): 结果恰好 nLen 字节 (GetSize()==nLen), **原内容保留** min(旧长, nLen)
    // 字节, 多出的部分未初始化. 之前直接 AllocBuffer —— 先 Release 再新分配, 原内容全丢:
    // 与 DString::Reserve 同一个 bug (那边 2026 已修, 见 DString.cpp 注释), DBuffer 漏了.
    // 现有调用方 (DFile/DHttpClient/DDeflate/DAdpcm...) 都是先 Reserve 再整块写入, 行为不变;
    // 有内容的 buffer 再 Reserve 不再变垃圾.
    if (nLen < 0 || nLen > D_INT_MAX - 1) return false;

    DBufferData* pOld = GetData();
    DInt32 oldLen = (pOld == _nullBufferData) ? 0 : pOld->nAllocLength;
    if (DAtomLoad32(&pOld->nRefs) <= 1 && nLen == oldLen) return true;  // 独占且长度不变: no-op (共享判定要原子读)

    DByte* pOldBuf = m_pBuf;
    Init();  // this 先指向空哨兵, AllocBuffer 不会顺手 Release 旧块
    if (!AllocBuffer(nLen))
    {
        m_pBuf = pOldBuf;  // 分配失败: 原样恢复
        return false;
    }
    DInt32 copyLen = oldLen < nLen ? oldLen : nLen;
    if (copyLen > 0) DMemCopy(m_pBuf, nLen, pOldBuf, copyLen);
    Release(pOld);  // 放掉旧块的一份引用 (共享时其它持有者不受影响)
    return true;
}

DBuffer DBuffer::GetSub(DInt32 start, DInt32 end) const
{
    // [SECURITY] DAssert release no-op. caller (DReadBuffer Read*, DMP4 box
    // parser, etc.) 给负 / 越界 start/end 时旧码 ctor `DBuffer(m_pBuf+start,
    // end-start)` 把 negative size cast to DUInt32 = ~4 GiB → AllocBuffer
    // OOM 或 DMemCopy OOB-read. 旧 DReadBuffer fix 已 guard 多个 callsite,
    // 这里再加一层 defense-in-depth.
    DInt32 alloc = GetData()->nAllocLength;
    if (start < 0 || start > alloc) return DBuffer();
    if (end < start || end > alloc) return DBuffer();

    DBuffer bufRet(m_pBuf + start, end - start);
    return bufRet;
}

DVoid DBuffer::Truncate(DUInt32 n)
{
    if (n == 0)
    {
        Release();
        return;
    }
    DBufferData* pData = GetData();
    // 无符号比较: n > INT_MAX 转 DInt32 会变负而误走截断. nAllocLength 恒 >= 0.
    if (n >= (DUInt32)pData->nAllocLength) return;  // 不放大, >= 当前长度 no-op

    // 独占时 O(1): 直接缩 header 的长度字段, 不动数据不重分配 (余量留到释放).
    // null sentinel (nAllocLength=0) 走不到这 (上面 n>=0 已返回).
    if (DAtomLoad32(&pData->nRefs) == 1)
    {
        pData->nAllocLength = (DInt32)n;
        return;
    }

    // 共享 / Locked: 退化为拷贝语义 (与调用方旧写法 b = b.GetSub(0,n) 等价).
    *this = GetSub(0, (DInt32)n);
}

DVoid DBuffer::SetSub(DInt32 start, const DByte* pBuf, DUInt32 len)
{
    // Detach a COW-shared buffer before writing, mirroring SetAt()/Zero();
    // otherwise "b2 = b1; b2.SetSub(...)" would corrupt the shared b1.
    DInt32 oldAlloc = GetData()->nAllocLength;
    DInt64 selfOff = -1;
    if (pBuf != NULL && m_pBuf != NULL && (DSizeT)pBuf >= (DSizeT)m_pBuf && (DSizeT)pBuf < (DSizeT)(m_pBuf + oldAlloc))
    {
        selfOff = (DInt64)(pBuf - m_pBuf);
    }
    if (!CopyBeforeWrite()) return;
    if (selfOff >= 0) pBuf = m_pBuf + selfOff;

    // [SECURITY] release-no-op DAssert; 攻击者 控 start/len 写溢.
    DInt32 alloc = GetData()->nAllocLength;
    if (start < 0 || start > alloc) return;
    if (len > (DUInt32)(alloc - start)) return;
    // pBuf == NULL + len > 0 → 旧码 DMemCopy 从 NULL 读 → segfault.
    if (pBuf == NULL && len > 0) return;

    DMemMove(m_pBuf + start, alloc - start, pBuf, len);
}

DBool DBuffer::Append(const DVoid* pData, DInt32 nLen)
{
    if (nLen == 0) return true;
    if (nLen < 0 || pData == NULL) return false;

    DBufferData* pOld = GetData();
    DInt32 oldLen = (pOld == _nullBufferData) ? 0 : pOld->nAllocLength;
    if ((DInt64)oldLen + (DInt64)nLen > (DInt64)(D_INT_MAX - 1)) return false;
    DInt32 newLen = oldLen + nLen;

    const DBool selfAlias =
        (m_pBuf != NULL && oldLen > 0 && (DSizeT)pData >= (DSizeT)m_pBuf && (DSizeT)pData < (DSizeT)(m_pBuf + oldLen));
    const DSizeT selfOff = selfAlias ? (DSizeT)((const DByte*)pData - m_pBuf) : 0;

    const DInt32 refs = DAtomLoad32(&pOld->nRefs);
    if (pOld != _nullBufferData && (refs == 1 || refs < 0))
    {
        DBufferData* pNew = (DBufferData*)DREALLOC((DVoid*)pOld, sizeof(DBufferData) + (DSizeT)newLen);
        if (pNew == nullptr) return false;
        pNew->nAllocLength = newLen;
        m_pBuf = pNew->buf();
        const DByte* src = selfAlias ? (m_pBuf + selfOff) : (const DByte*)pData;
        DMemMove(m_pBuf + oldLen, (DSizeT)nLen, src, (DSizeT)nLen);
        return true;
    }

    DBufferData* pNew = (DBufferData*)DALLOC(sizeof(DBufferData) + (DSizeT)newLen);
    if (pNew == nullptr) return false;
    DAtomStore32(&pNew->nRefs, 1);
    pNew->nAllocLength = newLen;
    DByte* newBuf = pNew->buf();
    if (oldLen > 0) DMemCopy(newBuf, (DSizeT)newLen, m_pBuf, (DSizeT)oldLen);
    DMemCopy(newBuf + oldLen, (DSizeT)nLen, pData, (DSizeT)nLen);
    DBuffer::Release(pOld);
    m_pBuf = newBuf;
    return true;
}

DBool DBuffer::Append(const DBuffer& other)
{
    DUInt32 sz = other.GetSize();
    if (sz == 0) return true;
    if (sz > (DUInt32)(D_INT_MAX - 1)) return false;
    return Append(other.GetBuf(), (DInt32)sz);
}

DBool DBuffer::AppendByte(DByte b)
{
    return Append(&b, 1);
}


DBool DBuffer::InitWithHexString(DCStr str)
{
    if (!DBuffer::IsValidHexStr(str)) return false;
    return HexToBuffer(str);
}

DBool DBuffer::InitWithHexString(const DStringA& str)
{
    DCStr raw = str.GetStr();
    if (raw == NULL || (DUInt32)str.GetDataLength() != DStdLib::strlen(raw)) return false;
    if (!DBuffer::IsValidHexStr(raw)) return false;
    return HexToBuffer(raw);
}

DStringA DBuffer::ToHexString(DUInt32 maxlen) const
{
    if (IsNull())
    {
        return DStringA("nullptr");
    }
    DUInt32 sz = GetSize();
    if (maxlen == 0 || maxlen > sz) maxlen = sz;
    if (maxlen > (DUInt32)(D_INT_MAX / 2)) return DStringA();

    static const DChar kHex[] = "0123456789ABCDEF";
    DStringA str;
    DChar* p = str.GetBufferSetLength((DInt32)(maxlen * 2));
    if (p == NULL) return str;
    for (DUInt32 i = 0; i < maxlen; i++)
    {
        DByte b = m_pBuf[i];
        p[i * 2] = kHex[b >> 4];
        p[i * 2 + 1] = kHex[b & 0x0F];
    }
    str.ReleaseBuffer((DInt32)(maxlen * 2));
    return str;
}

DStringA DBuffer::ToHexList(DUInt32 width) const
{
    // 查表直写 (优化, 同 ToHexString): 旧版每字节跑一遍 Format("%02X ") +
    // operator+= — 完整 DStrFmt 链路 × N 字节, dump/日志路径差一两个数量级.
    static const DChar kHex[] = "0123456789ABCDEF";
    DStringA strRet;
    if (GetData() == _nullBufferData || width == 0) return strRet;

    DUInt32 sz = GetSize();
    DUInt32 nLines = sz / width + 1;
    DUInt32 nLineBytes = (DUInt32)DStdLib::strlen(D_LINES);
    DUInt64 totalBytes = (DUInt64)sz * 3 + (DUInt64)(nLines + 1) * nLineBytes;
    if (totalBytes > (DUInt64)D_INT_MAX) return strRet;
    DChar* p = strRet.GetBufferSetLength((DInt32)totalBytes);
    if (p == NULL) return strRet;
    DChar* pCur = p;
    DUInt32 count = 1;
    for (DUInt32 i = 0; i < sz; i++, count++)
    {
        DByte b = m_pBuf[i];
        *pCur++ = kHex[b >> 4];
        *pCur++ = kHex[b & 0x0F];
        *pCur++ = ' ';
        if (count % width == 0)
        {
            DMemCopy(pCur, nLineBytes, D_LINES, nLineBytes);
            pCur += nLineBytes;
        }
    }
    DMemCopy(pCur, nLineBytes, D_LINES, nLineBytes);
    pCur += nLineBytes;
    strRet.ReleaseBuffer((DInt32)(pCur - p));
    return strRet;
}

DBool DBuffer::HexToBuffer(DCStr hexStr)
{
    if (hexStr == nullptr) return false;
    DUInt32 len = DStdLib::strlen(hexStr);
    // 单趟内联跳空白 (优化): 取代 InitWithHexString 里 5 次 Replace 全串扫描。
    // 先数有效 hex digit (跳过 空格/\r/\n/\t), 据此分配; 奇数个或非法字符 → false。
    DUInt32 nHex = 0;
    for (DUInt32 i = 0; i < len; i++)
    {
        DChar ch = hexStr[i];
        if (ch == ' ' || ch == '\r' || ch == '\n' || ch == '\t') continue;
        if (!DStdLib::isxdigit(ch)) return false;
        nHex++;
    }
    if ((nHex & 1) != 0) return false;  // 半个字节无法成字节

    DBuffer tmp;
    if (!tmp.AllocBuffer((DInt32)(nHex / 2)))
    {
        Release();
        return false;  // 分配失败不写哨兵 (审计)
    }

    DByte* dst = tmp.GetBuf();
    DInt32 index = 0;
    DInt32 hi = -1;  // 暂存高 nibble; -1 = 正在等高 nibble
    for (DUInt32 i = 0; i < len; i++)
    {
        DChar ch = hexStr[i];
        if (ch == ' ' || ch == '\r' || ch == '\n' || ch == '\t') continue;
        DInt32 v;
        if (DStdLib::isdigit(ch))
            v = ch - '0';
        else if (DStdLib::isAtoF(ch))
            v = ch - 'A' + 10;
        else
            v = ch - 'a' + 10;  // isatof — 上面 count 趟已确保是 xdigit
        if (hi < 0)
            hi = v;
        else
        {
            dst[index++] = (DByte)(hi * 16 + v);
            hi = -1;
        }
    }
    *this = static_cast<DBuffer&&>(tmp);
    return true;
}

DBool DBuffer::IsValidHexStr(DCStr hexStr, DErrorCode* reason)
{
    if (hexStr == nullptr)
    {
        if (reason) *reason = DErrorCode::DBUFFER_LENGTH_ZERO;
        return false;
    }
    DUInt32 len = DStdLib::strlen(hexStr);
    if (len == 0)
    {
        if (reason) *reason = DErrorCode::DBUFFER_LENGTH_ZERO;
        return false;
    }
    DUInt32 xcount = 0;
    for (DUInt32 i = 0; i < len; i++)
    {
        if (DStdLib::isxdigit(hexStr[i]))
        {
            xcount++;
        }
        else if (hexStr[i] == ' ' || hexStr[i] == '\r' || hexStr[i] == '\n' || hexStr[i] == '\t')
        {
        }
        else
        {
            if (reason) *reason = DErrorCode::DBUFFER_INVALID_CHAR;
            return false;
        }
    }
    if (xcount == 0)
    {
        if (reason) *reason = DErrorCode::DBUFFER_LENGTH_ZERO;
        return false;
    }
    if (xcount % 2 != 0)
    {
        if (reason) *reason = DErrorCode::DBUFFER_LENGTH_ERROR;
        return false;
    }
    return true;
}


DStringA DBuffer::ToStringA() const
{
    DStringA str((DChar*)m_pBuf, GetData()->nAllocLength);
    return str;
}

DUInt32 DBuffer::ToUInt32() const
{
    if (GetData()->nAllocLength < 4) return 0;  // 不足 4 字节直接返 0, 防越界读 (审计)
    DUInt32 ret = ((DUInt32)m_pBuf[0] << 24) + ((DUInt32)m_pBuf[1] << 16) + ((DUInt32)m_pBuf[2] << 8) + m_pBuf[3];
    return ret;
}

static const DChar kBase64Alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const DChar kBase64UrlAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

// 256-byte 单趟解码查表:
//   0..63 : 合法 Base64 / Base64url 符号 ('+'/'-' -> 62, '/'/'_' -> 63)
//   -2    : ASCII 空白 (' ', '\t', '\r', '\n')
//   -3    : '=' padding
//   -1    : 非法字节
static const DInt8 kBase64DecLut[256] = {
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -2, -2, -1, -1, -2, -1, -1,  // 0x00..0x0F
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,  // 0x10..0x1F
    -2, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, 62, -1, 63,  // 0x20..0x2F (' ', '+', '-', '/')
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -3, -1, -1,  // 0x30..0x3F ('0'..'9', '=')
    -1, 0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14,  // 0x40..0x4F ('A'..'O')
    15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, 63,  // 0x50..0x5F ('P'..'Z', '_')
    -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,  // 0x60..0x6F ('a'..'o')
    41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1,  // 0x70..0x7F ('p'..'z')
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,  // 0x80..0x8F
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,  // 0x90..0x9F
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,  // 0xA0..0xAF
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,  // 0xB0..0xBF
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,  // 0xC0..0xCF
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,  // 0xD0..0xDF
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,  // 0xE0..0xEF
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1   // 0xF0..0xFF
};
static_assert(sizeof(kBase64DecLut) == 256, "kBase64DecLut must be 256 bytes");

static DBool _DecodeBase64SinglePass(const DChar* str, DSizeT len, DBool allowEmpty, DBuffer& outBuf)
{
    if (str == nullptr) return false;
    if (len == 0)
    {
        if (!allowEmpty) return false;
        outBuf.Release();
        return true;
    }

    DSizeT maxOut = (len / 4) * 3 + (((len & 3) >= 2) ? ((len & 3) - 1) : 0);
    if (maxOut > (DSizeT)(D_INT_MAX - 1)) maxOut = (DSizeT)(D_INT_MAX - 1);

    DBuffer tmp;
    DByte dummyByte = 0;
    DByte* dst = &dummyByte;
    if (maxOut > 0)
    {
        tmp = DBuffer((DUInt32)maxOut, false);
        if (tmp.GetSize() != (DUInt32)maxOut) return false;
        dst = tmp.GetBuf();
    }

    DSizeT outPos = 0;
    DUInt32 acc = 0;
    DInt32 q = 0;
    DInt32 padSeen = 0;
    DSizeT i = 0;

    while (i < len)
    {
        // 4 字符无空白/无 padding 热路径: 一次位或检查 4 个符号均 >= 0 (最高位为 0)
        if (q == 0 && padSeen == 0 && i + 4 <= len)
        {
            const DInt8 v0 = kBase64DecLut[(DByte)str[i]];
            const DInt8 v1 = kBase64DecLut[(DByte)str[i + 1]];
            const DInt8 v2 = kBase64DecLut[(DByte)str[i + 2]];
            const DInt8 v3 = kBase64DecLut[(DByte)str[i + 3]];
            if ((DInt8)(v0 | v1 | v2 | v3) >= 0)
            {
                if (outPos + 3 > maxOut) return false;
                const DUInt32 triple = ((DUInt32)v0 << 18) | ((DUInt32)v1 << 12) | ((DUInt32)v2 << 6) | (DUInt32)v3;
                dst[outPos] = (DByte)(triple >> 16);
                dst[outPos + 1] = (DByte)(triple >> 8);
                dst[outPos + 2] = (DByte)triple;
                outPos += 3;
                i += 4;
                continue;
            }
        }

        const DInt8 v = kBase64DecLut[(DByte)str[i++]];
        if (v >= 0)
        {
            if (padSeen > 0) return false;  // '=' 之后不允许再出现数据字符
            acc = (acc << 6) | (DUInt32)v;
            if (++q == 4)
            {
                if (outPos + 3 > maxOut) return false;
                dst[outPos++] = (DByte)(acc >> 16);
                dst[outPos++] = (DByte)(acc >> 8);
                dst[outPos++] = (DByte)acc;
                acc = 0;
                q = 0;
            }
        }
        else if (v == -2)
        {
            continue;  // 跳过 ASCII 空白
        }
        else if (v == -3)
        {
            if (padSeen == 0)
            {
                if (q != 2 && q != 3) return false;  // '=' 仅能出现在 4 字符组的第 3 或第 4 位
                padSeen = 1;
            }
            else if (padSeen == 1)
            {
                if (q != 2) return false;  // q==3 只允许单个 '='
                padSeen = 2;
            }
            else
            {
                return false;  // 超过两个 '='
            }
        }
        else
        {
            return false;  // 非法字符
        }
    }

    if (padSeen == 1)
    {
        if (q != 3 || outPos + 2 > maxOut) return false;
        dst[outPos++] = (DByte)(acc >> 10);
        dst[outPos++] = (DByte)(acc >> 2);
    }
    else if (padSeen == 2)
    {
        if (q != 2 || outPos + 1 > maxOut) return false;
        dst[outPos++] = (DByte)(acc >> 4);
    }
    else
    {
        if (q == 1) return false;
        if (q == 2)
        {
            if (outPos + 1 > maxOut) return false;
            dst[outPos++] = (DByte)(acc >> 4);
        }
        else if (q == 3)
        {
            if (outPos + 2 > maxOut) return false;
            dst[outPos++] = (DByte)(acc >> 10);
            dst[outPos++] = (DByte)(acc >> 2);
        }
    }

    if (outPos == 0)
    {
        if (!allowEmpty) return false;
        outBuf.Release();
        return true;
    }

    tmp.Truncate((DUInt32)outPos);
    outBuf = static_cast<DBuffer&&>(tmp);
    return true;
}

DBool DBuffer::InitWithBase64String(DCStr str)
{
    if (str == nullptr) return false;
    return _DecodeBase64SinglePass(str, (DSizeT)DStdLib::strlen(str), false, *this);
}

DBool DBuffer::InitWithBase64String(const DStringA& str)
{
    return _DecodeBase64SinglePass(str.GetStr(), (DSizeT)str.GetDataLength(), false, *this);
}

DBool DBuffer::InitWithBase64UrlString(DCStr str)
{
    if (str == nullptr) return false;
    return _DecodeBase64SinglePass(str, (DSizeT)DStdLib::strlen(str), true, *this);
}

DBool DBuffer::InitWithBase64UrlString(const DStringA& str)
{
    return _DecodeBase64SinglePass(str.GetStr(), (DSizeT)str.GetDataLength(), true, *this);
}

// ---- SIMD base64 encode (x86-64 SSSE3 / ARM64 NEON): 每 12 输入字节 → 16 输出字符, ~2-3× 标量 ----
// x86-64 运行时先问 DBaseAPI::HasX86Feature(SSSE3) —— x86-64 的基线只到 SSE2, AMD K8/K10 那一代没有
// SSSE3 却能跑 Windows 10, 不查就是非法指令 (台账 §2.23)。
// ARM64 (AArch64) 下 NEON 是架构基线, 编译期直走 vqtbl1q_u8 + vshlq_u16。
// 算法 = Muła/Lemire fast-base64 的 reshuffle + translate; 尾部 (<16B 及 '=' padding) 仍走标量。
// translate: idx(0..63) → ASCII 各桶偏移已手工核对 (A-Z/a-z/0-9/+//), 且下方 DTest 逐长度对标标量。
#if defined(_M_X64) || defined(__x86_64__)
#include <immintrin.h>
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("ssse3")))
#endif
static DInt32 _Base64SimdBulk(const DByte* input, DChar* output, DInt32 len)
{
    DInt32 consumed = 0;
    const __m128i shuf = _mm_set_epi8(10, 11, 9, 10, 7, 8, 6, 7, 4, 5, 3, 4, 1, 2, 0, 1);
    const __m128i lut = _mm_setr_epi8(65, 71, -4, -4, -4, -4, -4, -4, -4, -4, -4, -4, -19, -16, 0, 0);
    while (len >= 16)  // 需 16B 可读才 loadu; 每轮只吃 12
    {
        __m128i in = _mm_loadu_si128((const __m128i*)input);
        in = _mm_shuffle_epi8(in, shuf);
        __m128i t0 = _mm_and_si128(in, _mm_set1_epi32(0x0fc0fc00));
        __m128i t1 = _mm_mulhi_epu16(t0, _mm_set1_epi32(0x04000040));
        __m128i t2 = _mm_and_si128(in, _mm_set1_epi32(0x003f03f0));
        __m128i t3 = _mm_mullo_epi16(t2, _mm_set1_epi32(0x01000010));
        __m128i idx = _mm_or_si128(t1, t3);
        __m128i ind = _mm_subs_epu8(idx, _mm_set1_epi8(51));
        __m128i msk = _mm_cmpgt_epi8(idx, _mm_set1_epi8(25));
        ind = _mm_sub_epi8(ind, msk);
        __m128i out = _mm_add_epi8(idx, _mm_shuffle_epi8(lut, ind));
        _mm_storeu_si128((__m128i*)output, out);
        input += 12;
        output += 16;
        len -= 12;
        consumed += 12;
    }
    return consumed;
}
#elif defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
static DInt32 _Base64SimdBulk(const DByte* input, DChar* output, DInt32 len)
{
    DInt32 consumed = 0;
    static const DUInt8 kShuf[16] = { 1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10 };
    static const DInt16 kSh0[8] = { -10, -6, -10, -6, -10, -6, -10, -6 };
    static const DInt16 kSh1[8] = { 4, 8, 4, 8, 4, 8, 4, 8 };
    static const DUInt8 kLut[16] = { 65, 71, 252, 252, 252, 252, 252, 252, 252, 252, 252, 252, 237, 240, 0, 0 };
    const uint8x16_t shuf = vld1q_u8(kShuf);
    const int16x8_t sh0 = vld1q_s16(kSh0);
    const int16x8_t sh1 = vld1q_s16(kSh1);
    const uint8x16_t lut = vld1q_u8(kLut);
    while (len >= 16)  // 需 16B 可读才 vld1q_u8; 每轮只吃 12
    {
        uint8x16_t in = vqtbl1q_u8(vld1q_u8(input), shuf);
        uint16x8_t t0 = vreinterpretq_u16_u32(vandq_u32(vreinterpretq_u32_u8(in), vdupq_n_u32(0x0fc0fc00u)));
        uint16x8_t t1 = vshlq_u16(t0, sh0);
        uint16x8_t t2 = vreinterpretq_u16_u32(vandq_u32(vreinterpretq_u32_u8(in), vdupq_n_u32(0x003f03f0u)));
        uint16x8_t t3 = vshlq_u16(t2, sh1);
        uint8x16_t idx = vorrq_u8(vreinterpretq_u8_u16(t1), vreinterpretq_u8_u16(t3));
        uint8x16_t ind = vqsubq_u8(idx, vdupq_n_u8(51));
        uint8x16_t msk = vcgtq_s8(vreinterpretq_s8_u8(idx), vdupq_n_s8(25));
        ind = vsubq_u8(ind, msk);
        uint8x16_t out = vaddq_u8(idx, vqtbl1q_u8(lut, ind));
        vst1q_u8((DUInt8*)output, out);
        input += 12;
        output += 16;
        len -= 12;
        consumed += 12;
    }
    return consumed;
}
#endif

DStringA DBuffer::ToBase64String() const
{
    const DByte* input = m_pBuf;
    DInt32 len = GetSize();
    if (len <= 0 || len > ((D_INT_MAX / 4) * 3) - 2) return DStringA();  // 空缓冲：旧代码会越界读 m_pBuf[0]

    // base64 输出长度：每 3 字节产 4 个字符，向上取整再加 '\0'。
    DInt32 outLen = ((len + 2) / 3) * 4;

    // 直接写入 DStringA 的内部缓冲，省一次 DALLOC + DStringA(DCStr) 拷贝。
    DStringA str;
    DChar* output = str.GetBufferSetLength(outLen);
    if (output == nullptr) return DStringA();
    DChar* begin = output;

#if defined(_M_X64) || defined(__x86_64__)
    // SIMD 先吃掉完整 12 字节组 (留 <16B 尾 + padding 给下面标量; 之后 len ∈ [1,15])。
    if (len >= 16 && DBaseAPI::HasX86Feature(D_X86_FEAT_SSSE3))
    {
        DInt32 c = _Base64SimdBulk(input, output, len);
        input += c;
        output += (c / 12) * 16;
        len -= c;
    }
#elif defined(__aarch64__) || defined(_M_ARM64)
    if (len >= 16)
    {
        DInt32 c = _Base64SimdBulk(input, output, len);
        input += c;
        output += (c / 12) * 16;
        len -= c;
    }
#endif

    do
    {
        *output++ = kBase64Alphabet[(input[0] & 0xFC) >> 2];

        if (len == 1)
        {
            *output++ = kBase64Alphabet[((input[0] & 0x03) << 4)];
            *output++ = '=';
            *output++ = '=';
            break;
        }

        *output++ = kBase64Alphabet[((input[0] & 0x03) << 4) | ((input[1] & 0xF0) >> 4)];

        if (len == 2)
        {
            *output++ = kBase64Alphabet[((input[1] & 0x0F) << 2)];
            *output++ = '=';
            break;
        }

        *output++ = kBase64Alphabet[((input[1] & 0x0F) << 2) | ((input[2] & 0xC0) >> 6)];
        *output++ = kBase64Alphabet[(input[2] & 0x3F)];
        input += 3;
    } while (len -= 3);

    str.ReleaseBuffer((DInt32)(output - begin));
    return str;
}

DStringA DBuffer::ToBase64UrlString(DBool bPad) const
{
    const DByte* input = m_pBuf;
    DInt32 len = GetSize();
    if (len <= 0 || len > ((D_INT_MAX / 4) * 3) - 2) return DStringA();

    DInt32 rem = len % 3;
    DInt32 outLen = (len / 3) * 4 + (rem == 0 ? 0 : (bPad ? 4 : (rem + 1)));

    DStringA str;
    DChar* output = str.GetBufferSetLength(outLen);
    if (output == nullptr) return DStringA();
    DChar* begin = output;

    while (len >= 3)
    {
        *output++ = kBase64UrlAlphabet[(input[0] & 0xFC) >> 2];
        *output++ = kBase64UrlAlphabet[((input[0] & 0x03) << 4) | ((input[1] & 0xF0) >> 4)];
        *output++ = kBase64UrlAlphabet[((input[1] & 0x0F) << 2) | ((input[2] & 0xC0) >> 6)];
        *output++ = kBase64UrlAlphabet[(input[2] & 0x3F)];
        input += 3;
        len -= 3;
    }
    if (len == 1)
    {
        *output++ = kBase64UrlAlphabet[(input[0] & 0xFC) >> 2];
        *output++ = kBase64UrlAlphabet[(input[0] & 0x03) << 4];
        if (bPad)
        {
            *output++ = '=';
            *output++ = '=';
        }
    }
    else if (len == 2)
    {
        *output++ = kBase64UrlAlphabet[(input[0] & 0xFC) >> 2];
        *output++ = kBase64UrlAlphabet[((input[0] & 0x03) << 4) | ((input[1] & 0xF0) >> 4)];
        *output++ = kBase64UrlAlphabet[(input[1] & 0x0F) << 2];
        if (bPad)
        {
            *output++ = '=';
        }
    }

    str.ReleaseBuffer((DInt32)(output - begin));
    return str;
}

static DBool _ValidateBase64SinglePass(DCStr base64Str, DErrorCode* reason, DUInt32* outDecodedBytes)
{
    if (outDecodedBytes) *outDecodedBytes = 0;
    if (base64Str == nullptr || base64Str[0] == '\0')
    {
        if (reason) *reason = DErrorCode::DBUFFER_LENGTH_ZERO;
        return false;
    }

    DUInt32 cleanCount = 0;
    DUInt32 padCount = 0;
    DBool needSecondPad = false;
    DBool badPad = false;

    for (const DChar* p = base64Str; *p != '\0'; ++p)
    {
        const DInt8 v = kBase64DecLut[(DByte)*p];
        if (v == -2) continue;
        if (v == -1)
        {
            if (reason) *reason = DErrorCode::DBUFFER_INVALID_CHAR;
            return false;
        }
        const DUInt32 posInGroup = cleanCount & 3u;
        ++cleanCount;
        if (v == -3)
        {
            if (posInGroup < 2u)
            {
                badPad = true;
            }
            else if (posInGroup == 2u)
            {
                if (padCount != 0u) badPad = true;
                needSecondPad = true;
            }
            else  // posInGroup == 3u
            {
                if (needSecondPad)
                    needSecondPad = false;
                else if (padCount != 0u)
                    badPad = true;
            }
            ++padCount;
            if (padCount > 2u) badPad = true;
        }
        else
        {
            if (padCount > 0u) badPad = true;
        }
    }

    if (cleanCount == 0u || (cleanCount & 3u) != 0u)
    {
        if (reason) *reason = DErrorCode::DBUFFER_LENGTH_ERROR;
        return false;
    }
    if (badPad || needSecondPad)
    {
        if (reason) *reason = DErrorCode::DBUFFER_INVALID_CHAR;
        return false;
    }
    if (outDecodedBytes) *outDecodedBytes = (cleanCount / 4u) * 3u - padCount;
    return true;
}

DBool DBuffer::IsValidBase64Str(DCStr base64Str, DErrorCode* reason)
{
    return _ValidateBase64SinglePass(base64Str, reason, nullptr);
}

DUInt32 DBuffer::GetBase64BufSize(DCStr base64Str)
{
    DUInt32 decoded = 0;
    if (!_ValidateBase64SinglePass(base64Str, nullptr, &decoded)) return 0;
    return decoded;
}


// 返回 DInt32 而不是 DUInt32 (2026-09 Base review §2.10): nRefs 用 **-1** 表示
// LockBuffer 的独占态, 无符号返回会把它读成 4294967295 —— 任何 `GetRefCount() > 1`
// 的判断在 Locked 状态下都恒真。DStringA/DString::GetRefCount 本来就是 DInt32,
// 这里对齐它们。
DInt32 DBuffer::GetRefCount() const
{
    return DAtomLoad32(&GetData()->nRefs);
}

DByte* DBuffer::GetBuf() const
{
    return m_pBuf;
}

DUInt32 DBuffer::GetSize() const
{
    return GetData()->nAllocLength;
}

DVoid DBuffer::AddRef() const
{
    // 空哨兵在只读段, 不计引用 (Release 同样跳过它)。以前不挡: DGrowBuffer 大块分配失败后对哨兵 AddRef,
    // 当场崩 (Base review 2026-09-25 B3)。
    if (GetData() == _nullBufferData) return;
    DAtomInc32(&(GetData()->nRefs));
}

DVoid DBuffer::Release()
{
    if (GetData() != _nullBufferData)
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

DVoid DBuffer::Attach(DByte* pBuf)
{
    // 若当前已持有 buffer, 先释放再 attach, 否则原 buffer 引用计数泄漏 (审计)。
    if (m_pBuf != _nullBuffer) Release();
    if (pBuf == nullptr)
        Init();
    else
        m_pBuf = pBuf;
}

DVoid DBuffer::Detach()
{
    Init();
}

DBool DBuffer::IsNull() const
{
    return (m_pBuf == GetNullBuffer().m_pBuf);
}


DVoid DBuffer::SetAt(DUInt32 index, DByte v)
{
    // PR-G：越界静默 no-op（旧版只有 DAssert，Debug 下 trap、Release 下越界
    // 写堆腐蚀；现一律走 runtime check 静默兜底）。
    if (index >= GetSize()) return;
    CopyBeforeWrite();
    // COW 分家失败 (AllocBuffer 拿不到内存) 时 m_pBuf 退回只读的空哨兵、GetSize() 变 0
    // —— 上面那次判界是对**分家前**的尺寸做的, 这里必须重判, 否则会往 .rodata 里写
    // (2026-09 Base review §2.10)。
    if (index >= GetSize()) return;
    m_pBuf[index] = v;
}

DByte DBuffer::GetAt(DUInt32 index) const
{
    // PR-G：Release 越界返回 0 兜底，同 DStringA::GetAt。
    if (index >= GetSize()) return 0;
    return m_pBuf[index];
}

DVoid DBuffer::Zero()
{
    DBufferData* pOld = GetData();
    if (pOld == _nullBufferData || pOld->nAllocLength <= 0) return;
    if (DAtomLoad32(&pOld->nRefs) > 1)
    {
        // 共享态不走 CopyBeforeWrite 全量拷贝再清零: 直接新配全零缓冲后释放旧引用
        const DInt32 oldLen = pOld->nAllocLength;
        Init();
        if (!AllocBuffer(oldLen))
        {
            DBuffer::Release(pOld);
            return;
        }
        DMemZero(m_pBuf, (DSizeT)oldLen);
        DBuffer::Release(pOld);
        return;
    }
    DMemZero(m_pBuf, (DSizeT)pOld->nAllocLength);
}

DVoid DBuffer::SecureWipe()
{
    if (m_pBuf == nullptr) return;
    DBufferData* pData = GetData();
    if (pData == _nullBufferData) return;

    const DInt32 refs = DAtomLoad32(&pData->nRefs);
    if (refs < 0)
    {
        // Locked 独占态: 原地 volatile 擦除并置长度为 0, 保留锁定状态供配对 UnlockBuffer
        if (pData->nAllocLength > 0) DSecureZero(m_pBuf, (DSizeT)pData->nAllocLength);
        pData->nAllocLength = 0;
        return;
    }

    // 普通引用计数态: 先脱钩 m_pBuf, 仅当本实例为最后持有者时原地擦除后释放; 共享态不拷贝敏感字节
    Init();
    if (DAtomDec32(&pData->nRefs) <= 1)
    {
        if (pData->nAllocLength > 0) DSecureZero(pData->buf(), (DSizeT)pData->nAllocLength);
        DFREE((void*)pData);
    }
}

DVoid DBuffer::TruncateSecure(DUInt32 n)
{
    if (n == 0)
    {
        SecureWipe();
        return;
    }
    DBufferData* pData = GetData();
    if (n >= (DUInt32)pData->nAllocLength) return;

    const DInt32 refs = DAtomLoad32(&pData->nRefs);
    if (refs == 1 || (refs < 0 && pData != _nullBufferData))
    {
        const DUInt32 oldLen = (DUInt32)pData->nAllocLength;
        DSecureZero(m_pBuf + n, (DSizeT)(oldLen - n));
        pData->nAllocLength = (DInt32)n;
        return;
    }

    *this = GetSub(0, (DInt32)n);
}

DBool DBuffer::TryFillWithRandom()
{
    if (!CopyBeforeWrite()) return false;
    DUInt32 sz = GetSize();
    if (sz == 0) return true;
    DUInt32 pos = 0;
    while (pos < sz)
    {
        const DUInt32 chunk = (sz - pos > 0x40000000u) ? 0x40000000u : (sz - pos);
        if (!DBaseAPI::SecureRandom(m_pBuf + pos, (DInt32)chunk))
        {
            DSecureZero(m_pBuf, (DSizeT)sz);
            return false;
        }
        pos += chunk;
    }
    return true;
}

DVoid DBuffer::FillWithRandom()
{
    (DVoid) TryFillWithRandom();
}

DVoid DBuffer::Xor(DByte mask)
{
    if (!CopyBeforeWrite()) return;
    DByte* p = GetBuf();
    for (DUInt32 i = 0; i < GetSize(); i++)
    {
        *p = (*p) ^ mask;
        p++;
    }
}


DInt32 DBuffer::Compare(const DBuffer& buf) const
{
    if (buf.GetSize() > GetSize())
        return -1;
    else if (buf.GetSize() < GetSize())
        return 1;
    else
    {
        if (GetSize() == 0 || m_pBuf == buf.GetBuf()) return 0;
        DInt32 res = DStdLib::memcmp(m_pBuf, buf.GetBuf(), GetSize());
        return res;
    }
}


DByte* DBuffer::LockBuffer()
{
    if (m_pBuf == nullptr) return m_pBuf;
    if (GetData() == _nullBufferData) return m_pBuf;
    // 共享态先触发 COW 分家, 绝不直接篡改共享块的引用计数!
    if (!CopyBeforeWrite()) return m_pBuf;
    if (GetData() == _nullBufferData) return m_pBuf;
    DAtomStore32(&GetData()->nRefs, -1);
    return m_pBuf;
}

DVoid DBuffer::UnlockBuffer()
{
    // 空 buffer 上 LockBuffer 是 no-op (见上), 所以这里也不该断言它被锁过。
    if (m_pBuf == nullptr || GetData() == _nullBufferData) return;
    DAssert(DAtomLoad32(&GetData()->nRefs) == -1);
    DAtomStore32(&GetData()->nRefs, 1);
}


DUInt32 DBuffer::Cost() const
{
    DUInt32 stackCost = sizeof(DBuffer);
    DUInt32 heapCost = sizeof(DBufferData) + GetSize();
    return stackCost + heapCost;
}

DVoid DBuffer::Print() const
{
    DStringA strHEX = ToHexString();
    strHEX.Print();
}

DVoid DBuffer::Dump() const
{
    DStringA strDump = GetDumpString();
    strDump.PrintIt();
}

DStringA DBuffer::GetDumpString() const
{
    DStringA strRet, strTemp;
    if (GetData() == _nullBufferData)
    {
        strRet = "DBuffer: (null)" D_LINES;
    }
    else
    {
        int ref = DAtomGet32(GetData()->nRefs);
        strTemp.Format("RefCount:%d Length:%d pBuf:%p " D_LINES "DBuffer:" D_LINES, ref, GetSize(), GetBuf());
        strRet += strTemp;
        strRet += ToHexList(16);
    }
    return strRet;
}


DBufferData* DBuffer::GetData() const
{
    DAssert(m_pBuf != nullptr);
    return ((DBufferData*)m_pBuf) - 1;
}


DBool DBuffer::AllocBuffer(DInt32 nLen)
{
    if (nLen < 0 || nLen > D_INT_MAX - 1) return false;

    Release();

    if (nLen == 0)
    {
        Init();
    }
    else
    {
        DBufferData* pData = (DBufferData*)DALLOC(sizeof(DBufferData) + nLen);
        if (pData == nullptr) return false;

        DAtomStore32(&pData->nRefs, 1);
        pData->nAllocLength = nLen;
        m_pBuf = pData->buf();
    }

    return true;
}

DVoid DBuffer::AssignCopy(DInt32 nSrcLen, DByte* lpszSrcData)
{
    if (nSrcLen < 0 || nSrcLen > D_INT_MAX - 1) return;
    if (nSrcLen > 0 && lpszSrcData == nullptr) return;

    DBufferData* pOld = GetData();
    const DInt32 oldLen = (pOld == _nullBufferData) ? 0 : pOld->nAllocLength;
    const DBool selfAlias = (nSrcLen > 0 && m_pBuf != nullptr && (DSizeT)lpszSrcData >= (DSizeT)m_pBuf &&
                             (DSizeT)lpszSrcData < (DSizeT)(m_pBuf + oldLen));
    if (selfAlias)
    {
        DBuffer tmp(lpszSrcData, (DUInt32)nSrcLen);
        if (tmp.GetSize() != (DUInt32)nSrcLen) return;
        *this = static_cast<DBuffer&&>(tmp);
        return;
    }

    if (AllocBeforeWrite(nSrcLen))
    {
        if (nSrcLen > 0) DMemCopy(m_pBuf, nSrcLen, lpszSrcData, nSrcLen);
        if (GetData() != _nullBufferData) GetData()->nAllocLength = nSrcLen;
    }
}

DBool DBuffer::AllocBeforeWrite(DInt32 nLen)
{
    DBool bRet = true;
    if (DAtomLoad32(&GetData()->nRefs) > 1 || nLen > GetData()->nAllocLength)  // 同 CopyBeforeWrite: 共享判定要原子读
    {
        Release();
        bRet = AllocBuffer(nLen);
    }
    DAssert(DAtomLoad32(&GetData()->nRefs) <= 1);
    return bRet;
}

DBool DBuffer::CopyBeforeWrite()
{
    DBufferData* pData = GetData();
    if (DAtomLoad32(&pData->nRefs) > 1)
    {
        Init();
        if (!AllocBuffer(pData->nAllocLength))
        {
            DBuffer::Release(pData);
            return false;
        }
        DMemCopy(m_pBuf, GetData()->nAllocLength, pData->buf(), pData->nAllocLength);
        DBuffer::Release(pData);
    }
    DAssert(DAtomLoad32(&GetData()->nRefs) <= 1);
    return true;
}


DVoid DX86_STDCALL DBuffer::Release(DBufferData* pData)
{
    if (pData != _nullBufferData)
    {
        DAssert(DAtomLoad32(&pData->nRefs) != 0);
        if (DAtomDec32(&pData->nRefs) <= 1)
        {
            DFREE((void*)pData);
        }
    }
}

const DBuffer& DX86_STDCALL DBuffer::GetNullBuffer()
{
    return *(DBuffer*)&_nullBuffer;
}


////////////////////////////////////////////////////////////////////////////////////
// DGrowBuffer

#define DGROWBUFFER_SIZE 128

DGrowBuffer::DGrowBuffer()
{
    m_cachepos = 0;
    m_totalsize = 0;
    m_cacheCap = DGROWBUFFER_SIZE;
    m_pChunks = m_inlineChunks;
    m_chunkCount = 0;
    m_chunkCap = kInlineChunks;
    m_bFailed = false;
    if (!m_cache.Reserve(DGROWBUFFER_SIZE))
    {
        m_cacheCap = 0;
        m_bFailed = true;
    }
}

DGrowBuffer::~DGrowBuffer()
{
    ReleaseChunks();
    if (m_pChunks != m_inlineChunks && m_pChunks != nullptr)
    {
        DFREE(m_pChunks);
        m_pChunks = m_inlineChunks;
    }
    m_cache.Release();
}

DBool DGrowBuffer::IsFailed() const
{
    return m_bFailed;
}

DUInt32 DGrowBuffer::GetSize() const
{
    if (m_bFailed) return 0;
    return m_totalsize + m_cachepos;
}

DVoid DGrowBuffer::Reset()
{
    ReleaseChunks();
    m_cachepos = 0;
    m_totalsize = 0;
    m_bFailed = false;
    if (m_cacheCap < DGROWBUFFER_SIZE) m_cacheCap = DGROWBUFFER_SIZE;
}

DBool DGrowBuffer::EnsureCache()
{
    if (m_bFailed) return false;
    if (m_cacheCap == 0) m_cacheCap = DGROWBUFFER_SIZE;
    if (m_cache.GetSize() >= m_cacheCap && m_cache.GetRefCount() == 1) return true;
    if (!m_cache.Reserve((DInt32)m_cacheCap))
    {
        m_bFailed = true;
        return false;
    }
    return true;
}

DBool DGrowBuffer::PushChunk(DBuffer& buf, DBool bSteal)
{
    DUInt32 sz = buf.GetSize();
    if (sz == 0 || (DUInt64)m_totalsize + (DUInt64)sz > (DUInt64)(D_INT_MAX - 1))
    {
        m_bFailed = true;
        return false;
    }
    if (m_chunkCount >= m_chunkCap)
    {
        DUInt64 nextCap64 = (DUInt64)m_chunkCap * 2ULL;
        if (nextCap64 > (DUInt64)(D_INT_MAX / sizeof(DByte*)))
        {
            m_bFailed = true;
            return false;
        }
        DUInt32 nextCap = (DUInt32)nextCap64;
        DByte** pNew = nullptr;
        if (m_pChunks == m_inlineChunks)
        {
            pNew = (DByte**)DALLOC((DSizeT)nextCap * sizeof(DByte*));
            if (pNew != nullptr)
            {
                DMemCopy(pNew, (DSizeT)m_chunkCount * sizeof(DByte*), m_inlineChunks,
                         (DSizeT)m_chunkCount * sizeof(DByte*));
            }
        }
        else
        {
            pNew = (DByte**)DREALLOC(m_pChunks, (DSizeT)nextCap * sizeof(DByte*));
        }
        if (pNew == nullptr)
        {
            m_bFailed = true;
            return false;
        }
        m_pChunks = pNew;
        m_chunkCap = nextCap;
    }

    DByte* raw = buf.GetBuf();
    if (bSteal)
        buf.Detach();
    else
        buf.AddRef();
    m_pChunks[m_chunkCount++] = raw;
    m_totalsize += sz;
    return true;
}

DVoid DGrowBuffer::ReleaseChunks()
{
    for (DUInt32 i = 0; i < m_chunkCount; ++i)
    {
        DBuffer buf;
        buf.Attach(m_pChunks[i]);  // 接管该槽位持有的那次引用, 出作用域自动释放
    }
    m_chunkCount = 0;
    m_totalsize = 0;
}

DVoid DGrowBuffer::AddUInt8(DUInt8 c)
{
    if (m_bFailed) return;
    if ((DUInt64)m_totalsize + (DUInt64)m_cachepos + 1ULL > (DUInt64)(D_INT_MAX - 1))
    {
        m_bFailed = true;
        return;
    }
    if (m_cachepos + 1 > m_cache.GetSize())
    {
        FlushCacheToList();
        if (!EnsureCache()) return;
    }
    m_cache.GetBuf()[m_cachepos++] = c;
}

DVoid DGrowBuffer::AddUInt16(DUInt16 s, DBool bNetOrder)
{
    if (m_bFailed) return;
    if ((DUInt64)m_totalsize + (DUInt64)m_cachepos + 2ULL > (DUInt64)(D_INT_MAX - 1))
    {
        m_bFailed = true;
        return;
    }
    if (m_cachepos + 2 > m_cache.GetSize())
    {
        FlushCacheToList();
        if (!EnsureCache()) return;
    }
    if (bNetOrder) s = DStdLib::Swap16(s);
    DMemCopy(m_cache.GetBuf() + m_cachepos, 2, &s, 2);
    m_cachepos += 2;
}

DVoid DGrowBuffer::AddUInt32(DUInt32 i, DBool bNetOrder)
{
    if (m_bFailed) return;
    if ((DUInt64)m_totalsize + (DUInt64)m_cachepos + 4ULL > (DUInt64)(D_INT_MAX - 1))
    {
        m_bFailed = true;
        return;
    }
    if (m_cachepos + 4 > m_cache.GetSize())
    {
        FlushCacheToList();
        if (!EnsureCache()) return;
    }
    if (bNetOrder) i = DStdLib::Swap32(i);
    DMemCopy(m_cache.GetBuf() + m_cachepos, 4, &i, 4);
    m_cachepos += 4;
}

DVoid DGrowBuffer::AddUInt64(DUInt64 l, DBool bNetOrder)
{
    if (m_bFailed) return;
    if ((DUInt64)m_totalsize + (DUInt64)m_cachepos + 8ULL > (DUInt64)(D_INT_MAX - 1))
    {
        m_bFailed = true;
        return;
    }
    if (m_cachepos + 8 > m_cache.GetSize())
    {
        FlushCacheToList();
        if (!EnsureCache()) return;
    }
    if (bNetOrder) l = DStdLib::Swap64(l);
    DMemCopy(m_cache.GetBuf() + m_cachepos, 8, &l, 8);
    m_cachepos += 8;
}

DVoid DGrowBuffer::AddFloat(DFloat f)
{
    if (m_bFailed) return;
    if ((DUInt64)m_totalsize + (DUInt64)m_cachepos + 4ULL > (DUInt64)(D_INT_MAX - 1))
    {
        m_bFailed = true;
        return;
    }
    if (m_cachepos + 4 > m_cache.GetSize())
    {
        FlushCacheToList();
        if (!EnsureCache()) return;
    }
    DMemCopy(m_cache.GetBuf() + m_cachepos, 4, &f, 4);
    m_cachepos += 4;
}

DVoid DGrowBuffer::AddDouble(DDouble d)
{
    if (m_bFailed) return;
    if ((DUInt64)m_totalsize + (DUInt64)m_cachepos + 8ULL > (DUInt64)(D_INT_MAX - 1))
    {
        m_bFailed = true;
        return;
    }
    if (m_cachepos + 8 > m_cache.GetSize())
    {
        FlushCacheToList();
        if (!EnsureCache()) return;
    }
    DMemCopy(m_cache.GetBuf() + m_cachepos, 8, &d, 8);
    m_cachepos += 8;
}

DVoid DGrowBuffer::AddPrefixed(const DByte* p, DInt64 len)
{
    if (m_bFailed) return;
    DInt64 need = len + 4;
    if (len < 0 || (len > 0 && p == nullptr) || need > (DInt64)(D_INT_MAX - 1))
    {
        m_bFailed = true;
        return;
    }
    if ((DUInt64)m_totalsize + (DUInt64)m_cachepos + (DUInt64)need > (DUInt64)(D_INT_MAX - 1))
    {
        m_bFailed = true;
        return;
    }

    DInt32 len32 = (DInt32)len;
    if ((DInt64)m_cachepos + need <= (DInt64)m_cache.GetSize())
    {
        DByte* dst = m_cache.GetBuf() + m_cachepos;
        DMemCopy(dst, 4, &len32, 4);
        if (len32 > 0) DMemCopy(dst + 4, (DSizeT)len32, p, (DSizeT)len32);
        m_cachepos += (DUInt32)need;
        return;
    }

    FlushCacheToList();
    if (m_bFailed) return;
    if (need <= (DInt64)m_cacheCap)
    {
        if (!EnsureCache()) return;
        DByte* dst = m_cache.GetBuf();
        DMemCopy(dst, 4, &len32, 4);
        if (len32 > 0) DMemCopy(dst + 4, (DSizeT)len32, p, (DSizeT)len32);
        m_cachepos = (DUInt32)need;
        return;
    }

    DBuffer buf((DUInt32)need, false);
    if (buf.GetSize() != (DUInt32)need)
    {
        m_bFailed = true;
        return;
    }
    DByte* dst = buf.GetBuf();
    DMemCopy(dst, 4, &len32, 4);
    if (len32 > 0) DMemCopy(dst + 4, (DSizeT)len32, p, (DSizeT)len32);
    PushChunk(buf, true);
}

DVoid DGrowBuffer::AddStringA(const DStringA& sa)
{
    AddPrefixed((const DByte*)sa.GetStr(), (DInt64)sa.GetDataLength());
}

DVoid DGrowBuffer::AddString(const DString& s)
{
    AddPrefixed((const DByte*)s.GetStr(), (DInt64)s.GetDataLength() * 2);
}

DVoid DGrowBuffer::AddBuffer(const DBuffer& b)
{
    AddPrefixed(b.GetBuf(), (DInt64)b.GetSize());
}

DVoid DGrowBuffer::AddBytes(const DVoid* pData, DInt32 nLen)
{
    if (m_bFailed) return;
    if (nLen == 0) return;
    if (nLen < 0 || pData == nullptr)
    {
        m_bFailed = true;
        return;
    }
    if ((DUInt64)m_totalsize + (DUInt64)m_cachepos + (DUInt64)nLen > (DUInt64)(D_INT_MAX - 1))
    {
        m_bFailed = true;
        return;
    }

    const DUInt32 len = (DUInt32)nLen;
    if ((DUInt64)m_cachepos + (DUInt64)len <= (DUInt64)m_cache.GetSize())
    {
        DMemCopy(m_cache.GetBuf() + m_cachepos, len, pData, len);
        m_cachepos += len;
        return;
    }

    FlushCacheToList();
    if (m_bFailed) return;
    if (len <= m_cacheCap)
    {
        if (!EnsureCache()) return;
        DMemCopy(m_cache.GetBuf(), len, pData, len);
        m_cachepos = len;
        return;
    }

    DBuffer buf(len, false);
    if (buf.GetSize() != len)
    {
        m_bFailed = true;
        return;
    }
    DMemCopy(buf.GetBuf(), len, pData, len);
    PushChunk(buf, true);
}

DVoid DGrowBuffer::AddFixBuffer(const DBuffer& b)
{
    if (m_bFailed) return;
    DUInt32 len = b.GetSize();
    if (len == 0) return;
    if (len > (DUInt32)(D_INT_MAX - 1) ||
        (DUInt64)m_totalsize + (DUInt64)m_cachepos + (DUInt64)len > (DUInt64)(D_INT_MAX - 1))
    {
        m_bFailed = true;
        return;
    }
    if ((DUInt64)m_cachepos + (DUInt64)len <= (DUInt64)m_cache.GetSize())
    {
        DMemCopy(m_cache.GetBuf() + m_cachepos, len, b.GetBuf(), len);
        m_cachepos += len;
        return;
    }

    FlushCacheToList();
    if (m_bFailed) return;
    if (len <= m_cacheCap)
    {
        if (!EnsureCache()) return;
        DMemCopy(m_cache.GetBuf(), len, b.GetBuf(), len);
        m_cachepos = len;
        return;
    }

    // 超出单块缓存容量时直接 COW 共享 b 挂入 chunk 表, 免一次中间缓冲分配与拷贝!
    DBuffer sharedRef(b);
    PushChunk(sharedRef, true);
}

DVoid DGrowBuffer::Reserve(DUInt32 totalBytes)
{
    if (m_bFailed || totalBytes <= m_cacheCap) return;
    if (totalBytes > (DUInt32)(D_INT_MAX - 1)) return;
    if (!m_cache.Reserve((DInt32)totalBytes)) return;
    m_cacheCap = totalBytes;
}

DBuffer DGrowBuffer::Finish()
{
    if (m_bFailed)
    {
        ReleaseChunks();
        m_cachepos = 0;
        return DBuffer();
    }

    // 快路径: 尚未溢出到 chunk 表 (95%+ 小包或调过 Reserve 的大包)
    if (m_chunkCount == 0)
    {
        if (m_cachepos == 0) return DBuffer();
        if (m_cacheCap <= 1024u || m_cachepos > m_cacheCap / 4u)
        {
            DBuffer bufRet(static_cast<DBuffer&&>(m_cache));
            bufRet.Truncate(m_cachepos);
            m_cachepos = 0;
            m_totalsize = 0;
            return bufRet;
        }
        DBuffer bufRet = m_cache.GetSub(0, (DInt32)m_cachepos);
        if (bufRet.GetSize() != m_cachepos)
        {
            m_bFailed = true;
            m_cachepos = 0;
            return DBuffer();
        }
        m_cachepos = 0;
        m_totalsize = 0;
        return bufRet;
    }

    // 多块拼接路径: 直接把活跃 m_cache 尾部一并拼入目标块, 省掉尾块 GetSub 分配!
    DUInt64 total64 = (DUInt64)m_totalsize + (DUInt64)m_cachepos;
    if (total64 > (DUInt64)(D_INT_MAX - 1))
    {
        m_bFailed = true;
        ReleaseChunks();
        m_cachepos = 0;
        return DBuffer();
    }

    const DUInt32 total = (DUInt32)total64;
    DBuffer bufRet(total, false);
    if (bufRet.GetSize() != total)
    {
        m_bFailed = true;
        ReleaseChunks();
        m_cachepos = 0;
        return DBuffer();
    }

    DByte* dst = bufRet.GetBuf();
    DUInt32 curpos = 0;
    for (DUInt32 i = 0; i < m_chunkCount; ++i)
    {
        DBuffer chunk;
        chunk.Attach(m_pChunks[i]);
        const DUInt32 csz = chunk.GetSize();
        if (csz > 0)
        {
            DMemCopy(dst + curpos, total - curpos, chunk.GetBuf(), csz);
            curpos += csz;
        }
    }
    m_chunkCount = 0;
    m_totalsize = 0;

    if (m_cachepos > 0)
    {
        DMemCopy(dst + curpos, total - curpos, m_cache.GetBuf(), m_cachepos);
        m_cachepos = 0;
    }
    return bufRet;
}

DVoid DGrowBuffer::FlushCacheToList()
{
    if (m_cachepos == 0) return;
    if (m_bFailed)
    {
        m_cachepos = 0;
        return;
    }
    m_cache.Truncate(m_cachepos);
    PushChunk(m_cache, true);
    m_cachepos = 0;

    if (m_cacheCap < 65536u)
    {
        DUInt32 nextCap = m_cacheCap * 2u;
        if (nextCap > 65536u) nextCap = 65536u;
        m_cacheCap = nextCap;
    }
}


////////////////////////////////////////////////////////////////////////////////////
// DReadBuffer

DReadBuffer::DReadBuffer(const DBuffer& b) : m_buf(b), m_curPos(0), m_bTruncated(false) {}

DReadBuffer::~DReadBuffer() {}

DByte DReadBuffer::ReadUInt8()
{
    if (m_curPos >= m_buf.GetSize())
    {
        m_bTruncated = true;
        return 0;
    }
    DByte c = m_buf.GetBuf()[m_curPos];
    m_curPos++;
    return c;
}

DUInt16 DReadBuffer::ReadUInt16(DBool bNetOrder)
{
    if (GetRemainLength() < 2)
    {
        m_bTruncated = true;
        return 0;
    }
    DUInt16 s;
    DMemCopy(&s, 2, m_buf.GetBuf() + m_curPos, 2);
    m_curPos += 2;

    if (bNetOrder)
    {
        s = DStdLib::Swap16(s);
    }

    return s;
}

DUInt32 DReadBuffer::ReadUInt32(DBool bNetOrder)
{
    if (GetRemainLength() < 4)
    {
        m_bTruncated = true;
        return 0;
    }
    DUInt32 i;
    DMemCopy(&i, 4, m_buf.GetBuf() + m_curPos, 4);
    m_curPos += 4;

    if (bNetOrder)
    {
        i = DStdLib::Swap32(i);
    }

    return i;
}

DUInt64 DReadBuffer::ReadUInt64(DBool bNetOrder)
{
    if (GetRemainLength() < 8)
    {
        m_bTruncated = true;
        return 0;
    }
    DUInt64 i;
    DMemCopy(&i, 8, m_buf.GetBuf() + m_curPos, 8);
    m_curPos += 8;

    if (bNetOrder)
    {
        i = DStdLib::Swap64(i);
    }

    return i;
}

DSizeT DReadBuffer::ReadPointer()
{
#if defined(TARGET_64BIT) && (TARGET_64BIT == 1)
    return ReadUInt64();
#else
    return ReadUInt32();
#endif
}

DBool DReadBuffer::IsFinish() const
{
    if (m_curPos >= m_buf.GetSize()) return true;
    return m_bTruncated;
}

DByte DReadBuffer::NextUInt8() const
{
    if (m_curPos >= m_buf.GetSize()) return 0;
    return m_buf.GetBuf()[m_curPos];
}

DUInt16 DReadBuffer::NextUInt16(DBool bNetOrder) const
{
    if (GetRemainLength() < 2) return 0;
    DUInt16 s;
    DMemCopy(&s, 2, m_buf.GetBuf() + m_curPos, 2);

    if (bNetOrder)
    {
        s = DStdLib::Swap16(s);
    }

    return s;
}

DUInt32 DReadBuffer::NextUInt32(DBool bNetOrder) const
{
    if (GetRemainLength() < 4) return 0;
    DUInt32 i;
    DMemCopy(&i, 4, m_buf.GetBuf() + m_curPos, 4);

    if (bNetOrder)
    {
        i = DStdLib::Swap32(i);
    }

    return i;
}

DUInt64 DReadBuffer::NextUInt64(DBool bNetOrder) const
{
    if (GetRemainLength() < 8) return 0;
    DUInt64 i;
    DMemCopy(&i, 8, m_buf.GetBuf() + m_curPos, 8);

    if (bNetOrder)
    {
        i = DStdLib::Swap64(i);
    }

    return i;
}

DFloat DReadBuffer::ReadFloat()
{
    if (GetRemainLength() < 4)
    {
        m_bTruncated = true;
        return 0;
    }
    DFloat f;
    DMemCopy(&f, 4, m_buf.GetBuf() + m_curPos, 4);
    m_curPos += 4;
    return f;
}

DDouble DReadBuffer::ReadDouble()
{
    if (GetRemainLength() < 8)
    {
        m_bTruncated = true;
        return 0;
    }
    DDouble d;
    DMemCopy(&d, 8, m_buf.GetBuf() + m_curPos, 8);
    m_curPos += 8;
    return d;
}

DStringA DReadBuffer::ReadStringA()
{
    DUInt32 strLen = ReadUInt32();
    if (strLen == 0)
    {
        return DStringA();
    }
    if (strLen > GetRemainLength())
    {
        m_bTruncated = true;
        return DStringA();
    }
    DStringA strA((DChar*)(m_buf.GetBuf() + m_curPos), strLen);
    m_curPos += strLen;
    return strA;
}

DStringA DReadBuffer::ReadFixStringA(DInt32 nCount)
{
    if (nCount < 0)
    {
        m_bTruncated = true;
        return DStringA();
    }
    if (nCount == 0) return DStringA();
    if ((DUInt32)nCount > GetRemainLength())
    {
        m_bTruncated = true;
        return DStringA();
    }

    DStringA strA((DChar*)(m_buf.GetBuf() + m_curPos), (DUInt32)nCount);
    m_curPos += nCount;
    return strA;
}

DString DReadBuffer::ReadString()
{
    DUInt32 strLen = ReadUInt32();
    if (strLen == 0)
    {
        return DString();
    }
    // 防越界 + 防奇数畸形字节长度 (UTF-16 码元必为偶数字节)
    if (strLen > GetRemainLength() || (strLen & 1u) != 0u)
    {
        m_bTruncated = true;
        return DString();
    }
    // 经字节拷贝填充 DString, 彻底消除奇数 m_curPos 下强转 (const DWChar*) 的未对齐指针 UB!
    const DInt32 wlen = (DInt32)(strLen / 2u);
    DString str;
    DWChar* dst = str.GetBufferSetLength(wlen);
    if (dst != nullptr)
    {
        DMemCopy(dst, (DSizeT)strLen, m_buf.GetBuf() + m_curPos, (DSizeT)strLen);
        str.ReleaseBuffer(wlen);
    }
    m_curPos += strLen;
    return str;
}

DString DReadBuffer::ReadFixString(DInt32 nWCharCount)
{
    if (nWCharCount < 0 || nWCharCount > 0x3FFFFFFF)
    {
        m_bTruncated = true;
        return DString();
    }
    if (nWCharCount == 0) return DString();
    DUInt32 byteCount = (DUInt32)nWCharCount * 2u;
    if (byteCount > GetRemainLength())
    {
        m_bTruncated = true;
        return DString();
    }

    DString str;
    DWChar* dst = str.GetBufferSetLength(nWCharCount);
    if (dst != nullptr)
    {
        DMemCopy(dst, (DSizeT)byteCount, m_buf.GetBuf() + m_curPos, (DSizeT)byteCount);
        str.ReleaseBuffer(nWCharCount);
    }
    m_curPos += byteCount;
    return str;
}

DBuffer DReadBuffer::ReadBuffer()
{
    DUInt32 strLen = ReadUInt32();
    if (strLen == 0)
    {
        return DBuffer();
    }
    if (strLen > GetRemainLength())
    {
        m_bTruncated = true;
        return DBuffer();
    }
    DBuffer b = m_buf.GetSub(m_curPos, m_curPos + strLen);
    m_curPos += strLen;
    return b;
}

DBuffer DReadBuffer::ReadFixBuffer(DInt32 nCount)
{
    if (nCount < 0)
    {
        m_bTruncated = true;
        return DBuffer();
    }
    if (nCount == 0) return DBuffer();
    if ((DUInt32)nCount > GetRemainLength())
    {
        m_bTruncated = true;
        return DBuffer();
    }

    DBuffer b = m_buf.GetSub(m_curPos, m_curPos + nCount);
    m_curPos += nCount;
    return b;
}

DBuffer DReadBuffer::ReadLine()
{
    DBuffer bufRet;
    if (m_buf.GetSize() == 0 || m_curPos >= m_buf.GetSize() - 1)
    {
        if (m_curPos < m_buf.GetSize()) m_bTruncated = true;
        return bufRet;
    }

    DByte* pBuf = m_buf.GetBuf();
    for (DUInt32 i = m_curPos; i + 1 < m_buf.GetSize(); i++)
    {
        if (pBuf[i] == 0x0D && pBuf[i + 1] == 0x0A)
        {
            bufRet = m_buf.GetSub(m_curPos, i + 2);
            m_curPos = i + 2;
            break;
        }
    }
    if (bufRet.GetSize() == 0) m_bTruncated = true;
    return bufRet;
}

DBuffer DReadBuffer::ReadToChar(DChar ch)
{
    DBuffer bufRet;
    if (m_curPos >= m_buf.GetSize())
    {
        return bufRet;
    }

    DByte* pBuf = m_buf.GetBuf();
    for (DUInt32 i = m_curPos; i < m_buf.GetSize(); i++)
    {
        if (pBuf[i] == (DByte)ch)
        {
            bufRet = m_buf.GetSub(m_curPos, i + 1);
            m_curPos = i + 1;
            break;
        }
    }
    if (bufRet.GetSize() == 0) m_bTruncated = true;
    return bufRet;
}

DBool DReadBuffer::Skip(DInt32 nCount)
{
    if (nCount < 0)
    {
        m_bTruncated = true;
        return false;
    }
    const DUInt32 remain = GetRemainLength();
    if ((DUInt32)nCount > remain)
    {
        m_curPos = m_buf.GetSize();
        m_bTruncated = true;
        return false;
    }
    m_curPos += (DUInt32)nCount;
    return true;
}

DUInt32 DReadBuffer::GetCurPos() const
{
    return m_curPos;
}

DBuffer DReadBuffer::GetRemain() const
{
    if (m_curPos >= m_buf.GetSize()) return DBuffer();
    return m_buf.GetSub(m_curPos, (DInt32)m_buf.GetSize());
}

DUInt32 DReadBuffer::GetRemainLength() const
{
    return (m_curPos < m_buf.GetSize()) ? (m_buf.GetSize() - m_curPos) : 0;
}
