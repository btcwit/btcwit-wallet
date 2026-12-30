//
//  DBigNumHD.cpp
//
//  Created by BTCWit Contributors on 20/05/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#include "DBigNumHD.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"
#include "Base/DLog.h"

#if defined(D_CC_MSVC) && (defined(D_ARCH_X64) || defined(D_ARCH_ARM64))
#include <intrin.h>
#endif

//static const char* modname = "DBigNumHD";

////////////////////////////////////////////////////////////////////////////////
// DBigNumHD
// inprove DBigNumH with PreAllocMemory like DStringA
// Memory Layout of DBigNumHD
// On heap:  [nSign:4][nDataLength:4][nAllocLength:4][][][][][][][0][1][2]...[n-2][n-1]
// On stack: ^[m_pBufData:4/8]                                   ^[m_pIntData:4/8](point to [0])
// in base256 big-endian

DBigNumHD::DBigNumHD()
{
    m_pBufData = nullptr;
    m_pIntData = nullptr;
}

DBigNumHD::DBigNumHD(DUInt32 val)
{
    m_pBufData = nullptr;
    m_pIntData = nullptr;
    Set(val);
}

DBigNumHD::DBigNumHD(const DBigNumHD& src) : DBigNumHD()
{
    if (src.m_pBufData == nullptr) return;
    if (src.m_pBufData->nAllocLength < 0 || src.m_pBufData->nDataLength < 0 ||
        src.m_pBufData->nAllocLength < src.m_pBufData->nDataLength || src.m_pBufData->nAllocLength > D_INT_MAX / 16 ||
        src.m_pIntData == nullptr)
        return;
    DSizeT bytes = sizeof(DBigNumHDData) + (DSizeT)src.m_pBufData->nAllocLength;
    m_pBufData = (DBigNumHDData*)DALLOC(bytes);
    if (m_pBufData == nullptr) return;
    DMemZero(m_pBufData, bytes);
    *m_pBufData = *src.m_pBufData;
    m_pIntData = (DByte*)m_pBufData + bytes - m_pBufData->nDataLength;
    DMemCopy(m_pIntData, m_pBufData->nDataLength, src.m_pIntData, m_pBufData->nDataLength);
}

DBigNumHD& DBigNumHD::operator=(const DBigNumHD& src)
{
    if (this == &src) return *this;
    DBigNumHD copy(src);
    if (src.m_pBufData != nullptr && copy.m_pBufData == nullptr) return *this;
    DBigNumHDData* previousData = m_pBufData;
    DByte* previousInt = m_pIntData;
    m_pBufData = copy.m_pBufData;
    m_pIntData = copy.m_pIntData;
    copy.m_pBufData = previousData;
    copy.m_pIntData = previousInt;
    return *this;
}

DBigNumHD::DBigNumHD(DBigNumHD&& other) noexcept : m_pBufData(other.m_pBufData), m_pIntData(other.m_pIntData)
{
    other.m_pBufData = nullptr;
    other.m_pIntData = nullptr;
}

DBigNumHD& DBigNumHD::operator=(DBigNumHD&& other) noexcept
{
    if (this != &other)
    {
        Free();
        m_pBufData = other.m_pBufData;
        m_pIntData = other.m_pIntData;
        other.m_pBufData = nullptr;
        other.m_pIntData = nullptr;
    }
    return *this;
}

DVoid DBigNumHD::Swap(DBigNumHD& other) noexcept
{
    DBigNumHDData* pBuf = m_pBufData;
    m_pBufData = other.m_pBufData;
    other.m_pBufData = pBuf;

    DByte* pInt = m_pIntData;
    m_pIntData = other.m_pIntData;
    other.m_pIntData = pInt;
}

DBigNumHD::~DBigNumHD()
{
    Free();
}

DBool DBigNumHD::Set(DUInt32 val)
{
    DUInt32 mask, i, shift;

    Free();

    m_pBufData = (DBigNumHDData*)DALLOC(sizeof(DBigNumHDData) + sizeof(DUInt32));
    if (m_pBufData == nullptr) return false;

    DMemZero(m_pBufData, sizeof(DBigNumHDData) + sizeof(DUInt32));
    m_pBufData->nSign = 0;
    m_pBufData->nDataLength = 4;
    m_pBufData->nAllocLength = 4;

    // Figure out the minimum amount of space this "val" will take up in chars (leave at least one byte, though, if "val" is 0).
    for (mask = 0xFF000000; mask > 0x000000FF; mask >>= 8)
    {
        if (val & mask)
        {
            break;
        }
        m_pBufData->nDataLength--;
    }

    m_pIntData = (DByte*)m_pBufData + sizeof(DBigNumHDData) + m_pBufData->nAllocLength - m_pBufData->nDataLength;

    // Now work backwards through the int, masking off each 8-bitbyte (up to the first 0 byte)
    // Copy it into the array in big-endian format.
    mask = 0x000000FF;
    shift = 0;
    for (i = m_pBufData->nDataLength; i; i--)
    {
        m_pIntData[i - 1] = (DByte)((val & mask) >> shift);
        mask <<= 8;
        shift += 8;
    }

    return true;
}

DVoid DBigNumHD::Free()
{
    if (m_pBufData)
    {
        // Hardening: zero header + limbs before DFREE. RSA / DH / CRT (p, q,
        // dp, dq, qInv) / ECC scalars all live in this heap block; without
        // zeroing, a subsequent malloc at the same address can hand the
        // raw key bits to attackers (cold-boot, swap, debug heap inspection).
        // DSecureZero routes via explicit_bzero / SecureZeroMemory / volatile
        // fallback so the compiler cannot dead-code-eliminate the stores.
        // Use alloc length, not data length — the entire reserved block
        // may have held secret limbs before a Resize.
        DSecureZero(m_pBufData, sizeof(DBigNumHDData) + (DSizeT)m_pBufData->nAllocLength);
        DFREE(m_pBufData);
        m_pBufData = nullptr;
        m_pIntData = nullptr;
    }
}

DBool DBigNumHD::IsNull() const
{
    if (m_pBufData == nullptr) return true;
    return false;
}

DBool DBigNumHD::IsZero() const noexcept
{
    if (m_pBufData == nullptr || m_pIntData == nullptr || m_pBufData->nDataLength <= 0) return true;
    for (DInt32 i = 0; i < m_pBufData->nDataLength; i++)
    {
        if (m_pIntData[i] != 0) return false;
    }
    return true;
}

DBool DBigNumHD::IsOdd() const noexcept
{
    if (m_pBufData == nullptr || m_pIntData == nullptr || m_pBufData->nDataLength <= 0) return false;
    return (m_pIntData[m_pBufData->nDataLength - 1] & 0x01u) != 0;
}

DUInt32 DBigNumHD::BitLength() const noexcept
{
    if (m_pBufData == nullptr || m_pIntData == nullptr || m_pBufData->nDataLength <= 0) return 0;
    DInt32 len = m_pBufData->nDataLength;
    DInt32 off = 0;
    while (off < len && m_pIntData[off] == 0)
        off++;
    if (off >= len) return 0;
    DByte top = m_pIntData[off];
    DUInt32 topBits = 0;
    while (top != 0)
    {
        top >>= 1;
        topBits++;
    }
    return topBits + (DUInt32)(len - 1 - off) * 8u;
}

DBool DBigNumHD::Copy(const DBigNumHD& src)
{
    if (this == &src) return true;
    DBigNumHD copy(src);
    if (!src.IsNull() && copy.IsNull()) return false;
    Free();
    m_pBufData = copy.m_pBufData;
    m_pIntData = copy.m_pIntData;
    copy.m_pBufData = nullptr;
    copy.m_pIntData = nullptr;
    return true;
}

/////////////////////////////////////////////////////////////////////////////////
// Property

DBigNumHDData* DBigNumHD::GetBufData() const
{
    return m_pBufData;
}

DByte* DBigNumHD::GetIntData() const
{
    return m_pIntData;
}

DInt32 DBigNumHD::GetSign() const
{
    return m_pBufData ? m_pBufData->nSign : 0;
}

DInt32 DBigNumHD::GetDataLength() const
{
    return m_pBufData ? m_pBufData->nDataLength : 0;
}

DInt32 DBigNumHD::GetAllocLength() const
{
    return m_pBufData ? m_pBufData->nAllocLength : 0;
}

DStringA DBigNumHD::GetHexString() const
{
    if (m_pBufData == nullptr || m_pIntData == nullptr) return DStringA();
    DBuffer buf(m_pIntData, m_pBufData->nDataLength);
    return buf.ToHexString();
}

DVoid DBigNumHD::Dump() const
{
    if (m_pBufData == nullptr)
    {
        DPrintf("nullptr BigInt\n");
    }
    else
    {
        DPrintf("Sign:%d DataLen:%d AllocLen:%d\n", GetSign(), GetDataLength(), GetAllocLength());
        DPrintf("DBigNumHD:0x%s\n", GetHexString().GetStr());
    }
}


DBool DBigNumHD::Resize(DUInt32 nBitSize)
{
    if (nBitSize > 0x3FFFFFFF) return false;
    DBigNumHDData* tmp = m_pBufData;
    if (tmp && (tmp->nDataLength < 0 || tmp->nAllocLength < 0 || tmp->nAllocLength < tmp->nDataLength)) return false;

    //byte size, 1 at least
    DInt32 nSize = (DInt32)(nBitSize / 8 + ((nBitSize % 8) ? 1 : 0));
    if (nSize == 0) nSize = 1;
    if (nSize > D_INT_MAX / 16) return false;
    // Resize 保留当前值, 不允许把有效数据截短或写出新分配区。
    if (tmp && nSize < tmp->nDataLength) return false;

    DBigNumHDData* resized = (DBigNumHDData*)DALLOC(sizeof(DBigNumHDData) + nSize);
    if (resized == nullptr) return false;

    DMemZero(resized, sizeof(DBigNumHDData) + nSize);
    resized->nAllocLength = nSize;
    DByte* data;
    if (tmp != nullptr)
    {
        resized->nSign = tmp->nSign;
        resized->nDataLength = tmp->nDataLength;
        data = (DByte*)resized + sizeof(DBigNumHDData) + nSize - resized->nDataLength;
        DMemCopy(data, resized->nDataLength, m_pIntData, resized->nDataLength);
        // Hardening: 与 Free() 同因 —— 旧块里是密钥材料, 清零再还堆。
        DSecureZero(tmp, sizeof(DBigNumHDData) + (DSizeT)tmp->nAllocLength);
        DFREE(tmp);
    }
    else
    {
        resized->nSign = 0;
        resized->nDataLength = 1;
        data = (DByte*)resized + sizeof(DBigNumHDData) + nSize - 1;
    }

    m_pBufData = resized;
    m_pIntData = data;
    return true;
}

/* Sample Data
DByte nBuf[]={
    0x00 ,0xbc ,0x3f ,0xae ,0x01 ,0x0c ,0x6f ,0x2a ,0x68 ,0x42,
    0x83 ,0xe9 ,0x18 ,0x75 ,0xa5 ,0xe3 ,0x6f ,0x45 ,0xcc ,0x1d,
    0xf7 ,0xd5 ,0xe6, 0x6a ,0x32 ,0x74 ,0x7a ,0x50 ,0x35 ,0xe5,
    0xb7 ,0xbf ,0x1b ,0xa4 ,0x6b ,0x59 ,0xd0 ,0x2c ,0xdd ,0x9d,
    0xd4 ,0x72 ,0x6e ,0x43 ,0x09 ,0xc3 ,0xf8 ,0x68 ,0x63 ,0x6a,
    0x53 ,0x16 ,0xd9 ,0x25 ,0x74 ,0xb7 ,0xff ,0x6d ,0xa8 ,0xa2,
    0xe8 ,0xf2 ,0x28 ,0x8e ,0xa1
};
DByte eBuf[]={0x1,0x0,1};
*/
DBool DBigNumHD::Load(const DByte* bytes, DUInt32 byteLen)
{
    if (bytes == nullptr || byteLen == 0 || byteLen > (DUInt32)(D_INT_MAX / 16)) return false;

    //Skip leading 0 —— 边界检查必须在解引用之前 (&& 短路), 否则全 0 输入会越界读 *bytes
    while (byteLen > 0 && !(*bytes))
    {
        bytes++;
        byteLen--;
    }

    //at least 1
    if (byteLen == 0)
    {
        bytes--;
        byteLen = 1;
    }
    DSizeT allocationSize = sizeof(DBigNumHDData) + (DSizeT)byteLen;
    DBigNumHDData* data = (DBigNumHDData*)DALLOC(allocationSize);
    if (data == nullptr) return false;

    DMemZero(data, allocationSize);
    data->nSign = 0;
    data->nDataLength = byteLen;
    data->nAllocLength = byteLen;
    DByte* intData = (DByte*)data + sizeof(DBigNumHDData);
    DMemCopy(intData, byteLen, bytes, byteLen);
    Free();
    m_pBufData = data;
    m_pIntData = intData;
    return true;
}

DVoid DBigNumHD::Unload(DByte* bytes, DUInt32 byteLen)
{
    if (bytes == nullptr || byteLen == 0 || byteLen > (DUInt32)(D_INT_MAX / 16)) return;
    // PR-KK 修：原代码只 copy nDataLength 字节到偏移 (byteLen - nDataLength)，
    // 不清零 leading bytes [0, byteLen - nDataLength)，留 caller 缓冲区脏数据。
    // RSA encrypt / PSS sign / verify / DH 等需要 fixed-size big-endian 输出
    // 的场景，缺 zero-pad 导致约 10% 概率 verify 失败（高字节里有 garbage）。
    if (m_pBufData)
    {
        DInt32 dataLen = m_pBufData->nDataLength;
        if (dataLen <= 0 || m_pIntData == nullptr)
        {
            DMemZero(bytes, byteLen);
            Free();
            return;
        }
        DInt32 leadZeros = ((DInt32)byteLen > dataLen) ? ((DInt32)byteLen - dataLen) : 0;
        if (leadZeros > 0) DMemZero(bytes, leadZeros);
        DInt32 copyLen = ((DInt32)byteLen < dataLen) ? (DInt32)byteLen : dataLen;
        DMemCopy(bytes + leadZeros, copyLen, m_pIntData + (dataLen - copyLen), copyLen);
        Free();
    }
    else
    {
        // BigNum 是 0：全部 zero-fill
        DMemZero(bytes, byteLen);
    }
}

DBool DBigNumHD::Load(const DBuffer& buf)
{
    return Load(buf.GetBuf(), buf.GetSize());
}

DBuffer DBigNumHD::ToBuffer()
{
    DBuffer buf;
    if (m_pBufData && m_pBufData->nDataLength > 0 && m_pIntData != nullptr)
    {
        if (!buf.Reserve(m_pBufData->nDataLength)) return buf;
        DMemCopy(buf.GetBuf(), m_pBufData->nDataLength, m_pIntData, m_pBufData->nDataLength);
    }
    return buf;
}


DBool DBigNumHD::Expand()
{
    if (m_pBufData == nullptr) return false;

    if (m_pBufData->nDataLength < m_pBufData->nAllocLength)
    {
        //Quick Grow
        m_pBufData->nDataLength++;
        m_pIntData--;
        m_pIntData[0] = 0x01;
    }
    else
    {
        DBigNumHDData* tmp = m_pBufData;
        DByte* tmpint = m_pIntData;
        // Hardening: 旧块真实大小必须在 nAllocLength 倍增前捕获, 否则
        // DSecureZero 按新尺寸清零旧块 = 堆溢出 (这正是本函数存在的场景)。
        DSizeT oldBlockBytes = sizeof(DBigNumHDData) + (DSizeT)tmp->nAllocLength;
        if (tmp->nAllocLength <= 0 || tmp->nDataLength != tmp->nAllocLength || tmp->nAllocLength >= D_INT_MAX / 16)
            return false;
        DInt32 allocLen = (tmp->nAllocLength > D_INT_MAX / 32) ? (D_INT_MAX / 16) : (tmp->nAllocLength * 2);
        DInt32 dataLen = tmp->nDataLength + 1;
        DBigNumHDData* grown = (DBigNumHDData*)DALLOC((DSizeT)allocLen + sizeof(DBigNumHDData));
        if (grown == nullptr) return false;

        grown->nSign = tmp->nSign;
        grown->nDataLength = dataLen;
        grown->nAllocLength = allocLen;
        DByte* data = (DByte*)grown + sizeof(DBigNumHDData) + allocLen - dataLen;
        DMemCopy(data + 1, tmp->nDataLength, tmpint, tmp->nDataLength);
        data[0] = 0x01;

        // Hardening: 与 Free() 同因 —— 旧块里是密钥材料, 清零再还堆。
        DSecureZero(tmp, oldBlockBytes);
        DFREE(tmp);
        m_pBufData = grown;
        m_pIntData = data;
    }
    return true;
}

// Go through and see how many of the left-most bytes are unused. Remove them and resize appropriately.
DVoid DBigNumHD::Contract()
{
    if (m_pBufData == nullptr || m_pIntData == nullptr || m_pBufData->nDataLength <= 0) return;
    DInt32 i = 0;

    // 注意: bounds check 必须先于 m_pIntData[i] 解引用 (short-circuit), 否则
    // i==nDataLength 时多读 1 个 word 越界. 当数字所有 word 都是 0 时直接命中.
    while ((i < (DInt32)m_pBufData->nDataLength) && !(m_pIntData[i]))
    {
        i++;
    }
    // 全零也必须收缩为一个字节, 否则 Compare 会把多字节零判为大于短的非零数。
    // 保留最后一个零字节, 同时保持数据在分配区末尾的布局。
    if (i && i == m_pBufData->nDataLength) i--;
    if (i)
    {
        m_pIntData += i;
        m_pBufData->nDataLength -= i;
    }
    // 零值规范化: 0 恒为非负符号 (sign = 0)
    if (m_pBufData->nDataLength == 1 && m_pIntData[0] == 0)
    {
        m_pBufData->nSign = 0;
    }
}

DBool DBigNumHD::ReserveValueBytes(DInt32 byteCount)
{
    if (m_pBufData == nullptr || byteCount < 0 || byteCount > D_INT_MAX / 16) return false;
    if (byteCount <= m_pBufData->nAllocLength) return true;
    DSizeT allocationSize = sizeof(DBigNumHDData) + (DSizeT)byteCount;
    DBigNumHDData* data = (DBigNumHDData*)DALLOC(allocationSize);
    if (data == nullptr) return false;
    DMemZero(data, allocationSize);
    *data = *m_pBufData;
    data->nAllocLength = byteCount;
    DByte* intData = (DByte*)data + allocationSize - data->nDataLength;
    DMemCopy(intData, data->nDataLength, m_pIntData, data->nDataLength);
    // Hardening: 与 Free() 同因 —— 旧块里是密钥材料, 清零再还堆。
    DSecureZero(m_pBufData, sizeof(DBigNumHDData) + (DSizeT)m_pBufData->nAllocLength);
    DFREE(m_pBufData);
    m_pBufData = data;
    m_pIntData = intData;
    return true;
}

DVoid DBigNumHD::LShift()
{
    // LPRINT
    if (m_pBufData == nullptr || m_pIntData == nullptr || m_pBufData->nDataLength <= 0) return;
    if ((m_pIntData[0] & 0x80) != 0 && m_pBufData->nDataLength == m_pBufData->nAllocLength)
    {
        if (m_pBufData->nDataLength == D_INT_MAX || !ReserveValueBytes(m_pBufData->nDataLength + 1)) return;
    }
    DInt32 old_carry, carry = 0;
    DInt32 i = m_pBufData->nDataLength;
    do
    {
        i--;
        old_carry = carry;
        carry = (m_pIntData[i] & 0x80) == 0x80;
        m_pIntData[i] = (DByte)((m_pIntData[i] << 1) | old_carry);
    } while (i);

    if (carry)
    {
        Expand();
    }
}

DVoid DBigNumHD::RShift()
{
    if (m_pBufData == nullptr || m_pIntData == nullptr || m_pBufData->nDataLength <= 0) return;
    DUInt32 old_carry, carry = 0;
    DInt32 i = 0;
    do
    {
        old_carry = carry;
        carry = (m_pIntData[i] & 0x01) << 7;
        m_pIntData[i] = (DByte)((m_pIntData[i] >> 1) | old_carry);
    } while (++i < m_pBufData->nDataLength);

    Contract();
}


static DInt32 _CompareMag(const DBigNumHD& i1, const DBigNumHD& i2)
{
    const DByte* p1 = (!i1.IsNull()) ? i1.GetIntData() : nullptr;
    const DByte* p2 = (!i2.IsNull()) ? i2.GetIntData() : nullptr;
    DInt32 len1 = (p1 != nullptr) ? i1.GetDataLength() : 0;
    DInt32 len2 = (p2 != nullptr) ? i2.GetDataLength() : 0;
    if (len1 < 0) len1 = 0;
    if (len2 < 0) len2 = 0;

    DInt32 off1 = 0;
    while (off1 < len1 && p1[off1] == 0)
        off1++;
    DInt32 off2 = 0;
    while (off2 < len2 && p2[off2] == 0)
        off2++;

    DInt32 eff1 = len1 - off1;
    DInt32 eff2 = len2 - off2;
    if (eff1 > eff2) return 1;
    if (eff1 < eff2) return -1;

    for (DInt32 k = 0; k < eff1; k++)
    {
        if (p1[off1 + k] < p2[off2 + k]) return -1;
        if (p1[off1 + k] > p2[off2 + k]) return 1;
    }
    return 0;
}

DInt32 DBigNumHD::Compare(const DBigNumHD& i2) const
{
    // Treat null / default-constructed DBigNumHD as mathematical zero (consistent with Unload / GetSign / GetDataLength).
    const DByte* p1 = (m_pBufData != nullptr) ? m_pIntData : nullptr;
    DInt32 len1 = (p1 != nullptr && m_pBufData->nDataLength > 0) ? m_pBufData->nDataLength : 0;
    const DByte* p2 = (!i2.IsNull()) ? i2.GetIntData() : nullptr;
    DInt32 len2 = (p2 != nullptr && i2.GetDataLength() > 0) ? i2.GetDataLength() : 0;

    DInt32 off1 = 0;
    while (off1 < len1 && p1[off1] == 0)
        off1++;
    DInt32 off2 = 0;
    while (off2 < len2 && p2[off2] == 0)
        off2++;

    DInt32 eff1 = len1 - off1;
    DInt32 eff2 = len2 - off2;
    if (eff1 == 0 && eff2 == 0) return 0;

    DBool neg1 = (eff1 > 0) && (m_pBufData->nSign != 0);
    DBool neg2 = (eff2 > 0) && (i2.GetSign() != 0);
    if (neg1 != neg2) return neg1 ? -1 : 1;

    DInt32 mag = _CompareMag(*this, i2);
    return neg1 ? -mag : mag;
}


////////////////////////////////////////////////////////////////////////////////
// Static Members

// Adding i2 to i1. If i2 > i1, resize h1
DBool DBigNumHD::AddMag(DBigNumHD& i1, DBigNumHD& i2)
{
    if (i1.IsNull() || i2.IsNull()) return false;
    if (i1.m_pBufData->nDataLength <= 0 || i2.m_pBufData->nDataLength <= 0) return false;
    if (i1.m_pIntData == nullptr || i2.m_pIntData == nullptr) return false;
    if (&i1 == &i2)
    {
        DBigNumHD rhs(i2);
        if (rhs.IsNull()) return false;
        return AddMag(i1, rhs);
    }
    DInt32 leftLength = i1.m_pBufData->nDataLength;
    DInt32 rightLength = i2.m_pBufData->nDataLength;
    DInt32 width = leftLength > rightLength ? leftLength : rightLength;
    if (width > D_INT_MAX / 16) return false;
    DInt32 carry = 0;
    for (DInt32 i = 0; i < width; i++)
    {
        DInt32 sum = carry;
        if (i < leftLength) sum += i1.m_pIntData[leftLength - 1 - i];
        if (i < rightLength) sum += i2.m_pIntData[rightLength - 1 - i];
        carry = sum >> 8;
    }
    if (carry && width == D_INT_MAX) return false;
    if (!i1.ReserveValueBytes(width + carry)) return false;
    if (leftLength < width)
    {
        i1.m_pIntData -= width - leftLength;
        DMemZero(i1.m_pIntData, width - leftLength);
        i1.m_pBufData->nDataLength = width;
    }
    carry = 0;
    for (DInt32 i = 0; i < width; i++)
    {
        DInt32 index = width - 1 - i;
        DInt32 sum = i1.m_pIntData[index] + carry;
        if (i < rightLength) sum += i2.m_pIntData[rightLength - 1 - i];
        i1.m_pIntData[index] = (DByte)sum;
        carry = sum >> 8;
    }
    if (carry && !i1.Expand()) return false;
    return true;
}

// Overwrite i1, assume i1>i2>0
DVoid DBigNumHD::SubMag(DBigNumHD& i1, DBigNumHD& i2)
{
    if (i1.IsNull() || i2.IsNull() || i1.GetDataLength() <= 0 || i1.GetIntData() == nullptr ||
        i2.GetIntData() == nullptr)
        return;
    DInt32 i = i1.GetDataLength();
    DInt32 j = i2.GetDataLength();
    DInt32 difference = 0;
    DUInt32 borrow = 0;
    do
    {
        i--;

        if (j)
        {
            j--;
            difference = (DInt32)i1.GetIntData()[i] - (DInt32)i2.GetIntData()[j] - (DInt32)borrow;
        }
        else
        {
            difference = (DInt32)i1.GetIntData()[i] - (DInt32)borrow;
        }
        borrow = (difference < 0) ? 1 : 0;
        i1.GetIntData()[i] = (DByte)difference;
    } while (i);

    while (j > 0)
    {
        j--;
        if (i2.GetIntData()[j] != 0)
        {
            borrow = 1;
            break;
        }
    }

    if (borrow)
    {
        // 借位未平表示 i1 < i2 违背前置假设: 优雅回退为单字节 0, 杜绝越界写 [-1]
        DByte zero = 0;
        i1.Load(&zero, 1);
        return;
    }

    i1.Contract();
}


/////////////////////////////////////////////////////////////////////////////////////////////////////
// Operations

DBool DBigNumHD::Add(DBigNumHD& i2)
{
    if (IsNull() || i2.IsNull()) return false;

    DBool leftIsLarger = _CompareMag(*this, i2) > 0;
    DBigNumHD& larger = leftIsLarger ? *this : i2;
    DBigNumHD& smaller = leftIsLarger ? i2 : *this;
    DBigNumHD result(larger);
    if (result.IsNull()) return false;

    if (result.GetSign() == smaller.GetSign())
    {
        if (!DBigNumHD::AddMag(result, smaller)) return false;
    }
    else
    {
        DBigNumHD::SubMag(result, smaller);
    }

    Free();
    m_pBufData = result.m_pBufData;
    m_pIntData = result.m_pIntData;
    result.m_pBufData = nullptr;
    result.m_pIntData = nullptr;
    return true;
}

DBool DBigNumHD::Sub(DBigNumHD& i2)
{
    if (IsNull() || i2.IsNull()) return false;

    int result_sign = 0;

    // First compute sign of result, then compute magnitude
    if (_CompareMag(*this, i2) > 0)
    {
        result_sign = m_pBufData->nSign;

        if (m_pBufData->nSign == i2.GetSign())
        {
            DBigNumHD::SubMag(*this, i2);
        }
        else
        {
            if (!DBigNumHD::AddMag(*this, i2)) return false;
        }
    }
    else
    {
        DBigNumHD res(i2);
        if (res.IsNull()) return false;

        if (res.GetSign() == m_pBufData->nSign)
        {
            result_sign = !(res.GetSign());
            DBigNumHD::SubMag(res, *this);
        }
        else
        {
            result_sign = !(res.GetSign());
            if (!DBigNumHD::AddMag(res, *this)) return false;
        }
        Swap(res);
    }

    if (m_pBufData != nullptr)
    {
        m_pBufData->nSign = result_sign;
        if (m_pBufData->nDataLength == 1 && m_pIntData != nullptr && m_pIntData[0] == 0)
        {
            m_pBufData->nSign = 0;
        }
    }

    return true;
}

DVoid DBigNumHD::Mul(DBigNumHD& i2)
{
    // Schoolbook 乘法 (字节 limb × 字节 limb, 64-bit 列累加) —— 取代老版
    // 逐位移位加 (O(n·bits), 2048-bit 单次秒级; 台账 §2.2 limb 化第一步)。
    // 字节序: m_pIntData[0] 是最高位字节 (big-endian, LShift/Compare 同证)。
    // BE 列映射: acc[i+j+1] += a[i]*b[j]; 用 DUInt64 列累加杜绝超长操作数列和溢出。
    DInt32 result_sign = (m_pBufData != nullptr && i2.m_pBufData != nullptr) ? !(m_pBufData->nSign == i2.GetSign()) : 0;

    DInt32 la = (m_pBufData != nullptr) ? m_pBufData->nDataLength : 0;
    DInt32 lb = (i2.m_pBufData != nullptr) ? i2.m_pBufData->nDataLength : 0;
    const DByte* A = (m_pBufData != nullptr) ? m_pIntData : nullptr;
    const DByte* B = (i2.m_pBufData != nullptr) ? i2.GetIntData() : nullptr;

    if (la > D_INT_MAX / 4 || lb > D_INT_MAX / 4)
    {
        Free();
        return;
    }

    DInt32 n = la + lb;
    if (n == 0 || A == nullptr || B == nullptr)
    {
        DByte zero = 0;
        Load(&zero, 1);
        return;
    }

    DUInt64* acc = (DUInt64*)DALLOC((DSizeT)(n + 1) * sizeof(DUInt64));
    DByte* res = (DByte*)DALLOC((DUInt32)n);
    if (acc == nullptr || res == nullptr)
    {
        if (acc)
        {
            DSecureZero(acc, (DSizeT)(n + 1) * sizeof(DUInt64));
            DFREE(acc);
        }
        if (res)
        {
            DSecureZero(res, (DUInt32)n);
            DFREE(res);
        }
        return;
    }
    DMemZero(acc, (DSizeT)(n + 1) * sizeof(DUInt64));

    for (DInt32 i = 0; i < la; i++)
    {
        DUInt64 ai = A[i];
        if (ai == 0) continue;
        for (DInt32 j = 0; j < lb; j++)
        {
            acc[i + j + 1] += ai * (DUInt64)B[j];
        }
    }

    // 列累加 → 字节。大端: 最低位列在最高下标, carry 自 k=n-1 向 k=0 传。
    DUInt64 c = 0;
    for (DInt32 k = n - 1; k >= 0; k--)
    {
        DUInt64 t = acc[k] + c;
        res[k] = (DByte)(t & 0xFF);
        c = t >> 8;
    }
    DSecureZero(acc, (DSizeT)(n + 1) * sizeof(DUInt64));
    DFREE(acc);

    // 去前导零 (big-endian: 自 index 0 起)。
    DInt32 nEff = 0;
    while (nEff < n && res[nEff] == 0)
        nEff++;

    // Load 会去前导零并按 nEff 建缓冲; 之后补符号 (与老版: Set(0) 后补 sign 同序)。
    DBool loaded;
    if (nEff >= n)
    {
        loaded = Load(res, 1);
    }
    else
    {
        loaded = Load(res + nEff, (DUInt32)(n - nEff));
    }
    DSecureZero(res, (DUInt32)n);
    DFREE(res);
    if (loaded && m_pBufData != nullptr)
    {
        m_pBufData->nSign = (DInt32)result_sign;
        if (m_pBufData->nDataLength == 1 && m_pIntData != nullptr && m_pIntData[0] == 0)
        {
            m_pBufData->nSign = 0;
        }
    }
}

/**
 * dividend = numerator, divisor = denominator
 *
 * The dividend (*this) is replaced with the remainder of the division,
 * and *quotient (if non-null) receives the quotient.
 * Operates on a local copy of divisor so concurrent callers sharing a
 * modulus (e.g. DRSAKey) or self-aliasing calls (x.Div(x, &q)) are safe.
 */

static DInt32 _ClzU32(DUInt32 x) noexcept
{
    if (x == 0) return 32;
    DInt32 n = 0;
    if ((x & 0xFFFF0000u) == 0)
    {
        n += 16;
        x <<= 16;
    }
    if ((x & 0xFF000000u) == 0)
    {
        n += 8;
        x <<= 8;
    }
    if ((x & 0xF0000000u) == 0)
    {
        n += 4;
        x <<= 4;
    }
    if ((x & 0xC0000000u) == 0)
    {
        n += 2;
        x <<= 2;
    }
    if ((x & 0x80000000u) == 0)
    {
        n += 1;
    }
    return n;
}

static DBool _LoadFromLeU32(const DUInt32* limbs, DInt32 nLimbs, DInt32 sign, DBigNumHD* out)
{
    DInt32 topLimb = nLimbs - 1;
    while (topLimb >= 0 && limbs[topLimb] == 0)
        topLimb--;
    if (topLimb < 0)
    {
        DByte z = 0;
        return out->Load(&z, 1);
    }
    DInt32 nBytes = (topLimb + 1) * 4;
    DByte stackBe[528];
    DByte* be = (nBytes <= (DInt32)sizeof(stackBe)) ? stackBe : (DByte*)DALLOC((DUInt32)nBytes);
    if (be == nullptr) return false;
    for (DInt32 i = 0; i <= topLimb; i++)
    {
        DByteOrder::StoreBE32(be + (topLimb - i) * 4, limbs[i]);
    }
    DInt32 lead = 0;
    while (lead < nBytes - 1 && be[lead] == 0)
        lead++;
    DBool ok = out->Load(be + lead, (DUInt32)(nBytes - lead));
    if (ok && out->GetBufData() != nullptr)
    {
        out->GetBufData()->nSign = (out->GetDataLength() == 1 && out->GetIntData()[0] == 0) ? 0 : sign;
    }
    DSecureZero(be, (DSizeT)nBytes);
    if (be != stackBe) DFREE(be);
    return ok;
}

DVoid DBigNumHD::Div(DBigNumHD& divisor, DBigNumHD* quotient)
{
    if (m_pBufData == nullptr || divisor.IsNull()) return;
    if (m_pIntData == nullptr || divisor.m_pIntData == nullptr || m_pBufData->nDataLength <= 0 ||
        divisor.m_pBufData->nDataLength <= 0)
        return;

    const DByte* vRaw = divisor.m_pIntData;
    DInt32 vRawLen = divisor.m_pBufData->nDataLength;
    DInt32 vOff = 0;
    while (vOff < vRawLen && vRaw[vOff] == 0)
        vOff++;
    if (vOff >= vRawLen)
    {
        // Division by zero: leave dividend untouched, set quotient to 0 if requested.
        if (quotient)
        {
            quotient->Free();
            quotient->Set(0);
        }
        return;
    }

    const DByte* uRaw = m_pIntData;
    DInt32 uRawLen = m_pBufData->nDataLength;
    DInt32 uOff = 0;
    while (uOff < uRawLen && uRaw[uOff] == 0)
        uOff++;

    const DInt32 uSign = m_pBufData->nSign;
    const DInt32 vSign = divisor.GetSign();
    const DInt32 qSign = (uSign != vSign) ? 1 : 0;

    const DByte* uPtr = uRaw + uOff;
    const DInt32 uByteLen = uRawLen - uOff;
    const DByte* vPtr = vRaw + vOff;
    const DInt32 vByteLen = vRawLen - vOff;

    if (uByteLen == 0)
    {
        Contract();
        if (quotient && quotient != this)
        {
            DBigNumHD zeroQ;
            DByte z = 0;
            if (!zeroQ.Load(&z, 1))
            {
                quotient->Free();
                return;
            }
            quotient->Swap(zeroQ);
        }
        return;
    }

    // Compare magnitudes |u| vs |v|
    DInt32 cmpMag = 0;
    if (uByteLen != vByteLen)
    {
        cmpMag = (uByteLen > vByteLen) ? 1 : -1;
    }
    else
    {
        for (DInt32 k = 0; k < uByteLen; k++)
        {
            if (uPtr[k] != vPtr[k])
            {
                cmpMag = (uPtr[k] > vPtr[k]) ? 1 : -1;
                break;
            }
        }
    }

    if (cmpMag < 0)
    {
        // |u| < |v|: remainder = u (contracted), quotient = 0
        if (quotient == this)
        {
            DBigNumHD zeroQ;
            DByte z = 0;
            if (!zeroQ.Load(&z, 1)) return;
            Swap(zeroQ);
        }
        else
        {
            Contract();
            if (quotient)
            {
                DBigNumHD zeroQ;
                DByte z = 0;
                if (!zeroQ.Load(&z, 1))
                {
                    quotient->Free();
                    return;
                }
                quotient->Swap(zeroQ);
            }
        }
        return;
    }

    // Knuth TAOCP Vol. 2 §4.3.1 Algorithm D in base 2^32
    const DInt32 uLimbs = (uByteLen + 3) / 4;
    const DInt32 nLimbs = (vByteLen + 3) / 4;
    const DInt32 mLimbs = uLimbs - nLimbs;  // >= 0 since |u| >= |v|

    // Stack fast-path up to 4096-bit (132 32-bit limbs)
    constexpr DInt32 kStackLimbs = 132;
    DUInt32 unStack[kStackLimbs + 1];
    DUInt32 vnStack[kStackLimbs];
    DUInt32 qStack[kStackLimbs];

    const DSizeT needUn = (DSizeT)(uLimbs + 1);
    const DSizeT needVn = (DSizeT)nLimbs;
    const DSizeT needQ = (DSizeT)(mLimbs + 1);
    const DBool useHeap = (uLimbs > kStackLimbs);

    DUInt32* heapBuf = nullptr;
    DUInt32* un = unStack;
    DUInt32* vn = vnStack;
    DUInt32* q = qStack;
    if (useHeap)
    {
        const DSizeT totalLimbs = needUn + needVn + needQ;
        heapBuf = (DUInt32*)DALLOC(totalLimbs * sizeof(DUInt32));
        if (heapBuf == nullptr)
        {
            if (quotient && quotient != this) quotient->Free();
            return;
        }
        un = heapBuf;
        vn = heapBuf + needUn;
        q = vn + needVn;
    }

    DMemZero(un, needUn * sizeof(DUInt32));
    DMemZero(vn, needVn * sizeof(DUInt32));
    DMemZero(q, needQ * sizeof(DUInt32));

    for (DInt32 i = 0; i < uByteLen; i++)
    {
        un[i / 4] |= ((DUInt32)uPtr[uByteLen - 1 - i]) << (8 * (i % 4));
    }
    for (DInt32 i = 0; i < vByteLen; i++)
    {
        vn[i / 4] |= ((DUInt32)vPtr[vByteLen - 1 - i]) << (8 * (i % 4));
    }

    if (nLimbs == 1)
    {
        const DUInt64 d0 = (DUInt64)vn[0];
        DUInt64 rem = 0;
        for (DInt32 j = uLimbs - 1; j >= 0; j--)
        {
            const DUInt64 cur = (rem << 32) | (DUInt64)un[j];
            q[j] = (DUInt32)(cur / d0);
            rem = cur % d0;
        }
        un[0] = (DUInt32)rem;
    }
    else
    {
        // D1. Normalize so MSB of vn[nLimbs - 1] is 1
        const DInt32 s = _ClzU32(vn[nLimbs - 1]);
        if (s > 0)
        {
            for (DInt32 i = nLimbs - 1; i > 0; i--)
            {
                vn[i] = (vn[i] << s) | (vn[i - 1] >> (32 - s));
            }
            vn[0] <<= s;

            un[uLimbs] = un[uLimbs - 1] >> (32 - s);
            for (DInt32 i = uLimbs - 1; i > 0; i--)
            {
                un[i] = (un[i] << s) | (un[i - 1] >> (32 - s));
            }
            un[0] <<= s;
        }

        // D2..D7. Main trial-quotient loop
        const DUInt64 vn1 = (DUInt64)vn[nLimbs - 1];
        const DUInt64 vn2 = (DUInt64)vn[nLimbs - 2];
        for (DInt32 j = mLimbs; j >= 0; j--)
        {
            const DUInt64 num = ((DUInt64)un[j + nLimbs] << 32) | (DUInt64)un[j + nLimbs - 1];
            DUInt64 qhat = num / vn1;
            DUInt64 rhat = num % vn1;
            while (qhat >= 0x100000000ULL || qhat * vn2 > ((rhat << 32) | (DUInt64)un[j + nLimbs - 2]))
            {
                qhat--;
                rhat += vn1;
                if (rhat >= 0x100000000ULL) break;
            }

            // D4. Multiply and subtract: un[j..j+nLimbs] -= qhat * vn[0..nLimbs-1]
            DUInt64 borrow = 0;
            for (DInt32 i = 0; i < nLimbs; i++)
            {
                const DUInt64 prod = qhat * (DUInt64)vn[i] + borrow;
                const DUInt32 prodLo = (DUInt32)prod;
                const DUInt64 stepBorrow = (un[j + i] < prodLo) ? 1ULL : 0ULL;
                un[j + i] -= prodLo;
                borrow = (prod >> 32) + stepBorrow;
            }
            const DBool underflow = ((DUInt64)un[j + nLimbs] < borrow);
            un[j + nLimbs] = (DUInt32)((DUInt64)un[j + nLimbs] - borrow);

            // D5 & D6. Add back if qhat was 1 too large (probability < 2 / 2^32)
            if (underflow)
            {
                qhat--;
                DUInt64 carry = 0;
                for (DInt32 i = 0; i < nLimbs; i++)
                {
                    const DUInt64 sum = (DUInt64)un[j + i] + (DUInt64)vn[i] + carry;
                    un[j + i] = (DUInt32)sum;
                    carry = sum >> 32;
                }
                un[j + nLimbs] = (DUInt32)((DUInt64)un[j + nLimbs] + carry);
            }
            q[j] = (DUInt32)qhat;
        }

        // D8. Unnormalize remainder in un[0..nLimbs-1]
        if (s > 0)
        {
            for (DInt32 i = 0; i < nLimbs - 1; i++)
            {
                un[i] = (un[i] >> s) | (un[i + 1] << (32 - s));
            }
            un[nLimbs - 1] >>= s;
        }
    }

    DBigNumHD newRem;
    DBigNumHD newQuot;
    DBool ok = _LoadFromLeU32(un, nLimbs, uSign, &newRem);
    if (ok && quotient != nullptr)
    {
        ok = _LoadFromLeU32(q, mLimbs + 1, qSign, &newQuot);
    }

    if (useHeap)
    {
        DSecureZero(heapBuf, (needUn + needVn + needQ) * sizeof(DUInt32));
        DFREE(heapBuf);
    }
    else
    {
        DSecureZero(unStack, sizeof(unStack));
        DSecureZero(vnStack, sizeof(vnStack));
        DSecureZero(qStack, sizeof(qStack));
    }

    if (!ok)
    {
        if (quotient && quotient != this) quotient->Free();
        return;
    }

    if (quotient == this)
    {
        Swap(newQuot);
    }
    else
    {
        Swap(newRem);
        if (quotient != nullptr)
        {
            quotient->Swap(newQuot);
        }
    }
}

// 辅助检查: Mul 内部通过 Load 分配新块后再释放旧块; OOM 时 m_pBufData 保持不变。
static DBool _MulChecked(DBigNumHD& lhs, DBigNumHD& rhs)
{
    DBigNumHDData* prev = lhs.GetBufData();
    lhs.Mul(rhs);
    return lhs.GetBufData() != nullptr && lhs.GetBufData() != prev;
}

void DBigNumHD::Exp(DBigNumHD& exp)
{
    if (IsNull() || exp.IsNull() || exp.GetDataLength() <= 0 || exp.GetIntData() == nullptr) return;

    DBigNumHD expCopy(exp);
    if (expCopy.IsNull())
    {
        Free();
        return;
    }

    DBigNumHD tmp1, tmp2;
    if (!tmp1.Copy(*this) || !tmp2.Set(0) || !Set(1))
    {
        Free();
        return;
    }

    DInt32 expLen = expCopy.GetDataLength();
    const DByte* expBytes = expCopy.GetIntData();
    DInt32 topByte = 0;
    while (topByte < expLen && expBytes[topByte] == 0)
        topByte++;
    if (topByte >= expLen) return;  // exp == 0: *this is already 1

    DByte topMask = 0x80;
    while (topMask != 0 && (expBytes[topByte] & topMask) == 0)
        topMask >>= 1;

    for (DInt32 i = expLen - 1; i >= topByte; i--)
    {
        for (DByte mask = 0x01; mask != 0; mask <<= 1)
        {
            if (expBytes[i] & mask)
            {
                if (!_MulChecked(*this, tmp1))
                {
                    Free();
                    return;
                }
            }
            if (i == topByte && mask == topMask) break;
            // Square tmp1
            if (!tmp2.Copy(tmp1) || !_MulChecked(tmp1, tmp2))
            {
                Free();
                return;
            }
        }
    }
}

/**
 * Compute c = m^e mod n.
 *
 * Note that this same routine is used for encryption and decryption; the only difference is in the exponent passed in.
 * This is the "exponentiate" algorithm, with the addition of a modulo computation at each stage.
 */

// ============================================================
// Montgomery 内部 (byte-limb, LE 布局; 台账 §2.2 路线第二步)。
// ModPow 的热点是每步 Mul 后的逐比特长除 Div; Montgomery REDC 把模约简
// 变成 O(s²) 乘加, 消掉 Div。RSA 模数恒奇 → 恒走快路径; n 偶回退旧二进制。
// ============================================================

// n0 = -n^{-1} mod 256 (LE 首字节 = LSB, n 奇 → 可逆)。Newton 迭代 3 轮收敛。
// (2026-09-05: 这里原来是一整套**字节 limb** 的 Montgomery —— _MontN0 / _CmpLE /
//  _MontReduceLE / _MontMulLE / _BeToLe / _LeLoad, 共 111 行。换成下面的 32 位 limb
//  版本后全部无调用方, 直接删掉而不是留着 —— 两套同语义的 Montgomery 并存, 迟早会
//  有人改错一边。)

// ===========================================================================
//  32 位 limb 的 Montgomery (2026-09-05)
//
//  为什么要有这一套: 原来的 _MontMulLE / _MontReduceLE 是**字节 limb** ——
//  2048 位模数就是 s=256 个 limb, 每次 MontMul 约 2*256² = 131072 次乘。
//  换成 32 位 limb 后 s=64, 约 2*64² = 8192 次, **理论 16 倍**。
//  (台账 §2.2 的 "limb 化" 当时只落到了 Add/Sub/Mul, Mont 这条路径是另写的,
//   一直停在字节上 —— 补基准量出 4.55ms/次 才发现。)
//
//  用 CIOS (Coarsely Integrated Operand Scanning, Koç-Acar-Kaliski):
//  乘法与约简**交织**在同一重循环里, 不需要 2s limb 的中间积缓冲 ——
//  这正是 Comba/product-scanning 在 Montgomery 上的形式。
// ===========================================================================

// ===========================================================================
//  64-bit Constant-Time & Public Montgomery Engine (Dream v1.0.30)
// ===========================================================================

#if !(defined(D_CC_CLANG) || defined(D_CC_GCC))
[[maybe_unused]] D_NO_INLINE static DUInt64 _BNValueBarrierSlot64(DUInt64 v) noexcept
{
    volatile DUInt64 slot = v;
    return slot;
}
#endif

static D_FORCE_INLINE DUInt64 _BNValueBarrier64(DUInt64 v) noexcept
{
#if defined(D_CC_CLANG) || defined(D_CC_GCC)
    __asm__ __volatile__("" : "+r"(v) : :);
    return v;
#else
    return _BNValueBarrierSlot64(v);
#endif
}

static D_FORCE_INLINE DUInt64 _BNMask64(DByte cond) noexcept
{
    const DUInt64 c = (DUInt64)cond;
    const DUInt64 m = ((c | (0ULL - c)) >> 63) & 1ULL;
    return _BNValueBarrier64(0ULL - m);
}

static D_FORCE_INLINE DByte _BNCtEq32(DUInt32 a, DUInt32 b) noexcept
{
    const DUInt32 d = a ^ b;
    const DUInt32 nz = ((d | (0u - d)) >> 31) & 1u;
    return (DByte)(_BNValueBarrier64((DUInt64)(nz ^ 1u)) & 1u);
}

[[maybe_unused]] static D_FORCE_INLINE DUInt64 _BNMulU64x64(DUInt64 a, DUInt64 b, DUInt64* outHi) noexcept
{
#if defined(__SIZEOF_INT128__)
    __extension__ unsigned __int128 p = (unsigned __int128)a * (unsigned __int128)b;
    *outHi = (DUInt64)(p >> 64);
    return (DUInt64)p;
#elif defined(D_CC_MSVC) && defined(D_ARCH_X64)
    return _umul128(a, b, outHi);
#elif defined(D_CC_MSVC) && defined(D_ARCH_ARM64)
    *outHi = __umulh(a, b);
    return a * b;
#else
    const DUInt64 aLo = (DUInt32)a;
    const DUInt64 aHi = a >> 32;
    const DUInt64 bLo = (DUInt32)b;
    const DUInt64 bHi = b >> 32;
    const DUInt64 p0 = aLo * bLo;
    const DUInt64 p1 = aLo * bHi;
    const DUInt64 p2 = aHi * bLo;
    const DUInt64 p3 = aHi * bHi;
    const DUInt64 mid = (p0 >> 32) + (DUInt32)p1 + (DUInt32)p2;
    *outHi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
    return (mid << 32) | (DUInt32)p0;
#endif
}

static D_FORCE_INLINE DUInt64 _BNAddCarryU64(DUInt64 a, DUInt64 b, DUInt64 carryIn, DUInt64* carryOut) noexcept
{
#if defined(__SIZEOF_INT128__)
    __extension__ unsigned __int128 s = (unsigned __int128)a + (unsigned __int128)b + (unsigned __int128)carryIn;
    *carryOut = (DUInt64)(s >> 64);
    return (DUInt64)s;
#else
    const DUInt64 s1 = a + b;
    const DUInt64 c1 = ((a & b) | ((a | b) & ~s1)) >> 63;
    const DUInt64 s2 = s1 + carryIn;
    const DUInt64 c2 = ((s1 & carryIn) | ((s1 | carryIn) & ~s2)) >> 63;
    *carryOut = c1 + c2;
    return s2;
#endif
}

static D_FORCE_INLINE DUInt64 _BNSubBorrowU64(DUInt64 a, DUInt64 b, DUInt64 borrowIn, DUInt64* borrowOut) noexcept
{
#if defined(__SIZEOF_INT128__)
    __extension__ unsigned __int128 d = (unsigned __int128)a - (unsigned __int128)b - (unsigned __int128)borrowIn;
    *borrowOut = (DUInt64)(d >> 127) & 1ULL;
    return (DUInt64)d;
#else
    const DUInt64 d1 = a - b;
    const DUInt64 bw1 = ((~a & b) | ((~a | b) & d1)) >> 63;
    const DUInt64 d2 = d1 - borrowIn;
    const DUInt64 bw2 = ((~d1 & borrowIn) | ((~d1 | borrowIn) & d2)) >> 63;
    *borrowOut = bw1 | bw2;
    return d2;
#endif
}

static D_FORCE_INLINE DUInt64 _BNMulAddCarry64(DUInt64 acc, DUInt64 a, DUInt64 b, DUInt64 carryIn,
                                               DUInt64* carryOut) noexcept
{
#if defined(__SIZEOF_INT128__)
    __extension__ unsigned __int128 p =
        (unsigned __int128)acc + (unsigned __int128)a * (unsigned __int128)b + (unsigned __int128)carryIn;
    *carryOut = (DUInt64)(p >> 64);
    return (DUInt64)p;
#else
    DUInt64 hi = 0;
    const DUInt64 lo = _BNMulU64x64(a, b, &hi);
    const DUInt64 s1 = lo + acc;
    const DUInt64 c1 = ((lo & acc) | ((lo | acc) & ~s1)) >> 63;
    const DUInt64 s2 = s1 + carryIn;
    const DUInt64 c2 = ((s1 & carryIn) | ((s1 | carryIn) & ~s2)) >> 63;
    *carryOut = hi + c1 + c2;
    return s2;
#endif
}

static DVoid _BNTableLookup4_U64(const DUInt64* tableFlat, DInt32 n, DByte idx, DUInt64* out) noexcept
{
    for (DInt32 i = 0; i < n; i++)
        out[i] = 0ULL;
    idx = (DByte)(idx & 0x0Fu);
    for (DByte k = 0; k < 16; k++)
    {
        const DUInt64 m = _BNMask64(_BNCtEq32((DUInt32)idx, (DUInt32)k));
        const DUInt64* row = tableFlat + (DSizeT)k * (DSizeT)n;
        for (DInt32 i = 0; i < n; i++)
        {
            out[i] |= row[i] & m;
        }
    }
}

// -n0^{-1} mod 2^64 (Newton iteration: 3 -> 6 -> 12 -> 24 -> 48 -> 96 >= 64 bits)
static DUInt64 _MontN0_64(DUInt64 n0) noexcept
{
    DUInt64 x = n0;
    for (DInt32 i = 0; i < 5; i++)
        x = x * (2ULL - n0 * x);
    return 0ULL - x;
}

static DVoid _BeToLe64Fixed(const DByte* be, DUInt32 srcLen, DUInt64* le, DInt32 L) noexcept
{
    DMemZero(le, (DSizeT)L * sizeof(DUInt64));
    for (DUInt32 i = 0; i < srcLen; i++)
    {
        const DUInt32 li = i / 8u;
        if (li >= (DUInt32)L) break;
        le[li] |= ((DUInt64)be[srcLen - 1u - i]) << (8u * (i % 8u));
    }
}

static DVoid _Le64ToBeFixed(const DUInt64* le, DInt32 L, DByte* outBytes, DUInt32 outLen) noexcept
{
    for (DUInt32 i = 0; i < outLen; i++)
    {
        const DUInt32 li = i / 8u;
        const DByte v = (li < (DUInt32)L) ? (DByte)((le[li] >> (8u * (i % 8u))) & 0xFFu) : 0u;
        outBytes[outLen - 1u - i] = v;
    }
}

// 64-bit CIOS Montgomery multiplication: out = x * y * R^{-1} mod n (R = 2^{64*L}, 0 <= x < R, 0 <= y < n).
// Scratch t must hold L + 2 DUInt64 words. Safe when out aliases x or y.
static DVoid _MontMul64(const DUInt64* x, const DUInt64* y, const DUInt64* n, DInt32 L, DUInt64 n0, DUInt64* out,
                        DUInt64* t) noexcept
{
    DMemZero(t, (DSizeT)(L + 2) * sizeof(DUInt64));
    for (DInt32 i = 0; i < L; i++)
    {
        const DUInt64 yi = y[i];
        DUInt64 C = 0;
        for (DInt32 j = 0; j < L; j++)
        {
            t[j] = _BNMulAddCarry64(t[j], x[j], yi, C, &C);
        }
        DUInt64 cTop = 0;
        t[L] = _BNAddCarryU64(t[L], C, 0ULL, &cTop);
        t[L + 1] = cTop;

        const DUInt64 m = t[0] * n0;
        DUInt64 cRed = 0;
        (DVoid) _BNMulAddCarry64(t[0], m, n[0], 0ULL, &cRed);
        for (DInt32 j = 1; j < L; j++)
        {
            t[j - 1] = _BNMulAddCarry64(t[j], m, n[j], cRed, &cRed);
        }
        DUInt64 cRedTop = 0;
        t[L - 1] = _BNAddCarryU64(t[L], cRed, 0ULL, &cRedTop);
        t[L] = t[L + 1] + cRedTop;
    }

    DUInt64 borrow = 0;
    for (DInt32 i = 0; i < L; i++)
    {
        out[i] = _BNSubBorrowU64(t[i], n[i], borrow, &borrow);
    }
    DUInt64 topBorrow = 0;
    (DVoid) _BNSubBorrowU64(t[L], 0ULL, borrow, &topBorrow);
    const DUInt64 keepTMask = _BNMask64((DByte)topBorrow);
    for (DInt32 i = 0; i < L; i++)
    {
        out[i] = out[i] ^ (keepTMask & (t[i] ^ out[i]));
    }
}

// Constant-time modular addition: acc = (acc + addend) mod n (requires acc < n, addend < n).
static DVoid _MontAddMod64(DUInt64* acc, const DUInt64* addend, const DUInt64* n, DInt32 L, DUInt64* tmpDiff) noexcept
{
    DUInt64 carry = 0;
    for (DInt32 i = 0; i < L; i++)
    {
        acc[i] = _BNAddCarryU64(acc[i], addend[i], carry, &carry);
    }
    DUInt64 borrow = 0;
    for (DInt32 i = 0; i < L; i++)
    {
        tmpDiff[i] = _BNSubBorrowU64(acc[i], n[i], borrow, &borrow);
    }
    DUInt64 topBorrow = 0;
    (DVoid) _BNSubBorrowU64(carry, 0ULL, borrow, &topBorrow);
    const DUInt64 keepAccMask = _BNMask64((DByte)topBorrow);
    for (DInt32 i = 0; i < L; i++)
    {
        acc[i] = tmpDiff[i] ^ (keepAccMask & (acc[i] ^ tmpDiff[i]));
    }
}

// Constant-time computation of oneMont = R mod n and r2Le = R^2 mod n without variable-time division.
static DVoid _MontComputeOneAndR2_64(const DUInt64* n, DInt32 L, DUInt64 n0, DUInt64* oneMont, DUInt64* r2Le,
                                     DUInt64* mulT) noexcept
{
    DMemZero(oneMont, (DSizeT)L * sizeof(DUInt64));
    oneMont[0] = 1ULL;

    const DInt32 rBits = L * 64;
    for (DInt32 b = 0; b < rBits; b++)
    {
        _MontAddMod64(oneMont, oneMont, n, L, mulT);
    }

    DMemCopy(r2Le, (DSizeT)L * sizeof(DUInt64), oneMont, (DSizeT)L * sizeof(DUInt64));
    _MontAddMod64(r2Le, r2Le, n, L, mulT);  // 2^1 * R mod n

    const DUInt32 e = (DUInt32)rBits;
    DInt32 msb = 31;
    while (msb > 0 && ((e >> msb) & 1u) == 0)
        msb--;
    for (DInt32 bit = msb - 1; bit >= 0; bit--)
    {
        _MontMul64(r2Le, r2Le, n, L, n0, r2Le, mulT);
        if (((e >> bit) & 1u) != 0)
        {
            _MontAddMod64(r2Le, r2Le, n, L, mulT);
        }
    }
}

// Constant-time Horner folding of arbitrary-length baseBytes into Montgomery domain: mMont = base * R mod n.
static DVoid _MontReduceBytes64(const DByte* baseBytes, DUInt32 baseLen, const DUInt64* nLe, const DUInt64* r2Le,
                                DInt32 L, DUInt64 n0, DUInt64* mMont, DUInt64* chunkLe, DUInt64* mulT) noexcept
{
    DMemZero(mMont, (DSizeT)L * sizeof(DUInt64));
    if (baseLen == 0) return;

    const DUInt32 blockBytes = (DUInt32)L * 8u;
    const DUInt32 numBlocks = (DUInt32)(((DUInt64)baseLen + (DUInt64)blockBytes - 1ULL) / (DUInt64)blockBytes);
    const DUInt32 firstBlockLen = (DUInt32)((DUInt64)baseLen - (DUInt64)(numBlocks - 1u) * (DUInt64)blockBytes);

    DSizeT offset = 0;
    for (DUInt32 blk = 0; blk < numBlocks; blk++)
    {
        const DUInt32 curLen = (blk == 0) ? firstBlockLen : blockBytes;
        _BeToLe64Fixed(baseBytes + offset, curLen, chunkLe, L);
        offset += (DSizeT)curLen;

        _MontMul64(chunkLe, r2Le, nLe, L, n0, chunkLe, mulT);
        if (blk == 0)
        {
            DMemCopy(mMont, (DSizeT)L * sizeof(DUInt64), chunkLe, (DSizeT)L * sizeof(DUInt64));
        }
        else
        {
            _MontMul64(mMont, r2Le, nLe, L, n0, mMont, mulT);
            _MontAddMod64(mMont, chunkLe, nLe, L, mulT);
        }
    }
}

DBool DBigNumHD::ModPowFixed_CT(const DByte* baseBytes, DUInt32 baseLen, const DByte* expBytes, DUInt32 expLen,
                                const DByte* modBytes, DUInt32 modLen, DByte* outBytes)
{
    if (modBytes == nullptr || outBytes == nullptr || modLen == 0 || modLen > (DUInt32)(D_INT_MAX / 32)) return false;
    if (baseLen > 0x0FFFFFFFU || expLen > 0x0FFFFFFFU) return false;
    if ((baseLen > 0 && baseBytes == nullptr) || (expLen > 0 && expBytes == nullptr)) return false;
    if ((modBytes[modLen - 1u] & 0x01u) == 0) return false;

    const DInt32 L = (DInt32)((modLen + 7u) / 8u);

    // Stack fast-path up to 4096-bit (L <= 64): zero heap allocations!
    constexpr DInt32 kStackL = 64;
    constexpr DSizeT kStackWords = 24u * (DSizeT)kStackL + 2u;
    DUInt64 stackWs[kStackWords];

    const DSizeT needWords = 24u * (DSizeT)L + 2u;  // 7*L (nLe..oneLe) + 16*L (tbl) + (L+2) (mulT) = 24*L + 2
    if (L > kStackL && needWords > (~(DSizeT)0) / sizeof(DUInt64)) return false;
    DUInt64* ws = (L <= kStackL) ? stackWs : (DUInt64*)DALLOC(needWords * sizeof(DUInt64));
    if (ws == nullptr) return false;

    DUInt64* nLe = ws;
    DUInt64* r2Le = nLe + L;
    DUInt64* oneMont = r2Le + L;
    DUInt64* mMont = oneMont + L;
    DUInt64* xMont = mMont + L;
    DUInt64* winVal = xMont + L;
    DUInt64* oneLe = winVal + L;
    DUInt64* tbl = oneLe + L;      // 16 * L
    DUInt64* mulT = tbl + 16 * L;  // L + 2

    _BeToLe64Fixed(modBytes, modLen, nLe, L);

    // Constant-time check for degenerate odd modulus n == 1
    DUInt64 nDiffOne = nLe[0] ^ 1ULL;
    for (DInt32 i = 1; i < L; i++)
        nDiffOne |= nLe[i];

    if (_BNCtEq32((DUInt32)((nDiffOne | (nDiffOne >> 32)) != 0ULL), 0u) != 0)
    {
        DMemZero(outBytes, modLen);
        DSecureZero(ws, needWords * sizeof(DUInt64));
        if (ws != stackWs) DFREE(ws);
        return true;
    }

    if (expLen == 0)
    {
        DMemZero(outBytes, modLen);
        outBytes[modLen - 1u] = 0x01u;
        DSecureZero(ws, needWords * sizeof(DUInt64));
        if (ws != stackWs) DFREE(ws);
        return true;
    }

    const DUInt64 n0 = _MontN0_64(nLe[0]);
    _MontComputeOneAndR2_64(nLe, L, n0, oneMont, r2Le, mulT);
    _MontReduceBytes64(baseBytes, baseLen, nLe, r2Le, L, n0, mMont, winVal, mulT);

    // Precompute 16-entry constant-time fixed-window table: tbl[0..15] = m^0..m^15 in Montgomery domain
    DMemCopy(tbl, (DSizeT)L * sizeof(DUInt64), oneMont, (DSizeT)L * sizeof(DUInt64));
    DMemCopy(tbl + L, (DSizeT)L * sizeof(DUInt64), mMont, (DSizeT)L * sizeof(DUInt64));
    for (DInt32 k = 2; k < 16; k++)
    {
        _MontMul64(tbl + (k - 1) * L, mMont, nLe, L, n0, tbl + k * L, mulT);
    }

    // Scan ALL expLen * 8 bits (2 nibbles per byte) without trimming leading zeros
    for (DUInt32 byteIdx = 0; byteIdx < expLen; byteIdx++)
    {
        const DByte eb = expBytes[byteIdx];
        const DByte hiNib = (DByte)((eb >> 4) & 0x0Fu);
        const DByte loNib = (DByte)(eb & 0x0Fu);

        if (byteIdx == 0)
        {
            _BNTableLookup4_U64(tbl, L, hiNib, xMont);
        }
        else
        {
            for (DInt32 s = 0; s < 4; s++)
                _MontMul64(xMont, xMont, nLe, L, n0, xMont, mulT);
            _BNTableLookup4_U64(tbl, L, hiNib, winVal);
            _MontMul64(xMont, winVal, nLe, L, n0, xMont, mulT);
        }

        for (DInt32 s = 0; s < 4; s++)
            _MontMul64(xMont, xMont, nLe, L, n0, xMont, mulT);
        _BNTableLookup4_U64(tbl, L, loNib, winVal);
        _MontMul64(xMont, winVal, nLe, L, n0, xMont, mulT);
    }

    DMemZero(oneLe, (DSizeT)L * sizeof(DUInt64));
    oneLe[0] = 1ULL;
    _MontMul64(xMont, oneLe, nLe, L, n0, winVal, mulT);
    _Le64ToBeFixed(winVal, L, outBytes, modLen);

    DSecureZero(ws, needWords * sizeof(DUInt64));
    if (ws != stackWs) DFREE(ws);
    return true;
}

DBool DBigNumHD::ModMulFixed_CT(const DByte* aBytes, DUInt32 aLen, const DByte* bBytes, DUInt32 bLen,
                                const DByte* modBytes, DUInt32 modLen, DByte* outBytes)
{
    if (modBytes == nullptr || outBytes == nullptr || modLen == 0 || modLen > (DUInt32)(D_INT_MAX / 32)) return false;
    if (aLen > 0x0FFFFFFFU || bLen > 0x0FFFFFFFU) return false;
    if ((aLen > 0 && aBytes == nullptr) || (bLen > 0 && bBytes == nullptr)) return false;
    if ((modBytes[modLen - 1u] & 0x01u) == 0) return false;

    const DInt32 L = (DInt32)((modLen + 7u) / 8u);
    constexpr DInt32 kStackL = 64;
    constexpr DSizeT kStackWords = 8u * (DSizeT)kStackL + 2u;
    DUInt64 stackWs[kStackWords];

    const DSizeT needWords = 8u * (DSizeT)L + 2u;  // nLe, r2Le, oneMont, aMont, bMont, tmp, oneLe, mulT[L+2]
    if (L > kStackL && needWords > (~(DSizeT)0) / sizeof(DUInt64)) return false;
    DUInt64* ws = (L <= kStackL) ? stackWs : (DUInt64*)DALLOC(needWords * sizeof(DUInt64));
    if (ws == nullptr) return false;

    DUInt64* nLe = ws;
    DUInt64* r2Le = nLe + L;
    DUInt64* oneMont = r2Le + L;
    DUInt64* aMont = oneMont + L;
    DUInt64* bMont = aMont + L;
    DUInt64* tmp = bMont + L;
    DUInt64* oneLe = tmp + L;
    DUInt64* mulT = oneLe + L;

    _BeToLe64Fixed(modBytes, modLen, nLe, L);

    DUInt64 nDiffOne = nLe[0] ^ 1ULL;
    for (DInt32 i = 1; i < L; i++)
        nDiffOne |= nLe[i];
    if (_BNCtEq32((DUInt32)((nDiffOne | (nDiffOne >> 32)) != 0ULL), 0u) != 0)
    {
        DMemZero(outBytes, modLen);
        DSecureZero(ws, needWords * sizeof(DUInt64));
        if (ws != stackWs) DFREE(ws);
        return true;
    }

    const DUInt64 n0 = _MontN0_64(nLe[0]);
    _MontComputeOneAndR2_64(nLe, L, n0, oneMont, r2Le, mulT);
    _MontReduceBytes64(aBytes, aLen, nLe, r2Le, L, n0, aMont, tmp, mulT);
    _MontReduceBytes64(bBytes, bLen, nLe, r2Le, L, n0, bMont, tmp, mulT);
    _MontMul64(aMont, bMont, nLe, L, n0, tmp, mulT);

    DMemZero(oneLe, (DSizeT)L * sizeof(DUInt64));
    oneLe[0] = 1ULL;
    _MontMul64(tmp, oneLe, nLe, L, n0, aMont, mulT);
    _Le64ToBeFixed(aMont, L, outBytes, modLen);

    DSecureZero(ws, needWords * sizeof(DUInt64));
    if (ws != stackWs) DFREE(ws);
    return true;
}

DBool DBigNumHD::ModPowPublic(const DByte* baseBytes, DUInt32 baseLen, const DByte* expBytes, DUInt32 expLen,
                              const DByte* modBytes, DUInt32 modLen, DByte* outBytes)
{
    if (modBytes == nullptr || outBytes == nullptr || modLen == 0 || modLen > (DUInt32)(D_INT_MAX / 32)) return false;
    if (baseLen > 0x0FFFFFFFU || expLen > 0x0FFFFFFFU) return false;
    if ((baseLen > 0 && baseBytes == nullptr) || (expLen > 0 && expBytes == nullptr)) return false;
    if ((modBytes[modLen - 1u] & 0x01u) == 0) return false;

    // Trim leading zeros of public modulus to minimize limb count L while still writing full modLen outBytes
    DUInt32 modOff = 0;
    while (modOff < modLen && modBytes[modOff] == 0)
        modOff++;
    const DByte* nPtr = modBytes + modOff;
    const DUInt32 nEffLen = modLen - modOff;
    if (nEffLen == 1u && nPtr[0] == 1u)
    {
        DMemZero(outBytes, modLen);
        return true;
    }

    // Trim leading zeros of public exponent
    DUInt32 expOff = 0;
    while (expOff < expLen && expBytes[expOff] == 0)
        expOff++;
    const DByte* E = expBytes + expOff;
    const DUInt32 eLen = expLen - expOff;
    if (eLen == 0)
    {
        DMemZero(outBytes, modLen);
        outBytes[modLen - 1u] = 0x01u;
        return true;
    }

    const DInt32 L = (DInt32)((nEffLen + 7u) / 8u);

    constexpr DInt32 kStackL = 64;
    constexpr DSizeT kStackWords = 16u * (DSizeT)kStackL + 2u;
    DUInt64 stackWs[kStackWords];

    const DSizeT needWords = 16u * (DSizeT)L + 2u;  // nLe, r2Le, oneMont, mMont, xMont, tmp, oneLe, tbl[8*L], mulT[L+2]
    if (L > kStackL && needWords > (~(DSizeT)0) / sizeof(DUInt64)) return false;
    DUInt64* ws = (L <= kStackL) ? stackWs : (DUInt64*)DALLOC(needWords * sizeof(DUInt64));
    if (ws == nullptr) return false;

    DUInt64* nLe = ws;
    DUInt64* r2Le = nLe + L;
    DUInt64* oneMont = r2Le + L;
    DUInt64* mMont = oneMont + L;
    DUInt64* xMont = mMont + L;
    DUInt64* tmp = xMont + L;
    DUInt64* oneLe = tmp + L;
    DUInt64* tbl = oneLe + L;     // 8 * L (odd powers m^1, m^3, ..., m^15)
    DUInt64* mulT = tbl + 8 * L;  // L + 2

    _BeToLe64Fixed(nPtr, nEffLen, nLe, L);
    const DUInt64 n0 = _MontN0_64(nLe[0]);
    _MontComputeOneAndR2_64(nLe, L, n0, oneMont, r2Le, mulT);

    DUInt32 baseOff = 0;
    while (baseOff < baseLen && baseBytes[baseOff] == 0)
        baseOff++;
    _MontReduceBytes64(baseBytes + baseOff, baseLen - baseOff, nLe, r2Le, L, n0, mMont, tmp, mulT);

    // Ultra-fast RSA public exponent paths: e == 65537 (0x010001: 16 squarings + 1 multiply) & e == 3
    if (eLen == 3u && E[0] == 0x01u && E[1] == 0x00u && E[2] == 0x01u)
    {
        DMemCopy(xMont, (DSizeT)L * sizeof(DUInt64), mMont, (DSizeT)L * sizeof(DUInt64));
        for (DInt32 s = 0; s < 16; s++)
            _MontMul64(xMont, xMont, nLe, L, n0, xMont, mulT);
        _MontMul64(xMont, mMont, nLe, L, n0, xMont, mulT);
    }
    else if (eLen == 1u && E[0] == 0x03u)
    {
        _MontMul64(mMont, mMont, nLe, L, n0, xMont, mulT);
        _MontMul64(xMont, mMont, nLe, L, n0, xMont, mulT);
    }
    else
    {
        // 4-bit odd-power sliding window for arbitrary public exponents
        DMemCopy(tbl, (DSizeT)L * sizeof(DUInt64), mMont, (DSizeT)L * sizeof(DUInt64));
        _MontMul64(mMont, mMont, nLe, L, n0, tmp, mulT);  // tmp = m^2
        for (DInt32 k = 1; k < 8; k++)
        {
            _MontMul64(tbl + (k - 1) * L, tmp, nLe, L, n0, tbl + k * L, mulT);
        }

        DMemCopy(xMont, (DSizeT)L * sizeof(DUInt64), oneMont, (DSizeT)L * sizeof(DUInt64));
        const DInt32 totalBits = (DInt32)(eLen * 8u);
        DInt32 kTop = 0;
        while (kTop < totalBits && !((E[kTop / 8] >> (7 - (kTop % 8))) & 0x01))
            kTop++;
        DInt32 kLast = totalBits - 1;
        while (kLast >= 0 && !((E[kLast / 8] >> (7 - (kLast % 8))) & 0x01))
            kLast--;

        while (kTop <= kLast)
        {
            if (!((E[kTop / 8] >> (7 - (kTop % 8))) & 0x01))
            {
                _MontMul64(xMont, xMont, nLe, L, n0, xMont, mulT);
                kTop++;
            }
            else
            {
                DInt32 j = (kTop + 3 < kLast) ? (kTop + 3) : kLast;
                while (!((E[j / 8] >> (7 - (j % 8))) & 0x01))
                    j--;
                for (DInt32 k2 = kTop; k2 <= j; k2++)
                    _MontMul64(xMont, xMont, nLe, L, n0, xMont, mulT);
                DUInt32 digit = 0;
                for (DInt32 k2 = kTop; k2 <= j; k2++)
                    digit = (digit << 1) | ((E[k2 / 8] >> (7 - (k2 % 8))) & 0x01u);
                _MontMul64(xMont, tbl + (digit >> 1) * L, nLe, L, n0, xMont, mulT);
                kTop = j + 1;
            }
        }
        for (DInt32 k3 = kLast + 1; kLast >= 0 && k3 < totalBits; k3++)
        {
            _MontMul64(xMont, xMont, nLe, L, n0, xMont, mulT);
        }
    }

    DMemZero(oneLe, (DSizeT)L * sizeof(DUInt64));
    oneLe[0] = 1ULL;
    _MontMul64(xMont, oneLe, nLe, L, n0, tmp, mulT);

    DMemZero(outBytes, modLen);
    _Le64ToBeFixed(tmp, L, outBytes + modOff, nEffLen);

    DSecureZero(ws, needWords * sizeof(DUInt64));
    if (ws != stackWs) DFREE(ws);
    return true;
}

// 辅助检查: 借临时商 q 判断 Div 是否因 OOM 提前退出 (成功时 q 非空, OOM 时 q 保持 IsNull)。
static DBool _DivModChecked(DBigNumHD& dividend, DBigNumHD& divisor)
{
    DBigNumHD q;
    dividend.Div(divisor, &q);
    return !q.IsNull();
}

// 旧二进制平方-乘路径 (n 偶 / OOM 兜底)。
static DVoid ModPow_Binary(DBigNumHD& base, DBigNumHD& exp, DBigNumHD& n, DBigNumHD& i2)
{
    if (base.IsNull() || exp.IsNull() || n.IsNull() || exp.GetDataLength() <= 0 || n.GetDataLength() <= 0 ||
        exp.GetIntData() == nullptr || n.GetIntData() == nullptr)
    {
        i2.Set(0);
        return;
    }

    DBigNumHD tmp1, tmp2, expCopy(exp), nCopy(n), res;
    if (expCopy.IsNull() || nCopy.IsNull() || expCopy.GetDataLength() <= 0 || expCopy.GetIntData() == nullptr ||
        !tmp1.Copy(base) || !tmp2.Set(0) || !res.Set(1))
    {
        i2.Free();
        return;
    }

    DUInt32 i = expCopy.GetDataLength();
    do
    {
        i--;
        for (DByte mask = 0x01; mask; mask <<= 1)
        {
            if (expCopy.GetIntData()[i] & mask)
            {
                if (!_MulChecked(res, tmp1) || !_DivModChecked(res, nCopy))
                {
                    i2.Free();
                    return;
                }
            }
            if (!tmp2.Copy(tmp1) || !_MulChecked(tmp1, tmp2) || !_DivModChecked(tmp1, nCopy))
            {
                i2.Free();
                return;
            }
        }
    } while (i);
    if (!_DivModChecked(res, nCopy))
    {
        i2.Free();
        return;
    }
    i2.Swap(res);
}

// Normalize negative base into canonical residue [0, n): (-|base|) mod n = (n - (|base| mod n)) mod n.
static DBool _NormalizeNegBaseMod(const DBigNumHD& base, const DBigNumHD& n, DBigNumHD& outBase)
{
    DBigNumHD nPos, mag;
    if (!nPos.Copy(n) || !mag.Copy(base)) return false;
    if (nPos.GetBufData() != nullptr) nPos.GetBufData()->nSign = 0;
    if (mag.GetBufData() != nullptr) mag.GetBufData()->nSign = 0;
    if (!_DivModChecked(mag, nPos)) return false;
    if (mag.IsZero()) return outBase.Set(0);
    if (!outBase.Copy(nPos)) return false;
    if (!outBase.Sub(mag)) return false;
    if (outBase.GetBufData() != nullptr) outBase.GetBufData()->nSign = 0;
    return true;
}

DVoid DBigNumHD::ModPow(DBigNumHD& exp, DBigNumHD& n, DBigNumHD& i2)
{
    if (IsNull() || exp.IsNull() || n.IsNull() || exp.GetDataLength() <= 0 || n.GetDataLength() <= 0 ||
        exp.GetIntData() == nullptr || n.GetIntData() == nullptr || m_pIntData == nullptr ||
        m_pBufData->nDataLength <= 0 || exp.GetSign() != 0 || n.GetSign() != 0)
    {
        i2.Set(0);
        return;
    }

    DInt32 s = n.m_pBufData->nDataLength;
    const DByte* nPtr = (const DByte*)n.m_pIntData;
    while (s > 0 && *nPtr == 0)
    {
        nPtr++;
        s--;
    }
    if (s == 0)
    {
        i2.Set(0);
        return;
    }
    if (s == 1 && nPtr[0] == 1)
    {
        i2.Set(0);
        return;
    }

    DBigNumHD normBase;
    DBigNumHD* basePtr = this;
    if (GetSign() != 0)
    {
        if (!_NormalizeNegBaseMod(*this, n, normBase))
        {
            i2.Free();
            return;
        }
        basePtr = &normBase;
    }

    const DBool nOdd = (nPtr[s - 1] & 0x01) != 0;
    if (!nOdd)
    {
        ModPow_Binary(*basePtr, exp, n, i2);
        return;
    }

    DByte stackOut[512];
    DByte* outBuf = (s <= (DInt32)sizeof(stackOut)) ? stackOut : (DByte*)DALLOC((DUInt32)s);
    if (outBuf != nullptr)
    {
        DBool ok = ModPowPublic(basePtr->m_pIntData, (DUInt32)basePtr->m_pBufData->nDataLength, exp.m_pIntData,
                                (DUInt32)exp.m_pBufData->nDataLength, nPtr, (DUInt32)s, outBuf);
        if (ok)
        {
            ok = i2.Load(outBuf, (DUInt32)s);
        }
        DSecureZero(outBuf, (DSizeT)s);
        if (outBuf != stackOut) DFREE(outBuf);
        if (ok) return;
    }

    ModPow_Binary(*basePtr, exp, n, i2);
}

// 偶模数 / OOM 兜底的二进制平方-乘 (保留原语义)。
static DVoid ModPow_CT_Binary(DBigNumHD& base, DBigNumHD& exp, DBigNumHD& n, DBigNumHD& i2)
{
    if (base.IsNull() || exp.IsNull() || n.IsNull() || exp.GetDataLength() <= 0 || n.GetDataLength() <= 0 ||
        exp.GetIntData() == nullptr || n.GetIntData() == nullptr)
    {
        i2.Set(0);
        return;
    }

    DBigNumHD tmp1, tmp2, dummy, expCopy(exp), nCopy(n), res;
    if (expCopy.IsNull() || nCopy.IsNull() || expCopy.GetDataLength() <= 0 || expCopy.GetIntData() == nullptr ||
        !tmp1.Copy(base) || !tmp2.Set(0) || !dummy.Set(1) || !res.Set(1))
    {
        i2.Free();
        return;
    }

    DUInt32 i = expCopy.GetDataLength();
    do
    {
        i--;
        for (DByte mask = 0x01; mask; mask <<= 1)
        {
            if (expCopy.GetIntData()[i] & mask)
            {
                if (!_MulChecked(res, tmp1) || !_DivModChecked(res, nCopy) || !dummy.Copy(res) ||
                    !_MulChecked(dummy, tmp1) || !_DivModChecked(dummy, nCopy))
                {
                    i2.Free();
                    return;
                }
            }
            else
            {
                DBigNumHD throwaway;
                if (!_MulChecked(dummy, tmp1) || !_DivModChecked(dummy, nCopy) || !throwaway.Copy(res) ||
                    !_MulChecked(throwaway, tmp1) || !_DivModChecked(throwaway, nCopy))
                {
                    i2.Free();
                    return;
                }
            }
            if (!tmp2.Copy(tmp1) || !_MulChecked(tmp1, tmp2) || !_DivModChecked(tmp1, nCopy))
            {
                i2.Free();
                return;
            }
        }
    } while (i);
    if (!_DivModChecked(res, nCopy))
    {
        i2.Free();
        return;
    }
    i2.Swap(res);
}

DVoid DBigNumHD::ModPow_CT(DBigNumHD& exp, DBigNumHD& n, DBigNumHD& i2)
{
    if (IsNull() || exp.IsNull() || n.IsNull() || exp.GetDataLength() <= 0 || n.GetDataLength() <= 0 ||
        exp.GetIntData() == nullptr || n.GetIntData() == nullptr || m_pIntData == nullptr ||
        m_pBufData->nDataLength <= 0 || exp.GetSign() != 0 || n.GetSign() != 0)
    {
        i2.Set(0);
        return;
    }

    DInt32 s = n.m_pBufData->nDataLength;
    const DByte* nPtr = (const DByte*)n.m_pIntData;
    while (s > 0 && *nPtr == 0)
    {
        nPtr++;
        s--;
    }
    if (s == 0)
    {
        i2.Set(0);
        return;
    }
    if (s == 1 && nPtr[0] == 1)
    {
        i2.Set(0);
        return;
    }

    DBigNumHD normBase;
    DBigNumHD* basePtr = this;
    if (GetSign() != 0)
    {
        if (!_NormalizeNegBaseMod(*this, n, normBase))
        {
            i2.Free();
            return;
        }
        basePtr = &normBase;
    }

    const DBool nOdd = (nPtr[s - 1] & 0x01) != 0;
    if (!nOdd)
    {
        ModPow_CT_Binary(*basePtr, exp, n, i2);
        return;
    }

    DByte stackOut[512];
    DByte* outBuf = (s <= (DInt32)sizeof(stackOut)) ? stackOut : (DByte*)DALLOC((DUInt32)s);
    if (outBuf != nullptr)
    {
        DBool ok = ModPowFixed_CT(basePtr->m_pIntData, (DUInt32)basePtr->m_pBufData->nDataLength, exp.m_pIntData,
                                  (DUInt32)exp.m_pBufData->nDataLength, nPtr, (DUInt32)s, outBuf);
        if (ok)
        {
            ok = i2.Load(outBuf, (DUInt32)s);
        }
        DSecureZero(outBuf, (DSizeT)s);
        if (outBuf != stackOut) DFREE(outBuf);
        if (ok) return;
    }

    ModPow_CT_Binary(*basePtr, exp, n, i2);
}

DVoid DBigNumHD::Inv(DBigNumHD& z, DBigNumHD& a)
{
    auto j_is_zero = [](const DBigNumHD& v) -> bool
    {
        if (v.m_pBufData == nullptr || v.m_pIntData == nullptr) return true;
        for (DInt32 k = 0; k < v.m_pBufData->nDataLength; k++)
        {
            if (v.m_pIntData[k] != 0) return false;
        }
        return true;
    };

    if (z.IsNull() || a.IsNull() || a.GetDataLength() <= 0 || a.GetIntData() == nullptr || a.GetSign() != 0 ||
        j_is_zero(a) || j_is_zero(z))
    {
        z.Set(0);
        return;
    }

    DBigNumHD i, j, y2, y1, y, quotient, remainder, a_temp;

    if (!a_temp.Copy(a))
    {
        z.Free();
        return;
    }
    a_temp.Contract();
    if (a_temp.IsNull() || a_temp.GetSign() != 0 || (a_temp.GetDataLength() == 1 && a_temp.GetIntData()[0] <= 1))
    {
        z.Set(0);
        return;
    }

    if (!i.Copy(a_temp) || !j.Copy(z) || !remainder.Set(1) || !y.Set(1) || !y2.Set(0) || !y1.Set(1))
    {
        z.Free();
        return;
    }
    j.Contract();

    if (j.GetSign())
    {
        if (!_DivModChecked(j, a_temp))
        {
            z.Free();
            return;
        }
        if (j_is_zero(j))
        {
            z.Set(0);
            return;
        }
        if (j.m_pBufData != nullptr)
        {
            j.m_pBufData->nSign = 0;
        }
        if (!j.Sub(a_temp))
        {
            z.Free();
            return;
        }
        if (j.m_pBufData != nullptr)
        {
            j.m_pBufData->nSign = 0;
        }
    }
    else if (_CompareMag(j, a_temp) >= 0)
    {
        if (!_DivModChecked(j, a_temp))
        {
            z.Free();
            return;
        }
        if (j_is_zero(j))
        {
            z.Set(0);
            return;
        }
    }

    while (!j_is_zero(j))
    {
        if (!remainder.Copy(i) || !i.Copy(j))
        {
            z.Free();
            return;
        }
        remainder.Div(j, &quotient);
        if (quotient.IsNull())
        {
            z.Free();
            return;
        }

        if (!_MulChecked(quotient, y1) || !y.Copy(y2) || !y.Sub(quotient))
        {
            z.Free();
            return;
        }

        if (!j.Copy(remainder) || !y2.Copy(y1) || !y1.Copy(y))
        {
            z.Free();
            return;
        }
    }

    i.Contract();
    if (i.IsNull() || i.GetSign() != 0 || i.GetDataLength() != 1 || i.GetIntData()[0] != 1)
    {
        z.Set(0);
        return;
    }

    if (!z.Copy(y2) || !_DivModChecked(z, a_temp))
    {
        z.Free();
        return;
    }

    if (z.GetSign())
    {
        if (z.m_pBufData != nullptr) z.m_pBufData->nSign = 0;
        if (!j_is_zero(z))
        {
            if (!z.Sub(a_temp))
            {
                z.Free();
                return;
            }
            if (z.GetSign())
            {
                if (z.m_pBufData != nullptr) z.m_pBufData->nSign = 0;
            }
        }
    }
}
