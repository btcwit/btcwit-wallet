//
//  DBitStream.cpp
//
//  Created by BTCWit Contributors on 09/23/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#include "DBitStream.h"
#include "Base/DStdLib.h"
#include "Base/DString.h"

////////////////////////////////////////////////////////////////////////////////////
// DBitSet 32bit set wrapper
// 最多可以容纳 32 bits
// 维护两个pos的index: m_start m_end
// 初始时 m_start = 0, m_end = 0;	//Tail+1
// Add的时候，m_end 往前走
// 有效的位集合为 m_value 的 m_start 到 m_end-1 之间的 bits
// AddTrue() 往 m_end 那边扩展一个 1
// AddFalse() 往 m_end 那边扩展一个 0
// AddTrueToTail() 整体左移1位 末尾加个1
// AddTrueToTail() 整体左移1位 末尾加个0

DBitSet::DBitSet()
{
    m_value = 0;
    m_start = 0;
    m_end = 0;  //Tail+1
}

DBitSet::DBitSet(DUInt32 nInit, DUInt32 nLen)
{
    m_value = nInit;
    m_start = 0;
    m_end = (DUInt16)(nLen > 32 ? 32 : nLen);
}

DBitSet::DBitSet(DUInt32 nInit, DUInt32 nStart, DUInt32 nEnd)
{
    m_value = nInit;
    m_start = (DUInt16)(nStart > 32 ? 32 : nStart);
    m_end = (DUInt16)(nEnd > 32 ? 32 : nEnd);
    if (m_start > m_end) m_start = m_end;
}

DBitSet::DBitSet(const DBitSet& bs)
{
    m_value = bs.GetValue();
    m_start = (DUInt16)bs.GetStart();
    m_end = (DUInt16)bs.GetEnd();
}

DBitSet& DBitSet::operator=(const DBitSet& bs)
{
    m_value = bs.GetValue();
    m_start = (DUInt16)bs.GetStart();
    m_end = (DUInt16)bs.GetEnd();
    return (*this);
}

DUInt64 DBitSet::ToUInt64() const
{
    DUInt64 ret = m_value | ((DUInt64)m_start << 32) | ((DUInt64)m_end << 48);
    return ret;
}

DVoid DBitSet::FromUInt64(DUInt64 value)
{
    m_value = value & 0x00000000FFFFFFFF;
    DUInt32 s = (DUInt32)((value >> 32) & 0x0000FFFF);
    DUInt32 e = (DUInt32)(value >> 48);
    m_start = (DUInt16)(s > 32 ? 32 : s);
    m_end = (DUInt16)(e > 32 ? 32 : e);
    if (m_start > m_end) m_start = m_end;
}


DVoid DBitSet::Reset()
{
    m_value = 0;
    m_start = 0;
    m_end = 0;
}

DVoid DBitSet::Set(DUInt32 nInit, DUInt32 nStart, DUInt32 nEnd)
{
    m_value = nInit;
    m_start = (DUInt16)(nStart > 32 ? 32 : nStart);
    m_end = (DUInt16)(nEnd > 32 ? 32 : nEnd);
    if (m_start > m_end) m_start = m_end;
}

DUInt32 DBitSet::GetValue() const
{
    return m_value;
}

DUInt32 DBitSet::GetStart() const
{
    return m_start;
}

DUInt32 DBitSet::GetEnd() const
{
    return m_end;
}

DUInt32 DBitSet::GetLen() const
{
    return (m_end >= m_start) ? (m_end - m_start) : 0;
}

DStringA DBitSet::GetDumpString() const
{
    DStringA strRet, strTemp;
    strTemp.Format("m_value=0x%08x\r\n", m_value);
    strRet += strTemp;
    strTemp = "";
    DUInt32 mask = 0x80000000;
    for (int i = 0; i < 32; i++)
    {
        if (m_value & mask)
            strTemp += "1";
        else
            strTemp += "0";
        if ((i + 1) % 8 == 0) strTemp += " ";
        mask >>= 1;
    }
    strTemp += "\r\n";
    strRet += strTemp;
    strTemp.Format("m_start=%d m_end=%d\r\n", m_start, m_end);
    strRet += strTemp;
    return strRet;
}

DVoid DBitSet::Dump() const
{
    DStringA strDump = GetDumpString();
    strDump.Print();
}

DUInt32 DBitSet::Cost() const
{
    DUInt32 stackCost = sizeof(DBitSet);
    return stackCost;
}


DUInt32 DBitSet::GetMask() const
{
    // 闭式生成 (优化): 旧版 O(len) 逐位移位循环, 而 GetFinalValue 每读一个
    // 输入 bit 调一次 (Deflate/Huffman 符号循环热路径). len>=32 时 (1u<<len)
    // 是 UB, 单独返全 1; len<=0 (空区间) 返 0, 同旧循环不执行的语义.
    DInt32 nLen = (DInt32)m_end - (DInt32)m_start;
    if (nLen <= 0 || m_start >= 32) return 0;
    DUInt32 nMask = (nLen >= 32) ? 0xFFFFFFFFu : ((1u << nLen) - 1u);
    return nMask << m_start;
}

DUInt32 DBitSet::GetMaskValue() const
{
    return m_value & GetMask();
}

DUInt32 DBitSet::GetFinalValue() const
{
    DInt32 nLen = (DInt32)m_end - (DInt32)m_start;
    if (nLen <= 0 || m_start >= 32) return 0u;
    DUInt32 shifted = m_value >> m_start;
    return (nLen >= 32) ? shifted : (shifted & ((1u << nLen) - 1u));
}


DBool DBitSet::SetBit(DUInt32 nPos)
{
    if (nPos > 31) return false;
    m_value |= (1u << nPos);
    return true;
}

DBool DBitSet::ClearBit(DUInt32 nPos)
{
    if (nPos > 31) return false;
    m_value &= ~(1u << nPos);
    return true;
}

DBool DBitSet::TestBit(DUInt32 nPos) const
{
    if (nPos > 31) return false;
    return (m_value & (1u << nPos)) != 0;
}

DBool DBitSet::AddTrue()
{
    if (m_start > 0 && m_end >= 32) RightAlign();
    if (m_end >= 32) return false;
    m_value |= (1u << m_end);
    m_end++;
    return true;
}

DBool DBitSet::AddFalse()
{
    if (m_start > 0 && m_end >= 32) RightAlign();
    if (m_end >= 32) return false;
    m_value &= ~(1u << m_end);
    m_end++;
    return true;
}

DBool DBitSet::AddBit(DBool bit)
{
    return bit ? AddTrue() : AddFalse();
}

DBool DBitSet::AddTrueToTail()
{
    if (m_start > 0) RightAlign();
    if (m_end >= 32) return false;
    m_value = (m_value << 1) | 1u;
    m_end++;
    return true;
}

DBool DBitSet::AddFalseToTail()
{
    if (m_start > 0) RightAlign();
    if (m_end >= 32) return false;
    m_value <<= 1;
    m_end++;
    return true;
}

DBool DBitSet::AddBitToTail(DBool bit)
{
    return bit ? AddTrueToTail() : AddFalseToTail();
}

DBool DBitSet::AddBitsToTail(DUInt32 val, DUInt32 nBits)
{
    if (nBits == 0) return true;
    if (nBits > 32) return false;
    if (m_start > 0) RightAlign();
    if ((DUInt32)m_end + nBits > 32u) return false;
    DUInt32 masked = (nBits == 32u) ? val : (val & ((1u << nBits) - 1u));
    m_value = (nBits == 32u) ? masked : ((m_value << nBits) | masked);
    m_end = (DUInt16)(m_end + nBits);
    return true;
}

// [7 6 5 4 3 2 1 0] 这样加进去
DBool DBitSet::AddByte(DUInt8 byte)
{
    if (m_start > 0 && m_end + 8 > 32) RightAlign();
    if (m_end + 8 > 32) return false;
    m_value = (m_value & ~(0xFFu << m_end)) | ((DUInt32)byte << m_end);
    m_end = (DUInt16)(m_end + 8);
    return true;
}

DBool DBitSet::AddByteToTail(DUInt8 byte)
{
    if (m_start > 0) RightAlign();
    if (m_end + 8 > 32) return false;
    m_value = (m_value << 8) | (DUInt32)byte;
    m_end = (DUInt16)(m_end + 8);
    return true;
}

DBool DBitSet::AddBytesToTail(const DUInt8* pBytes, DUInt32 nBytes)
{
    if (nBytes == 0) return true;
    if (pBytes == nullptr || nBytes > 4u) return false;
    if (m_start > 0) RightAlign();
    if ((DUInt32)m_end + nBytes * 8u > 32u) return false;
    for (DUInt32 i = 0; i < nBytes; ++i)
    {
        m_value = (m_value << 8) | (DUInt32)pBytes[i];
        m_end = (DUInt16)(m_end + 8);
    }
    return true;
}

DBool DBitSet::EraseHead(DUInt32 nBits)
{
    if (nBits == 0) return true;
    if (nBits > GetLen()) return false;
    for (DUInt32 i = 0; i < nBits; ++i)
    {
        ClearBit(m_start);
        m_start++;
    }
    if (m_start >= m_end)
    {
        m_value = 0;
        m_start = 0;
        m_end = 0;
    }
    return true;
}


DVoid DBitSet::SwapBitOrder()
{
    DBitSet temp = DBitSet::SwapBitOrder(*this);
    m_value = temp.GetValue();
}

DBitSet DBitSet::SwapBitOrder(DBitSet bs)
{
    DBitSet ret(bs);
    DUInt16 start = (DUInt16)bs.GetStart();
    DUInt16 index = start;
    DUInt16 end = (DUInt16)bs.GetEnd();
    while (index < end)
    {
        if (bs.TestBit(index))
        {
            ret.SetBit((DUInt16)(start + end - index - 1));
        }
        else
        {
            ret.ClearBit((DUInt16)(start + end - index - 1));
        }
        index++;
    }
    return ret;
}

DUInt8 DBitSet::SwapBitOrder(DUInt8 byte)
{
    DUInt8 ret = 0;
    DUInt8 smask = 0b00000001;
    DUInt8 dmask = 0b10000000;
    for (int i = 0; i < 8; i++)
    {
        if (byte & smask)
        {
            ret |= dmask;
        }
        smask <<= 1;
        dmask >>= 1;
    }
    return ret;
}


DVoid DBitSet::RightAlign()
{
    if (m_start != 0)
    {
        if (m_start < 32 && m_end > m_start)
        {
            m_value = (m_value & GetMask()) >> m_start;
            m_end = (DUInt16)(m_end - m_start);
        }
        else
        {
            m_value = 0;
            m_end = 0;
        }
        m_start = 0;
    }
    else if (m_end < 32)
    {
        m_value &= GetMask();
    }
}

DVoid DBitSet::LeftAlign()
{
    if (m_end != 32)
    {
        if (m_end > 0 && m_end < 32)
        {
            m_value <<= (32 - m_end);
            m_start += (32 - m_end);
        }
        else
        {
            m_value = 0;
            m_start = 32;
        }
        m_end = 32;
    }
}

DBool DBitSet::ReadBit(DBool fromTail)
{
    if (m_start >= m_end) return false;  // 空集读取会让 m_start/m_end 计数器下溢 (审计)
    if (fromTail)
    {
        m_start++;
        DBool bit = TestBit(m_start - 1);
        ClearBit(m_start - 1);
        return bit;
    }
    else
    {
        m_end--;
        DBool bit = TestBit(m_end);
        ClearBit(m_end);
        return bit;
    }
}

DBool DBitSet::IsFinish() const
{
    return (m_start >= m_end);
}


////////////////////////////////////////////////////////////////////////////////////
// DBitStream
// 当位数多于32位的时候，DBitStream 使用 DBuffer 作为 Value 的载体
// 一边可以从 m_start 的地方读，一边往 m_end 的地方Add

DBitStream::DBitStream(DUInt32 bufSize)
{
    // 初始化一块空白的 Buffer (走 DMemZero 批量清零, 避免旧版 DSecureZero 逐字节 volatile 写)
    if (bufSize > 0)
    {
        m_buf = DBuffer(bufSize, true);
    }
    m_start = 0;
    m_end = 0;
    m_mode = DBSMODE_START_BIT0_SECOND_MOST;  // default for Deflate,PNG,GIF
}

DBitStream::DBitStream(const DBuffer& buf)
{
    //Attach这块Buffer，一位位的读
    m_buf = buf;
    m_start = 0;
    m_end = (buf.GetSize() > 0x1FFFFFFFU) ? 0xFFFFFFFFU : (buf.GetSize() * 8);
    m_mode = DBSMODE_START_BIT0_SECOND_MOST;
}

DBitStream::DBitStream(const DBuffer& buf, DUInt32 start, DUInt32 end)
{
    //Attach Buffer中的一部分
    m_buf = buf;
    DUInt32 maxBits = (buf.GetSize() > 0x1FFFFFFFU) ? 0xFFFFFFFFU : (buf.GetSize() * 8);
    m_start = (start > maxBits) ? maxBits : start;
    m_end = (end > maxBits) ? maxBits : end;
    m_mode = DBSMODE_START_BIT0_SECOND_MOST;
}

DBitStream::DBitStream(const DBitStream& bs)
{
    //拷贝构造
    m_buf = bs.GetBuffer();
    m_start = bs.GetStart();
    m_end = bs.GetEnd();
    m_mode = bs.GetMode();
}

DBitStream& DBitStream::operator=(const DBitStream& bs)
{
    if (this != &bs)
    {
        m_buf = bs.GetBuffer();
        m_start = bs.GetStart();
        m_end = bs.GetEnd();
        m_mode = bs.GetMode();
    }
    return *this;
}

DBitStream::~DBitStream()
{
    m_buf.Release();
}


DBuffer DBitStream::GetBuffer() const
{
    return m_buf;
}

DVoid DBitStream::SetBuffer(const DBuffer& buf)
{
    m_buf = buf;
    m_start = 0;
    m_end = (buf.GetSize() > 0x1FFFFFFFU) ? 0xFFFFFFFFU : (buf.GetSize() * 8);
}

DUInt32 DBitStream::GetStart() const
{
    return m_start;
}

DVoid DBitStream::SetStart(DUInt32 start)
{
    // 防御性: clamp 到 buf 的真实 bit 上限. caller 传超大值 (e.g., 误算) 时
    // 不让 m_start 飞到 m_buf 外, 跟 SetMode 防御同思路 — 公开 setter 自身得守.
    DUInt32 maxBits = (m_buf.GetSize() > 0x1FFFFFFFU) ? 0xFFFFFFFFU : (m_buf.GetSize() * 8);
    if (start > maxBits) start = maxBits;
    m_start = start;
}

DUInt32 DBitStream::GetEnd() const
{
    return m_end;
}

DVoid DBitStream::SetEnd(DUInt32 end)
{
    // 防御性: clamp 到 buf 的真实 bit 上限.
    DUInt32 maxBits = (m_buf.GetSize() > 0x1FFFFFFFU) ? 0xFFFFFFFFU : (m_buf.GetSize() * 8);
    if (end > maxBits) end = maxBits;
    m_end = end;
}

DVoid DBitStream::Reset()
{
    m_start = 0;
    m_end = (m_buf.GetSize() > 0x1FFFFFFFU) ? 0xFFFFFFFFU : (m_buf.GetSize() * 8);
}

DUInt32 DBitStream::GetMode() const
{
    return m_mode;
}

DVoid DBitStream::SetMode(DUInt32 mode)
{
    // bitForMode[4][8] has only 4 rows; reject an out-of-range mode so
    // CurrentBit()/NextBit() never index bitForMode[m_mode][...] out of bounds.
    if (mode >= 4)
        return;

    m_mode = mode;
}

DStringA DBitStream::GetDumpString() const
{
    DStringA strRet, strTemp;
    strRet += m_buf.GetDumpString();
    strTemp.Format("m_start=%d m_end=%d m_mode=%d\r\n", m_start, m_end, m_mode);
    strRet += strTemp;
    return strRet;
}

DVoid DBitStream::Dump() const
{
    DStringA strDump = GetDumpString();
    strDump.PrintIt();
}

DUInt32 DBitStream::Cost() const
{
    DUInt32 cost = sizeof(DBitStream) - sizeof(DBuffer) + m_buf.Cost();
    return cost;
}


DUInt32 DBitStream::GetBitLen() const
{
    // 防御性: m_start > m_end 时旧码 unsigned 减法绕到 ~4G, caller 拿去
    // 分配缓冲会爆. SetStart/SetEnd 加 clamp 后正常路径不会出现, 这层是
    // 防 caller 直接改 friend / sub-class 修 m_start 后再 GetBitLen 的余裕.
    if (m_start > m_end) return 0;
    return m_end - m_start;
}

// 假设BitSet中的存储为 [7 6 5 4 3 2 1 0][15 14 13 12 11 10 9 8][23 22 21 20 19 18 17 16]
// 读2次 3个bit
// DBSMODE_START_BIT7_FIRST_MOST	// [7 6 5][4 3 2]
// DBSMODE_START_BIT7_SECOND_MOST	// [7 6 5][4 3 2]
// DBSMODE_START_BIT0_FIRST_MOST	// [2 1 0][5 4 3]
// DBSMODE_START_BIT0_SECOND_MOST	// [2 1 0][5 4 3]

// 读1次 12个bit
// DBSMODE_START_BIT7_FIRST_MOST,	// [1 0 15 14 13 12 11 10 9 8 23 22]
// DBSMODE_START_BIT7_SECOND_MOST,	// [23 22 15 14 13 12 11 10 9 8 1 0]
// DBSMODE_START_BIT0_FIRST_MOST,	// [7 6 15 14 13 12 11 10 9 8 17 16]
// DBSMODE_START_BIT0_SECOND_MOST,	// [17 16 15 14 13 12 11 10 9 8 7 6]

static const DUInt8 bitForMode[4][8] = {
    { 7, 6, 5, 4, 3, 2, 1, 0 }, { 7, 6, 5, 4, 3, 2, 1, 0 }, { 0, 1, 2, 3, 4, 5, 6, 7 }, { 0, 1, 2, 3, 4, 5, 6, 7 }
};

DBool DBitStream::PeekBitAt(DUInt32 pos, DBool* bRes) const
{
    if (bRes == NULL || pos >= m_end) return false;
    DUInt32 byteIndex = pos >> 3;
    if (byteIndex >= m_buf.GetSize()) return false;
    DUInt8 bitStartPos = bitForMode[m_mode][pos & 7u];
    const DByte* raw = m_buf.GetBuf();
    *bRes = ((raw[byteIndex] & (DByte)(1u << bitStartPos)) != 0);
    return true;
}

DBool DBitStream::CurrentBit(DBool* bRes) const
{
    if (bRes == NULL || m_start >= m_end) return false;
    return PeekBitAt(m_start, bRes);
}

DBool DBitStream::ReadBit(DBool* bRes)
{
    if (bRes == NULL || m_start >= m_end) return false;
    if (!PeekBitAt(m_start, bRes)) return false;
    m_start++;
    return true;
}

DBool DBitStream::NextBit(DBool* bRes) const
{
    if (bRes == NULL || m_start >= m_end || (m_end - m_start) < 2u) return false;
    return PeekBitAt(m_start + 1u, bRes);
}

// 内部无副作用读取: 先一次性校验剩余位数与目标 DBitSet 空间, 在局部副本上组装完成后再写回 *bset,
// 确保不足位 / 越界时 m_start 与 *bset 100% 不被污染 (强异常安全 / 原子性).
DBool DBitStream::PeekBitsInternal(DUInt32 pos, DUInt32 len, DBitSet* bset) const
{
    if (bset == NULL) return false;
    if (len == 0) return true;
    if (bset->GetLen() > 32u || len > 32u - bset->GetLen()) return false;
    if (pos >= m_end || len > (m_end - pos)) return false;

    const DUInt32 lastByteIdx = (pos + len - 1u) >> 3;
    if (lastByteIdx >= m_buf.GetSize()) return false;
    const DByte* raw = m_buf.GetBuf();

    DBitSet out(*bset);
    if (out.GetStart() > 0 && out.GetEnd() + len > 32u)
    {
        out.RightAlign();
    }

    DUInt32 cur = pos;
    DUInt32 rem = len;
    const DBool bStartBit0 = (m_mode == DBSMODE_START_BIT0_FIRST_MOST || m_mode == DBSMODE_START_BIT0_SECOND_MOST);

    if (((cur & 7u) == 0u) && (rem <= 8u))
    {
        while (rem > 0)
        {
            DByte c = raw[cur >> 3];
            DBool bit = ((c & (DByte)(1u << bitForMode[m_mode][cur & 7u])) != 0);
            if (bStartBit0)
            {
                if (!out.AddBit(bit)) return false;
            }
            else
            {
                if (!out.AddBitToTail(bit)) return false;
            }
            cur++;
            rem--;
        }
        *bset = out;
        return true;
    }

    while ((cur & 7u) != 0u && rem > 0)
    {
        DByte c = raw[cur >> 3];
        DBool bit = ((c & (DByte)(1u << bitForMode[m_mode][cur & 7u])) != 0);
        if (bStartBit0)
        {
            if (!out.AddBit(bit)) return false;
        }
        else
        {
            if (!out.AddBitToTail(bit)) return false;
        }
        cur++;
        rem--;
    }

    while (rem >= 8u)
    {
        DByte c = raw[cur >> 3];
        if (m_mode == DBSMODE_START_BIT7_FIRST_MOST || m_mode == DBSMODE_START_BIT0_FIRST_MOST)
        {
            if (!out.AddByteToTail(c)) return false;
        }
        else
        {
            if (!out.AddByte(c)) return false;
        }
        cur += 8u;
        rem -= 8u;
    }

    if (rem > 0)
    {
        DBitSet tempbs;
        while (rem > 0)
        {
            DByte c = raw[cur >> 3];
            DBool bit = ((c & (DByte)(1u << bitForMode[m_mode][cur & 7u])) != 0);
            if (bStartBit0)
            {
                tempbs.AddBit(bit);
            }
            else
            {
                tempbs.AddBitToTail(bit);
            }
            cur++;
            rem--;
        }
        if (m_mode == DBSMODE_START_BIT7_SECOND_MOST || m_mode == DBSMODE_START_BIT0_SECOND_MOST)
        {
            while (!tempbs.IsFinish())
            {
                if (!out.AddBit(tempbs.ReadBit(true))) return false;
            }
        }
        else
        {
            while (!tempbs.IsFinish())
            {
                if (!out.AddBitToTail(tempbs.ReadBit(false))) return false;
            }
        }
    }

    *bset = out;
    return true;
}

DBool DBitStream::ReadBits(DUInt32 len, DBitSet* bset)
{
    if (!PeekBitsInternal(m_start, len, bset)) return false;
    m_start += len;
    return true;
}

DBool DBitStream::ReadBitsU32(DInt32 nBits, DUInt32* out)
{
    if (out == NULL || nBits < 0 || nBits > 32) return false;
    if (nBits == 0)
    {
        *out = 0u;
        return true;
    }
    DBitSet bs;
    if (!ReadBits((DUInt32)nBits, &bs)) return false;
    *out = bs.GetFinalValue();
    return true;
}

DBool DBitStream::NextBits(DUInt32 len, DBitSet* bset) const
{
    return PeekBitsInternal(m_start, len, bset);
}

DBool DBitStream::SkipBits(DUInt32 len)
{
    // 钳在 m_end (B8): 以前直接 m_start += len, 越过 m_end 之后 IsFinish (== 判定) 永远不成立,
    // 头文件自己给的 while(!IsFinish()) ReadBit() 循环停不下来; 大 len 还会让 m_start 回绕。
    if (len == 0) return true;
    if (m_start >= m_end || len > m_end - m_start)
    {
        m_start = m_end;
        return false;
    }
    m_start += len;
    return true;
}

DBool DBitStream::SkipToNextByte()
{
    DUInt32 remain = m_start & 7u;
    if (remain > 0)
    {
        return SkipBits(8u - remain);
    }
    return true;
}

DBool DBitStream::IsFinish() const
{
    return (m_start >= m_end);  // 头文件写的就是 >= (B8: 以前 ==, m_start 被推过 m_end 后永远 false)
}

DBool DBitStream::ReadUE(DUInt32* out)
{
    if (out == NULL) return false;
    const DUInt32 savedStart = m_start;
    DUInt32 leadingZeros = 0;
    for (;;)
    {
        DBool bit = false;
        if (!ReadBit(&bit))
        {
            m_start = savedStart;
            return false;
        }
        if (bit) break;
        ++leadingZeros;
        if (leadingZeros > 32u)
        {
            m_start = savedStart;
            return false;
        }
    }
    if (leadingZeros == 0)
    {
        *out = 0u;
        return true;
    }
    DUInt64 suffix = 0;
    for (DUInt32 i = 0; i < leadingZeros; ++i)
    {
        DBool bit = false;
        if (!ReadBit(&bit))
        {
            m_start = savedStart;
            return false;
        }
        suffix = (suffix << 1) | (bit ? 1ULL : 0ULL);
    }
    const DUInt64 codeNum64 = ((1ULL << leadingZeros) - 1ULL) + suffix;
    if (codeNum64 > 0xFFFFFFFFULL)
    {
        m_start = savedStart;
        return false;
    }
    *out = (DUInt32)codeNum64;
    return true;
}

DBool DBitStream::ReadSE(DInt32* out)
{
    if (out == NULL) return false;
    const DUInt32 savedStart = m_start;
    DUInt32 codeNum = 0;
    if (!ReadUE(&codeNum)) return false;
    if (codeNum == 0xFFFFFFFFu)
    {
        // (0xFFFFFFFF + 1) / 2 = 2147483648, 溢出有符号 DInt32 正数上限
        m_start = savedStart;
        return false;
    }
    if (codeNum == 0u)
    {
        *out = 0;
    }
    else if ((codeNum & 1u) != 0u)
    {
        *out = (DInt32)((codeNum + 1u) >> 1);
    }
    else
    {
        *out = -(DInt32)(codeNum >> 1);
    }
    return true;
}

DBool DBitStream::WriteUE(DUInt32 val)
{
    const DUInt64 x = (DUInt64)val + 1ULL;
    DUInt32 leadingZeros = 0;
    for (DUInt64 tmp = x; tmp > 1ULL; tmp >>= 1)
    {
        ++leadingZeros;
    }
    const DUInt32 totalBits = leadingZeros * 2u + 1u;
    const DUInt64 capBits = (DUInt64)m_buf.GetSize() * 8ULL;
    if ((DUInt64)m_end + totalBits > capBits || (DUInt64)m_end + totalBits > 0xFFFFFFFFULL)
    {
        return false;
    }
    const DBool bFromBit0 = (m_mode == DBSMODE_START_BIT0_FIRST_MOST || m_mode == DBSMODE_START_BIT0_SECOND_MOST);
    for (DUInt32 i = 0; i < leadingZeros; ++i)
    {
        if (!AddBit(false, bFromBit0)) return false;
    }
    if (!AddBit(true, bFromBit0)) return false;
    for (DInt32 i = (DInt32)leadingZeros - 1; i >= 0; --i)
    {
        if (!AddBit(((x >> i) & 1ULL) != 0ULL, bFromBit0)) return false;
    }
    return true;
}

DBool DBitStream::WriteSE(DInt32 val)
{
    // INT32_MIN (-2147483648) 对应 codeNum = 2^32, 超出 32-bit WriteUE 范围
    if (val == (DInt32)0x80000000u) return false;
    if (val == 0) return WriteUE(0u);
    if (val > 0)
    {
        return WriteUE(((DUInt32)val << 1) - 1u);
    }
    const DUInt32 mag = (DUInt32)(-(DInt64)val);
    return WriteUE(mag << 1);
}


// 以下是写入的方法
DBool DBitStream::AddBit(DBool bit, DBool bFromBit0)
{
    // 写满了 就不能写了
    if ((DUInt64)m_end >= (DUInt64)m_buf.GetSize() * 8ULL || m_end == 0xFFFFFFFFU) return false;

    DUInt32 bIndex = m_end / 8;
    DUInt32 bitIndex = m_end % 8;
    DByte c = m_buf.GetAt(bIndex);
    // 写 0 也要清掉那一位: buffer 可能是 SetBuffer / 构造时挂上来的现成内容, 不能指望它预先清过零 (台账 §5.2)。
    DByte mask = bFromBit0 ? (DByte)(1u << bitIndex) : (DByte)(0x80u >> bitIndex);
    c = bit ? (DByte)(c | mask) : (DByte)(c & (DByte)~mask);
    m_buf.SetAt(bIndex, c);
    m_end++;

    return true;
}

DBool DBitStream::AddBitSet(DBitSet bs, DBool bFromBit0)
{
    DUInt32 len = bs.GetLen();
    if ((DUInt64)m_end + len > (DUInt64)m_buf.GetSize() * 8ULL || (DUInt64)m_end + len > 0xFFFFFFFFULL)
    {
        return false;
    }
    for (DUInt32 i = 0; i < len; i++)
    {
        if (!AddBit(bs.ReadBit(), bFromBit0)) return false;
    }
    return true;
}

DBool DBitStream::AddVarInt(DUInt32 intVal, DBool bFromBit0)
{
    // [SECURITY] intVal == 0 时旧码 `while ((intVal & mask) == 0) mask >>= 1;`
    // 一直 shift 到 mask=0, 然后 while(mask!=0) 立即退出, 啥也不写. 调用方
    // 期望至少写 1 bit (representing 0). 显式处理.
    if (intVal == 0) return AddBit(false, bFromBit0);
    DUInt32 mask = 0x80000000u;
    DUInt32 nBits = 32u;
    while ((intVal & mask) == 0u)
    {
        mask >>= 1;
        --nBits;
    }
    if ((DUInt64)m_end + nBits > (DUInt64)m_buf.GetSize() * 8ULL || (DUInt64)m_end + nBits > 0xFFFFFFFFULL)
    {
        return false;
    }
    while (mask != 0u)
    {
        if (!AddBit((intVal & mask) != 0u, bFromBit0)) return false;
        mask >>= 1;
    }
    return true;
}

// 65 = [0][01000001]
// => 00000100 1
DBool DBitStream::AddFixInt(DUInt32 intVal, DUInt32 intLen, DBool bFromBit0)
{
    // [SECURITY] intLen == 0 时 `1 << (0 - 1)` = `1 << UINT_MAX` UB
    // (signed shift count negative / 太大). intLen > 32 时 `1 << 31+` 也 UB.
    if (intLen == 0 || intLen > 32) return false;
    if ((DUInt64)m_end + intLen > (DUInt64)m_buf.GetSize() * 8ULL || (DUInt64)m_end + intLen > 0xFFFFFFFFULL)
    {
        return false;
    }
    DUInt32 mask = 1u << (intLen - 1);
    while (mask != 0u)
    {
        if (!AddBit((intVal & mask) != 0u, bFromBit0)) return false;
        mask >>= 1;
    }
    return true;
}

DBool DBitStream::SyncNextByte()
{
    // [BUG] 旧 `m_end / 8 * 8 + 1` 数学错: m_end=9 → 9/8=1, 1*8=8, +1=9 不
    // 变化, 但 AddUInt8 接着 m_buf.SetAt(m_end/8 = 1) 把第 1 个 byte 整体
    // 覆写, 把 bit 8 之外的低 1 bit (m_end-1=8 处) 也清掉. m_end=8 → 8/8=1,
    // *8=8, +1=9 反而推前一个 bit. 正确做法: 已对齐 (m_end%8==0) 不动;
    // 否则 round up 到下一个 byte 边界 (m_end/8 + 1) * 8.
    if (m_end % 8 != 0)
    {
        if (m_end > 0xFFFFFFF8U) return false;
        DUInt32 aligned = (m_end / 8 + 1) * 8;
        if ((DUInt64)aligned > (DUInt64)m_buf.GetSize() * 8ULL) return false;
        m_end = aligned;
    }
    return true;
}

DBool DBitStream::AddUInt8(DByte c)
{
    const DUInt32 savedEnd = m_end;
    if (!SyncNextByte()) return false;
    if (m_end / 8 >= m_buf.GetSize() || m_end > 0xFFFFFFF7U)
    {
        m_end = savedEnd;
        return false;
    }
    m_buf.SetAt(m_end / 8, c);
    m_end += 8;
    return true;
}

DBool DBitStream::WriteBit(DBool bit)
{
    const DBool bFromBit0 = (m_mode == DBSMODE_START_BIT0_FIRST_MOST || m_mode == DBSMODE_START_BIT0_SECOND_MOST);
    return AddBit(bit, bFromBit0);
}

DBool DBitStream::WriteBits(DUInt32 val, DInt32 nBits)
{
    if (nBits < 0 || nBits > 32) return false;
    if (nBits == 0) return true;
    const DUInt64 capBits = (DUInt64)m_buf.GetSize() * 8ULL;
    if ((DUInt64)m_end + (DUInt32)nBits > capBits || (DUInt64)m_end + (DUInt32)nBits > 0xFFFFFFFFULL)
    {
        return false;
    }
    const DBool bFromBit0 = (m_mode == DBSMODE_START_BIT0_FIRST_MOST || m_mode == DBSMODE_START_BIT0_SECOND_MOST);
    if (bFromBit0)
    {
        for (DInt32 i = 0; i < nBits; ++i)
        {
            if (!AddBit(((val >> i) & 1u) != 0u, true)) return false;
        }
    }
    else
    {
        for (DInt32 i = nBits - 1; i >= 0; --i)
        {
            if (!AddBit(((val >> i) & 1u) != 0u, false)) return false;
        }
    }
    return true;
}

DBool DBitStream::WriteByte(DByte b)
{
    return AddUInt8(b);
}

DBool DBitStream::WriteBytes(const DVoid* pData, DUInt32 len)
{
    if (len == 0) return AlignToByte();
    if (pData == NULL) return false;
    const DUInt32 savedEnd = m_end;
    if (!SyncNextByte()) return false;
    const DUInt32 base = m_end / 8;
    if ((DUInt64)base + (DUInt64)len > m_buf.GetSize() || (DUInt64)m_end + (DUInt64)len * 8ULL > 0xFFFFFFFFULL)
    {
        m_end = savedEnd;
        return false;
    }
    const DByte* src = static_cast<const DByte*>(pData);
    m_buf.SetSub((DInt32)base, src, len);
    m_end += len * 8u;
    return true;
}

DBool DBitStream::AlignToByte()
{
    return SyncNextByte();
}

// 距离前面 dist 字节的位置，复制 len 长度到这里
DBool DBitStream::AddDup(DUInt32 dist, DUInt32 len)
{
    if (dist == 0) return false;
    const DUInt32 savedEnd = m_end;
    if (!SyncNextByte()) return false;
    DUInt32 base = m_end / 8;
    if (dist > base || (DUInt64)base + (DUInt64)len > m_buf.GetSize() ||
        (DUInt64)m_end + (DUInt64)len * 8ULL > 0xFFFFFFFFULL)
    {
        m_end = savedEnd;
        return false;
    }
    if (len > 0)
    {
        // SetAt 首字节触发一次 COW 分离 (并保留 LockBuffer 状态), 随后直接裸指针高速复制
        m_buf.SetAt(base, m_buf.GetAt(base - dist));
        if ((DUInt64)base + (DUInt64)len > (DUInt64)m_buf.GetSize())
        {
            m_end = savedEnd;
            return false;
        }
        DByte* p = m_buf.GetBuf();
        if (len <= dist)
        {
            DMemCopy(p + base, (DSizeT)len, p + base - dist, (DSizeT)len);
        }
        else
        {
            for (DUInt32 i = 1; i < len; ++i)
            {
                p[base + i] = p[base - dist + i];
            }
        }
    }
    m_end += len * 8;
    return true;
}

// 添加 len 个 ? 字节
DBool DBitStream::AddNullByte(DUInt32 len)
{
    const DUInt32 savedEnd = m_end;
    if (!SyncNextByte()) return false;
    DUInt32 base = m_end / 8;
    if ((DUInt64)base + (DUInt64)len > m_buf.GetSize() || (DUInt64)m_end + (DUInt64)len * 8ULL > 0xFFFFFFFFULL)
    {
        m_end = savedEnd;
        return false;
    }
    if (len > 0)
    {
        m_buf.SetAt(base, '?');
        if ((DUInt64)base + (DUInt64)len > (DUInt64)m_buf.GetSize())
        {
            m_end = savedEnd;
            return false;
        }
        DStdLib::memset(m_buf.GetBuf() + base, '?', (DSizeT)len);
    }
    m_end += len * 8;
    return true;
}

DBuffer DBitStream::Finish()
{
    DUInt32 end = m_end / 8;
    if (m_end % 8)
    {
        end++;  // include the last few bits
    }
    DUInt32 startByte = m_start / 8;
    if (end <= startByte) return DBuffer();
    return m_buf.GetSub((DInt32)startByte, (DInt32)end);
}
