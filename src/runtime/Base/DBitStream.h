//
//  DBitStream.h
//
//  Created by BTCWit Contributors on 09/23/2018 for Dream.
//  Copyright 2018. All rights reserved.
//
//  位级 IO 工具:
//    DBitSet    — 32-bit 内的位串载体. 单 bit / mask / 反转 / 字节追加.
//    DBitStream — 任意长度位流读写. 支持 4 种位序模式 (Deflate/JPEG/PNG/GIF
//                 都不一样, 必须 mode 化).
//
//  适用场景: 图像 / 压缩 / 通讯协议的位级编解码. DBitStream 是 Dream 的
//  DDeflate / DHuffman / DJpeg 等编解码器底层基础.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"

///////////////////////////////////////////////////////////////////////////////
// Classes in this file:
//
// DBiteSet - 位操作容器，一次可管理32位
// DBitStream - 对位流进行读写，支持4种经典模式
//

// ----------------------------------------------------------------------------
// DBitSet — 32-bit 内的位串.
//
// 作用: 表示 "32 bit 整数中某连续段是有效的". m_value 是底层 bit 数据,
//   m_start/m_end 标 [start, end) 有效区间. 给 DBitStream 做单元载体.
// 例:
//   DBitSet bs(0b1010, 4);    // 4 位 "1010"
//   bs.AddTrue();             // 左加 1 → "11010", 5 位
//   bs.AddByteToTail(0xFF);   // 右加一字节 → "1101011111111", 13 位
// ----------------------------------------------------------------------------
class DAPI DBitSet
{
public:
    // 默认构造 — 空 (start=end=0).
    DBitSet();
    // 用 nInit 的 [0, nLen) 位.
    DBitSet(DUInt32 nInit, DUInt32 nLen);
    // 显式指定有效区间 [nStart, nEnd).
    DBitSet(DUInt32 nInit, DUInt32 nStart, DUInt32 nEnd);
    DBitSet(const DBitSet& bs);
    DBitSet& operator=(const DBitSet& bs);
    // 把 (m_value, m_start, m_end) 打包成单个 UInt64 (序列化).
    DUInt64 ToUInt64() const;
    // 从 UInt64 反序列化.
    DVoid FromUInt64(DUInt64 value);

public:
    // 清零 (value=start=end=0).
    DVoid Reset();
    // 重置三个字段.
    DVoid Set(DUInt32 nInit, DUInt32 nStart, DUInt32 nEnd);
    DUInt32 GetValue() const;
    DUInt32 GetStart() const;
    DUInt32 GetEnd() const;
    // 有效位数 = end - start.
    DUInt32 GetLen() const;
    // 调试 dump (返字符串).
    DStringA GetDumpString() const;
    // 调试 dump (打印 stdout).
    DVoid Dump() const;
    // 字节估算 (实例占内存大小).
    DUInt32 Cost() const;

public:
    // 得到 0001111000 这样的, 有效位为 1. 用于按位 AND 提取有效段.
    DUInt32 GetMask() const;
    // 得到 与上掩码的值. value & mask.
    DUInt32 GetMaskValue() const;
    // 得到最后的值. (value & mask) >> start, 即把有效段右对齐.
    DUInt32 GetFinalValue() const;

public:
    // 对单个bit进行操作 (nPos 是绝对位位置).
    DBool SetBit(DUInt32 nPos);
    DBool ClearBit(DUInt32 nPos);
    DBool TestBit(DUInt32 nPos) const;

public:
    // 两头添加 — 从整体左边/右边推入 bit 或 byte. 满 32 bit 返 false.

    // 整体左移 1 位, 末尾加 1 (实际新位加在高端).
    DBool AddTrue();        // 从整体的左边加
    DBool AddFalse();       // 从整体的左边加
    DBool AddBit(DBool bit);
    DBool AddTrueToTail();  // 从整体的右边加（左移一位后，末尾加1）
    DBool AddFalseToTail();
    DBool AddBitToTail(DBool bit);
    DBool AddBitsToTail(DUInt32 val, DUInt32 nBits);

    // 加 8 位.
    DBool AddByte(DUInt8 byte);
    DBool AddByteToTail(DUInt8 byte);
    DBool AddBytesToTail(const DUInt8* pBytes, DUInt32 nBytes);

    // 擦除头部 (低位 m_start 侧) nBits 位.
    DBool EraseHead(DUInt32 nBits = 1);

    // 比特序反转 — bit0 ↔ bit7 (8-bit 内) / bit0 ↔ bitN (BitSet 长度内).
    DVoid SwapBitOrder();
    static DBitSet SwapBitOrder(DBitSet bs);
    static DUInt8 SwapBitOrder(DUInt8 byte);

    // 两头对齐 — 让有效段贴 0 位 / 贴 31 位.
    DVoid RightAlign();
    DVoid LeftAlign();

public:
    // 读出 1 位 (从 tail 或 head). 推进 start/end.
    DBool ReadBit(DBool fromTail = true);

    // 读到 start>=end 就结束了.
    DBool IsFinish() const;

private:
    DUInt32 m_value;
    DUInt16 m_start;
    DUInt16 m_end;
};


// Little-Endian: least-significant byte first
// Big-Endian: most-significant byte first

// 这里对比一下目前遇到的 4 种格式
//          字节序            位序       跨越边界时哪个大
// Deflate  Little-Endian  从bit0开始    second-byte
// Jpeg     Big-Endian     从bit7开始    first-byte
// PNG      Big-Endian     从bit0开始    second-byte
// GIF      Little-Endian  从bit0开始    second-byte

enum DBSMode
{
    // DBSMode 不关心字节序, 只关心位序+跨越边界时哪个大
    // Suppose BitSet = [7 6 5 4 3 2 1 0][15 14 13 12 11 10 9 8]
    // DUInt8 buf[2] = { 0b00011101, 0b01100011 };
    // 一次读3位，则有如下4种情况
    // 1. 000 111 010 [7 6 5] [4 3 2] [1 0 15] [14 13 12] DBSMODE_START_BIT7_FIRST_MOST     从左到右，不断地读，加在尾部 for Jpeg
    // 2. 000 111 001 [7 6 5] [4 3 2] [15 1 0] [14 13 12] DBSMODE_START_BIT7_SECOND_MOST    从左往右，跨越边界时，不大好处理，实际没遇到
    // 3. 101 011 001 [2 1 0] [5 4 3] [7 6 8] [11 10 9] DBSMODE_START_BIT0_FIRST_MOST       从右往左，跨越边界时，不大好处理，实际没遇到
    // 4. 101 011 100 [2 1 0] [5 4 3] [8 7 6] [11 10 9] DBSMODE_START_BIT0_SECOND_MOST      从右往左，不断地读，加在头部 for Deflate,PNG,GIF
    // 一次读10位，则有如下4种情况
    // 1. 0001110101 [7 6 5 4 3 2 1 0 15 14]
    // 2. 0100011101 [15 14 7 6 5 4 3 2 1 0]
    // 3. 0001110111 [7 6 5 4 3 2 1 0 9 8]
    // 4. 1100011101 [9 8 7 6 5 4 3 2 1 0]

    DBSMODE_START_BIT7_FIRST_MOST = 0,   // [7 6 5 4 3 2 1 0 15 14] for Jpeg
    DBSMODE_START_BIT7_SECOND_MOST = 1,  // [15 14 7 6 5 4 3 2 1 0]
    DBSMODE_START_BIT0_FIRST_MOST = 2,   // [7 6 5 4 3 2 1 0 9 8]
    DBSMODE_START_BIT0_SECOND_MOST = 3,  // [9 8 7 6 5 4 3 2 1 0] for Deflate,PNG,GIF
};

// ----------------------------------------------------------------------------
// DBitStream — 任意长度位流的读写.
//
// 作用: 比 DBitSet (32 位上限) 更大, 跨字节边界. 给图像 / 压缩 (Huffman / LZ)
//   / 协议 (RTMP / WebRTC) 的位级编解码用.
// 实现: 内部 m_buf 存字节, m_start/m_end 是 *bit* offset. DBSMode 控制
//   位序+字节序映射 (4 种, 对应 Deflate/JPEG/PNG/GIF).
// 例 (Huffman 解码风格):
//   DBitStream bs(buf);
//   bs.SetMode(DBSMODE_START_BIT0_SECOND_MOST);   // Deflate
//   DBool b;
//   while (!bs.IsFinish()) {
//       bs.ReadBit(&b);
//       // process b
//   }
// ----------------------------------------------------------------------------
class DAPI DBitStream
{
public:
    // 分配 bufSize 字节的空流 (写模式起点).
    DBitStream(DUInt32 bufSize);
    // 绑定到现有 DBuffer (共享引用计数; 读模式, 也可以接着写 —— 写时复制, 不会改到原 DBuffer).
    DBitStream(const DBuffer& buf);
    // 绑定到 buffer 的 [start, end) bit 子段.
    DBitStream(const DBuffer& buf, DUInt32 start, DUInt32 end);
    // 拷贝构造与拷贝赋值.
    DBitStream(const DBitStream& bs);
    DBitStream& operator=(const DBitStream& bs);
    ~DBitStream();

public:
    // 底层 byte buffer 访问. 不要改 cursor 字段, 否则 stream 状态错乱.
    DBuffer GetBuffer() const;
    DVoid SetBuffer(const DBuffer& buf);
    // 起始 bit offset (read 读 cursor).
    DUInt32 GetStart() const;
    DVoid SetStart(DUInt32 start);
    // 结束 bit offset (write 写 cursor + 总长).
    DUInt32 GetEnd() const;
    DVoid SetEnd(DUInt32 end);
    // 倒回开头重读整块: start = 0, end = 整块 buffer 的 bit 数 (读模式)。要从头重写, Reset 之后再 SetEnd(0)。
    DVoid Reset();
    // 当前位序模式 (DBSMode).
    DUInt32 GetMode() const;
    DVoid SetMode(DUInt32 mode);
    DStringA GetDumpString() const;
    DVoid Dump() const;
    DUInt32 Cost() const;

public:
    // 当前 m_end - m_start 的长度, 单位是 bit.
    DUInt32 GetBitLen() const;
    DUInt32 BitsLeft() const
    {
        return GetBitLen();
    }

public:
    // 读方法
    // peek 当前 bit, 不推进 cursor.
    DBool CurrentBit(DBool* bRes) const;
    // 读 1 位 + 推进. 成功返 true, 流末尾返 false.
    DBool ReadBit(DBool* bRes);
    // peek 下一个 bit (m_start + 1), 不推进 cursor; 剩余不足 2 位时返 false.
    DBool NextBit(DBool* bRes) const;

    // 一次读 len 位 (0~32). 写到 *bs. 剩余位不足时返 false 且保证游标与 *bs 完全不变 (原子失败).
    DBool ReadBits(DUInt32 len, DBitSet* bs);
    // 直接读 nBits 位 (0~32) 为无符号 DUInt32, 无符号位歧义; 失败时游标与 *out 不变.
    DBool ReadBitsU32(DInt32 nBits, DUInt32* out);
    // peek len 位, 不推进; 失败时 *bs 不变.
    DBool NextBits(DUInt32 len, DBitSet* bs) const;
    // 推进 len 位, 不读取.
    DBool SkipBits(DUInt32 len);
    // 推进 cursor 到下个 byte 边界 (用于 byte-aligned 后段).
    DBool SkipToNextByte();
    // start >= end 时返 true (流读完).
    DBool IsFinish() const;

    // 0 阶无符号/有符号指数哥伦布码 (ITU-T H.264 / H.265 / AV1).
    // 前导 0 超过 32 位或数值溢出 32 位时原子失败 (游标复位到调用前位置) 并返 false.
    DBool ReadUE(DUInt32* out);
    DBool ReadSE(DInt32* out);
    DBool WriteUE(DUInt32 val);
    DBool WriteSE(DInt32 val);

public:
    // 写方法 — 都返 false 当 buffer 不够大.

    // 写 1 bit. bFromBit0=true 表示从字节 bit0 起放置 (PNG/Deflate 模式).
    // 写 0 也会把那一位清掉 —— 不依赖 buffer 预先清零 (SetBuffer / 构造挂上来的现成内容也写得对)。
    DBool AddBit(DBool bit, DBool bFromBit0 = true);

    // 写 bs 内的有效位.
    DBool AddBitSet(DBitSet bs, DBool bFromBit0 = true);

    // 写 intVal, 自动用最少 bit 数 (= floor(log2(intVal))+1).
    DBool AddVarInt(DUInt32 intVal, DBool bFromBit0 = true);

    // 写 intVal, 固定 intLen 位 (高位 0 补齐).
    DBool AddFixInt(DUInt32 intVal, DUInt32 intLen, DBool bFromBit0 = true);

    // 把 m_end 推到下个字节边界。只推进, 不改跳过的那几位 —— 挂的是没清零的 buffer 时它们保留原值;
    // 要真补 0, 先按自己的位序 AddBit(false, ...) 补齐 (这里不知道调用方的位序, 猜错会清掉已写的位)。
    DBool SyncNextByte();

    // 先 sync 到字节边界, 再写一个字节. 给图片/容器的 byte-aligned 段用.
    DBool AddUInt8(DByte c);

    // 按当前 m_mode 写入的便捷接口 (空间不足时原子返 false).
    DBool WriteBit(DBool bit);
    DBool WriteBits(DUInt32 val, DInt32 nBits);
    DBool WriteByte(DByte b);
    DBool WriteBytes(const DVoid* pData, DUInt32 len);
    DBool AlignToByte();

    // LZ77 风格的 back-reference: 在当前位置插入 "前 dist 字节起的 len 字节".
    // 用于 Deflate 的 length/distance code 展开.
    DBool AddDup(DUInt32 dist, DUInt32 len);

    // 写 len 个 '?' 字节 (占位).
    DBool AddNullByte(DUInt32 len);

    // 拿到最终 buffer (已对齐到字节). 调用后 stream 状态保留.
    DBuffer Finish();

private:
    DBool PeekBitAt(DUInt32 pos, DBool* bRes) const;
    DBool PeekBitsInternal(DUInt32 pos, DUInt32 len, DBitSet* bset) const;

    DBuffer m_buf;
    DUInt32 m_start;
    DUInt32 m_end;
    DUInt32 m_mode;
};
