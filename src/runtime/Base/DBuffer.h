//
//  DBuffer.h
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//
//  二进制缓冲区三件套:
//    DBuffer     — 引用计数 + COW (写时拷贝) 的字节缓冲区. UI / 网络 / 文件
//                  通用容器, 拷贝 O(1), 修改时才真正分配.
//    DGrowBuffer — 序列化 (组包) 工具. 顺序 Add 8/16/32/64-bit / float /
//                  double / string / buffer, Finish() 取最终 DBuffer.
//    DReadBuffer — 与 DGrowBuffer 配对的反序列化 (解包) 工具.
//
//  典型用法:
//    // 1. 简单缓冲
//    DBuffer b(1024);
//    b.SetAt(0, 0xAB);
//    DByte v = b.GetAt(0);  // 0xAB
//
//    // 2. Hex round-trip
//    DBuffer b2;
//    b2.InitWithHexString("DEADBEEF");
//    DStringA s = b2.ToHexString();   // "DEADBEEF"
//
//    // 3. 序列化 + 反序列化
//    DGrowBuffer gb;
//    gb.AddUInt32(42); gb.AddStringA("hello");
//    DBuffer packed = gb.Finish();
//    DReadBuffer rb(packed);
//    DUInt32 n = rb.ReadUInt32();        // 42
//    DStringA s2 = rb.ReadStringA();     // "hello"
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DList.h"
#include "Base/DError.h"

///////////////////////////////////////////////////////////////////////////////
// Classes in this file:
//
// DBuffer - 管理一块缓存
// DGrowBuffer - 用于组包
// DReadBuffer - 用于解包
//

class DStringA;
class DString;

// ----------------------------------------------------------------------------
// DBufferData — DBuffer 的隐藏 header (位于 m_pBuf 前面).
//
// 作用: 把 refcount + size 元数据放在 buffer 数据前的 prefix, 让 GetBuf()
//   返回的指针直接指向数据 (C 风格), 同时 GetData() 后退几个 byte 拿到 header.
// 布局:
//   [ nRefs(4) nAllocLength(4) | data... ]
//                              ^ m_pBuf 指这里
// ----------------------------------------------------------------------------
struct DBufferData
{
    DAtomInt32 nRefs;     // 引用计数 (-1 = Locked 单独所有权)
    DInt32 nAllocLength;  // 数据区字节数

    // buf() — 返 header 后紧跟的数据起始地址.
    DByte* buf()
    {
        return (DByte*)(this + 1);
    }
};

// ----------------------------------------------------------------------------
// DBuffer — 引用计数 + COW 的二进制缓冲区.
//
// 作用: 函数间传 buffer 的标准载体. 拷贝构造 / 赋值是 O(1) (refcount inc),
//   写操作 (SetAt 等) 会在 refcount > 1 时触发 CopyBeforeWrite 复制.
// 实现:
//   - 单字段 m_pBuf 指向数据区, header (DBufferData) 在 m_pBuf - sizeof(header)
//   - refcount 用 DAtomInt32, 多线程安全 inc/dec
//   - GetNullBuffer() 是全 0 的 sentinel, 所有 default-constructed DBuffer 共享
//   - SetAt / Zero / Xor 等写操作内部调 CopyBeforeWrite 确保 unique 后再写
// 线程契约: 不同实例可跨线程共享数据、复制、赋值和查询引用计数; 各自写入时 COW。
//   同一实例的修改与其它访问需要调用方同步。LockBuffer 是独占数据标记, 不是线程锁。
// 注意: Attach / LockBuffer / UnlockBuffer 接 raw 指针, 调用方要确保 layout
//   匹配 DBufferData prefix, 否则析构会破坏堆.
// ----------------------------------------------------------------------------
class DAPI DBuffer
{
public:
    // 默认构造 — 指向 sentinel null buffer (GetSize=0, no alloc).
    DBuffer();
    // 分配 nSize 字节并清零. (历史注释称 "内容未初始化" 与实现不符 — 实现
    // 自始至终 Zero(), 大量调用方已依赖零初始化, 故文档对齐实现.)
    explicit DBuffer(DUInt32 nSize);
    // 分配 nSize 字节, bZeroInit=false 跳过清零 — 给"分配后立即全量覆盖"的
    // 热路径用 (DGrowBuffer 组包 / Finish 拼接等), 省一次大 memset.
    DBuffer(DUInt32 nSize, DBool bZeroInit);
    // 从外部 buffer 拷贝 size 字节. pBuf 可以是栈/heap, 拷贝完互不依赖.
    DBuffer(const DVoid* pBuf, DUInt32 size);
    // 析构 — refcount 减 1, 归零时 free 数据区.
    ~DBuffer();
    // 重置内部状态到 null sentinel (不 free, refcount 不动).
    DVoid Init();

public:
    // 拷贝构造 — refcount inc, O(1). 与 src 共享底层 buffer.
    DBuffer(const DBuffer& buffer);
    // Move 构造 — 接管 src 的 buffer, src 重置到 null. noexcept 让 std container 用 move.
    DBuffer(DBuffer&& buffer) noexcept;  // C++11 move ctor
    // 赋值 — 先 release this, 再 inc src refcount.
    DBuffer& operator=(const DBuffer& bufSrc);
    // Move 赋值 — swap 风格 (this/src 内部指针交换).
    DBuffer& operator=(DBuffer&& bufSrc) noexcept;

public:
    // 把 buffer 变成恰好 nLen 字节 (GetSize()==nLen), 原内容保留 min(旧长, nLen) 字节, 新增部分未初始化.
    // 典型用法: Reserve(n) 后经 GetBuf() 直接写, 再 Truncate(实际写入). 返成功 / 失败 (nLen 非法或 OOM).
    DBool Reserve(DInt32 nLen);
    // 返子串 buffer (新分配, [start, end) 字节).
    // 例: DBuffer sub = b.GetSub(2, 6);  // 4-byte 区段
    DBuffer GetSub(DInt32 start, DInt32 end) const;
    // 截断到前 n 字节. 独占 (nRefs==1) 时 O(1) 原地改长度字段不拷贝 (分配的
    // 余量保留到 buffer 释放, 解码器临时输出可接受); 共享时退化为 GetSub 拷贝.
    // n >= 当前长度时 no-op. 给解码器收尾 "out = out.GetSub(0, written)" 模式
    // 提速 — 那会把多 MB 输出整段再拷一遍.
    DVoid Truncate(DUInt32 n);
    // 用 pBuf 的 len 字节覆盖 [start, start+len). 触发 COW.
    DVoid SetSub(DInt32 start, const DByte* pBuf, DUInt32 len);
    // 尾部追加字节 — 独占/Locked 时原地 DREALLOC, 共享时 COW 一次分配拼接; OOM 返 false 且原内容不变.
    DBool Append(const DVoid* pData, DInt32 nLen);
    DBool Append(const DBuffer& other);
    DBool AppendByte(DByte b);

public:
    // --- Hex 编码族 (Base16, 大写) ---

    // 从 "DEADBEEF" 风格字符串解析到 buffer. 奇长度 / 非法字符返 false.
    DBool InitWithHexString(DCStr str);
    DBool InitWithHexString(const DStringA& str);
    // buffer → "DEADBEEF". maxlen=0 表示不限制, >0 只转前 maxlen 个**字节** (输出 2*maxlen 个字符; 台账 §5.3 之前
    // 这里写成 "字符", 不对)。
    DStringA ToHexString(DUInt32 maxlen = 0) const;
    // hex dump 形式 — 每 width 字节加换行. 调试 / log 用.
    // 例: ToHexList(4) → "AB CD EF 01\nFE DC BA 98"
    DStringA ToHexList(DUInt32 width = 16) const;
    // 别名: 等同 InitWithHexString.
    DBool HexToBuffer(DCStr hexStr);
    // 静态校验 — 不分配 buffer 也能判 hex 串合法. reason 输出具体错因.
    static DBool IsValidHexStr(DCStr hexStr, DErrorCode* reason = NULL);
    // 把 buffer 内容当 ASCII string 返回 (字节 → 字符直接映射, 不解码).
    DStringA ToStringA() const;
    // 把前 4 字节当网络序 uint32 解 (big-endian).
    DUInt32 ToUInt32() const;  // Net-Order

    // --- Base64 族 (RFC 4648 §4 标准 + §5 URL-Safe) ---

    // 从 base64 字符串单趟解析到 buffer (跳过空白 \r\n\t , 兼容 +/ 与 URL-safe -_).
    DBool InitWithBase64String(DCStr str);
    DBool InitWithBase64String(const DStringA& str);
    // URL-safe Base64 解码 (兼容无 '=' padding 及空串 "").
    DBool InitWithBase64UrlString(DCStr str);
    DBool InitWithBase64UrlString(const DStringA& str);
    // buffer → 标准 base64 字符串 (+/ 带 '=').
    DStringA ToBase64String() const;
    // buffer → URL-safe base64 字符串 (-_ 默认无 '=' padding, bPad=true 时补 '=').
    DStringA ToBase64UrlString(DBool bPad = false) const;
    // 静态合法性检查.
    static DBool IsValidBase64Str(DCStr base64Str, DErrorCode* reason = NULL);
    // 算 base64 字符串解码后会有多少字节 (用于预分配).
    static DUInt32 GetBase64BufSize(DCStr base64Str);

public:
    // 当前 refcount (调试用). >1 表示有共享。**-1 表示处于 LockBuffer 的独占态** —— 所以返回的是有符号数,
    // 别把它当计数直接比大小 (2026-09 Base review §2.10 改: 原来返 DUInt32)。
    // 原子快照, 返回后可能立即变化; 不能用它替代访问同步。
    DInt32 GetRefCount() const;
    // 数据区首地址. 修改不触发 COW, 写共享数据是 UB; 必要时先 LockBuffer.
    // 注意: **不能用 GetBuf() == NULL 判断分配是否成功**. 按长度构造的 DBuffer 分配失败时,
    // m_pBuf 仍指向进程共享的那块**只读**空哨兵 (不是 NULL), 于是这种检查永远不成立, 后面照常
    // 往里写 → 写只读页直接崩. 正确姿势是比长度: `DBuffer b(n); if (b.GetSize() != n) { 失败 }`
    // (失败时 GetSize() 为 0). 2026-09 在 DBmpFile 四处修过这个写法, 由 codec fuzz 在 32 位上暴露.
    DByte* GetBuf() const;
    // 数据区字节数.
    DUInt32 GetSize() const;
    // 显式 refcount inc (一般不用, 拷贝构造自动做).
    DVoid AddRef() const;  // 只动共享块的引用计数, 不改本对象的值语义 → const (const DBuffer& 参数也能共享持有)
    // 显式 refcount dec.
    DVoid Release();
    // 接管外部 raw buffer. raw 必须有 DBufferData prefix layout (不能给 plain malloc).
    DVoid Attach(DByte* pBuf);
    // 把当前 buffer 指针交出去, this 回到 null. 与 Attach 配对.
    DVoid Detach();
    // 是否 sentinel null buffer (GetSize=0 且未分配).
    DBool IsNull() const;

public:
    // 写单字节. index 越界 silent no-op (Release build) / DAssert (Debug).
    // 触发 COW 当 refcount > 1.
    DVoid SetAt(DUInt32 index, DByte v);
    // 读单字节. index 越界返 0.
    DByte GetAt(DUInt32 index) const;
    // 全 0 填充 (COW, 快速 memset).
    DVoid Zero();
    // 安全擦除并释放: 独占/最后持有者用 DSecureZero 逐字节 volatile 清零后释放; 共享(nRefs>1)仅脱离引用不拷贝敏感数据.
    DVoid SecureWipe();
    // 安全截断到 n 字节: 独占态下先对 [n..oldLen) 尾部执行 DSecureZero 再缩短长度; n==0 等价 SecureWipe().
    DVoid TruncateSecure(DUInt32 n);
    // 加密级安全随机填充 (DBaseAPI::SecureRandom); 底层失败时 fail-closed 清零缓冲, 绝不降级到伪随机 rand().
    DVoid FillWithRandom();
    DBool TryFillWithRandom();
    // 每字节 XOR mask. 简单混淆/解混淆 (不是加密).
    DVoid Xor(DByte mask);

public:
    // 字典序比较两个 buffer. 长度不等也算不同.
    DInt32 Compare(const DBuffer& buf) const;
    // == 等价 Compare == 0.
    friend inline DBool DX86_STDCALL operator==(const DBuffer& s1, const DBuffer& s2)
    {
        return (s1.Compare(s2) == 0);
    }
    friend inline DBool DX86_STDCALL operator!=(const DBuffer& s1, const DBuffer& s2)
    {
        return (s1.Compare(s2) != 0);
    }

public:
    // 锁定 — 先 COW 分离确保独占 (nRefs>1 时自动拷贝分家), 再置 refcount=-1 返可写 raw 指针; 之后必须配对 UnlockBuffer.
    // 空 buffer (默认构造 / Empty 之后) 上是 **no-op**: 它指向的是只读的全局空哨兵,
    // 往里写 refcount 会段错误; 返回值仍是那个 0 长度的指针 (2026-09 Base review §2.10)。
    DByte* LockBuffer();
    // 解锁 — refcount 恢复 1.
    DVoid UnlockBuffer();

public:
    // 当前 buffer 占内存估算 (含 header). 调试用.
    DUInt32 Cost() const;
    // 打印到 stdout (hex 格式).
    DVoid Print() const;
    // 等价 Print, 名字 alias.
    DVoid Dump() const;
    // 同 ToHexList(16) 但格式 "DBuffer:\n<hex>\n".
    DStringA GetDumpString() const;

public:
    // 静态析构 — refcount-=1, 归零时 free pData (含 header).
    static DVoid DX86_STDCALL Release(DBufferData* pData);
    // 全局 sentinel null buffer (refcount=∞, never freed). 默认构造都指向它.
    static const DBuffer& DX86_STDCALL GetNullBuffer();

protected:
    DByte* m_pBuf;                 // 数据区起点 (header 在前面)
    DBufferData* GetData() const;  // 拿到 header

protected:
    // 分配 nLen 字节 + DBufferData header. 内部 helper.
    DBool AllocBuffer(DInt32 nLen);
    // src → this (释放 this 现有, 再拷贝 src).
    DVoid AssignCopy(DInt32 nSrcLen, DByte* lpszSrcData);
    // 写前分配 — 若 refcount > 1 触发 COW, 否则 in-place.
    DBool AllocBeforeWrite(DInt32 nLen);

public:
    // 显式 COW — 写前拷贝, 让 this 拥有 unique copy. 先分配拷贝、最后才放旧块 (2026-09-25 以前反过来, 并发下
    // 读已释放内存)。分配失败返回 false 并退回空哨兵 (GetSize() == 0) —— 调用方按长度判, 什么都不写。
    DBool CopyBeforeWrite();
};


// ----------------------------------------------------------------------------
// DGrowBuffer — 顺序序列化 (组包) 工具.
//
// 作用: 把多个类型化字段 (整数 / 浮点 / 字符串 / buffer) 按二进制布局顺序
//   写到一个 buffer, 最后 Finish() 拿到打包好的 DBuffer.
// 实现:
//   - 内部 m_cache 为几何扩容缓存, 写满后零节点堆开销挂入内联/动态 chunk 表.
//   - 单块快路径 Finish() 原地截断移交 m_cache (零额外分配/拷贝); 多块一次拼接返回.
//   - 字符串 / buffer 写入是 "len(4) + data" 格式, ReadStringA/ReadBuffer 对称读.
//   - AddFixBuffer / AddBytes 不写长度, 直接接原始字节 (调用方自己知道长度).
// 例:
//   DGrowBuffer gb;
//   gb.AddUInt32(42);              // 4 bytes
//   gb.AddStringA("hello");        // 4 bytes len + 5 bytes data
//   DBuffer packed = gb.Finish();  // 13 bytes total
// ----------------------------------------------------------------------------
class DAPI DGrowBuffer
{
public:
    DGrowBuffer();
    ~DGrowBuffer();

public:
    // 写 1 byte.
    DVoid AddUInt8(DUInt8 c);  // 1
    // 写 2 byte. bNetOrder=true → big-endian, false → host order.
    DVoid AddUInt16(DUInt16 s, DBool bNetOrder = false);  // 2
    // 写 4 byte.
    DVoid AddUInt32(DUInt32 i, DBool bNetOrder = false);  // 4
    // 写 8 byte.
    DVoid AddUInt64(DUInt64 l, DBool bNetOrder = false);  // 8
    // 写 4 byte IEEE-754 float.
    DVoid AddFloat(DFloat f);  // 4
    // 写 8 byte IEEE-754 double.
    DVoid AddDouble(DDouble d);  // 8
    // 写 [len(4) + UTF-8 字节] — 与 ReadStringA 对称.
    DVoid AddStringA(const DStringA& sa);  // len(4)+str
    // 写 [len(4) + UCS2 字节] — 与 ReadString 对称.
    DVoid AddString(const DString& s);  // len(4)+str
    // 写 [len(4) + buffer 字节] — 与 ReadBuffer 对称.
    DVoid AddBuffer(const DBuffer& b);  // len(4)+buf
    // 写 raw buffer 字节, 不加长度前缀. ReadFixBuffer(N) 对称读.
    DVoid AddFixBuffer(const DBuffer& b);  // buf
    // 写裸内存字节, 不加长度前缀 (免临时构造 DBuffer).
    DVoid AddBytes(const DVoid* pData, DInt32 nLen);
    // 清空已写入内容与失败状态, 保留内部缓存供下一轮组包复用.
    DVoid Reset();
    // 当前已累积的总字节数 (失败态返 0).
    DUInt32 GetSize() const;
    // 导出打包后的 DBuffer 并重置已消费分段 (之后可继续 Add 新包).
    // IsFailed() 时返回空 DBuffer —— 缺了一段的包比没有包更糟。
    DBuffer Finish();
    // 有没有哪次 Add 没装进去 (分配失败 / 单条或累计超过 2 GB)。一旦失败就一直是 true (2026-09-25 加:
    // 以前大块分配失败后照样对只读的空哨兵 AddRef, 当场崩)。
    DBool IsFailed() const;

    // Reserve: known-size pre-allocation
    DVoid Reserve(DUInt32 totalBytes);

private:
    enum
    {
        kInlineChunks = 8
    };
    DBuffer m_cache;                       // 当前活跃 chunk 缓存
    DUInt32 m_cachepos;                    // 缓存内已写位置
    DUInt32 m_totalsize;                   // 已挂入 chunk 表的累计字节
    DUInt32 m_cacheCap;                    // 下次/当前缓存目标容量 (Reserve 或几何增长)
    DByte* m_inlineChunks[kInlineChunks];  // 小包内联 chunk 槽位 (零节点堆分配)
    DByte** m_pChunks;                     // 指向 m_inlineChunks 或扩容堆数组
    DUInt32 m_chunkCount;                  // 已 flush 的 chunk 数
    DUInt32 m_chunkCap;                    // m_pChunks 容量
    DBool m_bFailed;                       // 见 IsFailed

private:
    // 确保 m_cache 至少拥有 m_cacheCap 字节可写空间.
    DBool EnsureCache();
    // 缓存满 → 把 m_cache 挂入 m_pChunks, 按需几何放大下一块容量.
    DVoid FlushCacheToList();
    // 把一块数据挂入 m_pChunks (bSteal=true 直接移交唯一引用免 AddRef, false 则 AddRef 共享).
    DBool PushChunk(DBuffer& buf, DBool bSteal = false);
    // AddStringA / AddString / AddBuffer 共用: 写 [len(4) + len 字节], 长度按 64 位算。
    DVoid AddPrefixed(const DByte* p, DInt64 len);
    // 放掉 m_pChunks 里每一块的那次引用并清空计数。
    DVoid ReleaseChunks();

    D_DISALLOW_COPY_AND_ASSIGN(DGrowBuffer)
};


// ----------------------------------------------------------------------------
// DReadBuffer — 与 DGrowBuffer 配对的反序列化 (解包) 工具.
//
// 作用: 给定 DBuffer, 顺序 ReadXxx 取出按 DGrowBuffer 格式写入的字段.
// 实现:
//   - 单 cursor m_curPos. 每次 Read* 推进 cursor.
//   - Next* 系列 peek 不推进, 用于条件分支.
//   - ReadLine / ReadToChar 适用文本场景.
// 例:
//   DReadBuffer rb(packed);
//   DUInt32 n = rb.ReadUInt32();
//   DStringA s = rb.ReadStringA();
//   while (!rb.IsFinish()) { ... }
// ----------------------------------------------------------------------------
class DAPI DReadBuffer
{
public:
    // 构造 — bind 到给定 buffer, cursor=0.
    explicit DReadBuffer(const DBuffer& b);
    ~DReadBuffer();

public:
    // 读 1 byte, cursor+=1.
    DByte ReadUInt8();
    // 读 2 byte, cursor+=2.
    DUInt16 ReadUInt16(DBool bNetOrder = false);
    // 读 4 byte, cursor+=4.
    DUInt32 ReadUInt32(DBool bNetOrder = false);
    // 读 8 byte, cursor+=8.
    DUInt64 ReadUInt64(DBool bNetOrder = false);
    // 按当前 ABI 指针字宽读 (32-bit/64-bit).
    DSizeT ReadPointer();

    // 读 4 byte float.
    DFloat ReadFloat();
    // 读 8 byte double.
    DDouble ReadDouble();
    // 读 [len(4) + bytes] — 与 AddStringA 对称.
    DStringA ReadStringA();
    // 读固定 nCount 字节当 string (不读 len 前缀).
    DStringA ReadFixStringA(DInt32 nCount);
    // 读 [len(4) + UCS2 bytes].
    DString ReadString();
    // 读固定 nWCharCount 个 wide char.
    DString ReadFixString(DInt32 nWCharCount);
    // 读 [len(4) + bytes].
    DBuffer ReadBuffer();
    // 读固定 nCount 字节 buffer.
    DBuffer ReadFixBuffer(DInt32 nCount);
    // 是否读完或已截断: cursor == GetSize, 或此前某次定长读 (ReadUInt16/32/64、
    // Read*String/Buffer、ReadLine/ReadToChar 未命中、Skip 越界) 剩余不足被拒 — 后者置
    // sticky 截断标志 (cursor 不越 EOF, Backlog 1.9), 让 while(!IsFinish()) 的
    // 解包循环对截断输入必终止 (旧版尾剩 1-3 字节时恒 false → 死循环 + 无限涨内存).
    DBool IsFinish() const;
    // 是否到达物理末尾 (cursor >= GetSize).
    DBool IsEOF() const
    {
        return m_curPos >= m_buf.GetSize();
    }
    // 是否曾因剩余字节不足而触发截断拒绝.
    DBool IsTruncated() const
    {
        return m_bTruncated;
    }
    // 读到 \r\n (含) 为止, 返一行内容. 文本协议用. 剩下的字节里没有 \r\n (含只剩 1 字节) → 返回空并置截断
    // 标志 (2026-09-25 以前只剩 1 字节时不置, while(!IsFinish()) ReadLine() 死循环)。
    DBuffer ReadLine();
    // 读到 ch 为止, **含 ch**, cursor 停在 ch 之后 (DMP4 等调用方依赖这个行为; 2026-09-25 以前这里的注释写反了)。
    // 找不到 ch → 返回空并置截断标志。
    DBuffer ReadToChar(DChar ch);
    // 推进 nCount 字节, 不读取. 0 <= nCount <= 剩余字节时返 true; nCount < 0 或越界时置 m_bTruncated 并返 false.
    DBool Skip(DInt32 nCount);

public:
    // 当前 cursor 位置.
    DUInt32 GetCurPos() const;
    DUInt32 GetOffset() const
    {
        return m_curPos;
    }
    // 底层只读数据指针与总字节长度.
    const DByte* GetData() const
    {
        return m_buf.GetBuf();
    }
    DUInt32 GetSize() const
    {
        return m_buf.GetSize();
    }
    // 返 cursor 之后的剩余 buffer (新 DBuffer, 拷贝剩余字节).
    DBuffer GetRemain() const;
    // 剩余字节数 = GetSize - cursor.
    DUInt32 GetRemainLength() const;

public:
    // Peek — 与 Read* 同语义但 *不推进 cursor*. 用于条件分支.
    DByte NextUInt8() const;
    DUInt16 NextUInt16(DBool bNetOrder = false) const;
    DUInt32 NextUInt32(DBool bNetOrder = false) const;
    DUInt64 NextUInt64(DBool bNetOrder = false) const;

private:
    DBuffer m_buf;       // 底层 buffer (refcount 共享)
    DUInt32 m_curPos;    // 读 cursor
    DBool m_bTruncated;  // sticky: 定长读剩余不足被拒过 (只置位不清, 新绑 buffer 才复位)
};
