//
//  DDBus.h
//
//  D-Bus (freedesktop.org, Linux 桌面的进程间通信总线) 客户端: 线格式编解码 + 同步连接。全自研, 不链 libdbus /
//  GLib。给 DreamUI 的 Linux 托盘 (StatusNotifierItem)、桌面通知 (org.freedesktop.Notifications)、以后直连 ibus 用。
//
//  === 线格式 (D-Bus Specification 0.43, "Message Protocol") ===
//    消息 = 头 + 体。头: 字节序 ('l' 小端 / 'B' 大端)、类型、标志、协议版本 1、体长 u32、序号 u32、
//           头字段数组 a(yv) (PATH / INTERFACE / MEMBER / ERROR_NAME / REPLY_SERIAL / DESTINATION / SENDER /
//           SIGNATURE / UNIX_FDS), 然后补齐到 8 字节边界, 接体。
//    体按 SIGNATURE 头字段编排, 每个值按自己的类型对齐 (**相对消息开头**; 头补齐到 8, 所以相对体开头也一样):
//      y byte(1)  b boolean(4, u32 0/1)  n/q int16/uint16(2)  i/u int32/uint32(4)  x/t int64/uint64(8)
//      d double(8)  s string / o object path (4: u32 长度 + UTF-8 + '\0')  g signature (1: u8 长度 + 串 + '\0')
//      a 数组 (4: u32 字节数, 再按元素对齐补齐 —— 补齐不计入字节数)  (…) struct / {kv} dict entry (8)
//      v variant (1: 签名 g + 值)   h unix fd (4, 不支持: 我们不在消息里传 fd)
//    上限: 签名 255 字节、数组 64 MiB、消息 128 MiB、容器嵌套 64 层 (数组 32 + struct 32)。
//
//  === 认证 (SASL) ===
//    连上后先发一个 '\0' 字节, 再 "AUTH EXTERNAL\r\n" 不带 uid —— 服务端回 "DATA", 我们回空 "DATA", 服务端按
//    socket 的对端凭据 (SO_PEERCRED) 认人, 回 "OK <guid>"; 然后 "BEGIN" 进入二进制协议。不带 uid 的好处是不用
//    平台调用 (getuid), 这一层保持平台中立。
//
//  === 分层 ===
//    DDBusWriter / DDBusReader —— 纯编解码 (sans-IO), 各平台都编、可单测。
//    DDBusMessage —— 整条消息的编码 / 解码。
//    DDBusConnection —— 连 unix:path=… / unix:abstract=… 地址 (AF_UNIX 流 socket, 走 DNetAPI) 的同步客户端:
//      认证、Hello、发消息、带超时等回复 (等的时候收到的别的消息排队)、非阻塞读 (配 GetSocket 放进调用方自己的
//      事件循环)。unix:abstract= (老 dbus-launch 默认给) 转成 "@…" 走 DSockAddr::Unix 的 Linux 抽象命名空间。
//
//  线程: 一个连接一个线程用, 不加锁。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"
#include "Base/DAPI.h"  // DSocket


#define DDBUS_MSG_INVALID 0
#define DDBUS_MSG_METHOD_CALL 1
#define DDBUS_MSG_METHOD_RETURN 2
#define DDBUS_MSG_ERROR 3
#define DDBUS_MSG_SIGNAL 4

#define DDBUS_FLAG_NO_REPLY_EXPECTED 0x1
#define DDBUS_FLAG_NO_AUTO_START 0x2

// RequestName 的 flags / 结果 (org.freedesktop.DBus.RequestName)
#define DDBUS_NAME_FLAG_ALLOW_REPLACEMENT 0x1
#define DDBUS_NAME_FLAG_REPLACE_EXISTING 0x2
#define DDBUS_NAME_FLAG_DO_NOT_QUEUE 0x4
#define DDBUS_NAME_PRIMARY_OWNER 1
#define DDBUS_NAME_IN_QUEUE 2
#define DDBUS_NAME_EXISTS 3
#define DDBUS_NAME_ALREADY_OWNER 4


// ---------------------------------------------------------------------------------------------------------------
// 体编码。按调用顺序写值, 顶层值的类型码自动拼成签名 (Signature())。数组 / variant 里的值不进顶层签名 ——
// 它们的类型由 BeginArray / BeginVariant 的参数给出, 调用方要保证写进去的值跟它一致 (不校验)。
// 出错 (容器没配对、嵌套太深、数组超 64 MiB) 后 Ok() 为 false, 之后的写入被忽略。
//
//   DDBusWriter w;
//   w.String("hello");
//   w.BeginArray("{sv}");
//     w.BeginDictEntry(); w.String("k"); w.BeginVariant("i"); w.Int32(7); w.EndVariant(); w.EndDictEntry();
//   w.EndArray();
//   // w.Signature() == "sa{sv}"
// ---------------------------------------------------------------------------------------------------------------
class DAPI DDBusWriter
{
public:
    DDBusWriter();
    ~DDBusWriter();
    DDBusWriter(DDBusWriter&& other) noexcept;
    DDBusWriter& operator=(DDBusWriter&& other) noexcept;
    DVoid Swap(DDBusWriter& other) noexcept;
    DVoid Reset();

    DVoid Byte(DUInt8 v);
    DVoid Bool(DBool v);
    DVoid Int16(DInt16 v);
    DVoid UInt16(DUInt16 v);
    DVoid Int32(DInt32 v);
    DVoid UInt32(DUInt32 v);
    DVoid Int64(DInt64 v);
    DVoid UInt64(DUInt64 v);
    DVoid Double(DDouble v);
    DVoid String(const DStringA& s);
    DVoid ObjectPath(const DStringA& s);
    DVoid Signature(const DStringA& s);  // 写一个类型为 g 的值 (跟下面取签名的 Signature() 不同)

    DVoid BeginArray(DCStr elemSig);  // elemSig: 元素的完整类型, 如 "s" / "{sv}" / "(iiay)"
    DVoid EndArray();
    DVoid BeginStruct();
    DVoid EndStruct();
    DVoid BeginDictEntry();
    DVoid EndDictEntry();
    DVoid BeginVariant(DCStr sig);  // sig: 值的完整类型 (单个)
    DVoid EndVariant();

    // 按 n 字节对齐补 0 (头编码用: 头字段数组后补到 8)
    DVoid Align(DUInt32 n);

    DBool Ok() const
    {
        return m_ok;
    }
    DStringA Signature() const
    {
        return m_sig;
    }  // 顶层值拼出的签名
    const DByte* Data() const;
    DUInt32 Size() const
    {
        return m_len;
    }
    DBuffer ToBuffer() const;

private:
    DVoid _Put(const DByte* p, DUInt32 n);
    DVoid _Pad(DUInt32 align);
    DVoid _Sig(DChar c);
    DBool _Room(DUInt32 n);

    enum
    {
        kMaxDepth = 64
    };
    struct Frame
    {
        DChar kind;      // 'a' 数组 / '(' struct / '{' dict entry / 'v' variant
        DUInt32 lenPos;  // 数组: 长度字段的位置
        DUInt32 start;   // 数组: 元素开始的位置 (补齐之后)
    };
    DByte* m_data;
    DUInt32 m_len;
    DUInt32 m_cap;
    DStringA m_sig;
    Frame m_stack[kMaxDepth];
    DInt32 m_depth;
    DInt32 m_quiet;  // >0: 在数组 / variant 里, 值不进顶层签名
    DBool m_ok;

    D_DISALLOW_COPY_AND_ASSIGN(DDBusWriter);
};


// ---------------------------------------------------------------------------------------------------------------
// 体解码。按签名逐个读; 类型不对 / 越界 / 格式坏了返 false, 且之后都返 false (Ok() 为 false)。
//
//   DDBusReader r;
//   r.Init(data, len, "sa{sv}", false);
//   DStringA s; r.String(&s);
//   r.EnterArray();
//   while (r.PeekType() != 0) { r.EnterDictEntry(); ... r.Leave(); }
//   r.Leave();
//
// PeekType(): 当前位置的类型码 ('s' / 'a' / '(' / '{' / 'v' …), 当前容器读完了返 0。
// Leave(): 离开当前容器; 容器里没读完的值会被跳过。Skip(): 跳过当前位置的一个完整值 (不认识的字段用)。
// ---------------------------------------------------------------------------------------------------------------
class DAPI DDBusReader
{
public:
    DDBusReader();
    ~DDBusReader();
    DDBusReader(DDBusReader&& other) noexcept;
    DDBusReader& operator=(DDBusReader&& other) noexcept;
    DVoid Swap(DDBusReader& other) noexcept;
    // data 从消息开头算的对齐基准: base = data 在消息里的偏移 (体: 头长; 头: 0)。data / sig 要在读完前一直有效。
    DVoid Init(const DByte* data, DUInt32 len, DCStr sig, DBool bigEndian, DUInt32 base = 0);

    DChar PeekType() const;
    DBool Ok() const
    {
        return m_ok;
    }
    DUInt32 Offset() const
    {
        return m_pos;
    }  // 已读到的位置 (相对 data)

    DBool Byte(DUInt8* v);
    DBool Bool(DBool* v);
    DBool Int16(DInt16* v);
    DBool UInt16(DUInt16* v);
    DBool Int32(DInt32* v);
    DBool UInt32(DUInt32* v);
    DBool Int64(DInt64* v);
    DBool UInt64(DUInt64* v);
    DBool Double(DDouble* v);
    DBool String(DStringA* v);
    DBool ObjectPath(DStringA* v);
    DBool Signature(DStringA* v);

    DBool EnterArray();
    DBool EnterStruct();
    DBool EnterDictEntry();
    DBool EnterVariant(DStringA* sig = NULL);  // sig 可取 variant 里值的类型
    DBool Leave();
    DBool Skip();

    // 当前容器是数组时, 数组元素的签名 (如 "{sv}"); 否则空
    DStringA ArrayElementSig() const;

private:
    DBool _Basic(DChar code, DUInt32 size, DByte* out);
    DBool _Str(DChar code, DStringA* v);
    DBool _Align(DUInt32 n);
    DVoid _Advance(DInt32 sigChars);
    DBool _Fail();

    enum
    {
        kMaxDepth = 64
    };
    struct Frame
    {
        const char* sig;     // 当前读到的签名位置
        const char* sigEnd;  // 这一层签名的结尾
        const char* elem;    // 数组: 元素签名开头 (读完一个元素回到这里); 否则 NULL
        DUInt32 arrayEnd;    // 数组: 数据结尾 (相对 data)
        DChar kind;          // 0 顶层 / 'a' / '(' / '{' / 'v'
        char vsig[256];      // variant: 它自带的签名 (sig / sigEnd 指进这里)
    };
    const DByte* m_data;
    DUInt32 m_len;
    DUInt32 m_pos;
    DUInt32 m_base;
    DBool m_be;
    DBool m_ok;
    Frame* m_stack;  // kMaxDepth 个, 堆上 (每个 Frame 带 256 字节 variant 签名)
    DInt32 m_depth;

    D_DISALLOW_COPY_AND_ASSIGN(DDBusReader);
};


// ---------------------------------------------------------------------------------------------------------------
// 整条消息。发: 填头字段 + 用 DDBusWriter 写体, SetBody, 交给 DDBusConnection::Send (它给序号) 或 Encode。
// 收: Decode 出头字段 + 体, BodyReader 读体。
// ---------------------------------------------------------------------------------------------------------------
class DAPI DDBusMessage
{
public:
    DDBusMessage();
    DDBusMessage(const DDBusMessage& other);
    DDBusMessage& operator=(const DDBusMessage& other);
    DDBusMessage(DDBusMessage&& other) noexcept;
    DDBusMessage& operator=(DDBusMessage&& other) noexcept;
    DVoid Swap(DDBusMessage& other) noexcept;

    DUInt8 type;          // DDBUS_MSG_*
    DUInt8 flags;         // DDBUS_FLAG_*
    DUInt32 serial;       // 发送方给的序号 (非 0)
    DUInt32 replySerial;  // METHOD_RETURN / ERROR: 回的是哪条
    DStringA path;
    DStringA iface;
    DStringA member;
    DStringA errorName;
    DStringA destination;
    DStringA sender;
    DStringA signature;  // 体的签名
    DBuffer body;        // 编好的体
    DBool bigEndian;     // 收到的消息的字节序 (发出去的一律小端)
    DUInt32 bodyOffset;  // 收到的消息: 体在整条消息里的偏移 (对齐基准)

    // 常用构造
    static DDBusMessage MethodCall(DCStr destination, DCStr path, DCStr iface, DCStr member);
    static DDBusMessage Signal(DCStr path, DCStr iface, DCStr member);
    static DDBusMessage MethodReturn(const DDBusMessage& call);
    static DDBusMessage Error(const DDBusMessage& call, DCStr errorName, DCStr text);

    DBool SetBody(const DDBusWriter& w);  // 体 + 签名; w 出过错返 false (体清空)
    DVoid BodyReader(DDBusReader* r) const;

    // 编码成线格式 (小端)。头字段缺了该有的 (METHOD_CALL 要 path + member, SIGNAL 要 path + iface + member,
    // RETURN / ERROR 要 replySerial, ERROR 要 errorName) 或 serial 为 0 返 false。
    DBool Encode(DBuffer* out) const;

    // 线格式里一条完整消息要多少字节: 前 16 字节不够返 0, 格式坏了返 -1 (字节序 / 版本 / 超长)。
    static DInt32 MessageLength(const DByte* data, DUInt32 len);
    // 解码一条完整消息 (len 正好是 MessageLength 给的长度)。格式坏了返 false。
    static DBool Decode(const DByte* data, DUInt32 len, DDBusMessage* out);

    // 签名是否合法 (类型码认得、括号配对、数组有元素类型、dict entry 只在数组里且是 {基本类型 任意类型}、
    // 嵌套不超限、长度 ≤ 255)。
    static DBool ValidSignature(DCStr sig);
    // 一个完整类型在 sig 里占几个字符 (sig 从这个类型开头算); 坏了返 0
    static DInt32 CompleteTypeLen(DCStr sig);
};


// ---------------------------------------------------------------------------------------------------------------
// 同步连接。
// ---------------------------------------------------------------------------------------------------------------
class DAPI DDBusConnection
{
public:
    DDBusConnection();
    ~DDBusConnection();
    DDBusConnection(DDBusConnection&& other) noexcept;
    DDBusConnection& operator=(DDBusConnection&& other) noexcept;
    DVoid Swap(DDBusConnection& other) noexcept;

    // 连会话总线 (环境变量 DBUS_SESSION_BUS_ADDRESS)。连上 + 认证 + Hello 都成才返 true。
    DBool ConnectSession(DUInt32 timeoutMs = 5000);
    // 连指定地址: "unix:path=/run/user/1000/bus[,guid=…]" 或 "unix:abstract=/tmp/dbus-xxx[,guid=…]",
    // 多个用 ';' 分开依次试。
    // hello = false: 只认证不发 Hello (点对点连接 —— 不经过 bus daemon 的服务端, 如 ibus 自己的总线也要 Hello)。
    DBool Connect(const DStringA& address, DUInt32 timeoutMs = 5000, DBool hello = true);
    DVoid Close();
    DBool IsConnected() const
    {
        return m_sock != DBadSocket;
    }

    const DStringA& GetUniqueName() const
    {
        return m_unique;
    }  // Hello 给的唯一名 ":1.42"
    const DStringA& GetServerGuid() const
    {
        return m_guid;
    }
    DSocket GetSocket() const
    {
        return m_sock;
    }  // 可读时调 Read(..., 0)
    const DStringA& GetError() const
    {
        return m_err;
    }

    // 发一条消息 (给它分配序号, 写回 msg.serial)。返序号, 0 = 失败。
    DUInt32 Send(DDBusMessage& msg);
    // 发方法调用并等回复 (METHOD_RETURN 或 ERROR 都算回复, 看 reply->type)。等的时候收到的别的消息排进队列,
    // 之后 Read 先给它们。超时 / 断线返 false。
    DBool Call(DDBusMessage& call, DDBusMessage* reply, DUInt32 timeoutMs = 5000);
    // 读一条消息: 先给排队的。返 1 读到, 0 超时 (timeoutMs = 0 即不等), -1 出错 / 断线。
    DInt32 Read(DDBusMessage* out, DUInt32 timeoutMs);

    // org.freedesktop.DBus 的几个常用方法 (都是阻塞调用)
    DBool RequestName(DCStr name, DUInt32 flags, DUInt32* result);
    DBool ReleaseName(DCStr name);
    DBool AddMatch(DCStr rule);
    DBool NameHasOwner(DCStr name, DBool* has);

    // 地址串里取出第一个 unix:path= 或 unix:abstract= 的路径 (abstract= 带 '@' 前缀; 测试 / 诊断用); 没有返空
    static DStringA ParseUnixPath(const DStringA& address);

private:
    DBool _ConnectOne(const DStringA& path, DUInt32 timeoutMs, DBool hello);
    DBool _Auth(DUInt32 timeoutMs);
    DBool _SendAll(const DByte* p, DUInt32 n);
    DInt32 _ReadMore(DUInt32 timeoutMs);     // 1 读到字节 / 0 超时 / -1 断线
    DInt32 _TakeMessage(DDBusMessage* out);  // 从接收缓冲切一条: 1 / 0 不够 / -1 坏
    DBool _Queue(const DDBusMessage& m);
    DBool _Fail(DCStr why);

    enum
    {
        kQueueMax = 64
    };
    DSocket m_sock;
    DUInt32 m_serial;
    DStringA m_unique;
    DStringA m_guid;
    DStringA m_err;
    DByte* m_rx;  // 接收缓冲 (前 m_rxLen 字节有效)
    DUInt32 m_rxLen;
    DUInt32 m_rxCap;
    DDBusMessage* m_queue[kQueueMax];
    DInt32 m_qHead;
    DInt32 m_qCount;

    D_DISALLOW_COPY_AND_ASSIGN(DDBusConnection);
};
