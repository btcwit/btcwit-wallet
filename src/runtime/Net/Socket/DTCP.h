//
//  DTCP.h
//
//  Created by BTCWit Contributors on 01/23/2018 for Dream.
//  Copyright 2017. All rights reserved.
//
//  Net 只保留同步 socket IO —— DTCPSocket / DTCPClient 的 SyncConnect/SyncSend/
//  SyncRecv (DB 客户端在用) + TCP 头编解码。原 DTCPClient 异步 Connect/Send/Recv、
//  DTCPServer、DTCPServerClient、DNetIO (走线程队列, 已死: DNetIO::Init 从不调用)
//  已删 —— 真异步走 Async 的 DAsyncTcp / Client 层。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"
#include "Base/DBuffer.h"
#include "Base/DAPI.h"  // DSockAddr
#include "Data/Serialize/DData.h"

struct DTLSClientConfig;
class DTLSSyncClient;

// DData key 编号 — 跟 DIP_DataInfo 同风格.
enum DTCP_DataInfo
{
    DTCP_UINT16_SRC_PORT = 0,
    DTCP_UINT16_DST_PORT = 1,
    DTCP_UINT32_SEQ = 2,
    DTCP_UINT32_ACK = 3,
    DTCP_UINT8_DATA_OFFSET = 4,  // 4 bits, 单位 = 4 字节 (5 = 20-byte header)
    DTCP_UINT8_FLAGS = 5,        // 6 bits: URG/ACK/PSH/RST/SYN/FIN
    DTCP_UINT16_WINDOW = 6,
    DTCP_UINT16_CHECKSUM = 7,
    DTCP_UINT16_URGENT = 8,
    DTCP_BUFFER_OPTIONS = 9,
};

// TCP flag bits (RFC 793).
enum DTCP_Flags
{
    DTCP_FLAG_FIN = 0x01,
    DTCP_FLAG_SYN = 0x02,
    DTCP_FLAG_RST = 0x04,
    DTCP_FLAG_PSH = 0x08,
    DTCP_FLAG_ACK = 0x10,
    DTCP_FLAG_URG = 0x20,
};

class DAPI DTCP
{
public:
    // 编码 20 字节固定头 (当 dataOffset>5 且有 OPTIONS 时追加 options).
    static DBuffer EncodeTCPHeader(DData* pData);
    // 解码至少 20 字节; 验证 dataOffset 边界; 失败返 nullptr.
    static DData* DecodeTCPHeader(const DBuffer& bufHead);

private:
    D_DISALLOW_ALL_DEFAULT(DTCP);
};


// Create Destroy Settings for TCP Socket
class DAPI DTCPSocket
{
public:
    DTCPSocket();
    explicit DTCPSocket(DSocket sock);
    virtual ~DTCPSocket();
    // 持有 fd 且析构会 Close: 禁拷贝 (默认拷贝 = 两个对象关同一个 fd). 2026-09.
    DTCPSocket(const DTCPSocket&) = delete;
    DTCPSocket& operator=(const DTCPSocket&) = delete;

    DTCPSocket(DTCPSocket&& other) noexcept;
    DTCPSocket& operator=(DTCPSocket&& other) noexcept;
    DVoid Swap(DTCPSocket& other) noexcept;

public:
    DBool Create(DBool bIPv6 = false);
    virtual DVoid Close();
    virtual DVoid Attach(DSocket sock);
    virtual DVoid Detach();
    DVoid Renew();
    DBool IsValid() const;
    DSocket GetSocket() const;
    DBool IsIPv6() const
    {
        return m_bIPv6;
    }

public:
    DBool Bind(const DSockAddr& addr);
    DBool Bind(DCStr strIP, DUInt16 wPort);
    DBool Bind(DUInt16 wPort, DBool bIPv6 = false);
    DBool Listen(DInt32 backlog = 128);
    DSocket Accept(DSockAddr* outPeer = nullptr);

    DBool SetNonBlocking(DBool on = true);
    DBool SetBlock();
    DBool SetNoDelay(DBool on = true);
    DBool SetKeepAlive(DBool on = true);
    DBool SetKeepAliveParams(DInt32 idleSec, DInt32 intervalSec, DInt32 count);
    DBool SetTimeout(DUInt32 timeoutMs);
    DBool SetSendBuf(DInt32 bytes);
    DBool SetRecvBuf(DInt32 bytes);
    DInt32 GetSendBuf() const;
    DInt32 GetRecvBuf() const;
    DBool SetLinger(DBool on, DInt32 seconds);
    DBool SetReuseAddr(DBool on = true);
    DBool Shutdown(DInt32 how = 2);
    DBool ShutdownBoth();
    DInt32 GetSocketError() const;

public:
    DData* GetLocalInfo();
    DData* GetRemoteInfo();

public:
    DSocket m_sock;
    DBool m_bIPv6;
};


// 同步 TCP 客户端: connect/send/recv 阻塞 wrapper (DB 客户端 Redis/MySQL/... 在用)。
class DAPI DTCPClient : public DTCPSocket
{
public:
    DTCPClient();
    ~DTCPClient();

    DTCPClient(DTCPClient&& other) noexcept;
    DTCPClient& operator=(DTCPClient&& other) noexcept;
    DVoid Swap(DTCPClient& other) noexcept;
    DVoid Close() override;
    DVoid Attach(DSocket sock) override;
    DVoid Detach() override;

public:
    // TLS 配置与原位 STARTTLS 升级 (默认关闭 = 明文, 零额外分配; 开启后 SyncConnect 自动握手 TLS 1.3/1.2)
    DVoid SetTLSConfig(const DTLSClientConfig& cfg);
    DVoid ClearTLS();
    DBool IsTLSEnabled() const;
    DBool IsTLSActive() const;
    DBool IsTLSStartTls() const;
    DBool ShouldFallbackToTls12() const;
    DStringA GetTLSError() const;
    // 在已连接的明文 socket 上原位升级 TLS (供 Postgres/MySQL/NATS 等 STARTTLS 协议使用)。
    DBool StartTLS(const char* sniHost = nullptr, DUInt32 timeoutMs = 10000);
    // 在已连接的明文 socket 上原位升级 TLS 1.2 (带 TLS_FALLBACK_SCSV, 供 STARTTLS 对端仅支持 TLS 1.2 时重连回落)。
    DBool StartTLS12(const char* sniHost = nullptr, DUInt32 timeoutMs = 10000);

public:
    // block (synchronous) method wrappers
    DBool SyncConnect(DCStr strIP, DUInt16 wPort);
    DBool SyncConnect(const DStringA& strHost, DUInt16 wPort);
    // DNS-capable + send/recv timeout variant. Lazy-inits DNet (WSAStartup
    // on Win). Pass timeoutMs=0 to skip the SO_*TIMEO setsockopts.
    DBool SyncConnect(const DStringA& strHost, DUInt16 wPort, DUInt32 timeoutMs,
                      const volatile DBool* cancelFlag = nullptr);
    // 仅建明文 TCP 连接 (即使已配 TLS 也不自动握手, 供 STARTTLS 协议先发协商包再调 StartTLS)。
    DBool SyncConnectPlain(const DStringA& strHost, DUInt16 wPort, DUInt32 timeoutMs = 0,
                           const volatile DBool* cancelFlag = nullptr);
    DBool SyncSend(const DBuffer& buf);
    DBool SyncSend(const DByte* buf, DUInt32 len);
    DBool SyncSend(const DStringA& str);
    DBuffer SyncRecv(DUInt32 size = 1024);
    // Single-shot recv. Returns:
    //   >0               : bytes read
    //   0                : orderly peer EOF (FIN / TLS close_notify)
    //   D_IOERR_TIMEDOUT : idle read timeout (SO_RCVTIMEO expired; connection still alive!)
    //   other <0         : fatal socket/TLS error (D_IOERR_CONNRESET / D_IOERR_TLS / -1)
    DInt32 SyncRecvSome(DByte* pBuf, DUInt32 nMaxLen);
    // Reads exactly len bytes, or returns false on EOF / error.
    DBool SyncRecvAll(DByte* pBuf, DUInt32 len);

private:
    DTLSSyncClient* m_tls;
    DBool m_tlsRequired;
    DBool m_tlsStartTlsRequested;
    DBool m_hasConnected;
};
