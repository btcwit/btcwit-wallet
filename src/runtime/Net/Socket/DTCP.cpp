//
//  DTCP.cpp
//
//  Created by BTCWit Contributors on 01/23/2018 for Dream.
//  Copyright 2017. All rights reserved.
//
//  Net 只保留同步 socket IO。原异步 (DTCPClient Connect/Send/Recv、DTCPServer、
//  DTCPServerClient、DNetIO 线程队列, 已死) 已删 —— 真异步走 Async 的 DAsyncTcp。
//

#include "DTCP.h"
#include "Base/DAPI.h"  // DSockAddr / DAddrInfo / DNetAPI + DBadSocket / DSockError
#include "Base/DIOErr.h"
#include "Base/DMemAlloc.h"
#include "Base/DNew.h"
#include "Base/DStdLib.h"
#include "Net/Base/DNet.h"
#include "Net/Base/DIP.h"
#include "Net/TLS/DTLSSyncClient.h"

////////////////////////////////////////////////////////////////////////////
// DTCP — header encode / decode (RFC 793)

DBuffer DTCP::EncodeTCPHeader(DData* pData)
{
    if (pData == nullptr) return DBuffer();
    DUInt8 dataOffset = pData->GetUInt8(DTCP_UINT8_DATA_OFFSET) & 0x0F;
    if (dataOffset < 5) dataOffset = 5;

    DGrowBuffer gb;
    gb.AddUInt16(pData->GetUInt16(DTCP_UINT16_SRC_PORT), true);  // BE
    gb.AddUInt16(pData->GetUInt16(DTCP_UINT16_DST_PORT), true);
    gb.AddUInt32(pData->GetUInt32(DTCP_UINT32_SEQ), true);
    gb.AddUInt32(pData->GetUInt32(DTCP_UINT32_ACK), true);
    DUInt8 flags = pData->GetUInt8(DTCP_UINT8_FLAGS) & 0x3F;
    gb.AddUInt8((DUInt8)(dataOffset << 4));
    gb.AddUInt8(flags);
    gb.AddUInt16(pData->GetUInt16(DTCP_UINT16_WINDOW), true);
    gb.AddUInt16(pData->GetUInt16(DTCP_UINT16_CHECKSUM), true);
    gb.AddUInt16(pData->GetUInt16(DTCP_UINT16_URGENT), true);

    if (dataOffset > 5)
    {
        DBuffer opts = pData->GetBuffer(DTCP_BUFFER_OPTIONS);
        DUInt32 optLen = (dataOffset - 5) * 4;
        DUInt32 written = 0;
        if (opts.GetSize() > 0)
        {
            written = opts.GetSize() < optLen ? opts.GetSize() : optLen;
            gb.AddFixBuffer(DBuffer(opts.GetBuf(), written));
        }
        while (written < optLen)
        {
            gb.AddUInt8(0);
            written++;
        }
    }
    return gb.Finish();
}

DData* DTCP::DecodeTCPHeader(const DBuffer& bufHead)
{
    if (bufHead.GetSize() < 20) return nullptr;
    DReadBuffer rb(bufHead);
    DUInt16 srcPort = rb.ReadUInt16(true);  // BE
    DUInt16 dstPort = rb.ReadUInt16(true);
    DUInt32 seq = rb.ReadUInt32(true);
    DUInt32 ack = rb.ReadUInt32(true);
    DUInt8 b12 = rb.ReadUInt8();
    DUInt8 b13 = rb.ReadUInt8();
    DUInt8 dataOffset = (DUInt8)(b12 >> 4);
    if (dataOffset < 5) return nullptr;  // RFC 793 min header length is 20 bytes (5 words)
    DUInt32 totalHeaderLen = (DUInt32)dataOffset * 4;
    if (bufHead.GetSize() < totalHeaderLen) return nullptr;  // truncated header

    DData* pRet = DData::CreateDData(10);
    if (!pRet) return nullptr;
    pRet->AddUInt16(DTCP_UINT16_SRC_PORT, srcPort);
    pRet->AddUInt16(DTCP_UINT16_DST_PORT, dstPort);
    pRet->AddUInt32(DTCP_UINT32_SEQ, seq);
    pRet->AddUInt32(DTCP_UINT32_ACK, ack);
    pRet->AddUInt8(DTCP_UINT8_DATA_OFFSET, dataOffset);
    pRet->AddUInt8(DTCP_UINT8_FLAGS, (DUInt8)(b13 & 0x3F));
    pRet->AddUInt16(DTCP_UINT16_WINDOW, rb.ReadUInt16(true));
    pRet->AddUInt16(DTCP_UINT16_CHECKSUM, rb.ReadUInt16(true));
    pRet->AddUInt16(DTCP_UINT16_URGENT, rb.ReadUInt16(true));

    if (dataOffset > 5)
    {
        DUInt32 optLen = (dataOffset - 5) * 4;
        DBuffer opts = rb.ReadFixBuffer((DInt32)optLen);
        pRet->AddBuffer(DTCP_BUFFER_OPTIONS, opts);
    }
    return pRet;
}

////////////////////////////////////////////////////////////////////////////
// DTCPSocket

DTCPSocket::DTCPSocket() : m_sock(DBadSocket), m_bIPv6(false) {}

DTCPSocket::DTCPSocket(DSocket sock) : m_sock(sock), m_bIPv6(false) {}

DTCPSocket::~DTCPSocket()
{
    // 走 Close() 才会真正 closesocket / close (Attach 后没 Detach 就析构会漏 fd).
    Close();
}

DTCPSocket::DTCPSocket(DTCPSocket&& other) noexcept : m_sock(other.m_sock), m_bIPv6(other.m_bIPv6)
{
    other.m_sock = DBadSocket;
    other.m_bIPv6 = false;
}

DTCPSocket& DTCPSocket::operator=(DTCPSocket&& other) noexcept
{
    if (this != &other)
    {
        Close();
        m_sock = other.m_sock;
        m_bIPv6 = other.m_bIPv6;
        other.m_sock = DBadSocket;
        other.m_bIPv6 = false;
    }
    return *this;
}

DVoid DTCPSocket::Swap(DTCPSocket& other) noexcept
{
    DSocket sock = m_sock;
    m_sock = other.m_sock;
    other.m_sock = sock;

    DBool bIPv6 = m_bIPv6;
    m_bIPv6 = other.m_bIPv6;
    other.m_bIPv6 = bIPv6;
}

DBool DTCPSocket::IsValid() const
{
    return m_sock != DBadSocket;
}

DSocket DTCPSocket::GetSocket() const
{
    return m_sock;
}

DBool DTCPSocket::Create(DBool bIPv6)
{
    if (m_sock != DBadSocket && m_bIPv6 != bIPv6)
    {
        Close();
    }
    if (m_sock == DBadSocket)
    {
        m_sock = DNetAPI::Socket(bIPv6, DSOCK_TCP);
        if (m_sock == DBadSocket) return false;
        m_bIPv6 = bIPv6;
    }
    return true;
}

DVoid DTCPSocket::Close()
{
    if (m_sock != DBadSocket)
    {
        DNetAPI::CloseSocket(m_sock);
        m_sock = DBadSocket;
        m_bIPv6 = false;
    }
}

DVoid DTCPSocket::Attach(DSocket sock)
{
    if (m_sock != DBadSocket && m_sock != sock)
    {
        Close();
    }
    m_sock = sock;
    DSockAddr a;
    if (sock != DBadSocket && DNetAPI::GetLocalAddr(sock, &a))
    {
        m_bIPv6 = a.IsV6();
    }
    else
    {
        m_bIPv6 = false;
    }
}

DVoid DTCPSocket::Detach()
{
    m_sock = DBadSocket;
    m_bIPv6 = false;
}

DVoid DTCPSocket::Renew()
{
    DBool bIPv6 = m_bIPv6;
    Close();
    Create(bIPv6);
}

static DData* _SockAddrToData(const DSockAddr& a)
{
    DData* pDataRet = DData::CreateDData(5);
    if (!pDataRet) return nullptr;
    DStringA strIP;
    if (a.IsV4())
    {
        // 旧 schema: key 0 = string IP (dotted v4), key 1 = port. 保留兼容.
        strIP = DIP::Uint32ToIPStr(DNet::H2N(a.V4()));  // Uint32ToIPStr 仍预期 network-order
    }
    else
    {
        strIP = a.ToString();  // 非 v4 给完整 "[::1]" 形式; caller 罕用.
    }
    pDataRet->AddStringA(0, strIP);
    pDataRet->AddUInt16(1, a.Port());
    return pDataRet;
}

DBool DTCPSocket::Bind(const DSockAddr& addr)
{
    if (m_sock == DBadSocket)
    {
        if (!Create(addr.IsV6())) return false;
    }
    return DNetAPI::Bind(m_sock, addr);
}

DBool DTCPSocket::Bind(DCStr strIP, DUInt16 wPort)
{
    DSockAddr addr = DSockAddr::Parse(strIP, wPort);
    if (!addr.IsValid()) return false;
    return Bind(addr);
}

DBool DTCPSocket::Bind(DUInt16 wPort, DBool bIPv6)
{
    DSockAddr addr = DSockAddr::Any(bIPv6, wPort);
    return Bind(addr);
}

DBool DTCPSocket::Listen(DInt32 backlog)
{
    if (m_sock == DBadSocket) return false;
    return DNetAPI::Listen(m_sock, backlog);
}

DSocket DTCPSocket::Accept(DSockAddr* outPeer)
{
    if (m_sock == DBadSocket) return DBadSocket;
    return DNetAPI::Accept(m_sock, outPeer);
}

DBool DTCPSocket::SetNonBlocking(DBool on)
{
    if (m_sock == DBadSocket) return false;
    return DNetAPI::SetNonBlocking(m_sock, on);
}

DBool DTCPSocket::SetBlock()
{
    return SetNonBlocking(false);
}

DBool DTCPSocket::SetNoDelay(DBool on)
{
    if (m_sock == DBadSocket) return false;
    return DNetAPI::SetTcpNoDelay(m_sock, on);
}

DBool DTCPSocket::SetKeepAlive(DBool on)
{
    if (m_sock == DBadSocket) return false;
    return DNetAPI::SetKeepAlive(m_sock, on);
}

DBool DTCPSocket::SetKeepAliveParams(DInt32 idleSec, DInt32 intervalSec, DInt32 count)
{
    if (m_sock == DBadSocket) return false;
    return DNetAPI::SetKeepAliveParams(m_sock, idleSec, intervalSec, count);
}

DBool DTCPSocket::SetTimeout(DUInt32 timeoutMs)
{
    if (m_sock == DBadSocket) return false;
    return DNetAPI::SetTimeout(m_sock, timeoutMs);
}

DBool DTCPSocket::SetSendBuf(DInt32 bytes)
{
    if (m_sock == DBadSocket) return false;
    return DNetAPI::SetSendBuf(m_sock, bytes);
}

DBool DTCPSocket::SetRecvBuf(DInt32 bytes)
{
    if (m_sock == DBadSocket) return false;
    return DNetAPI::SetRecvBuf(m_sock, bytes);
}

DInt32 DTCPSocket::GetSendBuf() const
{
    if (m_sock == DBadSocket) return -1;
    return DNetAPI::GetSendBuf(m_sock);
}

DInt32 DTCPSocket::GetRecvBuf() const
{
    if (m_sock == DBadSocket) return -1;
    return DNetAPI::GetRecvBuf(m_sock);
}

DBool DTCPSocket::SetLinger(DBool on, DInt32 seconds)
{
    if (m_sock == DBadSocket) return false;
    return DNetAPI::SetLinger(m_sock, on, seconds);
}

DBool DTCPSocket::SetReuseAddr(DBool on)
{
    if (m_sock == DBadSocket) return false;
    return DNetAPI::SetReuseAddr(m_sock, on);
}

DBool DTCPSocket::Shutdown(DInt32 how)
{
    if (m_sock == DBadSocket) return false;
    return DNetAPI::Shutdown(m_sock, how);
}

DBool DTCPSocket::ShutdownBoth()
{
    if (m_sock == DBadSocket) return false;
    return DNetAPI::ShutdownBoth(m_sock);
}

DInt32 DTCPSocket::GetSocketError() const
{
    if (m_sock == DBadSocket) return -1;
    return DNetAPI::GetSocketError(m_sock);
}

DData* DTCPSocket::GetLocalInfo()
{
    if (m_sock == DBadSocket) return nullptr;
    DSockAddr a;
    if (!DNetAPI::GetLocalAddr(m_sock, &a)) return nullptr;
    return _SockAddrToData(a);
}

DData* DTCPSocket::GetRemoteInfo()
{
    if (m_sock == DBadSocket) return nullptr;
    DSockAddr a;
    if (!DNetAPI::GetRemoteAddr(m_sock, &a)) return nullptr;
    return _SockAddrToData(a);
}


////////////////////////////////////////////////////////////////////////////
// DTCPClient — 同步 connect/send/recv

DTCPClient::DTCPClient() : m_tls(nullptr), m_tlsRequired(false), m_tlsStartTlsRequested(false), m_hasConnected(false)
{
    m_sock = DBadSocket;
    Create();
}

DTCPClient::~DTCPClient()
{
    Close();
    ClearTLS();
}

DTCPClient::DTCPClient(DTCPClient&& other) noexcept
    : DTCPSocket(static_cast<DTCPSocket&&>(other)),
      m_tls(other.m_tls),
      m_tlsRequired(other.m_tlsRequired),
      m_tlsStartTlsRequested(other.m_tlsStartTlsRequested),
      m_hasConnected(other.m_hasConnected)
{
    other.m_tls = nullptr;
    other.m_tlsRequired = false;
    other.m_tlsStartTlsRequested = false;
    other.m_hasConnected = false;
}

DTCPClient& DTCPClient::operator=(DTCPClient&& other) noexcept
{
    if (this != &other)
    {
        Close();
        ClearTLS();
        DTCPSocket::operator=(static_cast<DTCPSocket&&>(other));
        m_tls = other.m_tls;
        m_tlsRequired = other.m_tlsRequired;
        m_tlsStartTlsRequested = other.m_tlsStartTlsRequested;
        m_hasConnected = other.m_hasConnected;
        other.m_tls = nullptr;
        other.m_tlsRequired = false;
        other.m_tlsStartTlsRequested = false;
        other.m_hasConnected = false;
    }
    return *this;
}

DVoid DTCPClient::Swap(DTCPClient& other) noexcept
{
    DTCPSocket::Swap(other);
    DTLSSyncClient* tmpTls = m_tls;
    m_tls = other.m_tls;
    other.m_tls = tmpTls;

    DBool tmpReq = m_tlsRequired;
    m_tlsRequired = other.m_tlsRequired;
    other.m_tlsRequired = tmpReq;

    DBool tmpStart = m_tlsStartTlsRequested;
    m_tlsStartTlsRequested = other.m_tlsStartTlsRequested;
    other.m_tlsStartTlsRequested = tmpStart;

    DBool tmpConn = m_hasConnected;
    m_hasConnected = other.m_hasConnected;
    other.m_hasConnected = tmpConn;
}

DVoid DTCPClient::Close()
{
    if (m_tls != nullptr)
    {
        m_tls->CloseSession(m_sock);
    }
    m_hasConnected = false;
    DTCPSocket::Close();
}

DVoid DTCPClient::Attach(DSocket sock)
{
    if (m_tls != nullptr)
    {
        // 清零并解绑旧 TLS 会话, 防止跨 fd 复用残留会话密钥与序列号。
        m_tls->CloseSession(DBadSocket);
    }
    m_hasConnected = false;
    DTCPSocket::Attach(sock);
}

DVoid DTCPClient::Detach()
{
    if (m_tls != nullptr)
    {
        // 仅清理本地 TLS 状态而不向已分离的 fd 写 close_notify。
        m_tls->CloseSession(DBadSocket);
    }
    m_hasConnected = false;
    DTCPSocket::Detach();
}

DVoid DTCPClient::SetTLSConfig(const DTLSClientConfig& cfg)
{
    if (!cfg.enabled)
    {
        ClearTLS();
        return;
    }
    // Fail-closed: 一旦调用方要求 TLS, 即便后续分配 OOM 也绝不静默退化为明文连接。
    m_tlsRequired = true;
    m_tlsStartTlsRequested = cfg.startTls;
    if (m_tls == nullptr)
    {
        m_tls = ::new (DNewNothrow) DTLSSyncClient();
        if (m_tls == nullptr) return;
    }
    m_tls->SetConfig(cfg);
}

DVoid DTCPClient::ClearTLS()
{
    m_tlsRequired = false;
    m_tlsStartTlsRequested = false;
    if (m_tls != nullptr)
    {
        m_tls->CloseSession(m_sock);
        delete m_tls;
        m_tls = nullptr;
    }
}

DBool DTCPClient::IsTLSEnabled() const
{
    return m_tlsRequired || (m_tls != nullptr && m_tls->IsEnabled());
}

DBool DTCPClient::IsTLSActive() const
{
    return m_tls != nullptr && m_tls->IsHandshaked();
}

DBool DTCPClient::IsTLSStartTls() const
{
    if (m_tls != nullptr) return m_tls->IsEnabled() && m_tls->GetConfig().startTls;
    return m_tlsRequired && m_tlsStartTlsRequested;
}

DBool DTCPClient::ShouldFallbackToTls12() const
{
    return m_tls != nullptr && m_tls->ShouldFallbackToTls12();
}

DStringA DTCPClient::GetTLSError() const
{
    if (m_tls != nullptr) return m_tls->GetLastError();
    if (m_tlsRequired) return DStringA("tls OOM");
    return DStringA();
}

DBool DTCPClient::StartTLS(const char* sniHost, DUInt32 timeoutMs)
{
    if (m_sock == DBadSocket) return false;
    if (m_tls == nullptr)
    {
        if (m_tlsRequired) return false;
        m_tls = ::new (DNewNothrow) DTLSSyncClient();
        if (m_tls == nullptr)
        {
            m_tlsRequired = true;
            return false;
        }
        DTLSClientConfig defCfg;
        defCfg.enabled = true;
        m_tls->SetConfig(defCfg);
        m_tlsRequired = true;
        m_tlsStartTlsRequested = defCfg.startTls;
    }
    if (m_tls->IsHandshaked()) return true;
    if (timeoutMs != 0) DNetAPI::SetTimeout(m_sock, timeoutMs);
    return m_tls->Handshake(m_sock, sniHost);
}

DBool DTCPClient::StartTLS12(const char* sniHost, DUInt32 timeoutMs)
{
    if (m_sock == DBadSocket) return false;
    if (m_tls == nullptr)
    {
        if (m_tlsRequired) return false;
        m_tls = ::new (DNewNothrow) DTLSSyncClient();
        if (m_tls == nullptr)
        {
            m_tlsRequired = true;
            return false;
        }
        DTLSClientConfig defCfg;
        defCfg.enabled = true;
        m_tls->SetConfig(defCfg);
        m_tlsRequired = true;
        m_tlsStartTlsRequested = defCfg.startTls;
    }
    if (m_tls->IsHandshaked()) return true;
    if (timeoutMs != 0) DNetAPI::SetTimeout(m_sock, timeoutMs);
    return m_tls->Handshake12(m_sock, sniHost, true);
}

DBool DTCPClient::SyncConnect(DCStr strIP, DUInt16 wPort)
{
    if (strIP == nullptr) return false;
    if (m_tlsRequired && m_tls == nullptr)
    {
        Close();
        return false;
    }
    DNetAPI::Init();
    DSockAddr addr = DSockAddr::Parse(strIP, wPort);
    if (!addr.IsValid()) return false;

    if (m_sock == DBadSocket || m_bIPv6 != addr.IsV6() || m_hasConnected)
    {
        Close();
        if (!Create(addr.IsV6())) return false;
    }

    if (!DNetAPI::Connect(m_sock, addr))
    {
        Close();
        return false;
    }
    m_hasConnected = true;
    if (m_tls != nullptr && m_tls->IsEnabled())
    {
        if (!m_tls->Handshake(m_sock, strIP))
        {
            DBool canFallback12 = m_tls->ShouldFallbackToTls12();
            Close();
            if (canFallback12 && Create(addr.IsV6()) && DNetAPI::Connect(m_sock, addr))
            {
                m_hasConnected = true;
                if (m_tls->Handshake12(m_sock, strIP, true)) return true;
            }
            Close();
            return false;
        }
    }
    return true;
}

DBool DTCPClient::SyncConnect(const DStringA& strHost, DUInt16 wPort)
{
    return SyncConnect(strHost, wPort, 0);
}

DBool DTCPClient::SyncConnectPlain(const DStringA& strHost, DUInt16 wPort, DUInt32 timeoutMs,
                                   const volatile DBool* cancelFlag)
{
    if (cancelFlag != nullptr && *cancelFlag) return false;
    DNetAPI::Init();  // idempotent — Win: WSAStartup.

    // 先试数字 IP 字面; 不是再走 DNS.
    DSockAddr addr = DSockAddr::Parse((DCStr)strHost.GetStr(), wPort);
    if (addr.IsValid())
    {
        if (m_sock == DBadSocket || m_bIPv6 != addr.IsV6() || m_hasConnected)
        {
            Close();
            if (!Create(addr.IsV6())) return false;
        }
        if (timeoutMs != 0) DNetAPI::SetTimeout(m_sock, timeoutMs);
        if (timeoutMs != 0 || cancelFlag != nullptr)
        {
            if (DNetAPI::ConnectTimeout(m_sock, addr, timeoutMs, cancelFlag))
            {
                m_hasConnected = true;
                return true;
            }
        }
        else
        {
            if (DNetAPI::Connect(m_sock, addr))
            {
                m_hasConnected = true;
                return true;
            }
        }
        Close();
        return false;
    }

    DAddrInfo* head = DNetAPI::Resolve((DCStr)strHost.GetStr(), wPort);
    if (head == nullptr) return false;

    DBool connected = false;
    for (DAddrInfo* p = head; p != nullptr; p = p->next)
    {
        if (cancelFlag != nullptr && *cancelFlag) break;
        if (!p->addr.IsValid()) continue;
        if (m_sock == DBadSocket || m_bIPv6 != p->addr.IsV6() || m_hasConnected)
        {
            Close();
            if (!Create(p->addr.IsV6())) continue;
        }
        if (timeoutMs != 0) DNetAPI::SetTimeout(m_sock, timeoutMs);
        DBool ok = (timeoutMs != 0 || cancelFlag != nullptr)
                       ? DNetAPI::ConnectTimeout(m_sock, p->addr, timeoutMs, cancelFlag)
                       : DNetAPI::Connect(m_sock, p->addr);
        if (ok)
        {
            m_hasConnected = true;
            connected = true;
            break;
        }
        Close();
    }
    delete head;
    return connected;
}

DBool DTCPClient::SyncConnect(const DStringA& strHost, DUInt16 wPort, DUInt32 timeoutMs,
                              const volatile DBool* cancelFlag)
{
    if (m_tlsRequired && m_tls == nullptr)
    {
        Close();
        return false;
    }
    if (!SyncConnectPlain(strHost, wPort, timeoutMs, cancelFlag)) return false;
    if (m_tls != nullptr && m_tls->IsEnabled())
    {
        const char* hostCStr = (DCStr)strHost.GetStr();
        if (!m_tls->Handshake(m_sock, hostCStr))
        {
            DBool canFallback12 = m_tls->ShouldFallbackToTls12();
            Close();
            if (canFallback12 && (cancelFlag == nullptr || !*cancelFlag) &&
                SyncConnectPlain(strHost, wPort, timeoutMs, cancelFlag) && m_tls->Handshake12(m_sock, hostCStr, true))
            {
                return true;
            }
            Close();
            return false;
        }
    }
    return true;
}

DBool DTCPClient::SyncSend(const DBuffer& buf)
{
    return SyncSend(buf.GetBuf(), buf.GetSize());
}

DBool DTCPClient::SyncSend(const DByte* buf, DUInt32 len)
{
    if (m_sock == DBadSocket || buf == nullptr || len == 0) return false;
    if (m_tls != nullptr && m_tls->IsHandshaked())
    {
        return m_tls->SendAll(buf, len);
    }
    const DByte* p = buf;
    DUInt32 left = len;
    while (left > 0)
    {
        DInt32 n = DNetAPI::Send(m_sock, p, left);
        if (n < 0)
        {
            if (DIOErrFromLast() == D_IOERR_INTR) continue;
            return false;
        }
        if (n == 0) return false;
        p += n;
        left -= (DUInt32)n;
    }
    return true;
}

DBool DTCPClient::SyncSend(const DStringA& str)
{
    return SyncSend((const DByte*)str.GetStr(), (DUInt32)str.GetDataLength());
}

DBuffer DTCPClient::SyncRecv(DUInt32 size)
{
    if (m_sock == DBadSocket || size == 0) return DBuffer();
    DByte* pBuf = (DByte*)DALLOC(size);
    if (pBuf == NULL) return DBuffer();
    DMemZero(pBuf, size);
    DUInt32 read = 0;
    while (read < size)
    {
        DInt32 n = SyncRecvSome(pBuf + read, size - read);
        if (n <= 0) break;
        read += (DUInt32)n;
    }
    DBuffer bufRet(pBuf, read);
    DFREE(pBuf);
    return bufRet;
}

DInt32 DTCPClient::SyncRecvSome(DByte* pBuf, DUInt32 nMaxLen)
{
    if (m_sock == DBadSocket || pBuf == NULL || nMaxLen == 0) return D_IOERR_UNKNOWN;
    if (m_tls != nullptr && m_tls->IsHandshaked())
    {
        return m_tls->RecvSome(pBuf, nMaxLen);
    }
    for (;;)
    {
        DInt32 n = DNetAPI::Recv(m_sock, pBuf, nMaxLen);
        if (n >= 0) return n;  // >0 bytes read, 0 = clean EOF
        DInt32 err = DIOErrFromLast();
        if (err == D_IOERR_INTR) continue;
        // On POSIX blocking sockets, SO_RCVTIMEO expiry reports EAGAIN / EWOULDBLOCK (D_IOERR_AGAIN).
        // On Windows, SO_RCVTIMEO expiry reports WSAETIMEDOUT (D_IOERR_TIMEDOUT).
        if (err == D_IOERR_TIMEDOUT || err == D_IOERR_AGAIN) return D_IOERR_TIMEDOUT;
        return (err < 0) ? err : D_IOERR_UNKNOWN;
    }
}

DBool DTCPClient::SyncRecvAll(DByte* pBuf, DUInt32 len)
{
    if (m_sock == DBadSocket || pBuf == NULL || len == 0) return false;
    DUInt32 read = 0;
    while (read < len)
    {
        DInt32 n = SyncRecvSome(pBuf + read, len - read);
        if (n <= 0) return false;
        read += (DUInt32)n;
    }
    return true;
}
