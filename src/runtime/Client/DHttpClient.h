//
//  DHttpClient.h — Minimal coroutine HTTP/1.1 + TLS 1.2/1.3 + SOCKS4/5/HTTP Proxy client
//
#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Async/DEventLoop.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"

class DAPI DHttpResponse
{
public:
    DInt32 status;
    DStringA contentType;
    DInt64 contentLength;
    DStringA location;
    DStringA contentEncoding;
    DStringA rawHeaders;
    DBool chunked;
    DBool partial;
    DInt32 redirectCount;
    DBuffer body;

    DHttpResponse()
        : status(-1), contentLength(-1), chunked(false), partial(false), redirectCount(0)
    {
    }

    DStringA GetHeader(const char* name) const;
};

class DAPI DHttpClient
{
public:
    explicit DHttpClient(DEventLoop* loop);
    ~DHttpClient();

    DVoid SetMaxRedirects(DInt32 n)
    {
        m_maxRedirects = (n >= 0) ? n : 0;
    }
    DInt32 GetMaxRedirects() const
    {
        return m_maxRedirects;
    }
    DVoid SetMaxResponseBytes(DInt64 n)
    {
        m_maxResponseBytes = (n > 0) ? n : (32LL * 1024LL * 1024LL);
    }
    DVoid SetAutoDecompress(DBool on)
    {
        m_autoDecompress = on;
    }
    DVoid SetInsecureSkipVerify(DBool on)
    {
        m_insecureSkipVerify = on;
    }

    DBool AddHeader(const char* line);
    DVoid ClearHeaders();

    DVoid SetHTTPProxy(const char* host, DUInt16 port);
    DVoid SetHTTPProxyAuthBasic(const char* userpass);
    DVoid ClearHTTPProxy();

    DVoid SetSOCKS5Proxy(const char* host, DUInt16 port, const char* user = NULL, const char* pass = NULL);
    DVoid ClearSOCKS5Proxy();

    DVoid SetSOCKS4Proxy(const char* host, DUInt16 port, const char* userid = NULL, DBool remoteResolve = true);
    DVoid ClearSOCKS4Proxy();

    DBool CoGet(const char* url, DHttpResponse& outResp, DUInt32 timeoutMs = 15000);
    DBool CoPost(const char* url, const DByte* body, DInt32 bodySize, const char* contentType,
                 DHttpResponse& outResp, DUInt32 timeoutMs = 15000);

private:
    enum ProxyMode
    {
        kProxyNone = 0,
        kProxyHttp,
        kProxySocks5,
        kProxySocks4
    };

    DBool _CoRequest(const char* method, const char* url, const DByte* body, DInt32 bodySize, const char* contentType,
                     DHttpResponse& outResp, DUInt32 timeoutMs);
    DBool _CoRequestOnce(const char* method, const char* url, const DByte* body, DInt32 bodySize,
                         const char* contentType, DHttpResponse& outResp, DUInt32 timeoutMs);

    DEventLoop* m_loop;
    DInt32 m_maxRedirects;
    DInt64 m_maxResponseBytes;
    DBool m_autoDecompress;
    DBool m_insecureSkipVerify;
    DStringA m_extraHeaders;

    ProxyMode m_proxyMode;
    DStringA m_proxyHost;
    DUInt16 m_proxyPort;
    DStringA m_proxyUser;
    DStringA m_proxyPass;
    DStringA m_proxyAuthHeader;
    DBool m_socks4RemoteResolve;

    DHttpClient(const DHttpClient&);
    DHttpClient& operator=(const DHttpClient&);
};
