//
//  DTLSSyncClient.h
//
//  同步阻塞式 TLS 1.3 / TLS 1.2 客户端会话 (位于 Net/TLS 层, 零协程/零 DEventLoop 依赖)。
//  供 DTCPClient (以及所有 DB 客户端: DDBHttp / DPostgres / DMySQL / DRedis / DMongoDB /
//  DCassandra / DKafka / DAMQP / DNATS / DNSQ / DZooKeeper / DMSSQL / ...) 提供端到端 TLS
//  与原位 STARTTLS 升级能力。
//
//  安全特性:
//    - TLS 1.3 全套件: AES-128-GCM-SHA256 / AES-256-GCM-SHA384 / ChaCha20-Poly1305-SHA256
//    - 密钥交换: X25519MLKEM768 (混合后量子, 默认开) + X25519 + secp256r1
//    - TLS 1.2 自动回落: ECDHE-RSA/ECDSA + AES-128/256-GCM (含 RFC 8446 §4.1.3 降级哨兵拒绝)
//    - 证书校验默认严格开启 (verifyPeer=true): Proof-of-Possession + RFC 6125/9525 SAN +
//      有效期 + 自定义 CA / OS 系统信任根整链校验 (fail-closed)
//    - mTLS 客户端证书与私钥 (PEM/DER, RSA / ECDSA P-256|P-384 / Ed25519)
//    - RFC 8446 §4.6.3 KeyUpdate 密钥轮换, NewSessionTicket 处理, close_notify 与密钥安全清零
//    - 空闲读超时返回 D_IOERR_TIMEDOUT 且保留未收完的密文分片, 不破坏 TLS 记录边界
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DAPI.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"
#include "Net/TLS/DTLS13Hybrid.h"
#include "Net/TLS/DTLS13PrivKey.h"
#include "Net/TLS/DTLS13TrustStore.h"


struct DAPI DTLSClientConfig
{
    DBool enabled;            // false = 明文 (默认); true = 启用 TLS
    DBool verifyPeer;         // true = 严格校验证书链 + SAN 主机名 + 有效期 (默认)
    DBool useSystemRoots;     // true = 未配自定义 caCerts 时走 OS 信任根 / 系统 CA bundle (默认)
    DBool startTls;           // true = Postgres/MySQL/NATS 默认走协议内 STARTTLS 协商; false = 直连 TLS
    DBool enablePostQuantum;  // true = 优先提议 X25519MLKEM768 混合后量子组 (默认)
    DStringA sniHost;         // 可选: 覆盖 SNI 与主机名校验名 (空串则自动用连接 host)
    DBuffer caCerts;          // 可选: 自定义 CA 证书 (PEM bundle 或单张 DER)
    DBuffer clientCert;       // 可选: mTLS 客户端证书链 (PEM 或 leaf-first DER)
    DBuffer clientKey;        // 可选: mTLS 客户端私钥 (PEM 或 DER: RSA/ECDSA/Ed25519)
    DStringA alpn;            // 可选: 单条 ALPN 协议名 (如 "http/1.1")

    DTLSClientConfig();
    ~DTLSClientConfig();
    DTLSClientConfig(const DTLSClientConfig& other) = default;
    DTLSClientConfig& operator=(const DTLSClientConfig& other) = default;
    DTLSClientConfig(DTLSClientConfig&& other) noexcept = default;
    DTLSClientConfig& operator=(DTLSClientConfig&& other) noexcept = default;

    DVoid Reset();

    // 便捷构造: 启用 TLS, 可选传 PEM/DER CA 证书、是否校验证书、覆盖 SNI 主机名。
    static DTLSClientConfig Enabled(const char* caPemOrNull = nullptr, DBool verify = true, const char* sni = nullptr);
    // 便捷构造: 从原始 CA 字节 (DER 或 PEM) 启用 TLS。
    static DTLSClientConfig EnabledWithCA(const DByte* caData, DUInt32 caLen, DBool verify = true,
                                          const char* sni = nullptr);
};


class DAPI DTLSSyncClient
{
public:
    DTLSSyncClient();
    ~DTLSSyncClient();

    // 配置 TLS 参数 (会清理并重置旧的信任库/客户端证书缓存, 不关闭已握手会话)。
    DVoid SetConfig(const DTLSClientConfig& cfg);
    const DTLSClientConfig& GetConfig() const
    {
        return m_cfg;
    }

    DBool IsEnabled() const
    {
        return m_cfg.enabled;
    }
    DBool IsHandshaked() const
    {
        return m_handshaked;
    }
    DBool WasTls13Selected() const
    {
        return m_v13Selected;
    }
    // 仅在对端明确拒 TLS 1.3 (如回 TLS 1.2 ServerHello 或 protocol_version/handshake_failure 告警) 且尚未协商 TLS 1.3 时返回 true。
    DBool ShouldFallbackToTls12() const
    {
        return !m_v13Selected && m_allowFallback12;
    }
    DStringA GetLastError() const
    {
        return m_lastError;
    }
    DUInt16 GetCipherSuite() const
    {
        return m_cipher;
    }
    const char* GetTlsVersionName() const;

    // 在已连接的阻塞 socket 上执行 TLS 1.3 握手 (不接管 socket 生命周期)。
    // defaultHost: 连接目标主机名/IP, 当 cfg.sniHost 为空时作为 SNI 与证书校验名。
    DBool Handshake(DSocket sock, const char* defaultHost);

    // 在已连接的阻塞 socket 上执行 TLS 1.2 握手 (供 TLS 1.3 遭 protocol_version 拒时回落)。
    // isFallback=true 时附带 RFC 7507 TLS_FALLBACK_SCSV 防降级。
    DBool Handshake12(DSocket sock, const char* defaultHost, DBool isFallback = false);

    // 加密并完整发送 data[0..len)。
    DBool SendAll(const DByte* data, DUInt32 len);

    // 读取并解密应用数据。返回值语义与 DTCPClient::SyncRecvSome 完全对齐:
    //   >0               : 读到的明文字节数
    //   0                : 对端 close_notify 干净关闭
    //   D_IOERR_TIMEDOUT : 空闲读超时 (已收到的半条密文记录保留在缓冲中, 连接保持完好)
    //   D_IOERR_TLS / <0 : 致命 TLS 或底层 socket 错误
    DInt32 RecvSome(DByte* buf, DUInt32 maxLen);

    // 发送 close_notify (尽力而为) 并安全清零所有会话密钥与缓冲; 保留 m_cfg 供重连复用。
    DVoid CloseSession(DSocket sock);

private:
    D_DISALLOW_COPY_AND_ASSIGN(DTLSSyncClient);

    DBool _PrepareCredentials();
    DBool _SendRawAll(const DByte* data, DInt32 len);
    DInt32 _AccumSocket(DInt32 wantBytes);
    DVoid _ConsumeRx(DInt32 n);
    DVoid _WipeSessionState();

    DBool _RecEncrypt13(const DByte* key, const DByte* iv, DUInt64 seq, DByte contentType, const DByte* pt,
                        DInt32 ptLen, DByte* recOut, DInt32* recLenOut);
    DBool _RecDecrypt13(const DByte* key, const DByte* iv, DUInt64 seq, const DByte* rec, DInt32 recLen, DByte* ptOut,
                        DInt32* ptLenOut, DByte* ctOut);
    DBool _SendRecord13(const DByte* key, const DByte* iv, DUInt64* seq, DByte contentType, const DByte* pt,
                        DInt32 ptLen);
    DBool _SendPlainRecord12(DByte type, const DByte* data, DInt32 len);
    DBool _RecvRecord12(DByte* typeOut, DByte* out, DInt32 outCap, DInt32* outLen);

    DBool _VerifyServerChain(const DByte* const* certs, const DInt32* lens, DInt32 nCerts, const char* host);
    DBool _VerifyCert13(const DByte* ch, DInt32 chLen, const DByte* sh, DInt32 shLen, const DByte* ee, DInt32 eeLen,
                        const DByte* cr, DInt32 crLen, const DByte* certMsg, DInt32 certMsgLen, const DByte* cvMsg,
                        DInt32 cvMsgLen, const char* host);
    DBool _HandleKeyUpdate(const DByte* body, DInt32 len);
    DBool _RotateClientAppKey13();

    DTLSClientConfig m_cfg;
    DTLS13TrustStore m_caStore;
    DBool m_hasCustomCa;
    DBool m_hasClientCert;
    DBuffer m_clientCertDer;
    DTLS13PrivKey m_clientKey;
    DBool m_credsPrepared;
    DBool m_credsValid;
    DStringA m_credsError;

    DSocket m_sock;
    DBool m_handshaked;
    DBool m_isV12;
    DBool m_v13Selected;
    DBool m_allowFallback12;
    DUInt16 m_cipher;
    DInt32 m_hashLen;
    DInt32 m_keyLen;
    DInt32 m_keyUpdateCount;
    DStringA m_lastError;

    // TLS 1.3 app traffic state
    DByte m_clientAppTs[48];
    DByte m_serverAppTs[48];
    DByte m_clientAppKey[32];
    DByte m_clientAppIv[12];
    DByte m_serverAppKey[32];
    DByte m_serverAppIv[12];
    DUInt64 m_clientAppSeq;
    DUInt64 m_serverAppSeq;

    // TLS 1.2 app traffic state
    DByte m_v12CliKey[32];
    DByte m_v12SrvKey[32];
    DByte m_v12CliSalt[4];
    DByte m_v12SrvSalt[4];
    DInt32 m_v12KeyLen;
    DUInt64 m_v12WSeq;
    DUInt64 m_v12RSeq;

    // Ciphertext record framing buffer + decrypted plaintext staging buffer
    DBuffer m_rxBuf;
    DInt32 m_rxSize;
    DBuffer m_plainBuf;
    DInt32 m_plainHead;
    DInt32 m_plainTail;
    DBuffer m_postHsBuf;
    DInt32 m_postHsLen;
};
