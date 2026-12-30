//
//  DAsyncSSL.h — 协程化 TLS 1.3 客户端 (DAsyncSSLClient).
//
//  已实装. 当初的设计与分阶段实施记录 (Phase 45a–d) 随 2026-09-13 的文档整理删掉了,
//  要看: git show 00db69b0c:runtime design notes
//
//  位置: 包 DAsyncTcpConn 一层, 给 DHttpClient 走 https://.
//  cipher suite: 初版锁 TLS_AES_128_GCM_SHA256 + X25519 named group,
//  跟 DTLS13Client::BuildClientHello 一致. 后续 phase 加 AES-256-GCM /
//  ChaCha20 / Ed25519/ECDSA/RSA 验签.
//

#pragma once
#include "Net/TLS/DTLS13Hybrid.h"  // R2.16: X25519MLKEM768

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"
#include "Async/DAsyncTcp.h"
#include "Net/TLS/DTLS13TrustStore.h"
#include "Net/TLS/DTLS13SessionCache.h"
#include "Net/TLS/DTLS13PrivKey.h"


class DEventLoop;
class DAsyncTcpConn;


// ============================================================================
// DAsyncSSLClient — 客户端 TLS 1.3 over DAsyncTcpConn
//
// 用法 (协程内, 类比 DAsyncTcpConn):
//   DAsyncSSLClient ssl(&loop);
//   if (!ssl.CoConnect("example.com", 443, 10000)) { /* fail */ }
//   ssl.CoWrite((const DByte*)"GET / HTTP/1.0\r\n\r\n", 18);
//   DByte buf[4096];
//   DInt32 n = ssl.CoRead(buf, sizeof(buf), 5000);
//   ssl.Close();
// ============================================================================
class DAPI DAsyncSSLClient
{
public:
    DAsyncSSLClient(DEventLoop* loop);
    ~DAsyncSSLClient();

    // 完整 TLS 1.3 握手 (CH/SH/EE/Cert/CertVerify/SF/CF + key derive).
    // host 用于 SNI 和 cert verify hostname matching.
    // 成功后才可 CoRead/CoWrite. 失败 (网络 / 握手 / cert verify 任一)
    // 返 false, 已分配资源会释放. 默认 verify cert chain + hostname.
    DBool CoConnect(const char* host, DUInt16 port, DUInt32 timeoutMs = 10000);

    // 同 CoConnect, 但 host 可以是域名 — 走 DAsyncResolver 异步 DNS 解析再连
    // (CoConnect 只接受 IP 字面量). host 同时用于 SNI + cert verify hostname.
    // 真实 HTTPS (如 www.baidu.com) 必须走这个.
    DBool CoConnectHostname(const char* host, DUInt16 port, DUInt32 timeoutMs = 10000);

    // 连接目标 (connectHost, 可 IP 或域名) 与 SNI / cert 校验名 (sniHost) 分开 —
    // 给 curl --resolve / --connect-to: 连指定 IP/主机, 但 TLS 仍按原域名做 SNI +
    // 证书校验. connectHost==sniHost 时等价 CoConnectHostname. CoConnectHostname
    // 现委托到本函数 (sniHost=host), 行为不变.
    DBool CoConnectHostnameSni(const char* connectHost, DUInt16 port, const char* sniHost, DUInt32 timeoutMs = 10000);

    // 分阶段计时 (internal issue tracker), 都是从 CoConnectHostname* 调用开始算的累计毫秒:
    //   Resolve   DNS 解析完 (字面 IP 时 0)
    //   Tcp       TCP 连上
    //   Handshake TLS 握手完 (走了 1.2 回落的话, 含那次重连, 是整段的总耗时)
    DUInt32 GetResolveMs() const
    {
        return m_resolveMs;
    }
    DUInt32 GetTcpMs() const
    {
        return m_tcpMs;
    }
    DUInt32 GetHandshakeMs() const
    {
        return m_handshakeMs;
    }

    // Phase 166: 经 HTTP proxy 用 CONNECT 隧道连 target. proxy_host:port
    // 是中转代理 (HTTP plain); target_host:port 是真实 HTTPS endpoint.
    // 流程: TCP 连 proxy → 发 "CONNECT target_host:target_port HTTP/1.1
    // ..." → 等 "HTTP/1.1 200 Connection established" → 在 tunnel 上跑
    // 完 TLS handshake (host=target_host, cert verify 走 target_host).
    // proxyAuthorization: 非空则 CONNECT 请求带 "Proxy-Authorization: <值>" (如 "Basic dXNlcjpwYXNz"), R1.6.
    DBool CoConnectViaProxy(const char* target_host, DUInt16 target_port, const char* proxy_host, DUInt16 proxy_port,
                            DUInt32 timeoutMs = 10000, const char* proxyAuthorization = NULL);

    // Phase 184: 经 SOCKS5 proxy (RFC 1928/1929) 连 target + 跑 TLS 握手.
    //   proxy_user/proxy_pass 都 NULL → no-auth; 都非空 → user/pass auth;
    //   只其一 → 拒.
    // 跑通后 cert verify / SNI / hostname matching 走 target_host (跟直连
    // 完全等价的安全模型).
    DBool CoConnectViaSocks5(const char* target_host, DUInt16 target_port, const char* proxy_host, DUInt16 proxy_port,
                             const char* proxy_user, const char* proxy_pass, DUInt32 timeoutMs = 10000);
    // SOCKS4/4a 隧道后握手 TLS (R2.9), 语义同 CoConnectViaSocks5.
    DBool CoConnectViaSocks4(const char* target_host, DUInt16 target_port, const char* proxy_host, DUInt16 proxy_port,
                             const char* userid, DBool remoteResolve, DUInt32 timeoutMs = 10000);

    // STARTTLS / STLS: 在已建立的明文 TCP 连接上原位升级 TLS (接管 tcp 所有权, 无论成败均由本对象负责关闭与释放).
    // preferTls12=false 走 TLS 1.3; 若对端仅支持 TLS 1.2, 调用方重连明文并完成 STARTTLS 后传 preferTls12=true.
    DBool CoUpgradeTcp(DAsyncTcpConn* tcp, const char* sniHost, DUInt32 timeoutMs = 10000, DBool preferTls12 = false);

    // 浏览器 TLS 1.3 ClientHello 指纹档位 (DTLS13FingerprintProfile: 0=Default, 1=Chrome131, 2=Safari18, 3=Firefox133)
    DVoid SetFingerprintProfile(DInt32 profile)
    {
        m_fpProfile = profile;
    }
    DInt32 GetFingerprintProfile() const
    {
        return m_fpProfile;
    }

    // 关 cert verify — 仅自签名 dev/test 用. 默认 false (严格 verify).
    DVoid SetInsecureSkipVerify(DBool on);

    // 开启"系统信任根整链校验"(secure 模式下额外要求 server 链通到 OS 信任根)。
    // 默认 false — 低层 DAsyncSSLClient 保持"签名绑定 + hostname"(自签 dev/测试
    // 友好); 真实 HTTPS (DHttpClient) 默认开。配了 AddCAcert / pin / InsecureSkip
    // 时此项不另生效 (各自的信任决策优先)。平台无系统信任根 (POSIX 暂) 时退回
    // 旧行为不拒。
    DVoid SetUseSystemTrustRoots(DBool on);

    // 加自定义 trust root (X509 DER, Ed25519 self-signed 或 CA cert).
    // 实装: 从 cert 解出 Ed25519 pubkey 存起来; verify 时 leaf cert
    // signature 必须能用其中之一的 pubkey 校通过. Self-signed cert: leaf
    // 自己即是 CA, 校 leaf signed by itself. 多级 chain (intermediate 跨多
    // cert) + PEM auto-detect 留外层 wrapper. 返 true 当 pubkey 成功解 + 存.
    DBool AddCAcert(const DByte* der_or_pem, DInt32 len);
    DBool AddCAcert(const DBuffer& der_or_pem);

    // Cert-pinning trust 模式 — 加一个信任的 leaf Ed25519 pubkey. 多个
    // 多次调. 配后 _VerifyCert 强制 server cert 内含的 leaf pubkey 必须
    // 跟其中一个 pinned pubkey 完全相等 (constant-time 比较). 没配 = 旧
    // 行为 (仅 SAN match + handshake binding sig 校), 不强 pin.
    //
    // 用法: 已知 server 自签 Ed25519 cert 时给 build 时硬编 pubkey 进来.
    // 比起 InsecureSkipVerify=true (放行任意 cert), 这是 cert-pinning 路:
    // 防 MITM 替换 cert. 真 PKI chain build 留后续 phase.
    DVoid AddPinnedPubKey(const DByte pubkey[32]);
    DVoid AddPinnedPubKey(const DBuffer& pubkey);

    // curl --pinnedpubkey: 钉 leaf 证书 SubjectPublicKeyInfo 的 SHA-256(base64)。
    // b64List = ';' 分隔的多个 base64 hash (任一匹配即放行); 空 = 不钉。与 -k 独立
    // (即便 InsecureSkipVerify=true 也强校 pin)。不匹配 → _Verify 失败码 90 (= curl)。
    DVoid SetPinnedKeysSha256(const char* b64List);

    // 应用数据 IO — 明文. 内部走 TLS record AEAD 加解密.
    // CoRead: 返 >0 实际读字节; ==0 = 对端 close_notify 干净关; <0 = 错.
    //   fatal / malformed alert 返回 D_IOERR_TLS(-51)，不能当作正常 EOF。
    //   其余 <0 为底层 TCP 的错误码 (DAsyncTcpConn::CoRead 那一套):
    //   **D_IOERR_TIMEDOUT(-2) = 这次没读到, 连接还好好的**, D_IOERR_CONNRESET(-5)
    //   = 对端 RST, -1 = 未归类。请求-响应式的调用方按 `< 0` 一律当错处理即可;
    //   **长连接的空闲读必须把 -2 单独摘出来**, 否则每个读超时都会被当成断线,
    //   空闲的连接会自己拆掉自己。
    // CoWrite: 返实际写字节; <0 = 错.
    DInt32 CoRead(DByte* buf, DInt32 maxSize, DUInt32 timeoutMs = 0);
    DInt32 CoRead(DBuffer& out, DInt32 maxSize, DUInt32 timeoutMs = 0);
    DInt32 CoWrite(const DByte* data, DInt32 size);
    DInt32 CoWrite(const DBuffer& data);

    // 发 close_notify alert 后关 TCP. 析构会自动调.
    DVoid Close();

    // 暴露底层 tcp conn — 调试用. 业务别用.
    DAsyncTcpConn* _DebugGetTcp() const
    {
        return m_tcp;
    }

    // 最近 CoConnect* 失败原因 (curl 退出码风格): 0=成功, 6=DNS, 7=连接,
    // 28=超时, 35=TLS 握手, 60=证书校验失败。TCP 段失败沿用底层 TCP 码。
    DInt32 GetConnectFailCode() const
    {
        return m_sslFailCode;
    }

    // 绑定本地源地址 / 端口 (curl --interface / --local-port), 透传给底层 TCP。
    DVoid SetLocalBind(const char* localAddr, DUInt16 localPort)
    {
        m_bindAddr = (localAddr != NULL) ? localAddr : "";
        m_bindPort = localPort;
    }

    // mTLS 客户端证书 (curl -E/--cert + --key): 收到 server CertificateRequest 时
    // 用它回 Certificate + CertificateVerify。当前支持 Ed25519 钥 (seed32 → 由
    // DEd25519::KeyPair 派生 64 字节签名钥)。certDer 是 leaf 证书 DER。
    // mTLS 客户端证书 (R1.5: 任意算法). key 走 DTLS13PrivKey::ParsePEM/ParseDER —— RSA (PKCS#1 / PKCS#8)、
    // EC P-256|384 (SEC1 / PKCS#8)、Ed25519 (PKCS#8) 都收. 签名方案按服务端 CertificateRequest 里的
    // signature_algorithms 现挑 (DTLS13PrivKey::ChooseSigScheme), 一个都挑不出来则握手失败.
    // certDer may contain a leaf-first concatenated DER chain (16 certs / 64 KiB).
    DBool SetClientCert(const DByte* certDer, DInt32 certLen, const DTLS13PrivKey& key);
    DBool SetClientCert(const DBuffer& certDer, const DTLS13PrivKey& key);
    // 老入口: Ed25519 seed 形式, 内部转成上面的通用私钥.
    DBool SetClientCertEd25519(const DByte* certDer, DInt32 certLen, const DByte seed32[32]);
    DBool SetClientCertEd25519(const DBuffer& certDer, const DByte seed32[32]);

    // ---- R2.16: 后量子密钥交换 (X25519MLKEM768) ----
    //
    // **默认开**: ClientHello 里额外带一份 0x11EC 的 key_share, 排在经典组前面。
    // 服务端不认就挑经典组, 不多一轮握手, 也不需要 HelloRetryRequest。代价是
    // ClientHello 多约 1.2 KB —— 主流浏览器 2024 年起就是这么发的。
    //
    // 为什么现在就要: 抗的是"先抓下来、等有量子计算机再解"(harvest-now-decrypt-later)。
    // 这类风险跟对手今天有没有量子计算机无关, 只跟数据的保密年限有关。
    //
    // 关掉它的理由通常只有一个: 撞上对大 ClientHello 犯浑的中间设备。
    DVoid SetPostQuantum(DBool on)
    {
        m_pqEnabled = on;
    }
    DBool GetPostQuantum() const
    {
        return m_pqEnabled;
    }
    // 选择 CH1 预生成的首选后量子混合组 (OpenSSL 3.5/4.0 四元组):
    //   0x11EC X25519MLKEM768 (默认) / 0x11EB SecP256r1MLKEM768 / 0x11ED SecP384r1MLKEM1024 / 0x11EE curveSM2MLKEM768
    // 其余混合组仍会列在 supported_groups 中, 服务端强制要求时自动通过 HRR 按需生成。
    DBool SetPreferredPQGroup(DUInt16 group)
    {
        if (!DTLS13Hybrid::IsHybridGroup(group)) return false;
        m_pqPrefGroup = group;
        return true;
    }
    DUInt16 GetPreferredPQGroup() const
    {
        return m_pqPrefGroup;
    }
    DUInt16 GetNegotiatedGroup() const
    {
        return m_negotiatedGroup;
    }
    // OpenSSL 4.1 RFC 8701 GREASE 独立开关 (默认 false; 开启后在标准 ClientHello 中注入随机 GREASE 值抗僵化)
    DVoid SetGreaseEnabled(DBool on)
    {
        m_greaseEnabled = on;
    }
    DBool GetGreaseEnabled() const
    {
        return m_greaseEnabled;
    }

    // ---- 收紧 ClientHello 提供的 TLS 1.3 套件 ----
    //
    // 默认三个都 offer (AES-128-GCM / AES-256-GCM-SHA384 / ChaCha20-Poly1305)。
    // 传进来的表里**一个都不认识**时返 false 并**保持原表不动** —— 跟服务端那侧同一个
    // 约定: 想收紧却写错了名字, 得到的是一个明确的错误, 而不是"以为收紧了其实没有"。
    //
    // 认得 0x1301 / 0x1302 / 0x1303 —— 2026-09-05 起 0x1302 也能真走完 (见 m_hashLen)。
    DBool SetCipherSuites(const DUInt16* list, DInt32 n);

    // 当前会 offer 几个 (给调用方/测试查)。
    DInt32 GetOfferedCipherSuiteCount() const
    {
        return m_nOfferSuites;
    }

    // ---- TLS 协议版本钉选 (curl --tlsv1.2 / --tlsv1.3 / --tls-max) ----
    // minVer / maxVer 取值: 0 = 默认自动 (TLS 1.2..1.3), 0x0303 = TLS 1.2, 0x0304 = TLS 1.3。
    // 拒绝不安全的 TLS 1.0/1.1 以及 minVer > maxVer (两者均非 0) 的矛盾组合, 失败时保持原配置不动。
    DBool SetTlsVersionRange(DUInt16 minVer, DUInt16 maxVer);
    DUInt16 GetTlsMinVersion() const
    {
        return m_tlsMinVer;
    }
    DUInt16 GetTlsMaxVersion() const
    {
        return m_tlsMaxVer;
    }

    // ---- 收紧 ClientHello 提供的 TLS 1.2 AEAD 套件 (curl --ciphers) ----
    // 认得 0xC02F (ECDHE-RSA-AES128-GCM-SHA256), 0xC02B (ECDHE-ECDSA-AES128-GCM-SHA256),
    //     0xC030 (ECDHE-RSA-AES256-GCM-SHA384), 0xC02C (ECDHE-ECDSA-AES256-GCM-SHA384)。
    // 一个都不认识时返 false 并保持原表不动 (fail-closed)。
    DBool SetTls12CipherSuites(const DUInt16* list, DInt32 n);
    DInt32 GetOfferedTls12CipherSuiteCount() const
    {
        return m_nOfferSuites12;
    }
    DBool IsTls12() const
    {
        return m_isV12;
    }
    // 本次握手实际是否协商上了后量子组。
    DBool UsedPostQuantum() const
    {
        return m_usedPq;
    }

    // ---- R2.3: 会话恢复 (客户端侧) ----
    // 挂一个客户端级缓存 (不持有; 调用方保证它比本对象长寿). 挂上之后握手末尾收到的
    // NewSessionTicket 会被算成 resumption PSK 存进去, key = "host:port".
    // 恢复握手 (拿票据回去省一次公钥运算和证书传输) 见下一步; 现在先只存不用.
    DVoid SetSessionCache(DTLS13SessionCache* cache)
    {
        m_sessionCache = cache;
    }
    DTLS13SessionCache* GetSessionCache() const
    {
        return m_sessionCache;
    }
    // 最近一次握手是否收到过可用的 NewSessionTicket (存进缓存了).
    DBool GotSessionTicket() const
    {
        return m_gotTicket;
    }
    // 最近一次握手是不是恢复握手 (服务端认了我们带去的票据 → 没走证书链).
    DBool WasResumed() const
    {
        return m_resumed;
    }
    // 最近一次 ClientHello 里**带出去了** pre_shared_key 吗。
    // 与 WasResumed 的区别: 这个只说"我们提了", 服务端认不认是另一回事。
    // 之所以要能单独观测: 客户端可能因为**本端原因**悄悄不提 (缓存里没有、票据装不下
    // 扩展缓冲…), 而从外部看跟"服务端不认"完全一样 —— 2026-09-05 那个"票据超过约 50
    // 字节就静默不提"的缺陷正是这么藏住的。
    DBool OfferedPsk() const
    {
        return m_offeredPsk;
    }

    // ---- R2.2: OCSP stapling ----
    // ClientHello 总带 status_request (RFC 6066 §8). 服务端 staple 了就校验: 签名由签发者 (或
    // 一张 issuer 签发的 id-kp-OCSPSigning responder 证书) 验、CertID 与 leaf 匹配、thisUpdate ≤
    // now ≤ nextUpdate. 结果见 GetOCSPStatus.
    //   revoked                        → 直接拒 (失败码 60, 与证书校验失败同类)
    //   没 staple / 校不过 / unknown   → 默认放行 (软失败, 与主流浏览器一致)
    // SetRequireOCSP(true) = curl --cert-status: 上面那三种也拒 (失败码 91).
    DVoid SetRequireOCSP(DBool on)
    {
        m_requireOcsp = on;
    }
    DBool GetRequireOCSP() const
    {
        return m_requireOcsp;
    }
    // 最近一次握手的 staple 结果: -1 = 服务端没 staple; 0 = good; 1 = revoked; 2 = unknown;
    // 3 = 有 staple 但不可信 (签名/时效/CertID 不匹配, 或链里没有签发者可用来验).
    DInt32 GetOCSPStatus() const
    {
        return m_ocspStatus;
    }

    // ---- ALPN (RFC 7301), 仅 TLS 1.3 路径 ----
    // 设置要协商的 application protocol 列表 (按优先序), 如 {"h2","http/1.1"}.
    // 配后 ClientHello 会带 ALPN 扩展; 不配则不发 ALPN. 最多存 4 个, 多余忽略.
    // n<=0 或 protos==NULL 清空设置.
    DVoid SetALPNProtocols(const char* const* protos, DInt32 n);

    // 服务器在 EncryptedExtensions 里选中的 protocol (如 "h2"); 没协商成功返 "".
    const char* GetSelectedALPN() const;

    // ---- 握手观测 (给"看得见协议"类工具展示 TLS 连接过程用) ----
    // 握手每推进一步就回调一次, 让调用方能把过程摊开展示 (逐步时间线 / 教学 /
    // 排障)。回调在跑握手的那个协程里同步调用 —— 只做记录, 别在里面阻塞。
    // 不设则零开销 (只多一次空指针判断)。
    enum TraceStep
    {
        TRACE_TCP_CONNECTED = 0,  // TCP 三次握手完成
        TRACE_CLIENT_HELLO,       // ClientHello 已发出 (detail = SNI)
        TRACE_SERVER_HELLO,       // 收到 ServerHello (detail = 协商出的密码套件名)
        TRACE_ENCRYPTED_EXT,      // 收到 EncryptedExtensions (detail = 选中的 ALPN)
        TRACE_CERTIFICATE,        // 收到服务器证书链 (detail = "N 级")
        TRACE_CERT_VERIFIED,      // 证书链验证通过
        TRACE_FINISHED,           // 双方 Finished 交换完毕
        TRACE_CONNECTED,          // 握手完成, 可以发应用数据
        TRACE_FAILED              // 失败 (detail = 原因)
    };
    // step 取 TraceStep; detail 是该步的补充信息 (可为空串, 永不为 NULL)。
    typedef DVoid (*TraceFn)(DInt32 step, const char* detail, DVoid* userData);
    DVoid SetTraceCallback(TraceFn fn, DVoid* userData)
    {
        m_traceFn = fn;
        m_traceUd = userData;
    }

    // ---- TLS 1.3 ECH (Encrypted Client Hello, draft-ietf-tls-esni / RFC 9460) ----
    // 配置服务端 ECHConfig 或 ECHConfigList (支持 X25519 + HKDF-SHA256 + AES-128-GCM).
    // 启用后 ClientHelloInner 携带真实 SNI 经 HPKE 加密封装进 ClientHelloOuter (外层 SNI = public_name),
    // 并严格校验 ServerHello.random[24..31] 的 8B accept_confirmation (失败一律 fail-closed, 不降级 TLS 1.2).
    DBool SetECHConfig(const DByte* configListOrSingle, DInt32 len);
    DVoid ClearECHConfig();
    DBool HasECHConfig() const
    {
        return m_echConfig.GetSize() > 0u;
    }
    DBool WasECHAccepted() const
    {
        return m_echAccepted;
    }

    // ---- 协商结果 (握手成功后有效) ----
    DUInt16 GetCipherSuite() const
    {
        return m_cipher;
    }  // 0x1301/0x1302/0x1303
    const char* GetCipherSuiteName() const;  // 如 "TLS_AES_128_GCM_SHA256"
    const char* GetTlsVersionName() const;   // "TLS 1.3" / "TLS 1.2"
    // 服务器证书链的 Certificate 消息原文 (含 4 字节握手头); 空 = 没收到。
    // 调用方可自行用 DX509 逐级解析。
    const DBuffer& GetServerCertMsg() const
    {
        return m_cert_msg;
    }

private:
    friend class DTestClientReview;
    DVoid _Trace(DInt32 step, const char* detail)
    {
        if (m_traceFn) m_traceFn(step, detail ? detail : "", m_traceUd);
    }
    TraceFn m_traceFn;
    DVoid* m_traceUd;

    // ---- 握手相关 (Phase 45a-b 填) ----
    DBool _DoHandshake(const char* host, DUInt32 timeoutMs);

    // ---- TLS 1.2 路径 (够到只支持 1.2 的真实站点, 如 www.baidu.com) ----
    // 1.3 握手失败 (server 回 protocol_version alert) 时 CoConnectHostname 重连
    // 退到这里。ECDHE_RSA/ECDSA + AES-128-GCM。
    DBool _DoHandshake12(const char* host, DUInt32 timeoutMs, DBool isFallback = false);
    DBool _SendPlainRecord12(DByte type, const DByte* data, DInt32 len);
    // 读一条完整 TLS 记录: typeOut=record content type, out=fragment 体 (原样,
    // 未解密), outLen=体长。返 false=读失败。
    DBool _RecvRecord12(DByte* typeOut, DByte* out, DInt32 outCap, DInt32* outLen, DUInt32 timeoutMs);
    // 失败重试 1.2 前重置收包 / 序列号状态。
    DVoid _ResetHandshakeState();

    DBool _SendClientHello(const char* host, DUInt32 timeoutMs);  // host = SNI
    DBool _RecvServerHello(const char* host,
                           DUInt32 timeoutMs);  // 含 RFC 8446 §4.1.4 HRR 与 ProcessServerHello key derive
    DBool _RecvEncryptedHandshake(DUInt32 timeoutMs);             // EE/Cert/CV/SF (Phase 45b)
    DBool _SendClientFinished();                                  // (Phase 45b)
    DBool _VerifyCert(const char* host);                          // (Phase 45b/d)
    DBool _PinnedSpkiOk(const DByte* leafDer, DInt32 leafLen);  // --pinnedpubkey SPKI-SHA256

    // ---- record I/O (Phase 45c 填) ----
    DBool _SendRecord(DByte content_type, const DByte* plaintext, DInt32 ptLen, DBool encrypted);
    DBool _RecvRecord(DByte* type_out, DByte* plaintext_out, DInt32 ptCap, DInt32* ptLen_out, DUInt32 timeoutMs);

    // AEAD record encrypt/decrypt dispatched on m_cipher (AES-128-GCM /
    // ChaCha20-Poly1305). key 缓冲须 ≥ 该 cipher 所需长度 (16 或 32).
    DBool _OnKeyUpdate(const DByte* body, DInt32 len);
    DBool _RecEncrypt(const DByte* key, const DByte* iv, DUInt64 seq, DByte content_type, const DByte* pt, DInt32 ptLen,
                      DByte* rec_out, DInt32* recLen_out);
    // 写一条 record (plaintext <= 16 KB)。CoWrite 在它之上循环 —— 见 .cpp 的注释:
    // 调用方基本都没有分批, 所以分批这件事必须由这一层自己做。
    DInt32 _CoWriteOneRecord(const DByte* data, DInt32 size);
    DBool _RecDecrypt(const DByte* key, const DByte* iv, DUInt64 seq, const DByte* rec, DInt32 recLen,
                      DByte* pt_out, DInt32* ptLen_out, DByte* ct_out);

    DEventLoop* m_loop;
    DAsyncTcpConn* m_tcp;
    DBool m_handshaked;
    // 这次 1.3 握手里服务端已经用 ServerHello 选定了 TLS 1.3。之后再失败就是 1.3 握手本身的失败, 不降到 1.2 重连
    // (见 CoConnectHostnameSni)。
    DBool m_v13Selected;
    DInt32 m_sslFailCode;  // 最近 connect 失败原因 (0/6/7/28/35/60, curl 退出码风格)
    DStringA m_bindAddr;   // --interface 源地址
    DUInt16 m_bindPort;    // --local-port 源端口
    // mTLS 客户端证书. m_hasClientCert=false 时所有 mTLS 路径不动。
    DBool m_hasClientCert;
    DBuffer m_clientCertDer;    // leaf-first concatenated DER certificate chain
    DTLS13PrivKey m_clientKey;  // 任意算法私钥 (R1.5; 原来只存 Ed25519 的 64 字节签名钥)
    DBuffer m_crMsg;            // 收到的 CertificateRequest 整条消息 (含 4B 头); 空=没收到
    // R2.3: 会话恢复.
    DTLS13SessionCache* m_sessionCache;  // 不持有
    DByte m_resumptionMaster[48];        // resumption_master_secret (握手末尾算好)
    DBool m_haveResMaster;
    DBool m_gotTicket;     // 本次握手存下过票据
    DStringA m_cacheHost;  // 缓存 key 的 host (= 逻辑目标, 走代理时也是目标而非代理)
    DUInt16 m_cachePort;
    DBool m_offeredPsk;         // 本次 ClientHello 带了 pre_shared_key
    DBool m_resumed;            // 服务端回带了 pre_shared_key → 恢复握手
    DByte m_offeredPskKey[48];  // 带出去的那条 PSK (服务端接受时用它起密钥调度)
    DInt32 m_offeredPskLen;
    // 处理一条 post-handshake 的 NewSessionTicket: 解析 → 算 PSK → 存缓存. 认不出就忽略.
    DVoid _OnNewSessionTicket(const DByte* msg, DInt32 msgLen);
    DVoid _RememberCacheKey(const char* host, DUInt16 port);

    // R2.2: OCSP stapling.
    DBool m_requireOcsp;  // SetRequireOCSP
    DInt32 m_ocspStatus;  // 见 GetOCSPStatus (每次握手前复位为 -1)
    // 校验 leaf 的 stapled OCSP; 置 m_ocspStatus. 返 false = 应当拒这次握手 (已设 m_sslFailCode).
    DBool _CheckOCSPStaple(const DByte* certBody, DInt32 certBodyLen, const DByte* leaf, DInt32 leafLen);

    DBool m_insecureSkipVerify;
    DBool m_useSystemRoots;  // secure 模式额外要求链通到 OS 系统信任根 (默认 false)
    DStringA m_pinnedSpki;   // --pinnedpubkey: ';' 分隔的 base64(SHA256(SPKI)) 钉子; 空=不钉
    DBool m_closed;

    // ---- TLS 1.2 协商后状态 (m_isV12=true 时 CoRead/CoWrite 走 DTLS12 记录层) ----
    DBool m_isV12;
    DUInt32 m_resolveMs;    // C9: DNS 解析完
    DUInt32 m_tcpMs;        // C9: TCP 连上
    DUInt32 m_handshakeMs;  // C9: TLS 握手完
    DByte m_v12_cli_key[32];
    DByte m_v12_srv_key[32];
    DByte m_v12_cli_salt[4];
    DByte m_v12_srv_salt[4];
    DInt32 m_v12_keyLen;
    DUInt64 m_v12_wseq;  // client→server 记录序列号 (CCS 后从 0 起, 应用数据从 1)
    DUInt64 m_v12_rseq;  // server→client

    // X25519 + secp256r1 + secp384r1 + SM2 ephemeral keys — 握手期间用.
    DByte m_x25519_sk[32];
    DByte m_p256_sk[32];
    DByte m_p384_sk[48];
    DByte m_sm2_sk[32];
    // OpenSSL 3.5 后量子混合三元组解封密钥与 client share (均放堆 DBuffer 以严控协程栈尺寸预算)
    DBuffer m_pqDkBuf;
    DBuffer m_pqShareBuf;
    DUInt16 m_pqPrefGroup;      // 首选 CH1 混合组 (默认 0x11EC)
    DUInt16 m_activePqGroup;    // 当前 m_pqDkBuf / m_pqShareBuf 对应的混合组
    DUInt16 m_negotiatedGroup;  // ServerHello 实际协商出的 NamedGroup
    DBool m_pqReady;            // 这次握手带了后量子 key_share
    DBool m_pqEnabled;          // SetPostQuantum; 默认开
    DBool m_usedPq;             // 服务端确实选了后量子混合组 (0x11EB / 0x11EC / 0x11ED)
    // ClientHello 里 offer 哪些 1.3 套件 (SetCipherSuites 可收紧)。
    // 2026-09-05 起三个都能走完 (含 0x1302 AES-256-GCM-SHA384) —— 这一层的
    // transcript / Finished / 应用钥派生已按 m_hashLen 分支, 见 .cpp 的 _TranscriptHash。
    DUInt16 m_offerSuites[3];
    DInt32 m_nOfferSuites;
    DByte m_client_random[32];

    // 协商出的 TLS 1.3 cipher suite (ProcessServerHelloAny 填). 决定每条
    // record 走哪个 AEAD: AES-128-GCM(0x1301) / AES-256-GCM(0x1302) /
    // ChaCha20-Poly1305(0x1303).
    DUInt16 m_cipher;
    // 协商出的哈希长度: 32 (SHA-256 族) 或 48 (SHA-384, 即 0x1302)。
    // **所有 transcript / Finished / secret 的有效长度都是它**, 不是缓冲大小。
    // 握手前是 32 (没协商时的安全默认)。
    DInt32 m_hashLen;

    // ClientHello / ServerHello 完整 message bytes (transcript hash 累积用).
    DBuffer m_ch_msg;  // 含 4-byte handshake header
    DBuffer m_sh_msg;

    // 握手期 traffic keys + seq. KEY 缓冲 32B 容纳 ChaCha20/AES-256 (AES-128 用前 16B).
    DByte m_client_hs_key[32];
    DByte m_client_hs_iv[12];
    DByte m_server_hs_key[32];
    DByte m_server_hs_iv[12];
    // secret 缓冲按**最大哈希**(SHA-384 的 48B)留; 实际有效长度是 m_hashLen。
    DByte m_client_hs_ts[48];  // 握手 traffic secret — client→server
    DByte m_server_hs_ts[48];  // 握手 traffic secret — server→client
    DByte m_handshake_secret[48];
    DUInt64 m_client_hs_seq;
    DUInt64 m_server_hs_seq;

    // 握手 message bytes 给 transcript hash 累积用. CH/SH 已收即填; EE/SF
    // 在 _RecvEncryptedHandshake 内填. Cert/CV 可选 (server 不发就空).
    DBuffer m_ee_msg;
    DBuffer m_cert_msg;
    DBuffer m_cv_msg;
    DBuffer m_sf_msg;

    // 应用期 traffic keys + seq (handshake 完成后填). KEY 32B (见握手 key 注释).
    DByte m_client_app_ts[48];
    DByte m_server_app_ts[48];
    DByte m_client_app_key[32];
    DByte m_client_app_iv[12];
    DByte m_server_app_key[32];
    DByte m_server_app_iv[12];
    DUInt64 m_client_app_seq;
    DUInt64 m_server_app_seq;

    // 接收侧累积 buf — TLS record 可能跨多个 CoRead.
    DBuffer m_rxBuf;
    DInt32 m_rxSize;

    // 解密后剩余 plaintext (一个 record 解出后塞这里, CoRead 一点点取).
    DBuffer m_postHandshake;
    DBuffer m_plaintextBuf;
    DInt32 m_plaintextHead;
    DInt32 m_plaintextTail;

    // 自定义 trust roots — Ed25519 pubkeys 抠出来存, 32 * N concat.
    DBuffer m_caPubKeys;
    DInt32 m_caPubKeyCount;
    DTLS13TrustStore m_caStore;  // AddCAcert 的根 (PEM bundle / 任意算法 DER); 非空时链必须通到其中一个 (R1.4)
    // Pinned Ed25519 pubkeys (cert pinning). 32 * N byte concat.
    DBuffer m_pinnedPubKeys;
    DInt32 m_pinnedPubKeyCount;

    // ---- ALPN (RFC 7301) ----
    DStringA m_alpnProtos[4];  // 客户端要协商的 protocol 列表 (优先序)
    DInt32 m_alpnCount;        // 有效条数 (0 = 不发 ALPN)
    DStringA m_selectedAlpn;   // server 选中的 protocol; "" = 未协商
    DInt32 m_fpProfile;        // TLS 1.3 ClientHello 指纹档位 (DTLS13FingerprintProfile)
    DBool m_greaseEnabled;     // RFC 8701 GREASE 独立开关 (OpenSSL 4.1)

    // ---- TLS 1.3 ECH (draft-ietf-tls-esni / RFC 9460) ----
    DBuffer m_echConfig;  // 单个已验证 ECHConfig (0xFE0D, X25519 + HKDF-SHA256 + AES-128-GCM)
    DBool m_echOffered;
    DBool m_echAccepted;

    // ---- TLS 版本范围钉选 & TLS 1.2 自定义套件 (curl --tlsv1.2/--tlsv1.3/--tls-max/--ciphers) ----
    DBool _AllowTls13() const
    {
        return m_tlsMaxVer == 0u || m_tlsMaxVer >= 0x0304u;
    }
    DBool _AllowTls12() const
    {
        return m_tlsMinVer == 0u || m_tlsMinVer <= 0x0303u;
    }
    DUInt16 m_tlsMinVer;         // 0=自动, 0x0303=TLS 1.2, 0x0304=TLS 1.3
    DUInt16 m_tlsMaxVer;         // 0=自动, 0x0303=TLS 1.2, 0x0304=TLS 1.3
    DUInt16 m_offerSuites12[4];  // 自定义 TLS 1.2 套件列表
    DInt32 m_nOfferSuites12;     // 0 = 使用 DTLS12 默认全套 4 个 AEAD 套件

    D_DISALLOW_COPY_AND_ASSIGN(DAsyncSSLClient)
};
