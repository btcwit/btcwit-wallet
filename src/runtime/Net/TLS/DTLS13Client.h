//
//  DTLS13Client.h
//
//  TLS 1.3 client handshake state machine — drives the handshake across
//  TLS13KS (key schedule), TLS13Rec (record layer), TLS13Wire (CH/SH
//  marshaling), and DCurve25519 (X25519 ECDH).
//
//  Cipher suite locked: TLS_AES_128_GCM_SHA256 + X25519 named group.
//  This is the most common "minimal viable" TLS 1.3 configuration; future
//  PRs add cipher suite negotiation + AES-256-GCM + ChaCha20-Poly1305 +
//  ECDSA / RSA-PSS auth.
//
//  Usage flow:
//    1. caller → BuildClientHello(sk, random, out)  → ClientHello bytes
//    2. caller sends ClientHello over network, receives ServerHello bytes
//    3. caller → ProcessServerHello(...)  → derives handshake traffic keys
//    4. caller decrypts subsequent server records via DecryptHandshakeRec
//    5. (future) verify Finished, derive app traffic keys
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

#define DTLS13C_HASH_LEN 32  // SHA-256
#define DTLS13C_AES128_KEY 16
#define DTLS13C_IV_LEN 12

// 浏览器 TLS 1.3 ClientHello 指纹配置 (JA3 / JA4 协议级拟真)
enum DTLS13FingerprintProfile
{
    DTLS13_FP_DEFAULT = 0,      // Dream 原生默认 ClientHello
    DTLS13_FP_CHROME_131 = 1,   // Chrome 131 (GREASE + Chrome 套件/扩展/签名算法顺序)
    DTLS13_FP_SAFARI_18 = 2,    // Safari 18 (GREASE + Safari 套件/扩展/签名算法顺序)
    DTLS13_FP_FIREFOX_133 = 3,  // Firefox 133 (无 GREASE + Firefox 套件/扩展/签名算法顺序)
};

class DAPI DTLS13Client
{
public:
    // Build a ClientHello (incl. 4-byte handshake header) using:
    //   x25519_sk[32]: caller's X25519 secret scalar
    //   client_random[32]: caller-supplied client random
    //   out, outCap: caller buffer
    //   Returns bytes written, or -1 on error.
    //
    // Internally derives client's X25519 pubkey via Curve25519, then constructs
    // ClientHello with X25519 key share + standard extensions.
    //   sni: 可选 SNI host_name (server_name 扩展). NULL => 省略; 连真实
    //        HTTPS 站点 (如 baidu) 必传, 否则服务器据缺失 SNI 拒握手.
    //   extra_exts/extra_len: 可选, 预编码好的额外扩展原始字节 (按序追加到扩展尾,
    //        如 ALPN 扩展, 由 DTLS13Wire::BuildALPNExtension 生成). NULL/0 => 不追加.
    static DInt32 BuildClientHello(const DByte x25519_sk[32], const DByte client_random[32], DByte* out, DInt32 outCap,
                                   const char* sni = NULL, const DByte* extra_exts = NULL, DInt32 extra_len = 0);

    // Process a ServerHello message (incl. 4-byte handshake header).
    //   Computes X25519 ECDH shared = client_sk × server_pk.
    //   Runs TLS 1.3 key schedule: early_secret → handshake_secret.
    //   Derives client_hs_traffic_secret + server_hs_traffic_secret using
    //   transcript hash (= SHA-256 of CH || SH bodies).
    //
    //   ch_msg/ch_msg_len: full ClientHello message bytes (for transcript)
    //   sh_msg/sh_msg_len: full ServerHello message bytes
    //   x25519_sk[32]: same secret used in BuildClientHello
    //
    //   Outputs:
    //     handshake_secret[32]
    //     client_hs_traffic_secret[32]
    //     server_hs_traffic_secret[32]
    //     server_hs_key[16] / server_hs_iv[12]: ready for AEAD record decrypt
    //     client_hs_key[16] / client_hs_iv[12]: ready for AEAD record encrypt
    //
    //   Returns true if SH parses correctly + version is TLS 1.3 + group is X25519.
    static DBool ProcessServerHello(const DByte* ch_msg, DInt32 ch_msg_len, const DByte* sh_msg, DInt32 sh_msg_len,
                                    const DByte x25519_sk[32], DByte handshake_secret[32], DByte client_hs_ts[32],
                                    DByte server_hs_ts[32], DByte client_hs_key[16], DByte client_hs_iv[12],
                                    DByte server_hs_key[16], DByte server_hs_iv[12]);

    // Derive application traffic keys (RFC 8446 §7.1).
    //
    //   handshake_secret[32]: from ProcessServerHello
    //   transcript_hash_through_sf[32]: SHA-256 of CH..ServerFinished
    //                                    (caller computes after receiving + verifying SF)
    //
    //   Outputs:
    //     master_secret[32]
    //     client_app_ts[32] / server_app_ts[32]: application traffic secrets
    //         (used later for key_update via HKDF-Expand-Label "traffic upd")
    //     client_app_key[16] / client_app_iv[12]
    //     server_app_key[16] / server_app_iv[12]
    //
    // After this call the caller can encrypt/decrypt application records
    // via DTLS13Rec::Encrypt_AES128_GCM / Decrypt_AES128_GCM with content_type
    // = DTLS13_CT_APPDATA.
    static DBool DeriveAppKeys(const DByte handshake_secret[32], const DByte transcript_hash_through_sf[32],
                               DByte master_secret[32], DByte client_app_ts[32], DByte server_app_ts[32],
                               DByte client_app_key[16], DByte client_app_iv[12], DByte server_app_key[16],
                               DByte server_app_iv[12]);

    // ---- PR-15 / cipher-suite + curve agility ----
    //
    // Build a ClientHello advertising multiple TLS 1.3 cipher suites AND two
    // key exchange groups (X25519 + secp256r1).
    //
    // Cipher suites offered (SHA-256 family only — the transcript-hash agility
    // for SHA-384 is intentionally not wired here, so we never advertise a
    // suite we cannot finish):
    //   TLS_AES_128_GCM_SHA256       (0x1301)
    //   TLS_CHACHA20_POLY1305_SHA256 (0x1303)
    //
    // Key exchange groups offered (key_share carries one share per group):
    //   X25519     (0x001D) — pubkey derived from x25519_sk
    //   secp256r1  (0x0017) — uncompressed point derived from p256_sk
    //
    // Server picks one cipher + one group; ProcessServerHelloAny dispatches the
    // key schedule and ECDH accordingly.
    //   cipher_suites/nCipher (R2.13, 2026-09): 按优先序 offer 的套件表; NULL/0 = 默认
    //        {AES_128_GCM_SHA256, AES_256_GCM_SHA384, CHACHA20_POLY1305_SHA256}. 三个套件的记录层与密钥调度
    //        (含 SHA-384) 都已接通, 所以默认三个全 offer. 签名算法列表固定为本端会验的七种.
    //   body 直接写进 out+4 (带 pre_shared_key ticket 时 CH 可到数 KB, 不再用固定栈缓冲).
    //   hybrid_share (R2.16): X25519MLKEM768 (0x11EC) 的 client share, 1216 字节
    //        (由 DTLS13Hybrid::BuildClientShare 生成)。非 NULL 时把它作为**第一个**
    //        key_share 一起 offer, 组顺序 0x11EC / x25519 / secp256r1 —— 服务端不认
    //        后量子就自动挑经典组, 不多一轮握手。代价是 ClientHello 大约多 1.2 KB。
    //        传 NULL = 只 offer 两个经典组 (老行为, 逐字节不变)。
    static DInt32 BuildClientHelloAny(const DByte x25519_sk[32], const DByte p256_sk[32], const DByte client_random[32],
                                      DByte* out, DInt32 outCap, const char* sni = NULL, const DByte* extra_exts = NULL,
                                      DInt32 extra_len = 0, const DUInt16* cipher_suites = NULL, DInt32 nCipher = 0,
                                      const DByte* hybrid_share = NULL, DUInt16 hybrid_group = 0x11EC,
                                      DBool grease = false);

    // 构造符合主流浏览器 JA3/JA4 特征的 RFC 8446 TLS 1.3 ClientHello (含 4B 握手头)。
    // profile = DTLS13_FP_DEFAULT 时直接等价 BuildClientHelloAny；
    // Chrome/Safari/Firefox 档位按各自真实的 GREASE、套件顺序、扩展顺序、签名算法顺序与 32B 会话兼容 ID 构造，
    // 且仅协商 TLS 1.3 (0x0304) 及本端可完成的 AEAD/密钥共享，确保既具备真实浏览器 JA3/JA4 指纹又能稳定完成握手。
    // alpn_ext/alpn_len: 预编码的 ALPN 扩展 (可选，置于该浏览器真实 ALPN 槽位)。
    // tail_exts/tail_len: 追加在扩展尾部的原始扩展字节 (如 pre_shared_key，RFC 8446 §4.2.11 要求必须位于最后)。
    static DInt32 BuildClientHelloProfiled(DInt32 profile, const DByte x25519_sk[32], const DByte p256_sk[32],
                                           const DByte client_random[32], DByte* out, DInt32 outCap,
                                           const char* sni = NULL, const DByte* alpn_ext = NULL, DInt32 alpn_len = 0,
                                           const DByte* tail_exts = NULL, DInt32 tail_len = 0,
                                           const DByte* hybrid_share = NULL);

    // Process a ServerHello with cipher-suite + curve agility.
    //
    //   x25519_sk[32]: the X25519 ephemeral secret used in BuildClientHelloAny
    //   p256_sk[32]:   the secp256r1 ephemeral secret used in BuildClientHelloAny
    //                  (ECDH uses whichever matches the server-selected group)
    //   negotiated_cs_out: which cipher_suite the server picked
    //   hash_len_out:      32 for SHA-256, 48 for SHA-384
    //   key_len_out:       16 for AES-128, 32 for AES-256 / ChaCha20
    //
    // Output buffers are sized for the maximum across suites
    // (48-byte secrets for SHA-384, 32-byte keys for AES-256). Caller MUST
    // use *_len_out to know how many bytes are valid in each buffer.
    static DBool ProcessServerHelloAny(const DByte* ch_msg, DInt32 ch_msg_len, const DByte* sh_msg, DInt32 sh_msg_len,
                                       const DByte x25519_sk[32], const DByte p256_sk[32], DUInt16* negotiated_cs_out,
                                       DInt32* hash_len_out, DInt32* key_len_out, DByte handshake_secret[48],
                                       DByte client_hs_ts[48], DByte server_hs_ts[48], DByte client_hs_key[32],
                                       DByte client_hs_iv[12], DByte server_hs_key[32], DByte server_hs_iv[12],
                                       const DByte* psk = NULL, DInt32 pskLen = 0, const DByte* mlkem_dk = NULL,
                                       const DByte* p384_sk = NULL, DInt32 mlkem_dk_len = 0,
                                       const DByte* sm2_sk = NULL);
    // mlkem_dk (R2.16): BuildClientHelloAny 那次 hybrid_share 配套的 ML-KEM 解封密钥
    // (2400 字节)。服务端选了 0x11EC 时必须给, 否则这次握手判失败 —— 我们 offer 了却
    // 解不开是本端的 bug, 不该静默降级 (降级会把"协商成功了后量子"悄悄变回经典组,
    // 正是要防的那件事)。服务端选经典组时这个参数不看。
    // psk/pskLen (R2.3): 服务端在 ServerHello 里接受了 pre_shared_key 时传 resumption PSK (长度必须 = 所选套件的
    // 哈希长), Early Secret 以它为输入; NULL = 全握手 (零 PSK). 服务端拒绝 PSK 时调用方传 NULL.

    // App-key derivation parametrized by the negotiated cipher.
    //
    //   negotiated_cs:  the cipher suite from ProcessServerHelloAny
    //   handshake_secret: hash_len bytes (32 or 48 from above)
    //   transcript_hash_through_sf: hash_len bytes (32 or 48)
    //
    // Output buffers same sizing as the handshake-key path.
    static DBool DeriveAppKeysAny(DUInt16 negotiated_cs, const DByte* handshake_secret,
                                  const DByte* transcript_hash_through_sf, DByte master_secret[48],
                                  DByte client_app_ts[48], DByte server_app_ts[48], DByte client_app_key[32],
                                  DByte client_app_iv[12], DByte server_app_key[32], DByte server_app_iv[12]);

private:
    D_DISALLOW_ALL_DEFAULT(DTLS13Client);
};


// RFC 8446 §4 client 握手 flight 时序状态机 (sans-IO, 不碰加解密)。
//
// 上面的 DTLS13Client 是 "caller 自己按步驱动" 的静态函数集 (BuildClientHello /
// ProcessServerHello / DeriveAppKeys…), 调用方得自己保证服务端这串 flight
// (ServerHello → EncryptedExtensions → [CertificateRequest] → Certificate →
// CertificateVerify → Finished) 顺序合法、不重复、不缺失。一个被篡改/乱序的
// flight 若不校验会让握手状态错乱。
//
// DTLS13ClientHandshake 专做这件事: 喂已解密的握手消息 (含 4 字节 hs 头), 按
// 当前状态校验消息类型是否是 RFC 8446 期望的下一条, 做状态转移; 乱序 / 重复 /
// 非法类型 / 头长度不符一律落 FAILED。纯时序校验, 不持有任何密钥/transcript ——
// 加解密仍由 DTLS13Client 静态函数完成, 这层只拦非法 flight 顺序。
enum DTLS13HsState
{
    DTLS13_HSST_START = 0,            // 未发 ClientHello
    DTLS13_HSST_WAIT_SERVER_HELLO,    // CH 已发, 等 ServerHello
    DTLS13_HSST_WAIT_ENCRYPTED_EXT,   // 等 EncryptedExtensions
    DTLS13_HSST_WAIT_CERT_OR_CR,      // 等 Certificate 或 (mTLS) CertificateRequest
    DTLS13_HSST_WAIT_CERT,            // (收过 CR) 等 Certificate
    DTLS13_HSST_WAIT_CERT_VERIFY,     // 等 CertificateVerify
    DTLS13_HSST_WAIT_FINISHED,        // 等 server Finished
    DTLS13_HSST_WAIT_CLIENT_FINISHED, // server flight 完, 待本端发 Finished
    DTLS13_HSST_CONNECTED,            // 握手完成
    DTLS13_HSST_FAILED,               // flight 时序/格式违例
};

class DAPI DTLS13ClientHandshake
{
public:
    DTLS13ClientHandshake();
    DTLS13ClientHandshake(DTLS13ClientHandshake&& other) noexcept;
    DTLS13ClientHandshake& operator=(DTLS13ClientHandshake&& other) noexcept;
    DVoid Swap(DTLS13ClientHandshake& other) noexcept;

    // 本端 ClientHello 已发出: START→WAIT_SERVER_HELLO。
    DVoid ClientHelloSent();

    // 喂一条已解密的握手消息 (msg[0]=hs type, msg[1..3]=24-bit 长度, 后接 body)。
    // 校验类型符合当前状态期望的下一条 flight 消息 + 头内长度与 len 自洽; 合法则
    // 转移并返 true, 否则落 FAILED 返 false。
    DBool OnHandshakeMsg(const DByte* msg, DInt32 len);

    // server flight 收完 (WAIT_CLIENT_FINISHED) 后, 本端 Finished 已发: → CONNECTED。
    DBool ClientFinishedSent();

    DTLS13HsState GetState() const { return m_state; }
    DBool IsConnected() const { return m_state == DTLS13_HSST_CONNECTED; }
    DBool IsFailed() const { return m_state == DTLS13_HSST_FAILED; }
    DBool WasCertRequested() const { return m_certRequested; }  // 是否 mTLS (收到 CertificateRequest)

private:
    D_DISALLOW_COPY_AND_ASSIGN(DTLS13ClientHandshake);
    DVoid _fail() { m_state = DTLS13_HSST_FAILED; }
    DTLS13HsState m_state;
    DBool m_certRequested;
};
