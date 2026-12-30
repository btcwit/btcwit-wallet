//
//  DAsyncSSL.cpp — 协程化 TLS 1.3 client (Phase 45a 实装).
//
//  Phase 45a 范围:
//    - CoConnect → TCP connect + 发 ClientHello + 收 ServerHello + 派生
//      握手 traffic keys. 不解密握手剩余 (EE/Cert/CV/SF), 不发 client
//      Finished, 不验 cert.
//    - CoRead/CoWrite 暂时返 -1 (Phase 45c 才装).
//

#include "DAsyncSSL.h"
#include "DAsyncTcp.h"
#include "DEventLoop.h"
#include "Net/TLS/DTLS13Client.h"
#include "Net/TLS/DTLS13KS.h"
#include "Net/TLS/DTLS13PSK.h"
#include "Net/TLS/DTLS13Wire.h"
#include "Net/TLS/DTLS13Rec.h"
#include "Net/TLS/DTLS13Finished.h"
#include "Net/TLS/DTLS13X509.h"        // Phase 172: 抠 ECDSA/RSA pubkey
#include "Net/TLS/DTLS13CertVerify.h"  // Phase 172: Verify_ECDSA / RSA-PSS
#include "Net/TLS/DTLS13ClientAuth.h"  // mTLS: build client Cert + CertVerify
#include "Net/TLS/DTLS12.h"            // TLS 1.2 路径 (够到只支持 1.2 的站)
#include "Crypt/Misc/DSecureCompare.h"
#include "Crypt/ECC/DEd25519.h"
#include "Crypt/ECC/DCurve25519.h"
#include "Crypt/ECC/DECP256.h"      // TLS 1.2 ECDHE secp256r1
#include "Crypt/ECC/DECP384.h"
#include "Crypt/ECC/DECDSADER.h"    // TLS 1.2 ECDSA SKE 签名 DER→raw
#include "Crypt/Cipher/Asym/DRSAPKCS1.h"  // TLS 1.2 RSA SKE 验签
#include "Crypt/Cipher/Asym/DASymCrypt.h"  // DRSAKey
#include "Crypt/Hash/DDigest.h"
#include "Base/DStdLib.h"
#include "Base/DAPI.h"
#include "Base/DAtomic.h"
#include "Base/DIOErr.h"
#include "Base/DNew.h"

namespace
{
// Per-instance KeyUpdate counter (stored out-of-band to keep DAsyncSSLClient ABI unchanged).
struct _AsyncSslKuSlot
{
    const DVoid* key;
    DUInt32 count;
};
static const DUInt32 kAsyncSslKuSlots = 512u;
static const DUInt32 kAsyncSslMaxKeyUpdates = 64u;
static DAtomInt32 g_asyncSslKuLock = 0;
static _AsyncSslKuSlot g_asyncSslKuTable[kAsyncSslKuSlots];

static DVoid _AsyncSslKuLock()
{
    while (!DAtomCAS32(&g_asyncSslKuLock, 0, 1))
    {
    }
}

static DVoid _AsyncSslKuUnlock()
{
    DAtomStoreRelease32(&g_asyncSslKuLock, 0);
}

static DBool _AsyncSslKuIncrement(const DVoid* self)
{
    if (self == NULL) return false;
    _AsyncSslKuLock();
    DUInt32 freeIdx = kAsyncSslKuSlots;
    for (DUInt32 i = 0; i < kAsyncSslKuSlots; ++i)
    {
        if (g_asyncSslKuTable[i].key == self)
        {
            if (g_asyncSslKuTable[i].count >= kAsyncSslMaxKeyUpdates)
            {
                _AsyncSslKuUnlock();
                return false;
            }
            g_asyncSslKuTable[i].count++;
            _AsyncSslKuUnlock();
            return true;
        }
        if (freeIdx == kAsyncSslKuSlots && g_asyncSslKuTable[i].key == NULL)
        {
            freeIdx = i;
        }
    }
    if (freeIdx == kAsyncSslKuSlots)
    {
        _AsyncSslKuUnlock();
        return false;
    }
    g_asyncSslKuTable[freeIdx].key = self;
    g_asyncSslKuTable[freeIdx].count = 1u;
    _AsyncSslKuUnlock();
    return true;
}

static DVoid _AsyncSslKuClear(const DVoid* self)
{
    if (self == NULL) return;
    _AsyncSslKuLock();
    for (DUInt32 i = 0; i < kAsyncSslKuSlots; ++i)
    {
        if (g_asyncSslKuTable[i].key == self)
        {
            g_asyncSslKuTable[i].key = NULL;
            g_asyncSslKuTable[i].count = 0u;
            break;
        }
    }
    _AsyncSslKuUnlock();
}
}  // namespace


// 流式 SHA-256 transcript hash — 多段顺序喂入, 一次 Finish. 真实站点的
// 证书链 (EE+Cert+CV 可达数 KB) 会撑爆协程栈上的固定 concat 缓冲, 故握手
// transcript 一律走流式累积 (不占大栈/不堆分配). 输出字节序 = DDigest ctx.hash
// 原始字节 (big-endian word), 与 DTLS13Client / DTLS13KS 内部一致.
//
// 2026-09-05: 从写死 SHA-256 改成按**协商出的哈希长度**分发 (32=SHA-256 族,
// 48=SHA-384, 即 TLS_AES_256_GCM_SHA384)。这是台账 R2.13 说的"7 处 transcript"
// 的收口点 —— 各调用点只需把 m_hashLen 传进来, 不用各自判分支。
// Finish 写 Len() 个字节, 调用方的缓冲一律按最大的 48 声明。
// **两族的 ctx / update / finalize / 字节序都不一样**, 所以两个 ctx 都留着按 len 选:
//   SHA-256: DDigest_ctx, ctx.hash 内存里**已经是大端**, 直接当字节取;
//   SHA-384: DDigest_sha512_ctx, ctx.hash 是**本机序的 DUInt64[]**, 必须逐字大端序列化。
// (照 DTLS13Client.cpp 的 sha256_be_concat / sha384_be_concat 同一约定; 这个字节序
//  搞错了不会崩, 只会握手静默失败 —— 本仓在 DDigest 的 hash[] 上栽过。)
struct _TranscriptHash
{
    DDigest_ctx ctx256;
    DDigest_sha512_ctx ctx384;
    DInt32 len;
    explicit _TranscriptHash(DInt32 hashLen)
    {
        len = (hashLen == 48) ? 48 : 32;
        if (len == 48)
            DDigest::new_sha384_digest(&ctx384);
        else
            DDigest::new_sha256_digest(&ctx256);
    }
    DInt32 Len() const
    {
        return len;
    }
    DVoid Add(const DByte* p, DInt32 n)
    {
        if (p == NULL || n <= 0) return;
        if (len == 48)
            DDigest::update_sha512_digest(&ctx384, p, n);
        else
            DDigest::update_digest(&ctx256, p, n);
    }
    DVoid Finish(DByte* out)
    {
        if (len == 48)
        {
            DDigest::finalize_sha512_digest(&ctx384);
            for (DInt32 w = 0; w < 6; w++)
            {
                DUInt64 v = ctx384.hash[w];
                for (DInt32 bb = 0; bb < 8; bb++)
                    out[w * 8 + bb] = (DByte)((v >> ((7 - bb) * 8)) & 0xFF);
            }
        }
        else
        {
            DDigest::finalize_digest(&ctx256);
            const DByte* src = (const DByte*)ctx256.hash;
            for (DInt32 i = 0; i < 32; i++)
                out[i] = src[i];
        }
    }
};


// TLS record header = 5 byte: type(1) + version(2) + length(2 BE)
static const DInt32 kRecHdr = 5;
static const DByte kRecVer1 = 0x03;
static const DByte kRecVer2 = 0x03;  // RFC 8446 §5.1 legacy_record_version


DAsyncSSLClient::DAsyncSSLClient(DEventLoop* loop)
    : m_loop(loop),
      m_tcp(NULL),
      m_handshaked(false),
      m_v13Selected(false),
      m_sslFailCode(0),
      m_bindPort(0),
      m_hasClientCert(false),
      m_sessionCache(NULL),
      m_haveResMaster(false),
      m_gotTicket(false),
      m_cachePort(0),
      m_offeredPsk(false),
      m_resumed(false),
      m_offeredPskLen(0),
      m_requireOcsp(false),
      m_ocspStatus(-1),
      m_insecureSkipVerify(false),
      m_useSystemRoots(true),
      m_closed(false),
      m_isV12(false),
      m_resolveMs(0),
      m_tcpMs(0),
      m_handshakeMs(0),
      m_v12_keyLen(16),
      m_v12_wseq(0),
      m_v12_rseq(0),
      m_pqPrefGroup(DTLS13_GRP_X25519_MLKEM768),
      m_activePqGroup(0),
      m_negotiatedGroup(0),
      m_pqReady(false),
      m_pqEnabled(true),
      m_usedPq(false),
      m_nOfferSuites(3),  // 三个套件 (见下面 m_offerSuites 赋值); 加套件必须同步改这里
      m_cipher(0),
      m_client_hs_seq(0),
      m_server_hs_seq(0),
      m_client_app_seq(0),
      m_server_app_seq(0),
      m_rxSize(0),
      m_plaintextHead(0),
      m_plaintextTail(0),
      m_caPubKeyCount(0),
      m_pinnedPubKeyCount(0),
      m_alpnCount(0),
      m_fpProfile(0),
      m_greaseEnabled(false),
      m_echOffered(false),
      m_echAccepted(false),
      m_tlsMinVer(0),
      m_tlsMaxVer(0),
      m_nOfferSuites12(0)
{
    m_traceFn = NULL;
    m_traceUd = NULL;
    m_offerSuites[0] = DTLS13_CS_AES_128_GCM_SHA256;
    m_offerSuites[1] = DTLS13_CS_AES_256_GCM_SHA384;
    m_offerSuites[2] = DTLS13_CS_CHACHA20_POLY1305_SHA256;
    DStdLib::memset(m_offerSuites12, 0, sizeof(m_offerSuites12));
    m_hashLen = 32;  // 没协商时的安全默认; ProcessServerHelloAny 之后才是真值
    DStdLib::memset(m_resumptionMaster, 0, sizeof(m_resumptionMaster));
    DStdLib::memset(m_offeredPskKey, 0, sizeof(m_offeredPskKey));
    DStdLib::memset(m_x25519_sk, 0, 32);
    DStdLib::memset(m_p256_sk, 0, 32);
    DStdLib::memset(m_p384_sk, 0, sizeof(m_p384_sk));
    DStdLib::memset(m_sm2_sk, 0, sizeof(m_sm2_sk));
    DStdLib::memset(m_client_random, 0, 32);
    DStdLib::memset(m_v12_cli_key, 0, sizeof(m_v12_cli_key));
    DStdLib::memset(m_v12_srv_key, 0, sizeof(m_v12_srv_key));
    DStdLib::memset(m_v12_cli_salt, 0, 4);
    DStdLib::memset(m_v12_srv_salt, 0, 4);
    DStdLib::memset(m_client_hs_key, 0, 32);
    DStdLib::memset(m_client_hs_iv, 0, 12);
    DStdLib::memset(m_server_hs_key, 0, 32);
    DStdLib::memset(m_server_hs_iv, 0, 12);
    DStdLib::memset(m_client_hs_ts, 0, 48);
    DStdLib::memset(m_server_hs_ts, 0, 48);
    DStdLib::memset(m_handshake_secret, 0, 48);
    DStdLib::memset(m_client_app_ts, 0, 48);
    DStdLib::memset(m_server_app_ts, 0, 48);
    DStdLib::memset(m_client_app_key, 0, 32);
    DStdLib::memset(m_client_app_iv, 0, 12);
    DStdLib::memset(m_server_app_key, 0, 32);
    DStdLib::memset(m_server_app_iv, 0, 12);
}

DAsyncSSLClient::~DAsyncSSLClient()
{
    Close();
    _AsyncSslKuClear(this);
    m_clientKey.Clear();
    DSecureZero(m_resumptionMaster, sizeof(m_resumptionMaster));
    DSecureZero(m_offeredPskKey, sizeof(m_offeredPskKey));
    DSecureZero(m_v12_cli_key, sizeof(m_v12_cli_key));
    DSecureZero(m_v12_srv_key, sizeof(m_v12_srv_key));
    DSecureZero(m_v12_cli_salt, sizeof(m_v12_cli_salt));
    DSecureZero(m_v12_srv_salt, sizeof(m_v12_srv_salt));
    DSecureZero(m_x25519_sk, sizeof(m_x25519_sk));
    DSecureZero(m_p256_sk, sizeof(m_p256_sk));
    DSecureZero(m_p384_sk, sizeof(m_p384_sk));
    DSecureZero(m_sm2_sk, sizeof(m_sm2_sk));
    m_pqDkBuf.SecureWipe();
    m_pqShareBuf.SecureWipe();
    m_selectedAlpn = "";
    DSecureZero(m_client_hs_key, sizeof(m_client_hs_key));
    DSecureZero(m_client_hs_iv, sizeof(m_client_hs_iv));
    DSecureZero(m_server_hs_key, sizeof(m_server_hs_key));
    DSecureZero(m_server_hs_iv, sizeof(m_server_hs_iv));
    DSecureZero(m_client_hs_ts, sizeof(m_client_hs_ts));
    DSecureZero(m_server_hs_ts, sizeof(m_server_hs_ts));
    DSecureZero(m_handshake_secret, sizeof(m_handshake_secret));
    DSecureZero(m_client_app_ts, sizeof(m_client_app_ts));
    DSecureZero(m_server_app_ts, sizeof(m_server_app_ts));
    DSecureZero(m_client_app_key, sizeof(m_client_app_key));
    DSecureZero(m_client_app_iv, sizeof(m_client_app_iv));
    DSecureZero(m_server_app_key, sizeof(m_server_app_key));
    DSecureZero(m_server_app_iv, sizeof(m_server_app_iv));
    m_ee_msg.SecureWipe();
    m_cert_msg.SecureWipe();
    m_cv_msg.SecureWipe();
    m_sf_msg.SecureWipe();
    m_postHandshake.SecureWipe();
    m_plaintextBuf.SecureWipe();
    m_rxBuf.SecureWipe();
    m_echConfig.SecureWipe();
}


DVoid DAsyncSSLClient::SetInsecureSkipVerify(DBool on)
{
    m_insecureSkipVerify = on;
}

DVoid DAsyncSSLClient::SetALPNProtocols(const char* const* protos, DInt32 n)
{
    m_alpnCount = 0;
    m_selectedAlpn = "";
    if (protos == NULL || n <= 0) return;
    if (n > 4) n = 4;
    for (DInt32 i = 0; i < n; i++)
    {
        if (protos[i] == NULL) continue;
        m_alpnProtos[m_alpnCount] = protos[i];
        m_alpnCount++;
    }
}

const char* DAsyncSSLClient::GetSelectedALPN() const
{
    return m_selectedAlpn.GetStr();
}

DBool DAsyncSSLClient::SetECHConfig(const DByte* configListOrSingle, DInt32 len)
{
    D_UNUSED(configListOrSingle);
    D_UNUSED(len);
    return false;
}

DVoid DAsyncSSLClient::ClearECHConfig()
{
    m_echConfig.SecureWipe();
    m_echConfig = DBuffer();
    m_echOffered = false;
    m_echAccepted = false;
}

// 密码套件 / 版本 的可读名 —— 给握手过程展示用。
DBool DAsyncSSLClient::SetCipherSuites(const DUInt16* list, DInt32 n)
{
    if (!list || n <= 0) return false;
    DUInt16 keep[3];
    DInt32 k = 0;
    for (DInt32 i = 0; i < n && k < 3; i++)
    {
        if (list[i] != DTLS13_CS_AES_128_GCM_SHA256 && list[i] != DTLS13_CS_AES_256_GCM_SHA384 &&
            list[i] != DTLS13_CS_CHACHA20_POLY1305_SHA256)
            continue;
        DBool dup = false;
        for (DInt32 j = 0; j < k; j++)
            if (keep[j] == list[i]) dup = true;
        if (!dup) keep[k++] = list[i];
    }
    if (k == 0) return false;  // 一个都不认识: 原表不动, 让调用方知道自己写错了
    for (DInt32 i = 0; i < k; i++)
        m_offerSuites[i] = keep[i];
    m_nOfferSuites = k;
    return true;
}


DBool DAsyncSSLClient::SetTlsVersionRange(DUInt16 minVer, DUInt16 maxVer)
{
    if (minVer != 0u && minVer != 0x0303u && minVer != 0x0304u) return false;
    if (maxVer != 0u && maxVer != 0x0303u && maxVer != 0x0304u) return false;
    if (minVer != 0u && maxVer != 0u && minVer > maxVer) return false;
    m_tlsMinVer = minVer;
    m_tlsMaxVer = maxVer;
    return true;
}

DBool DAsyncSSLClient::SetTls12CipherSuites(const DUInt16* list, DInt32 n)
{
    if (!list || n <= 0) return false;
    DUInt16 keep[4];
    DInt32 k = 0;
    for (DInt32 i = 0; i < n && k < 4; i++)
    {
        if (list[i] != DTLS12_CS_ECDHE_RSA_AES128_GCM_SHA256 && list[i] != DTLS12_CS_ECDHE_ECDSA_AES128_GCM_SHA256 &&
            list[i] != DTLS12_CS_ECDHE_RSA_AES256_GCM_SHA384 && list[i] != DTLS12_CS_ECDHE_ECDSA_AES256_GCM_SHA384)
            continue;
        DBool dup = false;
        for (DInt32 j = 0; j < k; j++)
            if (keep[j] == list[i]) dup = true;
        if (!dup) keep[k++] = list[i];
    }
    if (k == 0) return false;
    for (DInt32 i = 0; i < k; i++)
        m_offerSuites12[i] = keep[i];
    m_nOfferSuites12 = k;
    return true;
}


const char* DAsyncSSLClient::GetCipherSuiteName() const
{
    switch (m_cipher)
    {
        case 0x1301:
            return "TLS_AES_128_GCM_SHA256";
        case 0x1302:
            return "TLS_AES_256_GCM_SHA384";
        case 0x1303:
            return "TLS_CHACHA20_POLY1305_SHA256";
        case DTLS12_CS_ECDHE_RSA_AES128_GCM_SHA256:
            return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
        case DTLS12_CS_ECDHE_ECDSA_AES128_GCM_SHA256:
            return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256";
        case DTLS12_CS_ECDHE_RSA_AES256_GCM_SHA384:
            return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";
        case DTLS12_CS_ECDHE_ECDSA_AES256_GCM_SHA384:
            return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384";
        default:
            return "(未协商)";
    }
}

const char* DAsyncSSLClient::GetTlsVersionName() const
{
    if (m_isV12) return "TLS 1.2";
    return (m_cipher == 0x1301 || m_cipher == 0x1302 || m_cipher == 0x1303) ? "TLS 1.3" : "TLS 1.2";
}


// ---- R1.3: 系统 CA bundle 信任库校验 (平台没有 OS 级链验证 API 时用) ----
#include "Base/DTime.h"

static DVoid _UtcNow14(DByte out[14])
{
    // FILETIME 纪元 (1601) → Unix 秒 → 年月日时分秒
    DUInt64 fs = DTime::GetFSTimeStamp64_UTC();
    DUInt64 unix = (fs > 116444736000000000ULL) ? (fs - 116444736000000000ULL) / 10000000ULL : 0;
    dtm t;
    DStdLib::memset(&t, 0, sizeof(t));
    DTime::UnixTS2TM(unix, &t);
    DInt32 v[6] = { t.tm_year, t.tm_mon, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec };
    DInt32 w[6] = { 4, 2, 2, 2, 2, 2 };
    DInt32 pos = 0;
    for (DInt32 i = 0; i < 6; i++)
    {
        DInt32 x = v[i];
        for (DInt32 k = w[i] - 1; k >= 0; k--)
        {
            out[pos + k] = (DByte)('0' + (x % 10));
            x /= 10;
        }
        pos += w[i];
    }
}

// 用给定信任库验整条链 (签名 + 有效期 + hostname). 失败即不受信任.
static DBool _ValidateWithStore(const DTLS13TrustStore* store, const DByte* const* certs, const DInt32* lens, DInt32 n,
                                const char* host)
{
    if (store == NULL || store->GetCount() == 0 || n <= 0) return false;
    DByte now14[14];
    _UtcNow14(now14);
    DInt32 hl = (host != NULL) ? (DInt32)DStdLib::strlen(host) : 0;
    return store->ValidateChain(certs, lens, n, (const DByte*)host, hl, now14);
}

DVoid DAsyncSSLClient::SetUseSystemTrustRoots(DBool on)
{
    m_useSystemRoots = on;
}

DBool DAsyncSSLClient::AddCAcert(const DByte* der_or_pem, DInt32 len)
{
    // R1.4: PEM (单证书或整个 bundle, 任意算法) → m_caStore; DER → 任意算法进 m_caStore, Ed25519 的同时走老的
    // m_caPubKeys 路径 (保持 Phase 152 起的行为). 链校验: m_caStore 非空时链必须通到其中一个根.
    if (der_or_pem == NULL || len <= 0) return false;
    DBool isPem = false;
    for (DInt32 i = 0; i + 10 <= len && i < 256; i++)
    {
        if (DStdLib::memcmp(der_or_pem + i, "-----BEGIN", 10) == 0)
        {
            isPem = true;
            break;
        }
    }
    if (isPem)
    {
        DInt32 added = 0;
        m_caStore.LoadFromPEMBundle((const DChar*)der_or_pem, len, &added);
        return added > 0;
    }
    {
        DTLS13X509::DTLS13PubKeyDesc d;
        DStdLib::memset(&d, 0, sizeof(d));
        if (DTLS13X509::ExtractPubKeyDesc(der_or_pem, len, &d) && m_caStore.AddDesc(d)) return true;
    }
    DByte pubkey[32];
    if (!DTLS13X509::ExtractEd25519PubKeyFromCert(der_or_pem, len, pubkey)) return false;
    for (DInt32 i = 0; i < m_caPubKeyCount; i++)
    {
        if (DStdLib::memcmp(m_caPubKeys.GetBuf() + i * 32, pubkey, 32) == 0) return true;
    }
    DInt32 cur = m_caPubKeyCount * 32;
    DInt32 want = cur + 32;
    if ((DInt32)m_caPubKeys.GetSize() < want)
    {
        DBuffer nb((DUInt32)(want * 2));
        if ((DInt32)nb.GetSize() < want) return false;
        if (cur > 0) DStdLib::memcpy(nb.GetBuf(), m_caPubKeys.GetBuf(), cur);
        m_caPubKeys = nb;
    }
    for (DInt32 i = 0; i < 32; i++)
        m_caPubKeys.GetBuf()[cur + i] = pubkey[i];
    m_caPubKeyCount++;
    return true;
}

DVoid DAsyncSSLClient::AddPinnedPubKey(const DByte pubkey[32])
{
    if (pubkey == NULL) return;
    DInt32 cur = m_pinnedPubKeyCount * 32;
    DInt32 want = cur + 32;
    if ((DInt32)m_pinnedPubKeys.GetSize() < want)
    {
        DBuffer nb((DUInt32)(want * 2));
        if ((DInt32)nb.GetSize() < want) return;
        if (cur > 0) DStdLib::memcpy(nb.GetBuf(), m_pinnedPubKeys.GetBuf(), cur);
        m_pinnedPubKeys = nb;
    }
    for (DInt32 i = 0; i < 32; i++)
    {
        m_pinnedPubKeys.GetBuf()[cur + i] = pubkey[i];
    }
    m_pinnedPubKeyCount++;
}

DBool DAsyncSSLClient::AddCAcert(const DBuffer& der_or_pem)
{
    return AddCAcert((const DByte*)der_or_pem.GetBuf(), (DInt32)der_or_pem.GetSize());
}

DVoid DAsyncSSLClient::AddPinnedPubKey(const DBuffer& pubkey)
{
    if (pubkey.GetSize() == 32)
    {
        AddPinnedPubKey((const DByte*)pubkey.GetBuf());
    }
}

DVoid DAsyncSSLClient::SetPinnedKeysSha256(const char* b64List)
{
    m_pinnedSpki = (b64List != NULL) ? b64List : "";
}

// curl --pinnedpubkey: leaf SPKI 的 SHA-256(base64) 必匹配钉子之一。
DBool DAsyncSSLClient::_PinnedSpkiOk(const DByte* leafDer, DInt32 leafLen)
{
    if (m_pinnedSpki.GetDataLength() == 0) return true;  // 没配 = 不强制
    const DByte* spki = NULL;
    DInt32 spkiLen = 0;
    if (!DTLS13X509::ExtractSpkiFromCert(leafDer, leafLen, &spki, &spkiLen)) return false;
    DUInt32 h[8];
    DDigest::sha256_hash((DByte*)spki, spkiLen, h);  // hash[] 原生字节序, (DByte*)h 即 32B
    DBuffer hb((DByte*)h, 32);
    DSecureZero(h, sizeof(h));
    if (hb.GetSize() != 32u) return false;
    DStringA mine = hb.ToBase64String();
    // m_pinnedSpki = ';' 分隔 base64; 任一精确匹配即放行 (恒定时间比较)。
    const char* p = m_pinnedSpki.GetStr();
    DInt32 pn = m_pinnedSpki.GetDataLength();
    const char* ms = mine.GetStr();
    DInt32 mn = mine.GetDataLength();
    if (p == NULL || ms == NULL || mn <= 0) return false;
    DInt32 start = 0;
    for (DInt32 i = 0; i <= pn; i++)
    {
        if (i == pn || p[i] == ';')
        {
            if ((i - start) == mn && DSecureCompare::Equal((const DByte*)(p + start), (const DByte*)ms, mn))
                return true;
            start = i + 1;
        }
    }
    return false;
}


// OS CSPRNG (BCryptGenRandom / getrandom / arc4random_buf) — 握手临时密钥、client_random 与 ML-KEM 封装随机源.
static DBool _FillRandom(DByte* out, DInt32 len)
{
    return DBaseAPI::SecureRandom(out, len);
}


DBool DAsyncSSLClient::CoConnect(const char* host, DUInt16 port, DUInt32 timeoutMs)
{
    _RememberCacheKey(host, port);
    if (host == NULL || m_loop == NULL || m_handshaked || m_tcp != NULL || m_closed) return false;
    m_sslFailCode = 0;

    m_tcp = ::new (DNewNothrow) DAsyncTcpConn(m_loop);
    if (m_tcp == NULL) return false;
    m_tcp->SetLocalBind(m_bindAddr.GetStr(), m_bindPort);  // --interface / --local-port
    // 简化: 用 CoConnect (host 当作 IP 字面量, 不解析). DNS 解析留 Phase
    // 45d (DHttpClient 集成时) 走 CoConnectHostname.
    if (!m_tcp->CoConnect(host, port, timeoutMs))
    {
        m_sslFailCode = m_tcp->GetConnectFailCode();  // 7/28
        delete m_tcp;
        m_tcp = NULL;
        return false;
    }

    DBool hsOk = false;
    if (!_AllowTls13())
    {
        hsOk = _DoHandshake12(host, timeoutMs, false);
        if (hsOk) m_isV12 = true;
    }
    else
    {
        hsOk = _DoHandshake(host, timeoutMs);
    }
    if (!hsOk)
    {
        if (m_sslFailCode != 60 && m_sslFailCode != 90 && m_sslFailCode != 91)
            m_sslFailCode = 35;  // 60=证书校验, 90=pin; 否则 TLS 错
        m_tcp->Close();
        delete m_tcp;
        m_tcp = NULL;
        _ResetHandshakeState();
        return false;
    }
    m_handshaked = true;
    return true;
}

DBool DAsyncSSLClient::CoUpgradeTcp(DAsyncTcpConn* tcp, const char* sniHost, DUInt32 timeoutMs, DBool preferTls12)
{
    if (tcp == NULL || sniHost == NULL || sniHost[0] == 0 || m_loop == NULL || m_handshaked || m_tcp != NULL ||
        m_closed)
    {
        if (tcp != NULL)
        {
            tcp->Close();
            delete tcp;
        }
        return false;
    }
    m_sslFailCode = 0;
    DUInt64 t0 = DBaseAPI::MonotonicMs();
    m_resolveMs = 0;
    m_tcpMs = 0;
    m_handshakeMs = 0;
    m_tcp = tcp;

    DBool use12 = preferTls12 || !_AllowTls13();
    if ((use12 && !_AllowTls12()) || (!use12 && !_AllowTls13()))
    {
        m_sslFailCode = 35;
        m_tcp->Close();
        delete m_tcp;
        m_tcp = NULL;
        _ResetHandshakeState();
        return false;
    }
    if (use12 && m_requireOcsp)
    {
        // TLS 1.2 路径未实现 OCSP stapling 校验证明, fail-closed 拒绝静默降级跳过吊销检查。
        m_sslFailCode = 91;
        m_tcp->Close();
        delete m_tcp;
        m_tcp = NULL;
        _ResetHandshakeState();
        return false;
    }
    DBool ok = use12 ? _DoHandshake12(sniHost, timeoutMs, false) : _DoHandshake(sniHost, timeoutMs);
    if (ok)
    {
        if (use12) m_isV12 = true;
        m_handshaked = true;
        m_handshakeMs = (DUInt32)(DBaseAPI::MonotonicMs() - t0);
        return true;
    }

    if (m_sslFailCode != 60 && m_sslFailCode != 90 && m_sslFailCode != 91) m_sslFailCode = 35;
    m_tcp->Close();
    delete m_tcp;
    m_tcp = NULL;
    _ResetHandshakeState();
    return false;
}


DBool DAsyncSSLClient::SetClientCert(const DByte* certDer, DInt32 certLen, const DTLS13PrivKey& key)
{
    if (certDer == NULL || certLen <= 0 || !key.IsValid()) return false;
    DBuffer chain;
    if (!DTLS13ClientAuth::NormalizeCertificateChain(certDer, certLen, &key, chain)) return false;
    m_clientCertDer.SecureWipe();
    m_clientKey.Clear();
    m_clientCertDer = chain;
    m_clientKey = key;
    m_hasClientCert = true;
    return true;
}

DBool DAsyncSSLClient::SetClientCertEd25519(const DByte* certDer, DInt32 certLen, const DByte seed32[32])
{
    if (certDer == NULL || certLen <= 0 || seed32 == NULL) return false;
    // 老入口: 保留 seed 形式, 内部一样落到通用私钥上 (R1.5).
    DTLS13PrivKey key;
    key.Clear();
    key.alg = DTLS13_PK_ED25519;
    DStdLib::memcpy(key.ed_seed, seed32, 32);
    DEd25519::KeyPair(seed32, key.ed_pub, key.ed_priv);  // seed → 32B 公钥 + 64B 签名钥 (seed||pub)
    DBool ok = SetClientCert(certDer, certLen, key);
    key.Clear();
    return ok;
}

DBool DAsyncSSLClient::SetClientCert(const DBuffer& certDer, const DTLS13PrivKey& key)
{
    return SetClientCert((const DByte*)certDer.GetBuf(), (DInt32)certDer.GetSize(), key);
}

DBool DAsyncSSLClient::SetClientCertEd25519(const DBuffer& certDer, const DByte seed32[32])
{
    return SetClientCertEd25519((const DByte*)certDer.GetBuf(), (DInt32)certDer.GetSize(), seed32);
}

DBool DAsyncSSLClient::CoConnectHostname(const char* host, DUInt16 port, DUInt32 timeoutMs)
{
    _RememberCacheKey(host, port);
    // 委托: 连 host + SNI/校验也用 host (行为与旧实现完全一致)。
    return CoConnectHostnameSni(host, port, host, timeoutMs);
}

DBool DAsyncSSLClient::CoConnectHostnameSni(const char* connectHost, DUInt16 port, const char* sniHost,
                                            DUInt32 timeoutMs)
{
    _RememberCacheKey(sniHost, port);
    if (connectHost == NULL || sniHost == NULL || m_loop == NULL || m_handshaked || m_tcp != NULL || m_closed)
        return false;
    m_sslFailCode = 0;

    // 分阶段计时 (internal issue tracker): DNS / TCP / TLS 各记一笔 —— 以前只有一个总数,
    // "慢在解析还是慢在握手"看不出来。都是从这次调用开始算的累计毫秒。
    DUInt64 _c9t0 = DBaseAPI::MonotonicMs();
    m_resolveMs = 0;
    m_tcpMs = 0;
    m_handshakeMs = 0;

    m_tcp = ::new (DNewNothrow) DAsyncTcpConn(m_loop);
    if (m_tcp == NULL) return false;
    m_tcp->SetLocalBind(m_bindAddr.GetStr(), m_bindPort);  // --interface / --local-port
    // 走 DNS 解析版 connect (域名/IP → 连). connectHost 决定连哪儿。
    if (!m_tcp->CoConnectHostname(connectHost, port, timeoutMs))
    {
        m_sslFailCode = m_tcp->GetConnectFailCode();  // 6/7/28 — TCP 段失败
        delete m_tcp;
        m_tcp = NULL;
        return false;
    }

    m_resolveMs = m_tcp->GetLastResolveMs();
    m_tcpMs = (DUInt32)(DBaseAPI::MonotonicMs() - _c9t0);

    // 若用户显式限制上限为 TLS 1.2 (--tls-max 1.2), 直接走 TLS 1.2, 不发 TLS 1.3 ClientHello
    // 且不附带 TLS_FALLBACK_SCSV。
    if (!_AllowTls13())
    {
        if (_DoHandshake12(sniHost, timeoutMs, false))
        {
            m_isV12 = true;
            m_handshaked = true;
            m_handshakeMs = (DUInt32)(DBaseAPI::MonotonicMs() - _c9t0);
            return true;
        }
        if (m_sslFailCode != 60 && m_sslFailCode != 90 && m_sslFailCode != 91) m_sslFailCode = 35;
        m_tcp->Close();
        delete m_tcp;
        m_tcp = NULL;
        _ResetHandshakeState();
        return false;
    }

    // sniHost (原域名) 传给握手 — 用作 SNI + cert hostname 校验。先试 TLS 1.3.
    if (_DoHandshake(sniHost, timeoutMs))
    {
        m_handshaked = true;
        m_handshakeMs = (DUInt32)(DBaseAPI::MonotonicMs() - _c9t0);
        return true;
    }

    // 1.3 握手失败若是"认证"类 (证书校验 60 / pin 不匹配 90), 不降级重试 1.2 ——
    // 同一张证书在 1.2 上再验也是同样结果, 重试只会白连一次还把失败码冲掉。带原码返回。
    //
    // 服务端已经在 ServerHello 里选定了 1.3、之后才失败的, 同样不降级: 那是 1.3 握手本身出了事 (对方拒了我们的
    // 客户端证书、中途断开、Finished 发不出去), 不是"对方不会 1.3"。以前这里照样降级重连 —— 对方拒了客户端证书之后
    // 往往已经关了, 重连被拒, 报出来的是 7 "连不上", 真正的 TLS 错误被盖掉 (CI 的 TLS 互通用例 RSA 客户端证书那几例
    // 偶发红就是它: RSA 签 CertificateVerify 慢, 对方的拒绝抢在我们发完 Finished 之前到); 而且选定 1.3 之后再换 1.2
    // 重来, 本身就是 1.3 专门防着的版本降级。
    // 若用户强制下限为 TLS 1.3 (--tlsv1.3), 同样 fail-closed 禁止回落 TLS 1.2。
    if (m_sslFailCode == 60 || m_sslFailCode == 90 || m_sslFailCode == 91 || m_v13Selected || m_requireOcsp ||
        m_echConfig.GetSize() > 0u || !_AllowTls12())
    {
        if (m_requireOcsp && m_sslFailCode == 0) m_sslFailCode = 91;
        if (m_sslFailCode != 60 && m_sslFailCode != 90 && m_sslFailCode != 91) m_sslFailCode = 35;
        m_tcp->Close();
        delete m_tcp;
        m_tcp = NULL;
        _ResetHandshakeState();
        return false;
    }

    // 1.3 握手失败 (常见: server 只支持 TLS 1.2 → 回 protocol_version alert)。
    // 关连接、重置收包状态、重连退到 TLS 1.2。
    m_tcp->Close();
    delete m_tcp;
    m_tcp = NULL;
    _ResetHandshakeState();

    m_tcp = ::new (DNewNothrow) DAsyncTcpConn(m_loop);
    if (m_tcp == NULL) return false;
    m_tcp->SetLocalBind(m_bindAddr.GetStr(), m_bindPort);  // --interface / --local-port
    if (!m_tcp->CoConnectHostname(connectHost, port, timeoutMs))
    {
        m_sslFailCode = m_tcp->GetConnectFailCode();  // 6/7/28
        delete m_tcp;
        m_tcp = NULL;
        return false;
    }
    if (_DoHandshake12(sniHost, timeoutMs, true))
    {
        m_isV12 = true;
        m_handshaked = true;
        m_handshakeMs = (DUInt32)(DBaseAPI::MonotonicMs() - _c9t0);
        return true;
    }
    if (m_sslFailCode != 60 && m_sslFailCode != 90 && m_sslFailCode != 91)
        m_sslFailCode = 35;  // 60=证书校验, 90=pin; 否则 TLS 协议错
    m_tcp->Close();
    delete m_tcp;
    m_tcp = NULL;
    _ResetHandshakeState();
    return false;
}


DBool DAsyncSSLClient::CoConnectViaProxy(const char* target_host, DUInt16 target_port, const char* proxy_host,
                                         DUInt16 proxy_port, DUInt32 timeoutMs, const char* proxyAuthorization)
{
    _RememberCacheKey(target_host, target_port);
    if (target_host == NULL || target_host[0] == 0 || proxy_host == NULL || m_loop == NULL || m_handshaked ||
        m_tcp != NULL || m_closed)
        return false;
    for (const char* p = target_host; *p != 0; ++p)
    {
        if ((DByte)*p <= 0x20 || (DByte)*p == 0x7F) return false;
    }
    if (proxyAuthorization != NULL)
    {
        for (const char* p = proxyAuthorization; *p != 0; ++p)
        {
            if (((DByte)*p < 0x20 && *p != '\t') || (DByte)*p == 0x7F) return false;
        }
    }

    m_tcp = ::new (DNewNothrow) DAsyncTcpConn(m_loop);
    if (m_tcp == NULL) return false;
    m_tcp->SetLocalBind(m_bindAddr.GetStr(), m_bindPort);  // --interface / --local-port
    if (!m_tcp->CoConnectHostname(proxy_host, proxy_port, timeoutMs))
    {
        m_sslFailCode = m_tcp->GetConnectFailCode();
        delete m_tcp;
        m_tcp = NULL;
        return false;
    }

    // 发 CONNECT 请求 (可带 Proxy-Authorization, R1.6); 不带 user-agent (proxy 不关心 client UA).
    char req[1024];
    DInt32 rl;
    if (proxyAuthorization != NULL && proxyAuthorization[0] != 0)
        rl = DStdLib::snprintf(req, sizeof(req),
                               "CONNECT %s:%u HTTP/1.1\r\n"
                               "Host: %s:%u\r\n"
                               "Proxy-Authorization: %s\r\n"
                               "\r\n",
                               target_host, (unsigned)target_port, target_host, (unsigned)target_port,
                               proxyAuthorization);
    else
        rl = DStdLib::snprintf(req, sizeof(req),
                               "CONNECT %s:%u HTTP/1.1\r\n"
                               "Host: %s:%u\r\n"
                               "\r\n",
                               target_host, (unsigned)target_port, target_host, (unsigned)target_port);
    DBool wroteProxy = (rl > 0 && rl < (DInt32)sizeof(req) && m_tcp->CoWrite((const DByte*)req, rl) == rl);
    DSecureZero(req, sizeof(req));
    if (!wroteProxy)
    {
        m_sslFailCode = 7;
        m_tcp->Close();
        delete m_tcp;
        m_tcp = NULL;
        return false;
    }

    // 收 proxy 响应直到 "\r\n\r\n". 严格校 "HTTP/1.x 200" 第一行, 并保留头后连包字节.
    DByte resp[1024];
    DInt32 resp_n = 0;
    DInt32 hdr_end = -1;
    while (hdr_end < 0 && resp_n < (DInt32)sizeof(resp))
    {
        DByte chunk[256];
        DInt32 want = (DInt32)sizeof(resp) - resp_n;
        if (want > (DInt32)sizeof(chunk)) want = (DInt32)sizeof(chunk);
        DInt32 n = m_tcp->CoRead(chunk, want, timeoutMs);
        if (n <= 0)
        {
            m_sslFailCode = (n == D_IOERR_TIMEDOUT) ? 28 : 7;
            m_tcp->Close();
            delete m_tcp;
            m_tcp = NULL;
            return false;
        }
        DStdLib::memcpy(resp + resp_n, chunk, (DSizeT)n);
        resp_n += n;
        // 找 "\r\n\r\n"
        for (DInt32 i = 0; i + 4 <= resp_n; i++)
        {
            if (resp[i] == '\r' && resp[i + 1] == '\n' && resp[i + 2] == '\r' && resp[i + 3] == '\n')
            {
                hdr_end = i;
                break;
            }
        }
    }
    if (hdr_end < 0)
    {
        m_sslFailCode = 7;
        m_tcp->Close();
        delete m_tcp;
        m_tcp = NULL;
        return false;
    }
    // 严格校第一行 status 为 200 ("HTTP/1.x 200" 后跟结尾或空白).
    DInt32 first_eol = 0;
    while (first_eol + 1 < hdr_end && !(resp[first_eol] == '\r' && resp[first_eol + 1] == '\n'))
        first_eol++;
    if (resp[first_eol] != '\r') first_eol = hdr_end;
    DBool ok200 = false;
    if (first_eol >= 12 && DStdLib::memcmp(resp, "HTTP/1.", 7) == 0 && (resp[7] == '0' || resp[7] == '1') &&
        resp[8] == ' ')
    {
        DInt32 sp = 9;
        while (sp < first_eol && resp[sp] == ' ')
            sp++;
        if (sp + 3 <= first_eol && resp[sp] == '2' && resp[sp + 1] == '0' && resp[sp + 2] == '0' &&
            (sp + 3 == first_eol || resp[sp + 3] == ' ' || resp[sp + 3] == '\t'))
        {
            ok200 = true;
        }
    }
    if (!ok200)
    {
        m_sslFailCode = 7;
        m_tcp->Close();
        delete m_tcp;
        m_tcp = NULL;
        return false;
    }

    // 保留 "\r\n\r\n" 后同一 TCP 包里已收到的字节给 _DoHandshake.
    DInt32 extra = resp_n - (hdr_end + 4);
    if (extra > 0)
    {
        DUInt32 cap = (DUInt32)(extra > 4096 ? extra : 4096);
        m_rxBuf = DBuffer(cap);
        if (m_rxBuf.GetSize() < (DUInt32)extra)
        {
            m_sslFailCode = 35;
            m_tcp->Close();
            delete m_tcp;
            m_tcp = NULL;
            return false;
        }
        DStdLib::memcpy(m_rxBuf.GetBuf(), resp + hdr_end + 4, (DSizeT)extra);
        m_rxSize = extra;
    }

    // Tunnel ready — 跑 TLS handshake. host=target_host (SNI + cert verify).
    DBool hsOk = false;
    if (!_AllowTls13())
    {
        hsOk = _DoHandshake12(target_host, timeoutMs, false);
        if (hsOk) m_isV12 = true;
    }
    else
    {
        hsOk = _DoHandshake(target_host, timeoutMs);
    }
    if (!hsOk)
    {
        if (m_sslFailCode != 60 && m_sslFailCode != 90 && m_sslFailCode != 91) m_sslFailCode = 35;
        m_tcp->Close();
        delete m_tcp;
        m_tcp = NULL;
        _ResetHandshakeState();
        return false;
    }
    m_handshaked = true;
    return true;
}


DBool DAsyncSSLClient::CoConnectViaSocks5(const char* target_host, DUInt16 target_port, const char* proxy_host,
                                          DUInt16 proxy_port, const char* proxy_user, const char* proxy_pass,
                                          DUInt32 timeoutMs)
{
    _RememberCacheKey(target_host, target_port);
    if (target_host == NULL || proxy_host == NULL || m_loop == NULL || m_handshaked || m_tcp != NULL || m_closed)
        return false;

    m_tcp = ::new (DNewNothrow) DAsyncTcpConn(m_loop);
    if (m_tcp == NULL) return false;
    m_tcp->SetLocalBind(m_bindAddr.GetStr(), m_bindPort);  // --interface / --local-port
    if (!m_tcp->CoConnectViaSocks5(target_host, target_port, proxy_host, proxy_port, proxy_user, proxy_pass, timeoutMs))
    {
        m_sslFailCode = m_tcp->GetConnectFailCode();
        delete m_tcp;
        m_tcp = NULL;
        return false;
    }

    // Tunnel ready — 跑 TLS handshake. host=target_host (SNI + cert verify
    // 跟直连同).
    DBool hsOk = false;
    if (!_AllowTls13())
    {
        hsOk = _DoHandshake12(target_host, timeoutMs, false);
        if (hsOk) m_isV12 = true;
    }
    else
    {
        hsOk = _DoHandshake(target_host, timeoutMs);
    }
    if (!hsOk)
    {
        if (m_sslFailCode != 60 && m_sslFailCode != 90 && m_sslFailCode != 91) m_sslFailCode = 35;
        m_tcp->Close();
        delete m_tcp;
        m_tcp = NULL;
        _ResetHandshakeState();
        return false;
    }
    m_handshaked = true;
    return true;
}

// R2.9: SOCKS4/4a 隧道 + TLS (与 SOCKS5 版同结构)
DBool DAsyncSSLClient::CoConnectViaSocks4(const char* target_host, DUInt16 target_port, const char* proxy_host,
                                          DUInt16 proxy_port, const char* userid, DBool remoteResolve,
                                          DUInt32 timeoutMs)
{
    _RememberCacheKey(target_host, target_port);
    if (target_host == NULL || proxy_host == NULL || m_loop == NULL || m_handshaked || m_tcp != NULL || m_closed)
        return false;

    m_tcp = ::new (DNewNothrow) DAsyncTcpConn(m_loop);
    if (m_tcp == NULL) return false;
    m_tcp->SetLocalBind(m_bindAddr.GetStr(), m_bindPort);  // --interface / --local-port
    if (!m_tcp->CoConnectViaSocks4(target_host, target_port, proxy_host, proxy_port, userid, remoteResolve, timeoutMs))
    {
        m_sslFailCode = m_tcp->GetConnectFailCode();
        delete m_tcp;
        m_tcp = NULL;
        return false;
    }

    // Tunnel ready — 跑 TLS handshake. host=target_host (SNI + cert verify
    // 跟直连同).
    DBool hsOk = false;
    if (!_AllowTls13())
    {
        hsOk = _DoHandshake12(target_host, timeoutMs, false);
        if (hsOk) m_isV12 = true;
    }
    else
    {
        hsOk = _DoHandshake(target_host, timeoutMs);
    }
    if (!hsOk)
    {
        if (m_sslFailCode != 60 && m_sslFailCode != 90 && m_sslFailCode != 91) m_sslFailCode = 35;
        m_tcp->Close();
        delete m_tcp;
        m_tcp = NULL;
        _ResetHandshakeState();
        return false;
    }
    m_handshaked = true;
    return true;
}


DBool DAsyncSSLClient::_DoHandshake(const char* host, DUInt32 timeoutMs)
{
    // Phase 45a: 只到 ServerHello 派生握手 keys 为止.
    // 生成 X25519 SK + secp256r1 SK + client_random (multi-curve key_share).
    if (!_FillRandom(m_x25519_sk, 32)) return false;
    // RFC 8446 §7.1: 私钥 clamp (由 DCurve25519::DerivePublicKey 内部处理).
    // secp256r1: 重试直到 1 ≤ d < n (n ≈ 2^256 - 2^224, 随机 256 位标量接受率 > 1 - 2^-32).
    {
        DByte probe[64];
        DBool haveP256 = false;
        for (DInt32 attempt = 0; attempt < 8 && !haveP256; attempt++)
        {
            if (!_FillRandom(m_p256_sk, 32)) return false;
            if (DECP256::DerivePublicKey(m_p256_sk, probe)) haveP256 = true;
        }
        if (!haveP256) return false;
    }
    if (!_FillRandom(m_client_random, 32)) return false;

    // 各步埋观测点 —— 让调用方能把握手过程逐步展示出来 (见 SetTraceCallback)。
    m_v13Selected = false;
    if (!_SendClientHello(host, timeoutMs)) { _Trace(TRACE_FAILED, "ClientHello 发送失败"); return false; }
    _Trace(TRACE_CLIENT_HELLO, host ? host : "");
    if (!_RecvServerHello(host, timeoutMs))
    {
        _Trace(TRACE_FAILED, "ServerHello 接收/解析失败");
        return false;
    }
    m_v13Selected = true;  // 服务端选定了 1.3: 往后的失败不再是"对方不会 1.3", 不降级 (见 CoConnectHostnameSni)
    _Trace(TRACE_SERVER_HELLO, GetCipherSuiteName());
    if (!_RecvEncryptedHandshake(timeoutMs)) { _Trace(TRACE_FAILED, "加密握手段 (EE/Cert/CV/Finished) 接收失败"); return false; }
    _Trace(TRACE_ENCRYPTED_EXT, m_selectedAlpn.GetStr());
    {
        char cb[48];
        DStdLib::snprintf(cb, sizeof(cb), "%d 字节", (int)m_cert_msg.GetSize());
        _Trace(TRACE_CERTIFICATE, m_cert_msg.GetSize() > 0 ? cb : "服务器未发送证书");
    }
    if (!_VerifyCert(host))
    {
        _Trace(TRACE_FAILED, "证书链验证失败");
        // 校验失败=60; pin 不匹配=90 (两条语句分行 —— 挤一行会触发 gcc 的
        // -Werror=misleading-indentation: return 看着像被 if 守着, 其实不是)。
        // 90 = 公钥钉扎不匹配, 91 = OCSP 要求没满足 (R2.2): 这两个比笼统的 60 有信息量, 别盖掉.
        if (m_sslFailCode != 90 && m_sslFailCode != 91) m_sslFailCode = 60;
        return false;
    }
    _Trace(TRACE_CERT_VERIFIED, host ? host : "");
    if (!_SendClientFinished()) { _Trace(TRACE_FAILED, "Finished 发送失败"); return false; }
    _Trace(TRACE_FINISHED, "");
    return true;
}


// ============================================================================
// TLS 1.2 路径 (RFC 5246 + RFC 5288 AES-GCM) — ECDHE_RSA / ECDHE_ECDSA
// ============================================================================

// _AccumTcp 定义在后文 (record I/O helpers), 这里前置声明给 1.2 record 读用。
static DBool _AccumTcp(DAsyncTcpConn* tcp, DBuffer& rxBuf, DInt32& rxSize, DInt32 need, DUInt32 timeoutMs,
                       DInt32* outIoErr = NULL);

// 收集 TLS 1.2 Certificate body (u24 listlen || (u24 certlen || cert)*) 里所有
// cert 切片 (不拷贝, 指向 body)。返数量; 溢出/格式错返 -1。
static DInt32 _CollectCerts12(const DByte* body, DInt32 bodyLen, const DByte** outCerts, DInt32* outLens, DInt32 maxN)
{
    if (body == NULL || bodyLen < 7 || outCerts == NULL || outLens == NULL || maxN <= 0) return -1;
    DInt32 listLen = ((DInt32)body[0] << 16) | ((DInt32)body[1] << 8) | (DInt32)body[2];
    if (listLen <= 0 || 3 + listLen != bodyLen) return -1;
    DInt32 p = 3;
    DInt32 n = 0;
    while (p < 3 + listLen)
    {
        if (n >= maxN || p + 3 > 3 + listLen) return -1;
        DInt32 certLen = ((DInt32)body[p] << 16) | ((DInt32)body[p + 1] << 8) | (DInt32)body[p + 2];
        p += 3;
        if (certLen <= 0 || p + certLen > 3 + listLen) return -1;
        outCerts[n] = body + p;
        outLens[n] = certLen;
        n++;
        p += certLen;
    }
    return (p == 3 + listLen && n > 0) ? n : -1;
}

DVoid DAsyncSSLClient::_ResetHandshakeState()
{
    m_ocspStatus = -1;
    m_haveResMaster = false;  // R2.3: 换一次握手, 旧的 resumption master 作废
    m_offeredPsk = false;
    m_resumed = false;
    m_offeredPskLen = 0;
    m_gotTicket = false;  // R2.2: 每次握手重新判定
    DSecureZero(m_resumptionMaster, sizeof(m_resumptionMaster));
    DSecureZero(m_offeredPskKey, sizeof(m_offeredPskKey));
    DSecureZero(m_x25519_sk, sizeof(m_x25519_sk));
    DSecureZero(m_p256_sk, sizeof(m_p256_sk));
    DSecureZero(m_p384_sk, sizeof(m_p384_sk));
    DSecureZero(m_sm2_sk, sizeof(m_sm2_sk));
    m_pqDkBuf.SecureWipe();
    m_pqShareBuf.SecureWipe();
    m_activePqGroup = 0;
    m_negotiatedGroup = 0;
    m_pqReady = false;
    m_usedPq = false;
    m_selectedAlpn = "";
    DSecureZero(m_client_hs_key, sizeof(m_client_hs_key));
    DSecureZero(m_client_hs_iv, sizeof(m_client_hs_iv));
    DSecureZero(m_server_hs_key, sizeof(m_server_hs_key));
    DSecureZero(m_server_hs_iv, sizeof(m_server_hs_iv));
    DSecureZero(m_client_hs_ts, sizeof(m_client_hs_ts));
    DSecureZero(m_server_hs_ts, sizeof(m_server_hs_ts));
    DSecureZero(m_handshake_secret, sizeof(m_handshake_secret));
    DSecureZero(m_client_app_ts, sizeof(m_client_app_ts));
    DSecureZero(m_server_app_ts, sizeof(m_server_app_ts));
    DSecureZero(m_client_app_key, sizeof(m_client_app_key));
    DSecureZero(m_client_app_iv, sizeof(m_client_app_iv));
    DSecureZero(m_server_app_key, sizeof(m_server_app_key));
    DSecureZero(m_server_app_iv, sizeof(m_server_app_iv));
    DSecureZero(m_v12_cli_key, sizeof(m_v12_cli_key));
    DSecureZero(m_v12_srv_key, sizeof(m_v12_srv_key));
    DSecureZero(m_v12_cli_salt, sizeof(m_v12_cli_salt));
    DSecureZero(m_v12_srv_salt, sizeof(m_v12_srv_salt));
    m_rxBuf.SecureWipe();
    m_rxSize = 0;
    m_ee_msg.SecureWipe();
    m_cert_msg.SecureWipe();
    m_cv_msg.SecureWipe();
    m_sf_msg.SecureWipe();
    m_postHandshake.SecureWipe();
    m_plaintextBuf.SecureWipe();
    m_plaintextHead = 0;
    m_plaintextTail = 0;
    m_server_hs_seq = 0;
    m_client_hs_seq = 0;
    m_server_app_seq = 0;
    m_client_app_seq = 0;
    m_echOffered = false;
    m_echAccepted = false;
    m_cipher = 0;
    m_isV12 = false;
    _AsyncSslKuClear(this);
}

DBool DAsyncSSLClient::_SendPlainRecord12(DByte type, const DByte* data, DInt32 len)
{
    if (m_tcp == NULL || len < 0 || len > 16384 + 2048) return false;
    DByte hdr[kRecHdr];
    hdr[0] = type;
    hdr[1] = kRecVer1;  // 0x03
    hdr[2] = kRecVer2;  // 0x03
    hdr[3] = (DByte)((len >> 8) & 0xFF);
    hdr[4] = (DByte)(len & 0xFF);
    if (m_tcp->CoWrite(hdr, kRecHdr) != kRecHdr) return false;
    if (len > 0 && m_tcp->CoWrite(data, len) != len) return false;
    return true;
}

DBool DAsyncSSLClient::_RecvRecord12(DByte* typeOut, DByte* out, DInt32 outCap, DInt32* outLen, DUInt32 timeoutMs)
{
    if (!_AccumTcp(m_tcp, m_rxBuf, m_rxSize, kRecHdr, timeoutMs)) return false;
    const DByte* h = m_rxBuf.GetBuf();
    DByte type = h[0];
    DInt32 bodyLen = ((DInt32)h[3] << 8) | (DInt32)h[4];
    if (bodyLen < 0 || bodyLen > 16384 + 2048) return false;
    if (!_AccumTcp(m_tcp, m_rxBuf, m_rxSize, kRecHdr + bodyLen, timeoutMs)) return false;
    if (bodyLen > outCap) return false;
    DStdLib::memcpy(out, m_rxBuf.GetBuf() + kRecHdr, bodyLen);
    DInt32 consumed = kRecHdr + bodyLen;
    DInt32 remain = m_rxSize - consumed;
    if (remain > 0) DStdLib::memmove(m_rxBuf.GetBuf(), m_rxBuf.GetBuf() + consumed, remain);
    m_rxSize = remain;
    if (typeOut != NULL) *typeOut = type;
    if (outLen != NULL) *outLen = bodyLen;
    return true;
}

DBool DAsyncSSLClient::_DoHandshake12(const char* host, DUInt32 timeoutMs, DBool isFallback)
{
    if (m_echConfig.GetSize() > 0u)
    {
        // ECH 仅支持 TLS 1.3; 严禁降级到明文 SNI 的 TLS 1.2
        m_sslFailCode = 35;
        return false;
    }
    if (m_requireOcsp)
    {
        m_sslFailCode = 91;
        return false;
    }
    m_selectedAlpn = "";
    // 1) client random + ECDHE 临时密钥对 (secp256r1)。
    DByte clientRandom[32];
    if (!_FillRandom(clientRandom, 32)) return false;
    DByte ecSk[48], ecPub[96];
    DInt32 scalarLen = 32;

    // transcript hash (所有握手报文, 不含 record 头 / CCS)。
    _TranscriptHash th(32);
    DInt32 prf = DTLS12_PRF_SHA256;
    DBool isEcdsa = false;
    DBool gotServerHello = false;
    DBool useEms = false;

    // 2) ClientHello (TLS 1.3 回落时附带 RFC 7507 TLS_FALLBACK_SCSV, 并透传首条 ALPN)。
    DInt32 hostLen = 0;
    if (host != NULL) while (host[hostLen] != '\0') hostLen++;
    const char* alpnOffer = (m_alpnCount > 0) ? m_alpnProtos[0].GetStr() : NULL;
    DInt32 alpnOfferLen = (m_alpnCount > 0) ? m_alpnProtos[0].GetDataLength() : 0;
    DByte ch[640];
    const DUInt16* offer12 = (m_nOfferSuites12 > 0) ? m_offerSuites12 : NULL;
    DInt32 chLen = DTLS12::BuildClientHello(clientRandom, host, hostLen, ch, sizeof(ch), offer12, m_nOfferSuites12,
                                            isFallback, alpnOffer, alpnOfferLen);
    if (chLen <= 0) return false;
    th.Add(ch, chLen);
    if (!_SendPlainRecord12(DTLS12_CT_HANDSHAKE, ch, chLen)) return false;

    // 3) 读 server flight (明文): ServerHello / Certificate / ServerKeyExchange /
    //    ServerHelloDone。可能多报文打包进一条 record 或单报文跨多条。
    DBuffer hsBuf;
    DInt32 hsLen = 0;  // 已重组字节
    DInt32 hsPos = 0;  // 已消费

    DByte serverRandom[32];
    DUInt16 cipher = 0;
    const DByte* leafCert = NULL;
    DInt32 leafCertLen = 0;
    DByte serverEcPub[97];
    DInt32 serverEcPubLen = 0;
    DUInt16 skeSigAlg = 0;
    DByte skeSig[600];
    DInt32 skeSigLen = 0;
    DByte signedParams[256];
    DInt32 signedParamsLen = 0;
    DBuffer certHold;  // leaf cert 拷出 (hsBuf 重组会搬动失效)
    DBool gotSHD = false;
    DBool requestedCert = false;
    DUInt16 clientSigScheme = 0;
    const DInt32 maxServerFlight = 1024 * 1024;
    DInt32 nonProgressRecs12 = 0;

    while (!gotSHD)
    {
        // 确保 ≥4 字节 (握手头)。
        while (hsLen - hsPos < 4)
        {
            if (hsLen > maxServerFlight - 18432) return false;
            if ((DInt32)hsBuf.GetSize() < hsLen + 16384 + 2048)
            {
                DBuffer nb((DUInt32)(hsLen + 16384 + 2048));
                if ((DInt32)nb.GetSize() < hsLen + 16384 + 2048) return false;
                if (hsLen > 0) DStdLib::memcpy(nb.GetBuf(), hsBuf.GetBuf(), hsLen);
                hsBuf = nb;
            }
            DByte rtype = 0;
            DInt32 rlen = 0;
            if (!_RecvRecord12(&rtype, hsBuf.GetBuf() + hsLen, (DInt32)hsBuf.GetSize() - hsLen, &rlen, timeoutMs))
                return false;
            if (rtype == DTLS12_CT_ALERT && rlen == 2 && hsBuf.GetBuf()[hsLen] == 1 && hsBuf.GetBuf()[hsLen + 1] != 0)
            {
                if (++nonProgressRecs12 > 16) return false;
                continue;  // 非致命 warning alert (如 unrecognized_name=112 / no_renegotiation=100), 跳过
            }
            if (rtype != DTLS12_CT_HANDSHAKE) return false;  // fatal alert / close_notify / CCS 提前 → 拒
            if (rlen <= 0)
            {
                if (++nonProgressRecs12 > 16) return false;
                continue;
            }
            nonProgressRecs12 = 0;
            hsLen += rlen;
        }
        const DByte* mh = hsBuf.GetBuf() + hsPos;
        DByte mtype = mh[0];
        DInt32 mbody = ((DInt32)mh[1] << 16) | ((DInt32)mh[2] << 8) | (DInt32)mh[3];
        if (mbody > maxServerFlight - hsPos - 4) return false;

        // 确保 4 + mbody 字节 (完整报文)。
        while (hsLen - hsPos < 4 + mbody)
        {
            if (hsLen > maxServerFlight - 18432) return false;
            if ((DInt32)hsBuf.GetSize() < hsLen + 16384 + 2048)
            {
                DBuffer nb((DUInt32)(hsLen + 16384 + 2048));
                if ((DInt32)nb.GetSize() < hsLen + 16384 + 2048) return false;
                if (hsLen > 0) DStdLib::memcpy(nb.GetBuf(), hsBuf.GetBuf(), hsLen);
                hsBuf = nb;
            }
            DByte rtype = 0;
            DInt32 rlen = 0;
            if (!_RecvRecord12(&rtype, hsBuf.GetBuf() + hsLen, (DInt32)hsBuf.GetSize() - hsLen, &rlen, timeoutMs))
                return false;
            if (rtype == DTLS12_CT_ALERT && rlen == 2 && hsBuf.GetBuf()[hsLen] == 1 && hsBuf.GetBuf()[hsLen + 1] != 0)
            {
                if (++nonProgressRecs12 > 16) return false;
                continue;
            }
            if (rtype != DTLS12_CT_HANDSHAKE) return false;
            if (rlen <= 0)
            {
                if (++nonProgressRecs12 > 16) return false;
                continue;
            }
            nonProgressRecs12 = 0;
            hsLen += rlen;
        }

        const DByte* msg = hsBuf.GetBuf() + hsPos;
        const DByte* body = msg + 4;
        if (!gotServerHello && mtype != DTLS12_HS_SERVER_HELLO) return false;
        if (mtype == DTLS12_HS_SERVER_HELLO)
        {
            if (gotServerHello) return false;
            if (!DTLS12::ParseServerHello(body, mbody, serverRandom, &cipher, &useEms)) return false;
            // RFC 8446 §4.1.3: Reject TLS 1.3 -> TLS 1.2/1.1 downgrade sentinels in ServerHello.random[24..31].
            // 若用户显式配置了上限为 TLS 1.2 (--tls-max 1.2, 即禁用 TLS 1.3), 按 RFC 8446 §4.1.3 仅拒 TLS 1.1 哨兵,
            // 允许双栈服务端在合法 TLS 1.2 协商时携带 DOWNGRD\x01 标记。
            static const DByte kDowngradeV12[8] = { 0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01 };
            static const DByte kDowngradeV11[8] = { 0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00 };
            if (DStdLib::memcmp(serverRandom + 24, kDowngradeV11, 8) == 0 ||
                (_AllowTls13() && DStdLib::memcmp(serverRandom + 24, kDowngradeV12, 8) == 0))
            {
                m_sslFailCode = 35;
                return false;
            }
            if (!DTLS12::CipherInfo(cipher, &m_v12_keyLen, &prf, &isEcdsa)) return false;
            if (m_nOfferSuites12 > 0)
            {
                DBool offered = false;
                for (DInt32 si = 0; si < m_nOfferSuites12; ++si)
                {
                    if (m_offerSuites12[si] == cipher)
                    {
                        offered = true;
                        break;
                    }
                }
                if (!offered)
                {
                    m_sslFailCode = 35;
                    return false;
                }
            }
            m_cipher = cipher;
            if (m_alpnCount > 0)
            {
                const DByte* ad = NULL;
                DInt32 adLen = 0;
                if (DTLS13Wire::FindServerHelloExtension(body, mbody, DTLS12_EXT_ALPN, &ad, &adLen) && ad != NULL &&
                    adLen >= 3)
                {
                    DInt32 listLen = ((DInt32)ad[0] << 8) | ad[1];
                    DInt32 protoLen = ad[2];
                    if (listLen + 2 == adLen && protoLen > 0 && 3 + protoLen == adLen)
                    {
                        DStringA sel((const DChar*)(ad + 3), protoLen);
                        for (DInt32 ai = 0; ai < m_alpnCount; ++ai)
                        {
                            if (m_alpnProtos[ai] == sel)
                            {
                                m_selectedAlpn = sel;
                                break;
                            }
                        }
                    }
                }
            }
            if (prf == DTLS12_PRF_SHA384)
            {
                th = _TranscriptHash(48);
                th.Add(ch, chLen);
            }
            gotServerHello = true;
        }
        else if (mtype == DTLS12_HS_CERTIFICATE)
        {
            if (leafCert != NULL || serverEcPubLen != 0 || requestedCert) return false;
            // 整个 Certificate body 拷出 (hsBuf 后续读会搬动失效); leaf + 链都需用。
            certHold = DBuffer(body, mbody);
            if (mbody > 0 && (DInt32)certHold.GetSize() != mbody) return false;
            const DByte* lc = NULL;
            DInt32 lcl = 0;
            if (!DTLS12::ParseCertificateLeaf(certHold.GetBuf(), (DInt32)certHold.GetSize(), &lc, &lcl)) return false;
            leafCert = lc;
            leafCertLen = lcl;
        }
        else if (mtype == DTLS12_HS_SERVER_KEY_EXCHANGE)
        {
            if (leafCert == NULL || serverEcPubLen != 0 || requestedCert) return false;
            const DByte *pub = NULL, *sig = NULL, *sp = NULL;
            DInt32 pubLen = 0, sigLen = 0, spLen = 0;
            DUInt16 grp = 0;
            if (!DTLS12::ParseServerKeyExchangeECDHE(body, mbody, &grp, &pub, &pubLen, &skeSigAlg, &sig, &sigLen, &sp,
                                                     &spLen))
                return false;
            if (grp == DTLS12_GRP_SECP256R1)
                scalarLen = 32;
            else if (grp == DTLS12_GRP_SECP384R1)
                scalarLen = 48;
            else
                return false;
            if (pubLen != 1 + 2 * scalarLen || pub[0] != 0x04) return false;
            DStdLib::memcpy(serverEcPub, pub, pubLen);
            serverEcPubLen = pubLen;
            if (sigLen > (DInt32)sizeof(skeSig) || spLen > (DInt32)sizeof(signedParams)) return false;
            DStdLib::memcpy(skeSig, sig, sigLen);
            skeSigLen = sigLen;
            DStdLib::memcpy(signedParams, sp, spLen);
            signedParamsLen = spLen;
        }
        else if (mtype == DTLS12_HS_CERTIFICATE_REQUEST)
        {
            if (requestedCert || serverEcPubLen == 0) return false;
            const DByte *types = NULL, *schemes = NULL;
            DInt32 nTypes = 0, nSchemes = 0;
            if (!DTLS12::ParseCertificateRequest(body, mbody, &types, &nTypes, &schemes, &nSchemes)) return false;
            requestedCert = true;
            DByte wantedType = m_clientKey.alg == DTLS13_PK_RSA ? 1 : 64;
            DBool typeAllowed = false;
            for (DInt32 i = 0; i < nTypes; ++i)
                if (types[i] == wantedType) typeAllowed = true;
            if (m_hasClientCert && typeAllowed)
            {
                clientSigScheme = DTLS13PrivKey::ChooseSigScheme(m_clientKey, schemes, nSchemes);
                if (!clientSigScheme && m_clientKey.alg == DTLS13_PK_RSA)
                    for (DInt32 i = 0; i < nSchemes; ++i)
                        if (schemes[2 * i + 1] == 1 && schemes[2 * i] >= 4 && schemes[2 * i] <= 6)
                        {
                            clientSigScheme = (DUInt16)((schemes[2 * i] << 8) | 1);
                            break;
                        }
            }
        }
        else if (mtype == DTLS12_HS_SERVER_HELLO_DONE)
        {
            if (mbody != 0 || serverEcPubLen == 0) return false;
            gotSHD = true;
        }
        else
            return false;
        th.Add(msg, 4 + mbody);
        hsPos += 4 + mbody;
    }

    if (!gotServerHello || serverEcPubLen != 1 + 2 * scalarLen || leafCert == NULL) return false;

    // 3.5) --pinnedpubkey: SPKI-SHA256 钉子校验。与 -k/CA 独立 (curl 同款: 即便
    //      InsecureSkipVerify 也强校 pin)。不匹配 → 失败码 90。
    if (!_PinnedSpkiOk(leafCert, leafCertLen)) { m_sslFailCode = 90; return false; }

    // 4) Always authenticate the ephemeral key with the presented certificate.
    // InsecureSkipVerify only disables certificate trust / hostname checks.
    {
        DByte signMsg[32 + 32 + 256];
        DInt32 smLen = 0;
        DStdLib::memcpy(signMsg + smLen, clientRandom, 32);
        smLen += 32;
        DStdLib::memcpy(signMsg + smLen, serverRandom, 32);
        smLen += 32;
        DStdLib::memcpy(signMsg + smLen, signedParams, signedParamsLen);
        smLen += signedParamsLen;

        if (isEcdsa != ((skeSigAlg & 0xFF) == 3)) return false;
        if (!isEcdsa)
        {
            DByte rsaN[512];
            DInt32 nLen = 0;
            DByte rsaE[16];
            DInt32 eLen = 0;
            if (!DTLS13X509::ExtractRSAPubKeyFromCert(leafCert, leafCertLen, rsaN, sizeof(rsaN), &nLen, rsaE,
                                                      sizeof(rsaE), &eLen) ||
                !DTLS13X509::IsRSAModulusAtLeast2048Bits(rsaN, nLen))
                return false;
        }
        if (!DTLS12::VerifyServerKeyExchangeSig(skeSigAlg, leafCert, leafCertLen, signMsg, smLen, skeSig, skeSigLen))
            return false;
    }

    // 公钥钉扎独立于 CA 校验 (与 TLS 1.3 _VerifyCert 一致): 即便 m_insecureSkipVerify=true 也必须强制核验 pin。
    if (m_pinnedPubKeyCount > 0)
    {
        DByte leaf_pubkey[32];
        if (!DTLS13X509::ExtractEd25519PubKeyFromCert(leafCert, leafCertLen, leaf_pubkey))
        {
            m_sslFailCode = 90;
            return false;
        }
        DBool match = false;
        for (DInt32 i = 0; i < m_pinnedPubKeyCount; i++)
        {
            const DByte* pk = m_pinnedPubKeys.GetBuf() + i * 32;
            DInt32 diff = 0;
            for (DInt32 k = 0; k < 32; k++)
                diff |= ((DInt32)leaf_pubkey[k] ^ (DInt32)pk[k]);
            if (diff == 0)
            {
                match = true;
                break;
            }
        }
        if (!match)
        {
            m_sslFailCode = 90;
            return false;
        }
    }

    if (!m_insecureSkipVerify)
    {
        // Hostname (SAN dNSName) 匹配 — RFC 6125。与 1.3 _VerifyCert 同级:
        // 没这步, 一张对任意域名有效的 leaf cert 也会被放行 (MITM 洞)。
        DInt32 hnLen = 0;
        if (host != NULL) while (host[hnLen] != '\0') hnLen++;
        if (host == NULL || hnLen == 0) return false;
        if (!DTLS13X509::VerifyHostname(leafCert, leafCertLen, (const DByte*)host, hnLen))
        {
            m_sslFailCode = 60;  // hostname 不匹配 = curl 60 (cert verify)
            return false;
        }
        DByte now14[14];
        _UtcNow14(now14);
        if (!DTLS13X509::IsValidAt(leafCert, leafCertLen, now14))
        {
            m_sslFailCode = 60;
            return false;
        }
        if (m_caPubKeyCount > 0)
        {
            const DByte* cc[16];
            DInt32 cl[16];
            DInt32 cn = _CollectCerts12(certHold.GetBuf(), (DInt32)certHold.GetSize(), cc, cl, 16);
            if (cn <= 0)
            {
                m_sslFailCode = 60;
                return false;
            }
            DBool chain_ok = false;
            for (DInt32 i = 0; i < m_caPubKeyCount; i++)
            {
                const DByte* ca_pk = m_caPubKeys.GetBuf() + i * 32;
                if (DTLS13X509::ValidateEd25519Chain(cc, cl, cn, ca_pk, (const DByte*)host, hnLen, now14))
                {
                    chain_ok = true;
                    break;
                }
            }
            if (!chain_ok)
            {
                m_sslFailCode = 60;
                return false;
            }
        }

        // 系统信任根整链校验 (开启 UseSystemTrustRoots 且未配自定义 CA / pin 时)。
        if (m_caStore.GetCount() > 0 && !m_insecureSkipVerify)
        {
            const DByte* cc[16];
            DInt32 cl[16];
            DInt32 cn = _CollectCerts12(certHold.GetBuf(), (DInt32)certHold.GetSize(), cc, cl, 16);
            if (!_ValidateWithStore(&m_caStore, cc, cl, cn, host))
            {
                m_sslFailCode = 60;
                return false;
            }  // 自定义 CA 不通
        }
        else if (!m_insecureSkipVerify && m_useSystemRoots && m_caPubKeyCount == 0 && m_pinnedPubKeyCount == 0 &&
                 m_pinnedSpki.GetDataLength() == 0)
        {
            const DByte* cc[16];
            DInt32 cl[16];
            DInt32 cn = _CollectCerts12(certHold.GetBuf(), (DInt32)certHold.GetSize(), cc, cl, 16);
            if (cn <= 0)
            {
                m_sslFailCode = 60;
                return false;
            }
            DInt32 r = DBaseAPI::VerifySystemCertChain(cc, cl, cn, host);
            if (r == 0)
            {
                m_sslFailCode = 60;
                return false;
            }  // 系统根判定不受信任 = curl 60
            // 平台没有 OS 级链验证 (mac/Linux 返 -1): 用系统 CA bundle 建的信任库验; 没有 bundle 也算不受信任 (R1.3)
            if (r < 0 && !_ValidateWithStore(DTLS13TrustStore::System(), cc, cl, cn, host))
            {
                m_sslFailCode = 60;
                return false;
            }
        }
        else if (!m_insecureSkipVerify && !m_useSystemRoots && m_caPubKeyCount == 0 && m_caStore.GetCount() == 0 &&
                 m_pinnedPubKeyCount == 0 && m_pinnedSpki.GetDataLength() == 0)
        {
            m_sslFailCode = 60;
            return false;
        }
    }

    // 5) ECDH premaster (serverEcPub 去掉 0x04 前缀)。
    DBool haveKey = false;
    for (DInt32 attempt = 0; attempt < 8 && !haveKey; ++attempt)
    {
        if (!_FillRandom(ecSk, scalarLen))
        {
            DSecureZero(ecSk, sizeof(ecSk));
            return false;
        }
        haveKey = scalarLen == 32 ? DECP256::DerivePublicKey(ecSk, ecPub) : DECP384::DerivePublicKey(ecSk, ecPub);
    }
    if (!haveKey)
    {
        DSecureZero(ecSk, sizeof(ecSk));
        return false;
    }
    DByte premaster[48];
    struct _WipePre
    {
        DByte* p;
        explicit _WipePre(DByte* ptr) : p(ptr) {}
        ~_WipePre()
        {
            DSecureZero(p, 48);
        }
        D_DISALLOW_COPY_AND_ASSIGN(_WipePre)
    } _wipePre(premaster);
    (DVoid) _wipePre;
    DBool shared = scalarLen == 32 ? DECP256::ECDH(ecSk, serverEcPub + 1, premaster)
                                   : DECP384::ECDH(ecSk, serverEcPub + 1, premaster);
    DSecureZero(ecSk, sizeof(ecSk));
    if (!shared)
    {
        return false;
    }

    // 6) Optional ClientCertificate (An empty Certificate is required when no acceptable credentials exist).
    DBuffer clientCertMsg;
    if (requestedCert)
    {
        DInt32 certLen = clientSigScheme ? (DInt32)m_clientCertDer.GetSize() : 0;
        if (certLen < 0 || certLen > maxServerFlight) return false;
        const DByte* certs[16];
        DInt32 lengths[16];
        DInt32 count =
            certLen ? DTLS13ClientAuth::SplitCertificateChain(m_clientCertDer.GetBuf(), certLen, certs, lengths, 16)
                    : 0;
        if (count < 0) return false;
        DInt32 listLen = certLen + 3 * count;
        DInt32 len = 7 + listLen;
        clientCertMsg = DBuffer((DUInt32)len);
        if ((DInt32)clientCertMsg.GetSize() != len) return false;
        DByte* p = clientCertMsg.GetBuf();
        p[0] = DTLS12_HS_CERTIFICATE;
        p[1] = (DByte)((len - 4) >> 16);
        p[2] = (DByte)((len - 4) >> 8);
        p[3] = (DByte)(len - 4);
        p[4] = (DByte)(listLen >> 16);
        p[5] = (DByte)(listLen >> 8);
        p[6] = (DByte)listLen;
        DInt32 certPos = 7;
        for (DInt32 i = 0; i < count; ++i)
        {
            DInt32 n = lengths[i];
            p[certPos++] = (DByte)(n >> 16);
            p[certPos++] = (DByte)(n >> 8);
            p[certPos++] = (DByte)n;
            DStdLib::memcpy(p + certPos, certs[i], n);
            certPos += n;
        }
        th.Add(p, len);
        for (DInt32 offset = 0; offset < len;)
        {
            DInt32 fragment = len - offset;
            if (fragment > 16384) fragment = 16384;
            if (!_SendPlainRecord12(DTLS12_CT_HANDSHAKE, p + offset, fragment)) return false;
            offset += fragment;
        }
    }

    // 7) ClientKeyExchange (client EC pub = 0x04 || X || Y)。
    DByte ckePub[97];
    ckePub[0] = 0x04;
    DStdLib::memcpy(ckePub + 1, ecPub, 2 * scalarLen);
    DByte cke[112];
    DInt32 ckeLen = DTLS12::BuildClientKeyExchangeECDHE(ckePub, 1 + 2 * scalarLen, cke, sizeof(cke));
    if (ckeLen <= 0) return false;
    th.Add(cke, ckeLen);
    if (!_SendPlainRecord12(DTLS12_CT_HANDSHAKE, cke, ckeLen)) return false;

    // 7b) master secret + key block (RFC 7627 EMS uses session_hash through ClientKeyExchange).
    DByte ms[48];
    struct _WipeMs
    {
        DByte* p;
        explicit _WipeMs(DByte* ptr) : p(ptr) {}
        ~_WipeMs()
        {
            DSecureZero(p, 48);
        }
        D_DISALLOW_COPY_AND_ASSIGN(_WipeMs)
    } _wipeMs(ms);
    (DVoid) _wipeMs;
    if (useEms)
    {
        DByte emsHash[48];
        _TranscriptHash emsSnap = th;
        emsSnap.Finish(emsHash);
        DTLS12::DeriveExtendedMasterSecretEx(prf, premaster, scalarLen, emsHash, th.Len(), ms);
        DSecureZero(emsHash, sizeof(emsHash));
    }
    else
    {
        DTLS12::DeriveMasterSecretEx(prf, premaster, scalarLen, clientRandom, serverRandom, ms);
    }
    DSecureZero(premaster, sizeof(premaster));
    DTLS12::DeriveKeyBlockAESGCM(prf, m_v12_keyLen, ms, clientRandom, serverRandom, m_v12_cli_key, m_v12_srv_key,
                                 m_v12_cli_salt, m_v12_srv_salt);

    if (clientSigScheme)
    {
        // TLS 1.2 signs the raw handshake transcript, without the TLS 1.3 prefix.
        DInt32 certMsgLen = (DInt32)clientCertMsg.GetSize();
        DInt32 signedLen = chLen + hsPos + certMsgLen + ckeLen;
        DBuffer signedBytes((DUInt32)signedLen);
        if ((DInt32)signedBytes.GetSize() != signedLen) return false;
        DByte* p = signedBytes.GetBuf();
        DStdLib::memcpy(p, ch, chLen);
        DStdLib::memcpy(p + chLen, hsBuf.GetBuf(), hsPos);
        DStdLib::memcpy(p + chLen + hsPos, clientCertMsg.GetBuf(), certMsgLen);
        DStdLib::memcpy(p + chLen + hsPos + certMsgLen, cke, ckeLen);
        DByte cv[8 + DTLS13_PK_RSA_MAX];
        DInt32 sigLen = 0;
        if ((clientSigScheme & 255) == 1)
        {
            DRSAKey priv;
            if (!priv.modulus.Load(m_clientKey.rsa_n, m_clientKey.rsa_n_len) ||
                !priv.exponent.Load(m_clientKey.rsa_d, m_clientKey.rsa_d_len))
                return false;
            DBool ok = false;
            if (clientSigScheme == 0x0401) ok = DRSAPKCS1::Sign_SHA256(priv, p, signedLen, cv + 8);
            if (clientSigScheme == 0x0501) ok = DRSAPKCS1::Sign_SHA384(priv, p, signedLen, cv + 8);
            if (clientSigScheme == 0x0601) ok = DRSAPKCS1::Sign_SHA512(priv, p, signedLen, cv + 8);
            priv.modulus.Free();
            priv.exponent.Free();
            if (!ok) return false;
            sigLen = m_clientKey.rsa_n_len;
        }
        else if (!DTLS13PrivKey::SignTls(m_clientKey, clientSigScheme, p, signedLen, cv + 8, sizeof(cv) - 8, &sigLen))
            return false;
        cv[0] = DTLS12_HS_CERTIFICATE_VERIFY;
        cv[1] = 0;
        cv[2] = (DByte)((sigLen + 4) >> 8);
        cv[3] = (DByte)(sigLen + 4);
        cv[4] = (DByte)(clientSigScheme >> 8);
        cv[5] = (DByte)clientSigScheme;
        cv[6] = (DByte)(sigLen >> 8);
        cv[7] = (DByte)sigLen;
        th.Add(cv, sigLen + 8);
        if (!_SendPlainRecord12(DTLS12_CT_HANDSHAKE, cv, sigLen + 8)) return false;
    }

    // 8) ChangeCipherSpec (不入 transcript)。
    DByte ccs = 0x01;
    if (!_SendPlainRecord12(DTLS12_CT_CCS, &ccs, 1)) return false;

    // 9) client Finished uses the negotiated PRF and transcript hash through CKE.
    //    Encrypted with wseq=0.
    DByte thHashClient[48];
    {
        _TranscriptHash snap = th;
        snap.Finish(thHashClient);
    }
    DByte cvd[12];
    DTLS12::ComputeFinishedEx(prf, ms, "client finished", thHashClient, th.Len(), cvd);
    DSecureZero(thHashClient, sizeof(thHashClient));
    DByte finMsg[16];
    DInt32 finLen = DTLS12::BuildFinished(cvd, finMsg, sizeof(finMsg));
    DSecureZero(cvd, sizeof(cvd));
    DByte finRec[8 + 16 + 16];
    DInt32 finRecLen = DTLS12::RecordSealEx(m_v12_cli_key, m_v12_keyLen, m_v12_cli_salt, 0, DTLS12_CT_HANDSHAKE, 0x0303,
                                            finMsg, finLen, finRec);
    if (finRecLen < 0)
    {
        DSecureZero(finMsg, sizeof(finMsg));
        return false;
    }
    if (!_SendPlainRecord12(DTLS12_CT_HANDSHAKE, finRec, finRecLen))
    {
        DSecureZero(finMsg, sizeof(finMsg));
        return false;
    }
    th.Add(finMsg, finLen);  // client Finished 入 transcript
    DSecureZero(finMsg, sizeof(finMsg));

    // 10) 读 server CCS + (加密) Finished。
    DBool gotServerCCS = false;
    DUInt64 srvSeq = 0;
    DInt32 warnAlerts = 0;
    for (;;)
    {
        DByte rtype = 0;
        DByte rbody[2048];
        DInt32 rlen = 0;
        if (!_RecvRecord12(&rtype, rbody, sizeof(rbody), &rlen, timeoutMs)) return false;
        if (!gotServerCCS)
        {
            if (rtype == DTLS12_CT_ALERT && rlen == 2 && rbody[0] == 1 && rbody[1] != 0)
            {
                if (++warnAlerts > 4) return false;
                continue;
            }
            if (rtype == DTLS12_CT_CCS && rlen == 1 && rbody[0] == 1)
            {
                gotServerCCS = true;
                continue;
            }
            return false;
        }
        if (rtype == DTLS12_CT_ALERT)
        {
            DByte al[64];
            if (rlen > 24 + (DInt32)sizeof(al)) return false;
            DInt32 an = DTLS12::RecordOpenEx(m_v12_srv_key, m_v12_keyLen, m_v12_srv_salt, srvSeq, DTLS12_CT_ALERT,
                                             0x0303, rbody, rlen, al, (DInt32)sizeof(al));
            if (an < 0)
            {
                DSecureZero(al, sizeof(al));
                return false;
            }
            srvSeq++;
            DBool isWarnAl = (an == 2 && al[0] == 1 && al[1] != 0);
            DSecureZero(al, sizeof(al));
            if (isWarnAl)
            {
                if (++warnAlerts > 4) return false;
                continue;
            }
            return false;
        }
        if (rtype != DTLS12_CT_HANDSHAKE) return false;
        if (rlen != 24 + 4 + 12) return false;
        DByte fin[64];
        DInt32 fn = DTLS12::RecordOpenEx(m_v12_srv_key, m_v12_keyLen, m_v12_srv_salt, srvSeq, DTLS12_CT_HANDSHAKE,
                                         0x0303, rbody, rlen, fin, (DInt32)sizeof(fin));
        if (fn != 4 + 12 || fin[0] != DTLS12_HS_FINISHED)
        {
            DSecureZero(fin, sizeof(fin));
            return false;
        }
        srvSeq++;
        DByte thHashServer[48];
        {
            _TranscriptHash snap = th;
            snap.Finish(thHashServer);
        }
        DByte svd[12];
        DTLS12::ComputeFinishedEx(prf, ms, "server finished", thHashServer, th.Len(), svd);
        DSecureZero(thHashServer, sizeof(thHashServer));
        DBool svdEq = DSecureCompare::Equal(fin + 4, svd, 12);
        DSecureZero(fin, sizeof(fin));
        DSecureZero(svd, sizeof(svd));
        if (!svdEq) return false;
        break;
    }

    // 11) 完成。CCS 后记录序列号: 客户端 Finished 用了 0, 服务端用过 srvSeq 条记录。
    m_v12_wseq = 1;
    m_v12_rseq = srvSeq;
    return true;
}


// --- 内联 helpers (避免引整个 DTLS13CertVerify + DTLS13X509 + RSA + BigNum 链) ---

// 解 Certificate body: [u8 ctx_len | ctx | u24 list_len | (u24 cert_len |
// cert | u16 ext_len | ext)*]. 返第一个 cert (leaf) 在 body 内的偏移 + 长.
static DBool _ParseCertBody(const DByte* body, DInt32 bodyLen, const DByte** leaf_out, DInt32* leaf_len_out)
{
    if (body == NULL || bodyLen < 1) return false;
    DInt32 p = 0;
    DInt32 ctx_len = body[p++];
    if (p + ctx_len > bodyLen) return false;
    p += ctx_len;
    if (p + 3 > bodyLen) return false;
    DInt32 list_len = ((DInt32)body[p] << 16) | ((DInt32)body[p + 1] << 8) | body[p + 2];
    p += 3;
    if (p + list_len > bodyLen || list_len < 3) return false;
    // First cert entry — u24 len + cert.
    DInt32 c_len = ((DInt32)body[p] << 16) | ((DInt32)body[p + 1] << 8) | body[p + 2];
    p += 3;
    if (c_len <= 0 || p + c_len > bodyLen) return false;
    *leaf_out = body + p;
    *leaf_len_out = c_len;
    return true;
}

DBool DAsyncSSLClient::_CheckOCSPStaple(const DByte* certBody, DInt32 certBodyLen, const DByte* leaf, DInt32 leafLen)
{
    m_ocspStatus = -1;
    D_UNUSED(certBody);
    D_UNUSED(certBodyLen);
    D_UNUSED(leaf);
    D_UNUSED(leafLen);
    if (m_requireOcsp)
    {
        m_sslFailCode = 91;
        return false;
    }
    return true;
}

// 走 Certificate body 全部 cert entry, 给 cb 回调 (cert_der, cert_len).
// cb 返 false 即停遍历 (返 false 给上层 = fail-close). 返 true 表全部
// entry walk 完. body 结构跟 _ParseCertBody 同.
typedef DBool (*_CertWalkCb)(const DByte* cert_der, DInt32 cert_len, DVoid* ud);

static DBool _ForEachCertInBody(const DByte* body, DInt32 bodyLen, _CertWalkCb cb, DVoid* ud)
{
    if (body == NULL || bodyLen < 1) return false;
    DInt32 p = 0;
    DInt32 ctx_len = body[p++];
    if (p + ctx_len > bodyLen) return false;
    p += ctx_len;
    if (p + 3 > bodyLen) return false;
    DInt32 list_len = ((DInt32)body[p] << 16) | ((DInt32)body[p + 1] << 8) | body[p + 2];
    p += 3;
    DInt32 list_end = p + list_len;
    if (list_end > bodyLen) return false;
    while (p < list_end)
    {
        if (p + 3 > list_end) return false;
        DInt32 c_len = ((DInt32)body[p] << 16) | ((DInt32)body[p + 1] << 8) | body[p + 2];
        p += 3;
        if (c_len <= 0 || p + c_len > list_end) return false;
        if (!cb(body + p, c_len, ud)) return false;
        p += c_len;
        // u16 cert ext length
        if (p + 2 > list_end) return false;
        DInt32 ext_len = ((DInt32)body[p] << 8) | body[p + 1];
        p += 2;
        if (p + ext_len > list_end) return false;
        p += ext_len;
    }
    return true;
}

// 解 CertificateVerify body: [u16 sig_alg | u16 sig_len | sig].
static DBool _ParseCVBody(const DByte* body, DInt32 bodyLen, DUInt16* sig_alg_out, const DByte** sig_out,
                          DInt32* sig_len_out)
{
    if (body == NULL || bodyLen < 4) return false;
    *sig_alg_out = ((DUInt16)body[0] << 8) | body[1];
    DInt32 sl = ((DInt32)body[2] << 8) | body[3];
    if (sl < 0 || 4 + sl > bodyLen) return false;
    *sig_out = body + 4;
    *sig_len_out = sl;
    return true;
}

// TLS 1.3 §4.4.3 server-side CertVerify signed content =
//   64×0x20 || "TLS 1.3, server CertificateVerify" || 0x00 || tHash[tHashLen].
// tHashLen 随协商出的哈希 (32 / 48) —— 写死 32 的话 SHA-384 套件下签名内容就短了 16 字节,
// 验签必然失败。
static DInt32 _BuildServerCVSignedContent(const DByte* tHash, DInt32 tHashLen, DByte* out, DInt32 outCap)
{
    static const char kLabel[] = "TLS 1.3, server CertificateVerify";
    DInt32 lab_len = (DInt32)(sizeof(kLabel) - 1);  // 33
    DInt32 total = 64 + lab_len + 1 + tHashLen;
    if (outCap < total) return -1;
    DInt32 p = 0;
    for (DInt32 i = 0; i < 64; i++)
        out[p++] = 0x20;
    for (DInt32 i = 0; i < lab_len; i++)
        out[p++] = (DByte)kLabel[i];
    out[p++] = 0x00;
    for (DInt32 i = 0; i < tHashLen; i++)
        out[p++] = tHash[i];
    return total;
}


DBool DAsyncSSLClient::_VerifyCert(const char* host)
{
    // R2.3: 恢复握手没有证书链 —— 对端身份由 PSK 认证 (RFC 8446 §4.2.11: 服务端能算出
    // 正确的 Finished 就证明它持有那条 resumption PSK, 而这条 PSK 只来自上一次已验过证书的
    // 完整握手). 若启用了证书/SPKI 钉子或强制 OCSP, 则不允许无证书链的恢复握手绕过逐次校验.
    if (m_resumed)
    {
        if (m_pinnedSpki.GetDataLength() > 0 || m_pinnedPubKeyCount > 0 || m_requireOcsp) return false;
        return true;
    }
    // Cert/CV 不存在: Phase 45b 测试路径 (server 没发 cert). 仅当
    // insecureSkipVerify=true 时允许 — 真生产 server 必发 Cert.
    if (m_cert_msg.GetSize() == 0 || m_cv_msg.GetSize() == 0)
    {
        if (m_pinnedSpki.GetDataLength() > 0)
        {
            m_sslFailCode = 90;
            return false;
        }
        return m_insecureSkipVerify && m_pinnedPubKeyCount == 0;
    }

    // 1) 抠 leaf cert DER.
    const DByte* cert_body = m_cert_msg.GetBuf() + 4;  // skip 4-byte HS hdr
    DInt32 cert_body_len = (DInt32)m_cert_msg.GetSize() - 4;
    const DByte* leaf_der = NULL;
    DInt32 leaf_der_len = 0;
    if (!_ParseCertBody(cert_body, cert_body_len, &leaf_der, &leaf_der_len))
    {
        return false;
    }

    // 1.5) --pinnedpubkey: SPKI-SHA256 钉子校验。与 -k/CA 独立 (curl 同款)。
    //      不匹配 → 失败码 90 (caller 见 _VerifyCert 返 false 会盖成 60, 故这里
    //      直接置 90 并返 false; 上层若按 m_sslFailCode 取码即得 90)。
    if (!_PinnedSpkiOk(leaf_der, leaf_der_len)) { m_sslFailCode = 90; return false; }

    // 2) 解 CertVerify body.
    const DByte* cv_body = m_cv_msg.GetBuf() + 4;
    DInt32 cv_body_len = (DInt32)m_cv_msg.GetSize() - 4;
    DUInt16 sig_alg = 0;
    const DByte* sig = NULL;
    DInt32 sig_len = 0;
    if (!_ParseCVBody(cv_body, cv_body_len, &sig_alg, &sig, &sig_len))
    {
        return false;
    }

    // 3) transcript hash through Cert = Hash(CH||SH||EE||[CR]||Cert), Hash 随协商套件。
    // 流式累积 — 真实 cert 链动辄数 KB, 固定栈缓冲会溢出. mTLS server 发了
    // CertificateRequest 时它也在 server CertVerify 的 transcript 里。
    DByte tHash_cert[48];
    {
        _TranscriptHash ts(m_hashLen);
        ts.Add(m_ch_msg.GetBuf(), (DInt32)m_ch_msg.GetSize());
        ts.Add(m_sh_msg.GetBuf(), (DInt32)m_sh_msg.GetSize());
        ts.Add(m_ee_msg.GetBuf(), (DInt32)m_ee_msg.GetSize());
        if (m_crMsg.GetSize() > 0) ts.Add(m_crMsg.GetBuf(), (DInt32)m_crMsg.GetSize());  // mTLS CR
        ts.Add(m_cert_msg.GetBuf(), (DInt32)m_cert_msg.GetSize());
        ts.Finish(tHash_cert);
    }

    // 4) 验 CertVerify 签名 — 严格校验 CertificateVerify 算法与叶证书 SPKI 公钥类型一致.
    DTLS13X509::DTLS13PubKeyDesc leafKeyDesc;
    if (!DTLS13X509::ExtractPubKeyDesc(leaf_der, leaf_der_len, &leafKeyDesc))
    {
        return false;
    }
    DByte leaf_pubkey[32];
    DBool have_leaf_pubkey = false;
    if (sig_alg == DTLS13_SIG_ED25519)
    {
        if (leafKeyDesc.alg != 0 || sig_len != 64) return false;
        if (!DTLS13X509::ExtractEd25519PubKeyFromCert(leaf_der, leaf_der_len, leaf_pubkey))
        {
            return false;
        }
        have_leaf_pubkey = true;
        DByte signed_content[176];  // 64 + 33 + 1 + 48 (SHA-384 时最大)
        DInt32 sc_len = _BuildServerCVSignedContent(tHash_cert, m_hashLen, signed_content, sizeof(signed_content));
        if (sc_len <= 0) return false;
        if (!DEd25519::Verify(leaf_pubkey, signed_content, sc_len, sig))
        {
            return false;
        }
    }
    else if (sig_alg == DTLS13_SIG_ECDSA_SECP256R1_SHA256)
    {
        if (leafKeyDesc.alg != 1) return false;
        // ECDSA P-256 + SHA-256 (TLS 1.3 ecdsa_secp256r1_sha256).
        DByte p256_pubkey[64];  // X || Y, 32 byte each
        if (!DTLS13X509::ExtractEcdsaP256PubKeyFromCert(leaf_der, leaf_der_len, p256_pubkey))
        {
            return false;
        }
        if (!DTLS13CertVerify::Verify_ECDSA_secp256r1_SHA256(p256_pubkey, tHash_cert, sig, sig_len, m_hashLen))
        {
            return false;
        }
    }
    else if (sig_alg == DTLS13_SIG_RSA_PSS_RSAE_SHA256)
    {
        if (leafKeyDesc.alg != 2) return false;
        // RSA-PSS-rsae-sha256 (RFC 8446 §4.2.3).
        DByte rsa_n[512];
        DInt32 nLen = 0;
        DByte rsa_e[16];
        DInt32 eLen = 0;
        if (!DTLS13X509::ExtractRSAPubKeyFromCert(leaf_der, leaf_der_len, rsa_n, sizeof(rsa_n), &nLen, rsa_e,
                                                  sizeof(rsa_e), &eLen))
        {
            return false;
        }
        if (!DTLS13X509::IsRSAModulusAtLeast2048Bits(rsa_n, nLen)) return false;
        if (!DTLS13CertVerify::Verify_RSA_PSS_RSAE_SHA256(rsa_n, nLen, rsa_e, eLen, tHash_cert, sig, sig_len,
                                                          m_hashLen))
        {
            return false;
        }
    }
    else if (sig_alg == DTLS13_SIG_ECDSA_SECP384R1_SHA384)
    {
        if (leafKeyDesc.alg != 3) return false;
        // Phase 180: ECDSA-P384 + SHA-384 (sig_alg 0x0503).
        DByte p384_pubkey[96];
        if (!DTLS13X509::ExtractEcdsaP384PubKeyFromCert(leaf_der, leaf_der_len, p384_pubkey))
        {
            return false;
        }
        if (!DTLS13CertVerify::Verify_ECDSA_secp384r1_SHA384(p384_pubkey, tHash_cert, sig, sig_len, m_hashLen))
        {
            return false;
        }
    }
    else if (sig_alg == DTLS13_SIG_ECDSA_SECP521R1_SHA512)
    {
        if (leafKeyDesc.alg != 4) return false;
        // Phase 180: ECDSA-P521 + SHA-512 (sig_alg 0x0603).
        DByte p521_pubkey[132];
        if (!DTLS13X509::ExtractEcdsaP521PubKeyFromCert(leaf_der, leaf_der_len, p521_pubkey))
        {
            return false;
        }
        if (!DTLS13CertVerify::Verify_ECDSA_secp521r1_SHA512(p521_pubkey, tHash_cert, sig, sig_len, m_hashLen))
        {
            return false;
        }
    }
    else if (sig_alg == DTLS13_SIG_RSA_PSS_RSAE_SHA384)
    {
        if (leafKeyDesc.alg != 2) return false;
        // Phase 180: RSA-PSS-rsae-sha384 (sig_alg 0x0805).
        DByte rsa_n[512];
        DInt32 nLen = 0;
        DByte rsa_e[16];
        DInt32 eLen = 0;
        if (!DTLS13X509::ExtractRSAPubKeyFromCert(leaf_der, leaf_der_len, rsa_n, sizeof(rsa_n), &nLen, rsa_e,
                                                  sizeof(rsa_e), &eLen))
        {
            return false;
        }
        if (!DTLS13X509::IsRSAModulusAtLeast2048Bits(rsa_n, nLen)) return false;
        if (!DTLS13CertVerify::Verify_RSA_PSS_RSAE_SHA384(rsa_n, nLen, rsa_e, eLen, tHash_cert, sig, sig_len,
                                                          m_hashLen))
        {
            return false;
        }
    }
    else if (sig_alg == DTLS13_SIG_RSA_PSS_RSAE_SHA512)
    {
        if (leafKeyDesc.alg != 2) return false;
        // Phase 180: RSA-PSS-rsae-sha512 (sig_alg 0x0806).
        DByte rsa_n[512];
        DInt32 nLen = 0;
        DByte rsa_e[16];
        DInt32 eLen = 0;
        if (!DTLS13X509::ExtractRSAPubKeyFromCert(leaf_der, leaf_der_len, rsa_n, sizeof(rsa_n), &nLen, rsa_e,
                                                  sizeof(rsa_e), &eLen))
        {
            return false;
        }
        if (!DTLS13X509::IsRSAModulusAtLeast2048Bits(rsa_n, nLen)) return false;
        if (!DTLS13CertVerify::Verify_RSA_PSS_RSAE_SHA512(rsa_n, nLen, rsa_e, eLen, tHash_cert, sig, sig_len,
                                                          m_hashLen))
        {
            return false;
        }
    }
    else if (sig_alg == DTLS13_SIG_MLDSA44)
    {
        if (leafKeyDesc.alg != 5 || leafKeyDesc.mldsa_pk_len != 1312) return false;
        if (!DTLS13CertVerify::Verify_MLDSA44(leafKeyDesc.mldsa_pk, tHash_cert, sig, sig_len, m_hashLen)) return false;
    }
    else if (sig_alg == DTLS13_SIG_MLDSA65)
    {
        if (leafKeyDesc.alg != 6 || leafKeyDesc.mldsa_pk_len != 1952) return false;
        if (!DTLS13CertVerify::Verify_MLDSA65(leafKeyDesc.mldsa_pk, tHash_cert, sig, sig_len, m_hashLen)) return false;
    }
    else if (sig_alg == DTLS13_SIG_MLDSA87)
    {
        if (leafKeyDesc.alg != 7 || leafKeyDesc.mldsa_pk_len != 2592) return false;
        if (!DTLS13CertVerify::Verify_MLDSA87(leafKeyDesc.mldsa_pk, tHash_cert, sig, sig_len, m_hashLen)) return false;
    }
    else if (sig_alg == DTLS13_SIG_SLHDSA_SHA2_128S || sig_alg == DTLS13_SIG_SLHDSA_SHA2_128F ||
             (sig_alg >= DTLS13_SIG_SLHDSA_SHAKE_128S && sig_alg <= DTLS13_SIG_SLHDSA_SHAKE_256F))
    {
        DInt32 expectAlg = -1;
        switch (sig_alg)
        {
            case DTLS13_SIG_SLHDSA_SHA2_128S:
                expectAlg = 8;
                break;
            case DTLS13_SIG_SLHDSA_SHA2_128F:
                expectAlg = 9;
                break;
            case DTLS13_SIG_SLHDSA_SHAKE_128S:
                expectAlg = 10;
                break;
            case DTLS13_SIG_SLHDSA_SHAKE_128F:
                expectAlg = 11;
                break;
            case DTLS13_SIG_SLHDSA_SHAKE_192S:
                expectAlg = 12;
                break;
            case DTLS13_SIG_SLHDSA_SHAKE_192F:
                expectAlg = 13;
                break;
            case DTLS13_SIG_SLHDSA_SHAKE_256S:
                expectAlg = 14;
                break;
            case DTLS13_SIG_SLHDSA_SHAKE_256F:
                expectAlg = 15;
                break;
            default:
                break;
        }
        if (leafKeyDesc.alg != expectAlg || leafKeyDesc.slhdsa_pk_len <= 0) return false;
        if (!DTLS13CertVerify::Verify_SLHDSA(sig_alg, leafKeyDesc.slhdsa_pk, leafKeyDesc.slhdsa_pk_len, tHash_cert, sig,
                                             sig_len, m_hashLen))
        {
            return false;
        }
    }
    else
    {
        // Unrecognized CertificateVerify signature algorithm must always fail closed,
        // even when m_insecureSkipVerify is enabled (prevents proof-of-possession & SPKI pin bypass).
        return false;
    }

    // 5) Hostname (SAN) matching — RFC 6125. insecureSkipVerify 跳, 否则必须 host 出现在 cert 的 SAN 里
    // (dNSName: exact 或 leading wildcard; host 是 IP 字面量时按 iPAddress 型 SAN 逐字节比)。
    // 没 SAN 直接拒 (X509v1/CN-only 现代 cert 不应有, 拒)。
    // 用 DTLS13X509::VerifyHostname —— 链校验那条路 (ValidateChainAny) 用的也是它, 两处本就该是同一套规则;
    // 以前这里另有一份按字节扫 SAN 的实现, 只认 dNSName (internal issue tracker)。
    if (!m_insecureSkipVerify)
    {
        if (host == NULL || host[0] == 0) return false;
        if (!DTLS13X509::VerifyHostname(leaf_der, leaf_der_len, (const DByte*)host, (DInt32)DStdLib::strlen(host)))
        {
            return false;
        }
        DByte now14[14];
        _UtcNow14(now14);
        if (!DTLS13X509::IsValidAt(leaf_der, leaf_der_len, now14))
        {
            return false;
        }
    }

    // 6) Pinned pubkey check (Phase 152) — 配了 pinned list 时强制 leaf pubkey 必匹配其中一个,
    // 即使 m_insecureSkipVerify 为 true 也不得绕过显式公钥钉子.
    if (m_pinnedPubKeyCount > 0)
    {
        if (!have_leaf_pubkey) return false;
        DBool match = false;
        for (DInt32 i = 0; i < m_pinnedPubKeyCount; i++)
        {
            const DByte* pk = m_pinnedPubKeys.GetBuf() + i * 32;
            if (DSecureCompare::Equal(leaf_pubkey, pk, 32))
            {
                match = true;
                break;
            }
        }
        if (!match) return false;
    }

    // 7) CA chain verify (Phase 154/158) — 配了 CA list 时强 verify 全
    // chain. 收集 server 发来的所有 cert (leaf + intermediates), 交由
    // DTLS13X509::ValidateEd25519Chain 统一验签名、有效期、hostname、
    // 扩展约束 (BasicConstraints / KeyUsage / EKU).
    if (!m_insecureSkipVerify && m_caPubKeyCount > 0)
    {
        // 走 Cert msg body 收集所有 cert. 上限 8 级链 — 真生产远远够.
        struct _ChainCol
        {
            const DByte* certs[8];
            DInt32 lens[8];
            DInt32 n;
            DBool overflow;
        };
        struct _CollectCb
        {
            static DBool fn(const DByte* cert_der, DInt32 cert_len, DVoid* ud)
            {
                _ChainCol* c = (_ChainCol*)ud;
                if (c->n >= 8)
                {
                    c->overflow = true;
                    return false;
                }
                c->certs[c->n] = cert_der;
                c->lens[c->n] = cert_len;
                c->n++;
                return true;
            }
        };
        _ChainCol col = { { 0 }, { 0 }, 0, false };
        const DByte* cert_body_chain = m_cert_msg.GetBuf() + 4;
        DInt32 cert_body_chain_len = (DInt32)m_cert_msg.GetSize() - 4;
        if (!_ForEachCertInBody(cert_body_chain, cert_body_chain_len, _CollectCb::fn, &col))
        {
            return false;
        }
        if (col.n <= 0) return false;
        DByte now14[14];
        _UtcNow14(now14);
        DInt32 hnLen = (host != NULL) ? (DInt32)DStdLib::strlen(host) : 0;
        DBool chain_ok = false;
        for (DInt32 i = 0; i < m_caPubKeyCount; i++)
        {
            const DByte* ca_pk = m_caPubKeys.GetBuf() + i * 32;
            if (DTLS13X509::ValidateEd25519Chain(col.certs, col.lens, col.n, ca_pk, (const DByte*)host, hnLen, now14))
            {
                chain_ok = true;
                break;
            }
        }
        if (!chain_ok) return false;
    }

    // 7b) AddCAcert 给的根 (PEM bundle / 任意算法 DER, R1.4): 链必须通到其中一个 (签名 + 有效期 + hostname).
    if (!m_insecureSkipVerify && m_caStore.GetCount() > 0)
    {
        struct _ColB
        {
            const DByte* c[8];
            DInt32 l[8];
            DInt32 n;
        };
        struct _ColBCb
        {
            static DBool fn(const DByte* der, DInt32 len, DVoid* ud)
            {
                _ColB* x = (_ColB*)ud;
                if (x->n >= 8) return false;
                x->c[x->n] = der;
                x->l[x->n] = len;
                x->n++;
                return true;
            }
        };
        _ColB col = { { 0 }, { 0 }, 0 };
        if (!_ForEachCertInBody(m_cert_msg.GetBuf() + 4, (DInt32)m_cert_msg.GetSize() - 4, _ColBCb::fn, &col) ||
            col.n <= 0 || !_ValidateWithStore(&m_caStore, col.c, col.l, col.n, host))
        {
            m_sslFailCode = 60;
            return false;
        }
    }

    // 8) 系统信任根整链校验 (开启 UseSystemTrustRoots 且未配自定义 CA / pin 时)。
    //    Win 委托 OS (CertGetCertificateChain); 平台没有 OS 级 API (mac/Linux 返 -1) 时用系统 CA bundle 建的
    //    信任库 (DTLS13TrustStore::System) 验 —— 找不到任何根也算不受信任 (fail closed, R1.3; 之前是不拒).
    if (!m_insecureSkipVerify && m_useSystemRoots && m_caPubKeyCount == 0 && m_pinnedPubKeyCount == 0 &&
        m_pinnedSpki.GetDataLength() == 0 && m_caStore.GetCount() == 0)
    {
        struct _Col
        {
            const DByte* c[16];
            DInt32 l[16];
            DInt32 n;
        };
        struct _ColCb
        {
            static DBool fn(const DByte* der, DInt32 len, DVoid* ud)
            {
                _Col* x = (_Col*)ud;
                if (x->n >= 16) return false;
                x->c[x->n] = der;
                x->l[x->n] = len;
                x->n++;
                return true;
            }
        };
        _Col col = { { 0 }, { 0 }, 0 };
        const DByte* cb = m_cert_msg.GetBuf() + 4;
        DInt32 cbl = (DInt32)m_cert_msg.GetSize() - 4;
        if (!_ForEachCertInBody(cb, cbl, _ColCb::fn, &col) || col.n <= 0)
        {
            m_sslFailCode = 60;
            return false;
        }
        DInt32 r = DBaseAPI::VerifySystemCertChain(col.c, col.l, col.n, host);
        if (r == 0)
        {
            m_sslFailCode = 60;
            return false;  // 系统根明确判定不受信任
        }
        if (r < 0 && !_ValidateWithStore(DTLS13TrustStore::System(), col.c, col.l, col.n, host))
        {
            m_sslFailCode = 60;
            return false;
        }
    }
    else if (!m_insecureSkipVerify && !m_useSystemRoots && m_caPubKeyCount == 0 && m_caStore.GetCount() == 0 &&
             m_pinnedPubKeyCount == 0 && m_pinnedSpki.GetDataLength() == 0)
    {
        m_sslFailCode = 60;
        return false;
    }
    // R2.2: 链已验过 (leaf/issuer 都在手上) 再看 stapled OCSP.
    if (!_CheckOCSPStaple(cert_body, cert_body_len, leaf_der, leaf_der_len)) return false;

    return true;
}


// AEAD record dispatch on negotiated cipher suite. SHA-256 族两员:
//   0x1301 AES-128-GCM (key 前 16B), 0x1303 ChaCha20-Poly1305 (key 32B).
DBool DAsyncSSLClient::_RecEncrypt(const DByte* key, const DByte* iv, DUInt64 seq, DByte content_type, const DByte* pt,
                                   DInt32 ptLen, DByte* rec_out, DInt32* recLen_out)
{
    if (seq == 0xFFFFFFFFFFFFFFFFULL) return false;
    if (m_cipher == DTLS13_CS_CHACHA20_POLY1305_SHA256)
        return DTLS13Rec::Encrypt_ChaCha20_Poly1305(key, iv, seq, content_type, pt, ptLen, rec_out, recLen_out);
    if (m_cipher == DTLS13_CS_AES_256_GCM_SHA384)
        return DTLS13Rec::Encrypt_AES256_GCM(key, iv, seq, content_type, pt, ptLen, rec_out, recLen_out);
    // 默认 / 0x1301: AES-128-GCM.
    return DTLS13Rec::Encrypt_AES128_GCM(key, iv, seq, content_type, pt, ptLen, rec_out, recLen_out);
}

DBool DAsyncSSLClient::_RecDecrypt(const DByte* key, const DByte* iv, DUInt64 seq, const DByte* rec, DInt32 recLen,
                                   DByte* pt_out, DInt32* ptLen_out, DByte* ct_out)
{
    if (seq == 0xFFFFFFFFFFFFFFFFULL) return false;
    if (m_cipher == DTLS13_CS_CHACHA20_POLY1305_SHA256)
        return DTLS13Rec::Decrypt_ChaCha20_Poly1305(key, iv, seq, rec, recLen, pt_out, ptLen_out, ct_out);
    if (m_cipher == DTLS13_CS_AES_256_GCM_SHA384)
        return DTLS13Rec::Decrypt_AES256_GCM(key, iv, seq, rec, recLen, pt_out, ptLen_out, ct_out);
    return DTLS13Rec::Decrypt_AES128_GCM(key, iv, seq, rec, recLen, pt_out, ptLen_out, ct_out);
}


DVoid DAsyncSSLClient::_RememberCacheKey(const char* host, DUInt16 port)
{
    m_cacheHost = (host != NULL) ? host : "";
    m_cachePort = port;
}

// 一条 post-handshake NewSessionTicket (RFC 8446 §4.6.1). 认不出 / 缓存没挂 / 参数不合规
// 一律安静忽略 —— 票据是纯优化, 出问题只该退回完整握手, 不该影响这条连接.
DVoid DAsyncSSLClient::_OnNewSessionTicket(const DByte* msg, DInt32 msgLen)
{
    if (m_sessionCache == NULL || !m_haveResMaster) return;
    if (msg == NULL || msgLen < 4 || msg[0] != DTLS13_HS_NEW_SESSION_TICKET) return;
    DInt32 bodyLen = ((DInt32)msg[1] << 16) | ((DInt32)msg[2] << 8) | msg[3];
    if (bodyLen <= 0 || 4 + bodyLen > msgLen) return;

    DUInt32 lifetime = 0, ageAdd = 0;
    const DByte* nonce = NULL;
    DInt32 nonceLen = 0;
    const DByte* ticket = NULL;
    DInt32 ticketLen = 0;
    if (!DTLS13Wire::ParseNewSessionTicketBody(msg + 4, bodyLen, &lifetime, &ageAdd, &nonce, &nonceLen, &ticket,
                                               &ticketLen))
        return;
    if (ticket == NULL || ticketLen <= 0) return;

    // resumption PSK = HKDF-Expand-Label(resumption_master, "resumption", ticket_nonce, hashLen).
    // 长度 = 本次握手协商出的哈希长 (缓存条目本来就带 pskLen + cipher, 支持 32/48)。
    DByte psk[48];
    DBool psk_ok = (m_hashLen == 48) ? DTLS13PSK::ResumptionPSK_SHA384(m_resumptionMaster, nonce, nonceLen, psk)
                                     : DTLS13PSK::ResumptionPSK_SHA256(m_resumptionMaster, nonce, nonceLen, psk);
    if (psk_ok && m_sessionCache->Put(m_cacheHost.GetStr(), m_cachePort, ticket, ticketLen, psk, m_hashLen, m_cipher,
                                      lifetime, ageAdd, DBaseAPI::MonotonicMs()))
        m_gotTicket = true;
    DSecureZero(psk, sizeof(psk));
}

DBool DAsyncSSLClient::_SendClientHello(const char* host, DUInt32 /*timeoutMs*/)
{
    m_echOffered = false;
    m_echAccepted = false;
    const DBool useEch = (m_echConfig.GetSize() > 0u);
    // BuildClientHello 返完整 handshake message (4-byte HS hdr + body).
    // host 作 SNI (server_name 扩展) — 真实站点据此选证书, 缺失则拒握手.
    // 配了 ALPN 时, 预编码 ALPN 扩展原始字节作 extra_exts 传入.
    DByte alpnExt[64];
    DInt32 alpnExtLen = 0;
    if (m_alpnCount > 0)
    {
        const DByte* protos[4];
        DInt32 protoLens[4];
        for (DInt32 i = 0; i < m_alpnCount; i++)
        {
            protos[i] = (const DByte*)m_alpnProtos[i].GetStr();
            protoLens[i] = m_alpnProtos[i].GetDataLength();
        }
        DInt32 r = DTLS13Wire::BuildALPNExtension(protos, protoLens, m_alpnCount, alpnExt, sizeof(alpnExt));
        if (r > 0) alpnExtLen = r;
    }

    // R2.2: 总是带 status_request —— 服务端愿意 staple 就会在 CertificateEntry 里回 OCSP 响应.
    // 拼在 ALPN 之后一起作 extra_exts (两者都是原始扩展字节).
    // **容量必须按票据算, 不能拍一个小常数**: pre_shared_key 扩展里装的是服务端发来的
    // 整张票据 (DTLS13_SESSION_TICKET_MAX = 4096) + binder (32 或 48)。
    //
    // 2026-09-05 修: 这里原来是 `DByte extraExt[96]` 的栈数组。装不下时
    // BuildPreSharedKeyExtensionPlaceholder 返 -1, 代码就**静默跳过 PSK** 走完整握手 ——
    // 没有任何告警, 从外面看跟"服务端不认这张票"一模一样。
    // 实测边界: 32 字节票据 + 32 字节 binder 刚好塞得下 (所以树内 E2E 一直绿 —— Dream
    // 自己的服务端发的正是 32 字节票据); 换成 48 字节 binder (SHA-384) 或几百字节的
    // 票据 (真实服务端的自包含加密票据是这个量级) 就装不下了。
    // 回归测试: DTestAsyncSSL::TestLargeTicketStillOffersPsk (300 字节票据必须提得出),
    // 把这个常数改回 96 那条就红。
    // 放堆上按需给, 不占协程栈 (那里只有 64 KB, ClientHello 自己已经占了 3 KB)。
    const DInt32 kExtraCap = 256 + DTLS13_SESSION_TICKET_MAX + 64;
    DBuffer extraBuf((DUInt32)kExtraCap);
    DByte* extraExt = extraBuf.GetBuf();
    if (extraExt == NULL || (DInt32)extraBuf.GetSize() < kExtraCap) return false;
    DInt32 extraLen = 0;
    if (alpnExtLen > 0 && alpnExtLen <= kExtraCap)
    {
        DStdLib::memcpy(extraExt, alpnExt, alpnExtLen);
        extraLen = alpnExtLen;
    }
    {
        DInt32 r = DTLS13Wire::BuildStatusRequestExtension(extraExt + extraLen, kExtraCap - extraLen);
        if (r > 0) extraLen += r;
    }
    if (useEch) return false;
    // R2.3: 缓存里有这个目标的票据就带上 —— psk_key_exchange_modes + pre_shared_key.
    // pre_shared_key 必须是**最后一个**扩展 (RFC 8446 §4.2.11), 所以放 extra_exts 末尾.
    m_offeredPsk = false;
    m_offeredPskLen = 0;
    DInt32 pskExtLen = 0;
    DInt32 binderOffInExt = 0;
    DTLS13SessionEntry se;
    DBool allowPsk = (m_pinnedSpki.GetDataLength() == 0 && m_pinnedPubKeyCount == 0 && !m_requireOcsp);
    if (allowPsk && m_sessionCache != NULL &&
        m_sessionCache->Take(m_cacheHost.GetStr(), m_cachePort, DBaseAPI::MonotonicMs(), &se) &&
        (se.pskLen == 32 || se.pskLen == 48) && se.ticket.GetSize() > 0)
    {
        // psk_key_exchange_modes: 只提 psk_dhe_ke (1) —— 纯 PSK 不带 DH 我们不做.
        DByte modes[1] = { 1 };
        DInt32 r = DTLS13Wire::BuildPSKKeyExchangeModesExtension(modes, 1, extraExt + extraLen, kExtraCap - extraLen);
        if (r > 0)
        {
            extraLen += r;
            // obfuscated_ticket_age = (收到至今的毫秒数 + ticket_age_add) mod 2^32
            DUInt64 ageMs = DBaseAPI::MonotonicMs() - se.receivedMs;
            DUInt32 obfAge = (DUInt32)((DUInt32)ageMs + se.ageAdd);
            const DByte* ids[1] = { se.ticket.GetBuf() };
            DInt32 idLens[1] = { (DInt32)se.ticket.GetSize() };
            DUInt32 ages[1] = { obfAge };
            // binder 占位长度 = 这条 PSK 自己的哈希长 (原会话套件的), 不是本次要
            // 协商的 —— RFC 8446 §4.2.11: binder 用 PSK 关联套件的哈希算。
            DInt32 pskHashLen = (se.pskLen == 48) ? 48 : 32;
            DInt32 r2 = DTLS13Wire::BuildPreSharedKeyExtensionPlaceholder(
                ids, idLens, ages, 1, pskHashLen, extraExt + extraLen, kExtraCap - extraLen, &binderOffInExt);
            if (r2 > 0)
            {
                pskExtLen = r2;
                extraLen += r2;
                m_offeredPsk = true;
                DStdLib::memcpy(m_offeredPskKey, se.psk, (DSizeT)pskHashLen);
                m_offeredPskLen = pskHashLen;
            }
        }
    }
    DSecureZero(se.psk, sizeof(se.psk));

    // OpenSSL 3.5 后量子混合三元组一次性密钥对 (堆缓冲, 避免占协程栈).
    // 生成失败就安静退回经典组 —— 宁可用 X25519 连上, 也不该因为后量子这一步整个连不上。
    m_pqReady = false;
    m_usedPq = false;
    m_activePqGroup = 0;
    m_negotiatedGroup = 0;
    m_pqDkBuf.SecureWipe();
    m_pqShareBuf.SecureWipe();
    if (m_pqEnabled && DTLS13Hybrid::IsHybridGroup(m_pqPrefGroup))
    {
        DInt32 shareSize = DTLS13Hybrid::ClientShareSize(m_pqPrefGroup);
        DInt32 dkSize = DTLS13Hybrid::DecapKeySize(m_pqPrefGroup);
        DBuffer shareTmp((DUInt32)shareSize);
        DBuffer dkTmp((DUInt32)dkSize);
        DByte pqD[32], pqZ[32];
        DBool genOk = false;
        if ((DInt32)shareTmp.GetSize() == shareSize && (DInt32)dkTmp.GetSize() == dkSize && _FillRandom(pqD, 32) &&
            _FillRandom(pqZ, 32))
        {
            if (m_pqPrefGroup == DTLS13_GRP_X25519_MLKEM768)
            {
                genOk = DTLS13Hybrid::BuildClientShare(m_x25519_sk, pqD, pqZ, shareTmp.GetBuf(), dkTmp.GetBuf());
            }
            else if (m_pqPrefGroup == DTLS13_GRP_SECP256R1_MLKEM768)
            {
                genOk = DTLS13Hybrid::BuildClientShare_P256_MLKEM768(m_p256_sk, pqD, pqZ, shareTmp.GetBuf(),
                                                                     dkTmp.GetBuf());
            }
        }
        DSecureZero(pqD, sizeof(pqD));
        DSecureZero(pqZ, sizeof(pqZ));
        if (genOk)
        {
            m_pqShareBuf = shareTmp;
            m_pqDkBuf = dkTmp;
            m_activePqGroup = m_pqPrefGroup;
            m_pqReady = true;
        }
        else
        {
            dkTmp.SecureWipe();
        }
    }

    const DInt32 kChCap = 4096 + extraLen;
    DBuffer chHolder((DUInt32)(kRecHdr + kChCap));
    DByte* chBuf = chHolder.GetBuf();
    if (chBuf == NULL || (DInt32)chHolder.GetSize() < kRecHdr + kChCap) return false;
    DByte* ch = chBuf + kRecHdr;
    // 默认 offer 全三套件 (0x1301 AES-128-GCM-SHA256 / 0x1302 AES-256-GCM-SHA384 / 0x1303 ChaCha20-Poly1305);
    // 调用方可通过 SetCipherSuites 收紧偏好表.
    DInt32 ch_len = -1;
    if (m_fpProfile != 0 && !useEch)
    {
        // 浏览器指纹档位：ALPN 放到该浏览器真实扩展槽位，status_request / psk_key_exchange_modes 已由 Profile 内置，
        // 若携带 PSK 仅将末尾 pre_shared_key 扩展作为 tail_exts 传入以保持 RFC 8446 §4.2.11 规范。
        const DByte* pskTail = (m_offeredPsk && pskExtLen > 0) ? (extraExt + extraLen - pskExtLen) : NULL;
        DInt32 pskTailLen = (m_offeredPsk && pskExtLen > 0) ? pskExtLen : 0;
        const DByte* profPq =
            (m_pqReady && m_activePqGroup == DTLS13_GRP_X25519_MLKEM768) ? m_pqShareBuf.GetBuf() : NULL;
        ch_len = DTLS13Client::BuildClientHelloProfiled(m_fpProfile, m_x25519_sk, m_p256_sk, m_client_random, ch,
                                                        kChCap, host, alpnExtLen > 0 ? alpnExt : NULL, alpnExtLen,
                                                        pskTail, pskTailLen, profPq);
    }
    else
    {
        ch_len = DTLS13Client::BuildClientHelloAny(
            m_x25519_sk, m_p256_sk, m_client_random, ch, kChCap, host, extraLen > 0 ? extraExt : NULL, extraLen,
            m_offerSuites, m_nOfferSuites, m_pqReady ? m_pqShareBuf.GetBuf() : NULL,
            m_pqReady ? m_activePqGroup : DTLS13_GRP_X25519_MLKEM768, m_greaseEnabled);
    }
    if (ch_len <= 0) return false;

    // 带了 PSK 就得把 binder 补上: binder = HMAC(binder_key, Hash(截到 binders 之前的整条 CH)).
    // 占位构造把 binders 写成了全零, 这里原地改写.
    if (m_offeredPsk)
    {
        DInt32 extStart = ch_len - pskExtLen;             // psk 扩展在 CH 里的起点 (它在最后)
        DInt32 truncLen = extStart + binderOffInExt - 2;  // 截到 binders 向量的 2 字节长度之前
        if (truncLen <= 0 || truncLen >= ch_len) return false;
        // 整条 binder 链走 **PSK 自己的哈希** (m_offeredPskLen), 与本次协商无关。
        const DInt32 bh = m_offeredPskLen;
        DByte early[48];
        DByte binderKey[48];
        DByte tHash[48];
        DByte binder[48];
        DBool binderOk = false;
        if (bh == 48)
        {
            DTLS13KS::EarlySecret_SHA384(m_offeredPskKey, bh, early);
            binderOk = DTLS13PSK::BinderKey_SHA384(early, false, binderKey);
        }
        else
        {
            DTLS13KS::EarlySecret_SHA256(m_offeredPskKey, bh, early);
            binderOk = DTLS13PSK::BinderKey_SHA256(early, false, binderKey);
        }
        if (binderOk)
        {
            _TranscriptHash ts(bh);
            ts.Add(ch, truncLen);
            ts.Finish(tHash);
            binderOk = (bh == 48) ? DTLS13PSK::BinderMAC_SHA384(binderKey, tHash, binder)
                                  : DTLS13PSK::BinderMAC_SHA256(binderKey, tHash, binder);
        }
        DSecureZero(early, sizeof(early));
        DSecureZero(binderKey, sizeof(binderKey));
        DSecureZero(tHash, sizeof(tHash));
        if (!binderOk)
        {
            DSecureZero(binder, sizeof(binder));
            return false;
        }
        // binders 向量布局: [2B 总长][1B 单条长][bh 字节 binder]
        DStdLib::memcpy(ch + extStart + binderOffInExt + 1, binder, (DSizeT)bh);
        DSecureZero(binder, sizeof(binder));
    }

    // 包 TLS record (type=22 handshake, version=0x0303, length BE) —— 头就地填进
    // chBuf 前面预留的 kRecHdr 字节, CH 本体一个字节都不用挪。
    if (ch_len <= 0 || ch_len > kChCap) return false;
    if (useEch) return false;

    chBuf[0] = DTLS13_CT_HANDSHAKE;
    chBuf[1] = kRecVer1;
    chBuf[2] = kRecVer2;
    chBuf[3] = (DByte)((ch_len >> 8) & 0xFF);
    chBuf[4] = (DByte)(ch_len & 0xFF);

    DInt32 total = kRecHdr + ch_len;
    if (m_tcp->CoWrite(chBuf, total) != total) return false;

    // 保留 CH message bytes 给 transcript 用 (ProcessServerHello 要).
    m_ch_msg = DBuffer(ch, ch_len);
    if (m_ch_msg.GetSize() != (DUInt32)ch_len) return false;
    return true;
}


// 累积 rxBuf 直到至少 need byte; CoRead 失败返 false.
// outIoErr (可选): 失败时带回**底层 TCP 的错误码** —— D_IOERR_TIMEDOUT(-2)、
// D_IOERR_CONNRESET(-5)、0 = 对端干净 FIN。握手期的调用方不关心 (超时一样是
// 失败), 但长连接的空闲读必须能把"超时"跟"断了"分开, 否则每次读超时都会被
// 当成断线。
static DBool _AccumTcp(DAsyncTcpConn* tcp, DBuffer& rxBuf, DInt32& rxSize, DInt32 need, DUInt32 timeoutMs,
                       DInt32* outIoErr)
{
    if (outIoErr != NULL)
    {
        *outIoErr = 0;
    }
    while (rxSize < need)
    {
        // 扩容如不够: 注意每次 CoRead 最多读 sizeof(tmp)=2048 字节, 所以缓冲必须同时容纳
        // need 与 rxSize + 2048, 否则当 rxSize < need <= rxBuf.GetSize() 但 rxSize + n > rxBuf.GetSize()
        // 时 memcpy 会直接写穿 rxBuf 造成堆溢出!
        DInt32 minCap = need > (rxSize + 2048) ? need : (rxSize + 2048);
        if ((DInt32)rxBuf.GetSize() < minCap)
        {
            DUInt32 newCap = rxBuf.GetSize() == 0 ? 4096 : rxBuf.GetSize() * 2;
            while ((DInt32)newCap < minCap)
                newCap *= 2;
            DBuffer nb(newCap);
            if ((DInt32)nb.GetSize() < minCap)
            {
                return false;
            }
            if (rxSize > 0)
            {
                DStdLib::memcpy(nb.GetBuf(), rxBuf.GetBuf(), rxSize);
            }
            rxBuf = nb;
        }
        DByte tmp[2048];
        DInt32 n = tcp->CoRead(tmp, sizeof(tmp), timeoutMs);
        if (n <= 0)
        {
            if (outIoErr != NULL)
            {
                *outIoErr = n;  // 0 = 干净 FIN; <0 = D_IOERR_*
            }
            return false;
        }
        DStdLib::memcpy(rxBuf.GetBuf() + rxSize, tmp, n);
        rxSize += n;
    }
    return true;
}


namespace
{
// RFC 8446 §4.1.3 HelloRetryRequest magic random = SHA-256("HelloRetryRequest")
static const DByte kAsyncHrrRandom[32] = { 0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C,
                                           0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB,
                                           0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C };

struct _AsyncShInspect13
{
    DUInt16 legacyVer;
    DUInt16 selectedVer;
    DUInt16 cipher;
    DUInt16 ksGroup;
    DBool isHrr;
    DBool hasSupportedVersions;
    const DByte* cookie;
    DInt32 cookieLen;
};

static DBool _InspectAsyncServerHello13(const DByte* body, DInt32 bodyLen, _AsyncShInspect13* out)
{
    if (body == NULL || out == NULL || bodyLen < 38) return false;
    DStdLib::memset(out, 0, sizeof(*out));
    DInt32 p = 0;
    out->legacyVer = (DUInt16)(((DUInt16)body[p] << 8) | body[p + 1]);
    p += 2;
    out->isHrr = (DStdLib::memcmp(body + p, kAsyncHrrRandom, 32) == 0);
    p += 32;
    DInt32 sidLen = body[p++];
    if (sidLen > 32 || p + sidLen + 3 > bodyLen) return false;
    p += sidLen;
    out->cipher = (DUInt16)(((DUInt16)body[p] << 8) | body[p + 1]);
    p += 2;
    if (body[p++] != 0) return false;  // legacy_compression_method must be 0
    if (p == bodyLen) return true;
    if (p + 2 > bodyLen) return false;
    DInt32 extTotal = ((DInt32)body[p] << 8) | body[p + 1];
    p += 2;
    if (p + extTotal != bodyLen) return false;
    DInt32 extEnd = p + extTotal;
    while (p < extEnd)
    {
        if (p + 4 > extEnd) return false;
        DUInt16 extType = (DUInt16)(((DUInt16)body[p] << 8) | body[p + 1]);
        DInt32 extLen = ((DInt32)body[p + 2] << 8) | body[p + 3];
        p += 4;
        if (p + extLen > extEnd) return false;
        if (extType == DTLS13_EXT_SUPPORTED_VERSIONS)
        {
            if (extLen != 2) return false;
            out->selectedVer = (DUInt16)(((DUInt16)body[p] << 8) | body[p + 1]);
            out->hasSupportedVersions = true;
        }
        else if (extType == DTLS13_EXT_KEY_SHARE)
        {
            if (out->isHrr)
            {
                if (extLen != 2) return false;
                out->ksGroup = (DUInt16)(((DUInt16)body[p] << 8) | body[p + 1]);
            }
            else if (extLen >= 2)
            {
                out->ksGroup = (DUInt16)(((DUInt16)body[p] << 8) | body[p + 1]);
            }
        }
        else if (extType == 0x002C)  // RFC 8446 §4.2.2 cookie
        {
            if (extLen < 2) return false;
            DInt32 cLen = ((DInt32)body[p] << 8) | body[p + 1];
            if (cLen <= 0 || 2 + cLen != extLen) return false;
            out->cookie = body + p + 2;
            out->cookieLen = cLen;
        }
        p += extLen;
    }
    return true;
}
}  // namespace


DBool DAsyncSSLClient::_RecvServerHello(const char* host, DUInt32 timeoutMs)
{
    // 1) 重组 ServerHello 握手报文 (支持跨多条 TLS record 分片、前置 warning alert、
    //    以及 RFC 8446 §4.1.4 HelloRetryRequest 最多 1 轮, 含 cookie 与合成 message_hash)。
    DBuffer shBuf(2048);
    DInt32 shLen = 0;
    DBool didHrr = false;
    DUInt16 hrrExpectedCipher = 0;
    DUInt16 hrrExpectedGroup = 0;
    DUInt16 finalShCipher = 0;

    for (DInt32 round = 0; round < 2; ++round)
    {
        shLen = 0;
        DInt32 targetLen = -1;
        DInt32 guard = 0;
        DInt32 nonProgress = 0;
        while ((targetLen < 0 || shLen < targetLen) && guard++ < 512)
        {
            if (!_AccumTcp(m_tcp, m_rxBuf, m_rxSize, kRecHdr, timeoutMs)) return false;
            const DByte* h = m_rxBuf.GetBuf();
            DByte rtype = h[0];
            DInt32 bodyLen = ((DInt32)h[3] << 8) | (DInt32)h[4];
            if (bodyLen <= 0 || bodyLen > 16384) return false;
            if (!_AccumTcp(m_tcp, m_rxBuf, m_rxSize, kRecHdr + bodyLen, timeoutMs)) return false;

            if (rtype == DTLS13_CT_CCS && round == 1 && shLen == 0)
            {
                // RFC 8446 Appendix D.4: 服务端发完 HRR 后可附带 1 字节 middlebox CCS (0x01)
                const DByte* cb = m_rxBuf.GetBuf() + kRecHdr;
                DBool validCcs = (bodyLen == 1 && cb[0] == 0x01);
                DInt32 consumed = kRecHdr + bodyLen;
                DInt32 remain = m_rxSize - consumed;
                if (remain > 0) DStdLib::memmove(m_rxBuf.GetBuf(), m_rxBuf.GetBuf() + consumed, remain);
                m_rxSize = remain;
                if (!validCcs || ++nonProgress > 4) return false;
                continue;
            }
            if (rtype == DTLS13_CT_ALERT)
            {
                const DByte* ab = m_rxBuf.GetBuf() + kRecHdr;
                DBool isWarning = (bodyLen == 2 && ab[0] == 1 && ab[1] != 0);
                DInt32 consumed = kRecHdr + bodyLen;
                DInt32 remain = m_rxSize - consumed;
                if (remain > 0) DStdLib::memmove(m_rxBuf.GetBuf(), m_rxBuf.GetBuf() + consumed, remain);
                m_rxSize = remain;
                if (isWarning && ++nonProgress <= 16) continue;
                return false;
            }
            if (rtype != DTLS13_CT_HANDSHAKE) return false;  // 非握手 / 版本不符 → 非 TLS1.3 server
            if (shLen + bodyLen > 65536) return false;
            if ((DInt32)shBuf.GetSize() < shLen + bodyLen)
            {
                DBuffer bigger((DUInt32)((shLen + bodyLen) * 2));
                if ((DInt32)bigger.GetSize() < shLen + bodyLen) return false;
                if (shLen > 0) DStdLib::memcpy(bigger.GetBuf(), shBuf.GetBuf(), shLen);
                shBuf = bigger;
            }
            DStdLib::memcpy(shBuf.GetBuf() + shLen, m_rxBuf.GetBuf() + kRecHdr, bodyLen);
            shLen += bodyLen;

            DInt32 consumed = kRecHdr + bodyLen;
            DInt32 remain = m_rxSize - consumed;
            if (remain > 0) DStdLib::memmove(m_rxBuf.GetBuf(), m_rxBuf.GetBuf() + consumed, remain);
            m_rxSize = remain;

            if (targetLen < 0 && shLen >= 4)
            {
                const DByte* sh = shBuf.GetBuf();
                if (sh[0] != DTLS13_HS_SERVER_HELLO) return false;
                DInt32 msgBody = ((DInt32)sh[1] << 16) | ((DInt32)sh[2] << 8) | (DInt32)sh[3];
                if (msgBody <= 0 || msgBody > 65532) return false;
                targetLen = 4 + msgBody;
            }
        }
        if (targetLen < 4 || shLen != targetLen) return false;

        _AsyncShInspect13 shInfo;
        if (!_InspectAsyncServerHello13(shBuf.GetBuf() + 4, shLen - 4, &shInfo)) return false;
        if (shInfo.hasSupportedVersions && shInfo.selectedVer == 0x0304)
        {
            // 一旦对端在 ServerHello / HRR 中选定 TLS 1.3 (0x0304), 立即锁定禁止回落 TLS 1.2!
            m_v13Selected = true;
        }
        else
        {
            return false;
        }

        // RFC 8446 §4.1.3 / §4.1.4: verify ServerHello/HRR cipher suite was actually offered in ClientHello
        {
            DBool cipherOffered = false;
            if (m_fpProfile != 0 && !m_echOffered)
            {
                cipherOffered =
                    (shInfo.cipher == DTLS13_CS_AES_128_GCM_SHA256 || shInfo.cipher == DTLS13_CS_AES_256_GCM_SHA384 ||
                     shInfo.cipher == DTLS13_CS_CHACHA20_POLY1305_SHA256);
            }
            else
            {
                for (DInt32 si = 0; si < m_nOfferSuites; ++si)
                {
                    if (m_offerSuites[si] == shInfo.cipher)
                    {
                        cipherOffered = true;
                        break;
                    }
                }
            }
            if (!cipherOffered) return false;
        }

        if (!shInfo.isHrr)
        {
            if (didHrr)
            {
                if (shInfo.cipher != hrrExpectedCipher || (hrrExpectedGroup != 0 && shInfo.ksGroup != hrrExpectedGroup))
                {
                    return false;
                }
            }
            finalShCipher = shInfo.cipher;
            break;
        }

        // RFC 8446 §4.1.4: 单次握手最多允许 1 个 HelloRetryRequest; ECH 模式下不回退发裸 CH2 (防止内层 SNI 泄露)
        if (round != 0 || m_echOffered)
        {
            if (m_echOffered) m_sslFailCode = 35;
            return false;
        }

        DInt32 hrrHashLen = (shInfo.cipher == DTLS13_CS_AES_256_GCM_SHA384) ? 48 : 32;
        if (shInfo.ksGroup != 0 && shInfo.ksGroup != DTLS13_GRP_X25519 && shInfo.ksGroup != DTLS13_GRP_SECP256R1 &&
            !(m_pqEnabled && DTLS13Hybrid::IsHybridGroup(shInfo.ksGroup)))
        {
            return false;
        }

        // 构造 RFC 8446 §4.4.1 合成 message_hash = [254, 0, 0, hrrHashLen] || Hash(CH1)
        DByte msgHash[4 + 48];
        msgHash[0] = 254;
        msgHash[1] = 0;
        msgHash[2] = 0;
        msgHash[3] = (DByte)hrrHashLen;
        {
            _TranscriptHash t1(hrrHashLen);
            t1.Add(m_ch_msg.GetBuf(), (DInt32)m_ch_msg.GetSize());
            t1.Finish(msgHash + 4);
        }

        // HRR 后的 CH2 去掉 PSK (避免重写 binder), 保留 ALPN + status_request + HRR cookie (ext 44)
        m_offeredPsk = false;
        m_offeredPskLen = 0;
        DSecureZero(m_offeredPskKey, sizeof(m_offeredPskKey));

        DInt32 cookieExtLen = (shInfo.cookieLen > 0) ? (4 + 2 + shInfo.cookieLen) : 0;
        DInt32 extra2Cap = 128 + cookieExtLen;
        DBuffer extra2Buf((DUInt32)extra2Cap);
        if ((DInt32)extra2Buf.GetSize() < extra2Cap) return false;
        DByte* ep = extra2Buf.GetBuf();
        DInt32 extra2Len = 0;
        if (m_alpnCount > 0)
        {
            const DByte* protos[4];
            DInt32 protoLens[4];
            for (DInt32 i = 0; i < m_alpnCount; ++i)
            {
                protos[i] = (const DByte*)m_alpnProtos[i].GetStr();
                protoLens[i] = m_alpnProtos[i].GetDataLength();
            }
            DInt32 r =
                DTLS13Wire::BuildALPNExtension(protos, protoLens, m_alpnCount, ep + extra2Len, extra2Cap - extra2Len);
            if (r > 0) extra2Len += r;
        }
        {
            DInt32 r = DTLS13Wire::BuildStatusRequestExtension(ep + extra2Len, extra2Cap - extra2Len);
            if (r > 0) extra2Len += r;
        }
        if (shInfo.cookieLen > 0)
        {
            DByte* cp = ep + extra2Len;
            cp[0] = 0x00;
            cp[1] = 0x2C;  // cookie extension (44)
            DInt32 dlen = 2 + shInfo.cookieLen;
            cp[2] = (DByte)((dlen >> 8) & 0xFF);
            cp[3] = (DByte)(dlen & 0xFF);
            cp[4] = (DByte)((shInfo.cookieLen >> 8) & 0xFF);
            cp[5] = (DByte)(shInfo.cookieLen & 0xFF);
            DStdLib::memcpy(cp + 6, shInfo.cookie, (DSizeT)shInfo.cookieLen);
            extra2Len += cookieExtLen;
        }

        // 构造 ClientHello2 (前留 kRecHdr 字节原地封 record 头)
        DInt32 ch2Cap = 4096 + cookieExtLen;
        DBuffer ch2Holder((DUInt32)(kRecHdr + ch2Cap));
        if ((DInt32)ch2Holder.GetSize() < kRecHdr + ch2Cap) return false;
        DByte* ch2Rec = ch2Holder.GetBuf();
        DByte* ch2 = ch2Rec + kRecHdr;
        DInt32 ch2Len = -1;
        static const DUInt16 kDefSuites[3] = { DTLS13_CS_AES_128_GCM_SHA256, DTLS13_CS_AES_256_GCM_SHA384,
                                               DTLS13_CS_CHACHA20_POLY1305_SHA256 };
        const DUInt16* suitesPtr = (m_fpProfile == 0 && m_nOfferSuites > 0) ? m_offerSuites : kDefSuites;
        DInt32 nSuites = (m_fpProfile == 0 && m_nOfferSuites > 0) ? m_nOfferSuites : 3;

        if (shInfo.ksGroup == 0)
        {
            ch2Len = DTLS13Client::BuildClientHelloAny(m_x25519_sk, m_p256_sk, m_client_random, ch2, ch2Cap, host,
                                                       extra2Len > 0 ? ep : NULL, extra2Len, suitesPtr, nSuites,
                                                       m_pqReady ? m_pqShareBuf.GetBuf() : NULL,
                                                       m_pqReady ? m_activePqGroup : DTLS13_GRP_X25519_MLKEM768);
        }
        else
        {
            DByte x25519Pk[32];
            DByte p256Pk64[64];
            DByte p256Point[65];
            const DByte* sharePtr = NULL;
            DInt32 shareLen = 0;
            if (shInfo.ksGroup == DTLS13_GRP_X25519)
            {
                DCurve25519::DerivePublicKey(m_x25519_sk, x25519Pk);
                sharePtr = x25519Pk;
                shareLen = 32;
            }
            else if (shInfo.ksGroup == DTLS13_GRP_SECP256R1)
            {
                if (!DECP256::DerivePublicKey(m_p256_sk, p256Pk64)) return false;
                p256Point[0] = 0x04;
                DStdLib::memcpy(p256Point + 1, p256Pk64, 64);
                sharePtr = p256Point;
                shareLen = 65;
            }
            else if (DTLS13Hybrid::IsHybridGroup(shInfo.ksGroup))
            {
                // 若 HRR 要求的混合组与 CH1 预生成组不同 (例如 CH1 发了 0x11EC, 服务端 HRR 点名 0x11EB/0x11ED), 按需现生成
                if (!m_pqReady || m_activePqGroup != shInfo.ksGroup)
                {
                    DInt32 reqShareSz = DTLS13Hybrid::ClientShareSize(shInfo.ksGroup);
                    DInt32 reqDkSz = DTLS13Hybrid::DecapKeySize(shInfo.ksGroup);
                    DBuffer shareTmp((DUInt32)reqShareSz);
                    DBuffer dkTmp((DUInt32)reqDkSz);
                    DByte pqD[32], pqZ[32];
                    DBool genOk = false;
                    if ((DInt32)shareTmp.GetSize() == reqShareSz && (DInt32)dkTmp.GetSize() == reqDkSz &&
                        _FillRandom(pqD, 32) && _FillRandom(pqZ, 32))
                    {
                        if (shInfo.ksGroup == DTLS13_GRP_X25519_MLKEM768)
                        {
                            genOk = DTLS13Hybrid::BuildClientShare(m_x25519_sk, pqD, pqZ, shareTmp.GetBuf(),
                                                                   dkTmp.GetBuf());
                        }
                        else if (shInfo.ksGroup == DTLS13_GRP_SECP256R1_MLKEM768)
                        {
                            genOk = DTLS13Hybrid::BuildClientShare_P256_MLKEM768(m_p256_sk, pqD, pqZ, shareTmp.GetBuf(),
                                                                                 dkTmp.GetBuf());
                        }
                    }
                    DSecureZero(pqD, sizeof(pqD));
                    DSecureZero(pqZ, sizeof(pqZ));
                    if (!genOk)
                    {
                        dkTmp.SecureWipe();
                        return false;
                    }
                    m_pqShareBuf.SecureWipe();
                    m_pqDkBuf.SecureWipe();
                    m_pqShareBuf = shareTmp;
                    m_pqDkBuf = dkTmp;
                    m_activePqGroup = shInfo.ksGroup;
                    m_pqReady = true;
                }
                sharePtr = m_pqShareBuf.GetBuf();
                shareLen = DTLS13Hybrid::ClientShareSize(shInfo.ksGroup);
            }
            else
            {
                return false;
            }
            static const DUInt16 kSigAlgs[18] = { DTLS13_SIG_ECDSA_SECP256R1_SHA256,
                                                  DTLS13_SIG_RSA_PSS_RSAE_SHA256,
                                                  DTLS13_SIG_ED25519,
                                                  DTLS13_SIG_ECDSA_SECP384R1_SHA384,
                                                  DTLS13_SIG_RSA_PSS_RSAE_SHA384,
                                                  DTLS13_SIG_ECDSA_SECP521R1_SHA512,
                                                  DTLS13_SIG_RSA_PSS_RSAE_SHA512,
                                                  DTLS13_SIG_MLDSA44,
                                                  DTLS13_SIG_MLDSA65,
                                                  DTLS13_SIG_MLDSA87,
                                                  DTLS13_SIG_SLHDSA_SHA2_128S,
                                                  DTLS13_SIG_SLHDSA_SHA2_128F,
                                                  DTLS13_SIG_SLHDSA_SHAKE_128S,
                                                  DTLS13_SIG_SLHDSA_SHAKE_128F,
                                                  DTLS13_SIG_SLHDSA_SHAKE_192S,
                                                  DTLS13_SIG_SLHDSA_SHAKE_192F,
                                                  DTLS13_SIG_SLHDSA_SHAKE_256S,
                                                  DTLS13_SIG_SLHDSA_SHAKE_256F };
            DInt32 sniLen = (host != NULL) ? (DInt32)DStdLib::strlen(host) : 0;
            DInt32 ch2BodyLen = DTLS13Wire::BuildClientHelloBody(m_client_random, suitesPtr, nSuites, shInfo.ksGroup,
                                                                 sharePtr, shareLen, kSigAlgs, 18, ch2 + 4, ch2Cap - 4,
                                                                 host, sniLen, extra2Len > 0 ? ep : NULL, extra2Len);
            if (ch2BodyLen > 0)
            {
                DTLS13Wire::BuildHsHeader(DTLS13_HS_CLIENT_HELLO, ch2BodyLen, ch2);
                ch2Len = 4 + ch2BodyLen;
            }
        }
        if (ch2Len <= 0 || ch2Len > 16384) return false;

        ch2Rec[0] = DTLS13_CT_HANDSHAKE;
        ch2Rec[1] = kRecVer1;
        ch2Rec[2] = kRecVer2;
        ch2Rec[3] = (DByte)((ch2Len >> 8) & 0xFF);
        ch2Rec[4] = (DByte)(ch2Len & 0xFF);
        if (m_tcp->CoWrite(ch2Rec, kRecHdr + ch2Len) != kRecHdr + ch2Len) return false;

        // 按 RFC 8446 §4.4.1 将 transcript 头 m_ch_msg 替换为: message_hash || HRR || CH2
        DInt32 newChLen = (4 + hrrHashLen) + shLen + ch2Len;
        DBuffer nextTr((DUInt32)newChLen);
        if ((DInt32)nextTr.GetSize() < newChLen) return false;
        DStdLib::memcpy(nextTr.GetBuf(), msgHash, (DSizeT)(4 + hrrHashLen));
        DStdLib::memcpy(nextTr.GetBuf() + 4 + hrrHashLen, shBuf.GetBuf(), (DSizeT)shLen);
        DStdLib::memcpy(nextTr.GetBuf() + 4 + hrrHashLen + shLen, ch2, (DSizeT)ch2Len);
        m_ch_msg.SecureWipe();
        m_ch_msg = nextTr;

        didHrr = true;
        hrrExpectedCipher = shInfo.cipher;
        hrrExpectedGroup = shInfo.ksGroup;
    }

    const DByte* sh_msg = shBuf.GetBuf();
    DInt32 sh_msg_len = shLen;

    m_echAccepted = false;
    if (m_echOffered)
    {
        m_sslFailCode = 35;
        return false;
    }

    // 3) 派生握手 traffic keys. ts 保留给 Finished MAC 用. cipher-suite +
    //    curve agility: server 选 AES-128-GCM / ChaCha20, X25519 / secp256r1.
    //    我们只发 SHA-256 族 cipher, 故 hash_len 恒 32, transcript 仍走 SHA-256.
    DInt32 hash_len = 0, key_len = 0;
    // R2.3: 服务端回带 pre_shared_key 就是接受了恢复 (selected_identity 只可能是 0, 我们只提一条).
    m_resumed = false;
    if (m_offeredPsk)
    {
        const DByte* pd = NULL;
        DInt32 pdLen = 0;
        if (DTLS13Wire::FindServerHelloExtension(sh_msg + 4, sh_msg_len - 4, DTLS13_EXT_PRE_SHARED_KEY, &pd, &pdLen) &&
            pdLen == 2 && pd[0] == 0 && pd[1] == 0)
            m_resumed = true;
    }
    DBool ok = DTLS13Client::ProcessServerHelloAny(
        m_ch_msg.GetBuf(), (DInt32)m_ch_msg.GetSize(), sh_msg, sh_msg_len, m_x25519_sk, m_p256_sk, &m_cipher, &hash_len,
        &key_len, m_handshake_secret, m_client_hs_ts, m_server_hs_ts, m_client_hs_key, m_client_hs_iv, m_server_hs_key,
        m_server_hs_iv, m_resumed ? m_offeredPskKey : NULL, m_resumed ? m_offeredPskLen : 0,
        m_pqReady ? m_pqDkBuf.GetBuf() : NULL, m_p384_sk, m_pqReady ? (DInt32)m_pqDkBuf.GetSize() : 0, m_sm2_sk);
    if (!ok) return false;
    if (m_cipher != finalShCipher) return false;
    // 记录协商出的 NamedGroup 及是否使用 OpenSSL 3.5 后量子混合组 (0x11EB / 0x11EC)
    {
        DUInt16 shGrp = 0;
        const DByte* ksd = NULL;
        DInt32 ksLen = 0;
        if (DTLS13Wire::FindServerHelloExtension(sh_msg + 4, sh_msg_len - 4, DTLS13_EXT_KEY_SHARE, &ksd, &ksLen) &&
            ksLen >= 2)
        {
            shGrp = (DUInt16)(((DUInt16)ksd[0] << 8) | ksd[1]);
        }
        m_negotiatedGroup = shGrp;
        m_usedPq = (m_pqReady && DTLS13Hybrid::IsHybridGroup(shGrp));
    }
    // 记下协商出的哈希长度 —— 后面所有 transcript / Finished / secret 的**有效长度**
    // 都看它 (缓冲一律按最大的 48 声明)。只认 32/48; 其它值说明对端挑了我们没 offer
    // 的套件, 干净断掉而不是往下走。
    if (hash_len != 32 && hash_len != 48) return false;
    m_hashLen = hash_len;
    // 服务端接受了我们的 PSK, 但挑了个哈希族不同的套件 —— PSK 只能配同哈希族的套件
    // (RFC 8446 §4.2.11), 继续走下去密钥调度就是错的。干净断掉。
    if (m_resumed && m_offeredPskLen != hash_len) return false;

    // 4) 留 SH bytes 给后续 transcript (Phase 45b Finished 要).
    m_sh_msg = DBuffer(sh_msg, sh_msg_len);
    if (m_sh_msg.GetSize() != (DUInt32)sh_msg_len) return false;
    return true;
}


DBool DAsyncSSLClient::_RecvEncryptedHandshake(DUInt32 timeoutMs)
{
    m_crMsg = DBuffer();  // 每次握手重置 — 没收到 CR 时保持空 (非 mTLS 路径不变)
    // 累积解密的握手报文跨多 record, 直到看到完整 Finished。真实 server (Cloudflare)
    // 把 EE+[CR]+Cert+CV+SF 合一帧; openssl s_server 等分多 record 发 — 必须累。
    // 中途的 ChangeCipherSpec record (RFC 8446 附录 D.4, ct=20) 跳过。
    DBuffer flightBuf((DUInt32)(16384 + 256));
    struct _WipeFlightGuard
    {
        DBuffer* fb;
        explicit _WipeFlightGuard(DBuffer* p) : fb(p) {}
        ~_WipeFlightGuard()
        {
            if (fb) fb->SecureWipe();
        }
    } wipeFlight(&flightBuf);
    (DVoid) wipeFlight;
    DInt32 flightLen = 0;
    DBool haveFinished = false;
    DInt32 guard = 0;
    DInt32 nonProgressRecs = 0;
    while (!haveFinished && guard++ < 4096)
    {
        for (;;)  // 跳 CCS records 与明文 warning alert.
        {
            if (!_AccumTcp(m_tcp, m_rxBuf, m_rxSize, kRecHdr, timeoutMs)) return false;
            const DByte* ph = m_rxBuf.GetBuf();
            if (ph[0] == DTLS13_CT_CCS)
            {
                if (++nonProgressRecs > 16) return false;
                DInt32 ccsLen = ((DInt32)ph[3] << 8) | (DInt32)ph[4];
                if (ccsLen <= 0 || ccsLen > 16384) return false;
                if (!_AccumTcp(m_tcp, m_rxBuf, m_rxSize, kRecHdr + ccsLen, timeoutMs)) return false;
                DInt32 cc = kRecHdr + ccsLen;
                DInt32 cr2 = m_rxSize - cc;
                if (cr2 > 0) DStdLib::memmove(m_rxBuf.GetBuf(), m_rxBuf.GetBuf() + cc, cr2);
                m_rxSize = cr2;
                continue;
            }
            if (ph[0] == DTLS13_CT_ALERT)
            {
                if (++nonProgressRecs > 16) return false;
                DInt32 alLen = ((DInt32)ph[3] << 8) | (DInt32)ph[4];
                if (alLen <= 0 || alLen > 16384) return false;
                if (!_AccumTcp(m_tcp, m_rxBuf, m_rxSize, kRecHdr + alLen, timeoutMs)) return false;
                const DByte* ab = m_rxBuf.GetBuf() + kRecHdr;
                DBool isWarning = (alLen == 2 && ab[0] == 1 && (ab[1] == 90 || ab[1] != 0));
                DInt32 cc = kRecHdr + alLen;
                DInt32 cr2 = m_rxSize - cc;
                if (cr2 > 0) DStdLib::memmove(m_rxBuf.GetBuf(), m_rxBuf.GetBuf() + cc, cr2);
                m_rxSize = cr2;
                if (isWarning) continue;
                return false;
            }
            break;
        }
        // 读一条 record (外层 type=23 app_data, 内部解密后才知 content_type)。
        const DByte* h = m_rxBuf.GetBuf();
        if (h[0] != DTLS13_CT_APPDATA) return false;
        DInt32 bodyLen = ((DInt32)h[3] << 8) | (DInt32)h[4];
        if (bodyLen <= 0 || bodyLen > 16384 + 256) return false;
        if (!_AccumTcp(m_tcp, m_rxBuf, m_rxSize, kRecHdr + bodyLen, timeoutMs)) return false;
        DByte tmp[16384 + 256];
        DInt32 tmpLen = 0;
        DByte ctI = 0;
        DBool dok = _RecDecrypt(m_server_hs_key, m_server_hs_iv, m_server_hs_seq, m_rxBuf.GetBuf(), kRecHdr + bodyLen,
                                tmp, &tmpLen, &ctI);
        if (!dok)
        {
            DSecureZero(tmp, sizeof(tmp));
            return false;
        }
        m_server_hs_seq++;
        // 消费这条 record。
        DInt32 cons = kRecHdr + bodyLen;
        DInt32 rem = m_rxSize - cons;
        if (rem > 0) DStdLib::memmove(m_rxBuf.GetBuf(), m_rxBuf.GetBuf() + cons, rem);
        m_rxSize = rem;
        if (ctI == DTLS13_CT_ALERT)
        {
            DBool isCancel = (tmpLen == 2 && tmp[1] == 90);
            DSecureZero(tmp, sizeof(tmp));
            if (isCancel)
            {
                if (++nonProgressRecs > 16) return false;
                continue;  // RFC 8446 §6.1: user_canceled(90) 非致命
            }
            return false;
        }
        if (ctI != DTLS13_CT_HANDSHAKE)
        {
            DSecureZero(tmp, sizeof(tmp));
            return false;  // RFC 8446 §5.1 / §4: Finished 之前禁止非握手内层记录 (如 APPDATA / inner CCS)
        }
        if (tmpLen <= 0)
        {
            DSecureZero(tmp, sizeof(tmp));
            if (++nonProgressRecs > 16) return false;
            continue;
        }
        nonProgressRecs = 0;
        if (flightLen + tmpLen > 1024 * 1024)
        {
            DSecureZero(tmp, sizeof(tmp));
            return false;
        }
        // append 到 flightBuf (按需扩容)。
        if (flightLen + tmpLen > (DInt32)flightBuf.GetSize())
        {
            DUInt32 want = (DUInt32)((flightLen + tmpLen) * 2);
            DBuffer bigger(want);
            if ((DInt32)bigger.GetSize() < flightLen + tmpLen)
            {
                DSecureZero(tmp, sizeof(tmp));
                return false;
            }
            if (flightLen > 0) DStdLib::memcpy(bigger.GetBuf(), flightBuf.GetBuf(), flightLen);
            flightBuf.SecureWipe();
            flightBuf = bigger;
        }
        DStdLib::memcpy(flightBuf.GetBuf() + flightLen, tmp, tmpLen);
        DSecureZero(tmp, sizeof(tmp));
        flightLen += tmpLen;
        // 扫已累报文: 见到完整 Finished 即整段 flight 到齐。
        DInt32 sw = 0;
        while (sw < flightLen)
        {
            DByte mt = 0;
            DInt32 mbl = 0;
            if (!DTLS13Wire::ParseHsHeader(flightBuf.GetBuf() + sw, flightLen - sw, &mt, &mbl)) break;  // 头不全
            if (sw + 4 + mbl > flightLen) break;                                                        // body 不全
            if (mt == DTLS13_HS_FINISHED) { haveFinished = true; break; }
            sw += 4 + mbl;
        }
    }
    if (!haveFinished) return false;

    const DByte* plain = flightBuf.GetBuf();
    DInt32 ptLen = flightLen;

    // 3) 走 plaintext sub-messages: EE [CR] [Cert CV] SF.
    DInt32 walk = 0;
    DByte msg_type = 0;
    DInt32 msg_body_len = 0;
    DInt32 ee_offset = -1, ee_total = 0;
    DInt32 cr_offset = -1, cr_total = 0;  // mTLS CertificateRequest
    DInt32 cert_offset = -1, cert_total = 0;
    DInt32 cv_offset = -1, cv_total = 0;
    DInt32 sf_offset = -1, sf_total = 0;
    while (walk < ptLen)
    {
        if (!DTLS13Wire::ParseHsHeader(plain + walk, ptLen - walk, &msg_type, &msg_body_len)) return false;
        DInt32 msg_total = 4 + msg_body_len;
        if (walk + msg_total > ptLen) return false;
        if (msg_type == DTLS13_HS_ENCRYPTED_EXTENSIONS)
        {
            if (ee_offset >= 0 || cr_offset >= 0 || cert_offset >= 0 || cv_offset >= 0) return false;
            ee_offset = walk;
            ee_total = msg_total;
        }
        else if (msg_type == DTLS13_HS_CERTIFICATE_REQUEST)
        {
            if (ee_offset < 0 || cr_offset >= 0 || cert_offset >= 0 || cv_offset >= 0) return false;
            cr_offset = walk;
            cr_total = msg_total;
        }
        else if (msg_type == DTLS13_HS_CERTIFICATE)
        {
            if (ee_offset < 0 || cert_offset >= 0 || cv_offset >= 0) return false;
            cert_offset = walk;
            cert_total = msg_total;
        }
        else if (msg_type == DTLS13_HS_CERTIFICATE_VERIFY)
        {
            if (cert_offset < 0 || cv_offset >= 0) return false;
            cv_offset = walk;
            cv_total = msg_total;
        }
        else if (msg_type == DTLS13_HS_FINISHED)
        {
            if (ee_offset < 0 || (cert_offset < 0) != (cv_offset < 0)) return false;
            sf_offset = walk;
            sf_total = msg_total;
            walk += msg_total;
            break;
        }
        else if (msg_type <= 25 || msg_type == 254)
        {
            // RFC 8446 §4: Reject defined TLS handshake message types that are illegal before Server Finished
            // (e.g. ClientHello, ServerHello, NewSessionTicket, EndOfEarlyData, KeyUpdate, MessageHash).
            return false;
        }
        walk += msg_total;
    }
    // server Finished 的长度 = 4 字节握手头 + verify_data(哈希长度)。
    if (ee_offset < 0 || sf_offset < 0 || sf_total != 4 + m_hashLen) return false;
    // Cert/CV 二选一 — 要么都有 (real TLS server), 要么都没 (Phase 45b 测).
    if ((cert_offset < 0) != (cv_offset < 0)) return false;

    // ---- ALPN (RFC 7301): 从 EncryptedExtensions 抠 server 选中的 protocol ----
    // EE body = 2B extensions_len + 扩展序列; 每扩展 = 2B type + 2B len + data.
    // ALPN ext type = 16; 其 ext_data 交给 ParseALPNExtensionFirst.
    if (m_alpnCount > 0)
    {
        const DByte* ee_body = plain + ee_offset + 4;  // 跳 4B HS 头
        DInt32 ee_body_len = ee_total - 4;
        if (ee_body_len >= 2)
        {
            DInt32 exts_len = ((DInt32)ee_body[0] << 8) | ee_body[1];
            DInt32 ep = 2;
            DInt32 ee_end = 2 + exts_len;
            if (ee_end > ee_body_len) ee_end = ee_body_len;
            while (ep + 4 <= ee_end)
            {
                DInt32 etype = ((DInt32)ee_body[ep] << 8) | ee_body[ep + 1];
                DInt32 elen = ((DInt32)ee_body[ep + 2] << 8) | ee_body[ep + 3];
                ep += 4;
                if (ep + elen > ee_end) break;
                if (etype == 16)  // ALPN
                {
                    const DByte* proto = NULL;
                    DInt32 proto_len = 0;
                    if (!DTLS13Wire::ParseALPNExtensionFirst(ee_body + ep, elen, &proto, &proto_len) ||
                        proto_len <= 0 || proto_len > 255 || elen != 3 + proto_len)
                    {
                        return false;
                    }
                    DChar tmp[256];
                    for (DInt32 i = 0; i < proto_len; i++)
                        tmp[i] = (DChar)proto[i];
                    tmp[proto_len] = '\0';
                    DBool matched = false;
                    for (DInt32 i = 0; i < m_alpnCount; i++)
                    {
                        if (m_alpnProtos[i].GetDataLength() == proto_len &&
                            DStdLib::memcmp(m_alpnProtos[i].GetStr(), tmp, (DSizeT)proto_len) == 0)
                        {
                            matched = true;
                            break;
                        }
                    }
                    if (!matched) return false;
                    m_selectedAlpn = tmp;
                    break;
                }
                ep += elen;
            }
        }
    }

    // 4) transcript hash up-to-but-excluding-SF (Phase 45b: CH||SH||EE;
    // Phase 45d 有 cert 时: CH||SH||EE||Cert||CV). 给 server Finished MAC 用.
    // 流式累积 — 真实 cert 链动辄数 KB, 固定栈缓冲会溢出.
    DByte tHash_pre_SF[48];
    {
        _TranscriptHash ts(m_hashLen);
        ts.Add(m_ch_msg.GetBuf(), (DInt32)m_ch_msg.GetSize());
        ts.Add(m_sh_msg.GetBuf(), (DInt32)m_sh_msg.GetSize());
        ts.Add(plain + ee_offset, ee_total);
        if (cr_offset >= 0) ts.Add(plain + cr_offset, cr_total);  // mTLS: CR 入 transcript
        if (cert_offset >= 0)
        {
            ts.Add(plain + cert_offset, cert_total);
            ts.Add(plain + cv_offset, cv_total);
        }
        ts.Finish(tHash_pre_SF);
    }

    // 5) 验 server Finished MAC. verify_data 长度 = 哈希长度 (SHA-384 时 48)。
    const DByte* peer_vd = plain + sf_offset + 4;
    DBool fin_ok = (m_hashLen == 48)
                       ? DTLS13Finished::VerifyPeer_SHA384(m_server_hs_ts, tHash_pre_SF, peer_vd, m_hashLen)
                       : DTLS13Finished::VerifyPeer_SHA256(m_server_hs_ts, tHash_pre_SF, peer_vd, m_hashLen);
    if (!fin_ok)
    {
        return false;
    }

    // 6) 留消息 bytes 给 _VerifyCert / _SendClientFinished 用.
    m_ee_msg = DBuffer((plain + ee_offset), ee_total);
    if (m_ee_msg.GetSize() != (DUInt32)ee_total) return false;
    if (cr_offset >= 0)
    {
        m_crMsg = DBuffer((plain + cr_offset), cr_total);  // mTLS
        if (cr_total > 0 && m_crMsg.GetSize() != (DUInt32)cr_total) return false;
    }
    if (cert_offset >= 0)
    {
        m_cert_msg = DBuffer((plain + cert_offset), cert_total);
        m_cv_msg = DBuffer((plain + cv_offset), cv_total);
        if (m_cert_msg.GetSize() != (DUInt32)cert_total || m_cv_msg.GetSize() != (DUInt32)cv_total) return false;
    }
    m_sf_msg = DBuffer((plain + sf_offset), sf_total);
    if (m_sf_msg.GetSize() != (DUInt32)sf_total) return false;
    // RFC 8446 §5.1 / §4.6: Post-handshake messages (NewSessionTicket / KeyUpdate) MUST NOT be
    // coalesced into the handshake-encrypted flight after Server Finished (they require app keys).
    if (walk < ptLen) return false;
    // record(s) 已在累积循环内逐条消费, 此处无需再 consume。
    return true;
}


DBool DAsyncSSLClient::_SendClientFinished()
{
    DBool requestedCert = (m_crMsg.GetSize() > 0);

    // base transcript through server SF = CH||SH||EE||[CR]||[sCert||sCV]||SF.
    // 流式累积 — 真实 cert 链动辄数 KB, 固定栈缓冲会溢出. 各阶段哈希都从头累.
#define DSSL_ADD_BASE(ts)                                            \
    do                                                              \
    {                                                               \
        (ts).Add(m_ch_msg.GetBuf(), (DInt32)m_ch_msg.GetSize());    \
        (ts).Add(m_sh_msg.GetBuf(), (DInt32)m_sh_msg.GetSize());    \
        (ts).Add(m_ee_msg.GetBuf(), (DInt32)m_ee_msg.GetSize());    \
        if (m_crMsg.GetSize() > 0)                                  \
            (ts).Add(m_crMsg.GetBuf(), (DInt32)m_crMsg.GetSize());  \
        (ts).Add(m_cert_msg.GetBuf(), (DInt32)m_cert_msg.GetSize());\
        (ts).Add(m_cv_msg.GetBuf(), (DInt32)m_cv_msg.GetSize());    \
        (ts).Add(m_sf_msg.GetBuf(), (DInt32)m_sf_msg.GetSize());    \
    } while (0)

    DByte tHash_thru_SF[48];
    {
        _TranscriptHash ts(m_hashLen);
        DSSL_ADD_BASE(ts);
        ts.Finish(tHash_thru_SF);
    }

    // 派生 app traffic keys — transcript 到 server SF (含 CR). 走协商出的 cipher
    //  (AES-128-GCM / ChaCha20-Poly1305). 缓冲按最大 (48B secret) 留, 实际 SHA-256
    //  只写 32B; key 缓冲已是 32B.
    DByte ms[48], c_ap_ts[48], s_ap_ts[48];
    if (!DTLS13Client::DeriveAppKeysAny(m_cipher, m_handshake_secret, tHash_thru_SF, ms, c_ap_ts, s_ap_ts,
                                        m_client_app_key, m_client_app_iv, m_server_app_key, m_server_app_iv))
    {
        DSecureZero(ms, sizeof(ms));
        DSecureZero(c_ap_ts, sizeof(c_ap_ts));
        DSecureZero(s_ap_ts, sizeof(s_ap_ts));
        return false;
    }

    DStdLib::memcpy(m_client_app_ts, c_ap_ts, m_hashLen);
    DStdLib::memcpy(m_server_app_ts, s_ap_ts, m_hashLen);
    DSecureZero(c_ap_ts, sizeof(c_ap_ts));
    DSecureZero(s_ap_ts, sizeof(s_ap_ts));

    // ---- mTLS: 构建 client Certificate + CertificateVerify ----
    // CV 的大小由签名算法定: Ed25519 64 字节、ECDSA 最多约 104, 而 **RSA 签名跟模数一样长** —— RSA-2048 就是 256,
    // 加上 4 字节握手头 + 2 字节方案 + 2 字节长度已经超过 264。以前这里是 DByte cliCvMsg[256]: 一用 RSA 客户端证书,
    // BuildCertificateVerifyBody 就因为放不下而失败, 握手直接断 (对外表现是"SSL 连接错误", 跟证书毫无关系的样子),
    // Ed25519 / ECDSA 却一切正常 (internal issue tracker)。按 RSA-4096 (512 字节签名) 给足, 放堆上不占协程栈。
    static const DInt32 kCliCvCap = 1024;
    const DInt32 cliCertCap = (DInt32)m_clientCertDer.GetSize() + 512;
    DBuffer cliCertBuf((DUInt32)cliCertCap);
    if ((DInt32)cliCertBuf.GetSize() != cliCertCap)
    {
        DSecureZero(ms, sizeof(ms));
        return false;
    }
    DByte* cliCertMsg = cliCertBuf.GetBuf();
    DInt32 cliCertLen = 0;
    DBuffer cliCvBuf((DUInt32)kCliCvCap);
    DByte* cliCvMsg = cliCvBuf.GetBuf();
    if (cliCvMsg == NULL || (DInt32)cliCvBuf.GetSize() < kCliCvCap)
    {
        DSecureZero(ms, sizeof(ms));
        return false;
    }
    DInt32 cliCvLen = 0;
    DByte tHash_for_finished[48];
    DStdLib::memcpy(tHash_for_finished, tHash_thru_SF, m_hashLen);  // 非 mTLS: client Finished 走 thru-SF

    if (requestedCert)
    {
        // CertificateRequest body (跳过 4 字节握手头): 取 cr_ctx + 服务端的 signature_algorithms.
        const DByte* ctx = NULL;
        DInt32 ctxLen = 0;
        const DByte* srvSigAlgs = NULL;
        DInt32 nSrvSigAlgs = 0;
        if ((DInt32)m_crMsg.GetSize() < 4 ||
            !DTLS13Wire::ParseCertificateRequestBody(m_crMsg.GetBuf() + 4, (DInt32)m_crMsg.GetSize() - 4, &ctx, &ctxLen,
                                                     &srvSigAlgs, &nSrvSigAlgs))
        {
            DSecureZero(ms, sizeof(ms));
            return false;
        }
        DUInt16 sigScheme = 0;
        const DByte* certs[16];
        DInt32 certLens[16];
        DInt32 certCount = 0;
        if (m_hasClientCert)
        {
            // 从对端列表里挑第一个本钥签得动的方案 (RSA-PSS / ECDSA / Ed25519, R1.5 起不再只有 Ed25519).
            sigScheme = DTLS13PrivKey::ChooseSigScheme(m_clientKey, srvSigAlgs, nSrvSigAlgs);
            if (sigScheme != 0)
            {
                certCount = DTLS13ClientAuth::SplitCertificateChain(
                    m_clientCertDer.GetBuf(), (DInt32)m_clientCertDer.GetSize(), certs, certLens, 16);
                if (certCount <= 0)
                {
                    DSecureZero(ms, sizeof(ms));
                    return false;
                }
            }
        }

        if (sigScheme != 0 && certCount > 0)
        {
            // (a) 先拿确定性的 client Cert message bytes (dummy tHash, CV 丢弃)。
            DByte dummyT[48] = { 0 };
            DInt32 dlen = 0;
            if (!DTLS13ClientAuth::BuildResponseAny(ctx, ctxLen, certs, certLens, certCount, m_clientKey, sigScheme,
                                                    dummyT, m_hashLen, cliCertMsg, cliCertCap, &cliCertLen, cliCvMsg,
                                                    kCliCvCap, &dlen))
            {
                DSecureZero(ms, sizeof(ms));
                return false;
            }

            // (b) tHash through client Cert = base || cliCert.  CV 签它。
            DByte tHash_thru_cliCert[48];
            {
                _TranscriptHash ts(m_hashLen);
                DSSL_ADD_BASE(ts);
                ts.Add(cliCertMsg, cliCertLen);
                ts.Finish(tHash_thru_cliCert);
            }
            DInt32 clen2 = 0;
            if (!DTLS13ClientAuth::BuildResponseAny(ctx, ctxLen, certs, certLens, certCount, m_clientKey, sigScheme,
                                                    tHash_thru_cliCert, m_hashLen, cliCertMsg, cliCertCap, &clen2,
                                                    cliCvMsg, kCliCvCap, &cliCvLen))
            {
                DSecureZero(ms, sizeof(ms));
                return false;
            }

            // (c) client Finished transcript = base || cliCert || cliCV.
            {
                _TranscriptHash ts(m_hashLen);
                DSSL_ADD_BASE(ts);
                ts.Add(cliCertMsg, cliCertLen);
                ts.Add(cliCvMsg, cliCvLen);
                ts.Finish(tHash_for_finished);
            }
        }
        else
        {
            // RFC 8446 §4.4.2: 无客户端证书或无匹配签名算法时, 必须回空 Certificate 消息 (不发 CertificateVerify).
            cliCertLen = DTLS13ClientAuth::BuildCertificateMsg(ctx, ctxLen, NULL, NULL, 0, cliCertMsg, cliCertCap);
            if (cliCertLen <= 0)
            {
                DSecureZero(ms, sizeof(ms));
                return false;
            }
            _TranscriptHash ts(m_hashLen);
            DSSL_ADD_BASE(ts);
            ts.Add(cliCertMsg, cliCertLen);
            ts.Finish(tHash_for_finished);
        }
    }

    // client Finished verify_data over tHash_for_finished. 长度 = 哈希长度。
    DByte cf_vd[48];  // (下面算完 Finished 消息还要拿它续 transcript 求 resumption master)
    DBool vd_ok = (m_hashLen == 48)
                      ? DTLS13Finished::ComputeVerifyData_SHA384(m_client_hs_ts, tHash_for_finished, cf_vd)
                      : DTLS13Finished::ComputeVerifyData_SHA256(m_client_hs_ts, tHash_for_finished, cf_vd);
    if (!vd_ok)
    {
        DSecureZero(ms, sizeof(ms));
        DSecureZero(cf_vd, sizeof(cf_vd));
        return false;
    }
    // 握手消息长度是 3 字节大端; verify_data 32 或 48 都在 1 字节内, 但别再写死。
    const DInt32 cf_msg_len = 4 + m_hashLen;
    DByte cf_msg[4 + 48];
    struct _WipeCfGuard
    {
        DByte* p;
        explicit _WipeCfGuard(DByte* ptr) : p(ptr) {}
        ~_WipeCfGuard()
        {
            DSecureZero(p, 4 + 48);
        }
    } wipeCf(cf_msg);
    (DVoid) wipeCf;
    cf_msg[0] = DTLS13_HS_FINISHED;
    cf_msg[1] = 0;
    cf_msg[2] = 0;
    cf_msg[3] = (DByte)m_hashLen;
    for (DInt32 i = 0; i < m_hashLen; i++)
        cf_msg[4 + i] = cf_vd[i];
    DSecureZero(cf_vd, sizeof(cf_vd));

    // R2.3: resumption_master_secret = Derive-Secret(master, "res master", ClientHello..client Finished).
    // 收到 NewSessionTicket 时要用它算 PSK, 所以这里趁 ms 还在栈上先存下来.
    {
        DByte tHash_thru_cf[48];
        _TranscriptHash ts(m_hashLen);
        DSSL_ADD_BASE(ts);
        if (cliCertLen > 0) ts.Add(cliCertMsg, cliCertLen);
        if (cliCvLen > 0) ts.Add(cliCvMsg, cliCvLen);
        ts.Add(cf_msg, cf_msg_len);
        ts.Finish(tHash_thru_cf);
        m_haveResMaster = (m_hashLen == 48)
                              ? DTLS13PSK::ResumptionMasterSecret_SHA384(ms, tHash_thru_cf, m_resumptionMaster)
                              : DTLS13PSK::ResumptionMasterSecret_SHA256(ms, tHash_thru_cf, m_resumptionMaster);
        DSecureZero(tHash_thru_cf, sizeof(tHash_thru_cf));
    }
    DSecureZero(ms, sizeof(ms));

    // RFC 8446 §4.6: No post-handshake messages may be buffered/processed before Client Finished & app keys.
    if (m_postHandshake.GetSize() > 0)
    {
        m_postHandshake.SecureWipe();
        return false;
    }

    // ---- 发: mTLS 先发 client Cert [+ CV] (各一条加密握手记录), 再发 Finished ----
    if (cliCertLen > 0)
    {
        DBuffer recBuf((DUInt32)(16384 + 256));
        if (recBuf.GetSize() < 16384 + 256) return false;
        for (DInt32 offset = 0; offset < cliCertLen;)
        {
            DInt32 n = cliCertLen - offset;
            if (n > 16384) n = 16384;
            DInt32 rl = 0;
            if (!_RecEncrypt(m_client_hs_key, m_client_hs_iv, m_client_hs_seq, DTLS13_CT_HANDSHAKE, cliCertMsg + offset,
                             n, recBuf.GetBuf(), &rl))
                return false;
            m_client_hs_seq++;
            if (m_tcp->CoWrite(recBuf.GetBuf(), rl) != rl) return false;
            offset += n;
        }
    }
    if (cliCvLen > 0)
    {
        DBuffer cvRecBuf((DUInt32)(kCliCvCap + 256));  // 记录层头 + tag; 跟着 CV 一起放大
        DByte* cvRec = cvRecBuf.GetBuf();
        if (cvRec == NULL || (DInt32)cvRecBuf.GetSize() < kCliCvCap + 256) return false;
        DInt32 cvrl = 0;
        if (!_RecEncrypt(m_client_hs_key, m_client_hs_iv, m_client_hs_seq, DTLS13_CT_HANDSHAKE, cliCvMsg, cliCvLen,
                         cvRec, &cvrl))
            return false;
        m_client_hs_seq++;
        if (m_tcp->CoWrite(cvRec, cvrl) != cvrl) return false;
    }

    DByte rec[128];
    DInt32 rec_len = 0;
    if (!_RecEncrypt(m_client_hs_key, m_client_hs_iv, m_client_hs_seq, DTLS13_CT_HANDSHAKE, cf_msg, cf_msg_len, rec,
                     &rec_len))
    {
        return false;
    }
    m_client_hs_seq++;
    if (m_tcp->CoWrite(rec, rec_len) != rec_len) return false;
#undef DSSL_ADD_BASE
    return true;
}


DBool DAsyncSSLClient::_OnKeyUpdate(const DByte* body, DInt32 len)
{
    DByte request = 0;
    if (!DTLS13Wire::ParseKeyUpdateBody(body, len, &request)) return false;
    // Cap total peer-initiated KeyUpdates to prevent KeyUpdate flood DoS
    if (!_AsyncSslKuIncrement(this)) return false;
    DByte next[48];
    DBool sha384 = m_cipher == DTLS13_CS_AES_256_GCM_SHA384;
    DInt32 keyLen = m_cipher == DTLS13_CS_AES_128_GCM_SHA256 ? 16 : 32;
    if (sha384 ? !DTLS13KS::TrafficSecretUpdate_SHA384(m_server_app_ts, next)
               : !DTLS13KS::TrafficSecretUpdate_SHA256(m_server_app_ts, next))
    {
        DSecureZero(next, sizeof(next));
        return false;
    }
    DStdLib::memcpy(m_server_app_ts, next, m_hashLen);
    if (sha384 ? !DTLS13KS::TrafficKeyIV_SHA384(next, keyLen, m_server_app_key, m_server_app_iv)
               : !DTLS13KS::TrafficKeyIV_SHA256(next, keyLen, m_server_app_key, m_server_app_iv))
    {
        DSecureZero(next, sizeof(next));
        return false;
    }
    m_server_app_seq = 0;
    if (request == 1)
    {
        DByte msg[5] = { DTLS13_HS_KEY_UPDATE, 0, 0, 1, 0 }, record[64];
        DInt32 recordLen = 0;
        if (!_RecEncrypt(m_client_app_key, m_client_app_iv, m_client_app_seq, DTLS13_CT_HANDSHAKE, msg, sizeof(msg),
                         record, &recordLen))
        {
            DSecureZero(next, sizeof(next));
            return false;
        }
        ++m_client_app_seq;
        if (m_tcp->CoWrite(record, recordLen) != recordLen)
        {
            DSecureZero(next, sizeof(next));
            return false;
        }
        if (sha384 ? !DTLS13KS::TrafficSecretUpdate_SHA384(m_client_app_ts, next)
                   : !DTLS13KS::TrafficSecretUpdate_SHA256(m_client_app_ts, next))
        {
            DSecureZero(next, sizeof(next));
            return false;
        }
        DStdLib::memcpy(m_client_app_ts, next, m_hashLen);
        if (sha384 ? !DTLS13KS::TrafficKeyIV_SHA384(next, keyLen, m_client_app_key, m_client_app_iv)
                   : !DTLS13KS::TrafficKeyIV_SHA256(next, keyLen, m_client_app_key, m_client_app_iv))
        {
            DSecureZero(next, sizeof(next));
            return false;
        }
        m_client_app_seq = 0;
    }
    DSecureZero(next, sizeof(next));
    return true;
}

DInt32 DAsyncSSLClient::CoRead(DByte* buf, DInt32 maxSize, DUInt32 timeoutMs)
{
    if (buf == NULL || maxSize <= 0) return -1;
    if (!m_handshaked || m_tcp == NULL || m_closed) return -1;

    // 1) 解密后 plaintext ring buf 还剩字节 → 先把这些 drain 给 caller, 不
    // 触新 record 解密.
    DInt32 avail = m_plaintextTail - m_plaintextHead;
    if (avail > 0)
    {
        DInt32 cp = avail > maxSize ? maxSize : avail;
        DStdLib::memcpy(buf, m_plaintextBuf.GetBuf() + m_plaintextHead, cp);
        m_plaintextHead += cp;
        if (m_plaintextHead == m_plaintextTail)
        {
            m_plaintextHead = 0;
            m_plaintextTail = 0;
        }
        return cp;
    }

    DInt32 nonProgressRecs = 0;
next_record:
    // 1.5) TLS 1.2 记录层分支 (DTLS12 GCM: 显式 nonce + seq AAD)。
    if (m_isV12)
    {
        DInt32 ioErr12 = 0;
        if (!_AccumTcp(m_tcp, m_rxBuf, m_rxSize, kRecHdr, timeoutMs, &ioErr12))
        {
            return (ioErr12 < 0) ? ioErr12 : -1;
        }
        const DByte* h12 = m_rxBuf.GetBuf();
        DByte rtype = h12[0];
        DInt32 blen = ((DInt32)h12[3] << 8) | (DInt32)h12[4];
        if (blen <= 0 || blen > 16384 + 2048) return -1;
        if (!_AccumTcp(m_tcp, m_rxBuf, m_rxSize, kRecHdr + blen, timeoutMs, &ioErr12))
        {
            return (ioErr12 < 0) ? ioErr12 : -1;
        }

        if ((DInt32)m_plaintextBuf.GetSize() < blen)
        {
            m_plaintextBuf = DBuffer((DUInt32)blen);
            if (m_plaintextBuf.GetSize() != (DUInt32)blen) return -1;
        }
        if (m_v12_rseq == 0xFFFFFFFFFFFFFFFFULL) return -1;
        DInt32 ptLen = DTLS12::RecordOpenEx(m_v12_srv_key, m_v12_keyLen, m_v12_srv_salt, m_v12_rseq, rtype, 0x0303,
                                            m_rxBuf.GetBuf() + kRecHdr, blen, m_plaintextBuf.GetBuf(),
                                            (DInt32)m_plaintextBuf.GetSize());

        DInt32 consumed12 = kRecHdr + blen;
        DInt32 remain12 = m_rxSize - consumed12;
        if (remain12 > 0) DStdLib::memmove(m_rxBuf.GetBuf(), m_rxBuf.GetBuf() + consumed12, remain12);
        m_rxSize = remain12;

        if (ptLen < 0) return -1;
        m_v12_rseq++;

        if (rtype == DTLS12_CT_ALERT)
        {
            const DByte* alert = m_plaintextBuf.GetBuf();
            if (ptLen == 2 && alert[0] == 1 && alert[1] != 0)
            {
                if (++nonProgressRecs > 1024) return D_IOERR_TLS;
                goto next_record;  // TLS 1.2 non-fatal warning; do not grow the coroutine stack.
            }
            m_closed = true;
            return (ptLen == 2 && alert[0] == 1 && alert[1] == 0) ? 0 : D_IOERR_TLS;
        }
        if (rtype != DTLS12_CT_APPDATA)
        {
            // post-handshake (NewSessionTicket 等) — 跳过, 读下一条。
            m_plaintextHead = 0;
            m_plaintextTail = 0;
            if (++nonProgressRecs > 1024) return D_IOERR_TLS;
            goto next_record;
        }

        m_plaintextHead = 0;
        if (ptLen == 0)
        {
            if (++nonProgressRecs > 1024) return D_IOERR_TLS;
            goto next_record;
        }
        m_plaintextTail = ptLen;
        DInt32 cp12 = ptLen > maxSize ? maxSize : ptLen;
        DStdLib::memcpy(buf, m_plaintextBuf.GetBuf(), cp12);
        m_plaintextHead = cp12;
        if (m_plaintextHead == m_plaintextTail)
        {
            m_plaintextHead = 0;
            m_plaintextTail = 0;
        }
        return cp12;
    }

    // 2) 累积 1 帧 TLS record (5-byte hdr + body).
    //    读不到时**把底层的错误码原样返回**: 调用方靠它区分"这次只是超时"
    //    (D_IOERR_TIMEDOUT, 长连接空闲时的常态) 和"连接真的没了"。压成 -1
    //    的话, 空闲的隧道会在第一个读超时就把自己拆掉。
    DInt32 ioErr = 0;
    if (!_AccumTcp(m_tcp, m_rxBuf, m_rxSize, kRecHdr, timeoutMs, &ioErr))
    {
        return (ioErr < 0) ? ioErr : -1;
    }
    const DByte* h = m_rxBuf.GetBuf();
    DInt32 bodyLen = ((DInt32)h[3] << 8) | (DInt32)h[4];
    if (bodyLen <= 0 || bodyLen > 16384 + 256) return -1;
    if (!_AccumTcp(m_tcp, m_rxBuf, m_rxSize, kRecHdr + bodyLen, timeoutMs, &ioErr))
    {
        // 半条 record 读到一半超时: **不能**当成"下次再来" —— m_rxBuf 里留着
        // 半条记录, 但那是已经累积好的, 下次调用会接着读。所以照样把码带出去。
        return (ioErr < 0) ? ioErr : -1;
    }

    // 3) 解密 (server_app_key/iv, seq=m_server_app_seq++).
    // 输出 plaintext 最大 = bodyLen - 16 byte AEAD tag - 1 byte 内容类型.
    DInt32 pt_cap = bodyLen;
    if ((DInt32)m_plaintextBuf.GetSize() < pt_cap)
    {
        m_plaintextBuf = DBuffer((DUInt32)pt_cap);
        if (m_plaintextBuf.GetSize() != (DUInt32)pt_cap) return -1;
    }
    DInt32 ptLen = 0;
    DByte ct_inner = 0;
    DBool ok = _RecDecrypt(m_server_app_key, m_server_app_iv, m_server_app_seq, m_rxBuf.GetBuf(), kRecHdr + bodyLen,
                           m_plaintextBuf.GetBuf(), &ptLen, &ct_inner);
    if (!ok) return -1;
    m_server_app_seq++;

    // 4) consume record bytes.
    DInt32 consumed = kRecHdr + bodyLen;
    DInt32 remain = m_rxSize - consumed;
    if (remain > 0)
    {
        DStdLib::memmove(m_rxBuf.GetBuf(), m_rxBuf.GetBuf() + consumed, remain);
    }
    m_rxSize = remain;

    // 5) 处理 inner content_type.
    if (ct_inner == DTLS13_CT_ALERT)
    {
        // RFC 8446 §6.1: user_canceled (90) 是非致命通知 (常见于 close_notify 前或独立通知), 跳过继续读.
        if (ptLen == 2 && m_plaintextBuf.GetBuf()[1] == 90)
        {
            if (++nonProgressRecs > 1024) return D_IOERR_TLS;
            goto next_record;
        }
        // TLS 1.3 ignores the legacy level; only close_notify is a clean EOF.
        m_closed = true;
        return (ptLen == 2 && m_plaintextBuf.GetBuf()[1] == 0) ? 0 : D_IOERR_TLS;
    }
    if (ct_inner != DTLS13_CT_APPDATA)
    {
        if (ct_inner != DTLS13_CT_HANDSHAKE) return D_IOERR_TLS;
        if (++nonProgressRecs > 1024) return D_IOERR_TLS;
        // Process complete post-handshake messages and update traffic keys before the next record.
        {
            DInt32 hsSize = (DInt32)m_postHandshake.GetSize() + ptLen;
            if (hsSize > 1024 * 1024) return D_IOERR_TLS;
            DBuffer combined((DUInt32)hsSize);
            if (combined.GetSize() != (DUInt32)hsSize) return -1;
            struct _WipeCombinedGuard
            {
                DBuffer* cb;
                explicit _WipeCombinedGuard(DBuffer* p) : cb(p) {}
                ~_WipeCombinedGuard()
                {
                    if (cb) cb->SecureWipe();
                }
            } wipeCombined(&combined);
            (DVoid) wipeCombined;
            if (m_postHandshake.GetSize() > 0)
                DStdLib::memcpy(combined.GetBuf(), m_postHandshake.GetBuf(), m_postHandshake.GetSize());
            if (ptLen > 0)
                DStdLib::memcpy(combined.GetBuf() + m_postHandshake.GetSize(), m_plaintextBuf.GetBuf(), ptLen);
            m_postHandshake.SecureWipe();
            const DByte* hs = combined.GetBuf();
            DInt32 off = 0;
            while (off + 4 <= hsSize)
            {
                DInt32 blen = ((DInt32)hs[off + 1] << 16) | ((DInt32)hs[off + 2] << 8) | hs[off + 3];
                if (blen > 1024 * 1024 - 4) return D_IOERR_TLS;
                if (off + 4 + blen > hsSize) break;
                if (hs[off] == DTLS13_HS_NEW_SESSION_TICKET) _OnNewSessionTicket(hs + off, 4 + blen);
                else if (hs[off] == DTLS13_HS_KEY_UPDATE)
                {
                    // RFC 8446 §4.6.3 / §5.1: reject any trailing bytes after KeyUpdate in the same record
                    if (off + 4 + blen != hsSize) return D_IOERR_TLS;
                    if (!_OnKeyUpdate(hs + off + 4, blen)) return D_IOERR_TLS;
                }
                else
                    return D_IOERR_TLS;
                off += 4 + blen;
            }
            m_postHandshake = DBuffer((hs + off), (DUInt32)(hsSize - off));
            if (m_postHandshake.GetSize() != (DUInt32)(hsSize - off)) return -1;
        }
        m_plaintextHead = 0;
        m_plaintextTail = 0;
        goto next_record;
    }

    if (m_postHandshake.GetSize() > 0) return D_IOERR_TLS;

    // 6) 拷给 caller, 多余的留 plaintextBuf 给下次 CoRead.
    m_plaintextHead = 0;
    if (ptLen == 0)
    {
        if (++nonProgressRecs > 1024) return D_IOERR_TLS;
        goto next_record;
    }
    m_plaintextTail = ptLen;
    DInt32 cp = ptLen > maxSize ? maxSize : ptLen;
    DStdLib::memcpy(buf, m_plaintextBuf.GetBuf(), cp);
    m_plaintextHead = cp;
    if (m_plaintextHead == m_plaintextTail)
    {
        m_plaintextHead = 0;
        m_plaintextTail = 0;
    }
    return cp;
}

DInt32 DAsyncSSLClient::CoRead(DBuffer& out, DInt32 maxSize, DUInt32 timeoutMs)
{
    if (maxSize <= 0)
    {
        out = DBuffer();
        return -1;
    }
    DBuffer buf((DUInt32)maxSize);
    if (buf.GetSize() != (DUInt32)maxSize)
    {
        out = DBuffer();
        return -1;
    }
    DInt32 n = CoRead((DByte*)buf.GetBuf(), maxSize, timeoutMs);
    if (n > 0)
    {
        out = DBuffer(buf.GetBuf(), (DUInt32)n);
        buf.SecureWipe();
        if (out.GetSize() != (DUInt32)n) return -1;
    }
    else
    {
        buf.SecureWipe();
        out = DBuffer();
    }
    return n;
}

// 把 data[0..size) **全部**写出去, 内部按 TLS record 上限 (16 KB) 分批。
//
// 2026-09-05 改: 原来这个函数是"把 size 截到 16384、写一条 record、返回截断值",
// 契约是"大数据让 caller 分批"。问题是**调用方基本都没分批**, 而且写法多为
// `CoWrite(p, n) != n` 即判失败 —— 于是任何超过 16 KB 的一次写都必然失败:
//   · DHttpClient 的 POST/PUT body (实测 16384 成, 16385 败; 文件上传全中);
//   · DWebSocket 发送 (wss 上超过 16 KB 的消息发不出去);
//   · 超长请求头 / h2 帧。
// 与其逐个去改十来处调用点 (漏一处就是同样的静默失败), 不如让这一层自己把语义
// 补全: 循环写完为止。对已经分批的调用方也无影响 (一次循环就结束)。
// 部分写出后才失败的话返回已写字节数 (流式写的常规语义), 一个字节都没写才返 -1。
DInt32 DAsyncSSLClient::CoWrite(const DByte* data, DInt32 size)
{
    if (data == NULL || size <= 0) return -1;
    if (!m_handshaked || m_tcp == NULL || m_closed) return -1;
    DInt32 total = 0;
    while (total < size)
    {
        DInt32 n = size - total;
        if (n > 16384) n = 16384;
        DInt32 w = _CoWriteOneRecord(data + total, n);
        if (w <= 0) return (total > 0) ? total : -1;
        total += w;
    }
    return total;
}

DInt32 DAsyncSSLClient::CoWrite(const DBuffer& data)
{
    return CoWrite((const DByte*)data.GetBuf(), (DInt32)data.GetSize());
}

// 写**一条** record (plaintext ≤ 16 KB, RFC 8446 §5.1 / RFC 5246)。
DInt32 DAsyncSSLClient::_CoWriteOneRecord(const DByte* data, DInt32 size)
{
    if (data == NULL || size <= 0 || size > 16384) return -1;
    if (!m_handshaked || m_tcp == NULL || m_closed) return -1;

    // TLS 1.2 记录层分支。
    if (m_isV12)
    {
        if (m_v12_wseq == 0xFFFFFFFFFFFFFFFFULL) return -1;
        DByte frag[16384 + 64];
        DInt32 fragLen = DTLS12::RecordSealEx(m_v12_cli_key, m_v12_keyLen, m_v12_cli_salt, m_v12_wseq,
                                              DTLS12_CT_APPDATA, 0x0303, data, size, frag);
        if (fragLen < 0) return -1;
        m_v12_wseq++;
        DByte hdr[kRecHdr];
        hdr[0] = DTLS12_CT_APPDATA;
        hdr[1] = kRecVer1;
        hdr[2] = kRecVer2;
        hdr[3] = (DByte)((fragLen >> 8) & 0xFF);
        hdr[4] = (DByte)(fragLen & 0xFF);
        if (m_tcp->CoWrite(hdr, kRecHdr) != kRecHdr) return -1;
        if (m_tcp->CoWrite(frag, fragLen) != fragLen) return -1;
        return size;
    }

    // 加密 (client_app_key/iv, seq=m_client_app_seq++, content_type=23).
    // 输出 record = plaintext + 1 byte 内 ct + 16 byte tag + 5 byte hdr ≤
    // 16384 + 22 byte. 预留 256 安全冗余.
    DByte rec[16384 + 256];
    DInt32 rec_len = 0;
    if (!_RecEncrypt(m_client_app_key, m_client_app_iv, m_client_app_seq, DTLS13_CT_APPDATA, data, size, rec,
                     &rec_len))
    {
        return -1;
    }
    m_client_app_seq++;

    if (m_tcp->CoWrite(rec, rec_len) != rec_len) return -1;
    return size;
}


DVoid DAsyncSSLClient::Close()
{
    DBool wasClosed = m_closed;
    m_closed = true;
    if (m_tcp != NULL)
    {
        if (m_handshaked && !wasClosed)
        {
            DByte a[2] = { (DByte)DTLS13_ALERT_WARNING, (DByte)DTLS13_AD_CLOSE_NOTIFY };
            if (m_isV12)
            {
                DByte rec[64];
                DInt32 fragLen = (m_v12_wseq != 0xFFFFFFFFFFFFFFFFULL)
                                     ? DTLS12::RecordSealEx(m_v12_cli_key, m_v12_keyLen, m_v12_cli_salt, m_v12_wseq,
                                                            DTLS13_CT_ALERT, 0x0303, a, 2, rec + kRecHdr)
                                     : -1;
                if (fragLen > 0)
                {
                    m_v12_wseq++;
                    rec[0] = DTLS13_CT_ALERT;
                    rec[1] = kRecVer1;
                    rec[2] = kRecVer2;
                    rec[3] = (DByte)((fragLen >> 8) & 0xFF);
                    rec[4] = (DByte)(fragLen & 0xFF);
                    m_tcp->Write(rec, kRecHdr + fragLen);
                }
            }
            else
            {
                DByte rec[64];
                DInt32 rec_len = 0;
                if (_RecEncrypt(m_client_app_key, m_client_app_iv, m_client_app_seq, DTLS13_CT_ALERT, a, 2, rec,
                                &rec_len))
                {
                    m_client_app_seq++;
                    m_tcp->Write(rec, rec_len);
                }
            }
        }
        m_tcp->Close();
        delete m_tcp;
        m_tcp = NULL;
    }
    DSecureZero(m_resumptionMaster, sizeof(m_resumptionMaster));
    DSecureZero(m_offeredPskKey, sizeof(m_offeredPskKey));
    DSecureZero(m_x25519_sk, sizeof(m_x25519_sk));
    DSecureZero(m_p256_sk, sizeof(m_p256_sk));
    DSecureZero(m_p384_sk, sizeof(m_p384_sk));
    DSecureZero(m_sm2_sk, sizeof(m_sm2_sk));
    m_pqDkBuf.SecureWipe();
    m_pqShareBuf.SecureWipe();
    m_activePqGroup = 0;
    m_negotiatedGroup = 0;
    m_pqReady = false;
    m_usedPq = false;
    m_selectedAlpn = "";
    DSecureZero(m_client_hs_key, sizeof(m_client_hs_key));
    DSecureZero(m_client_hs_iv, sizeof(m_client_hs_iv));
    DSecureZero(m_server_hs_key, sizeof(m_server_hs_key));
    DSecureZero(m_server_hs_iv, sizeof(m_server_hs_iv));
    DSecureZero(m_client_hs_ts, sizeof(m_client_hs_ts));
    DSecureZero(m_server_hs_ts, sizeof(m_server_hs_ts));
    DSecureZero(m_handshake_secret, sizeof(m_handshake_secret));
    DSecureZero(m_client_app_ts, sizeof(m_client_app_ts));
    DSecureZero(m_server_app_ts, sizeof(m_server_app_ts));
    DSecureZero(m_client_app_key, sizeof(m_client_app_key));
    DSecureZero(m_client_app_iv, sizeof(m_client_app_iv));
    DSecureZero(m_server_app_key, sizeof(m_server_app_key));
    DSecureZero(m_server_app_iv, sizeof(m_server_app_iv));
    DSecureZero(m_v12_cli_key, sizeof(m_v12_cli_key));
    DSecureZero(m_v12_srv_key, sizeof(m_v12_srv_key));
    DSecureZero(m_v12_cli_salt, sizeof(m_v12_cli_salt));
    DSecureZero(m_v12_srv_salt, sizeof(m_v12_srv_salt));
    m_postHandshake.SecureWipe();
    m_plaintextBuf.SecureWipe();
    m_plaintextHead = 0;
    m_plaintextTail = 0;
    m_rxBuf.SecureWipe();
    m_rxSize = 0;
    _AsyncSslKuClear(this);
}
