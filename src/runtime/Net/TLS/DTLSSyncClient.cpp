//
//  DTLSSyncClient.cpp
//
//  同步阻塞式 TLS 1.3 / TLS 1.2 客户端实现 (Net/TLS 层)。
//

#include "DTLSSyncClient.h"
#include "Base/DIOErr.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Base/DTime.h"
#include "Codec/Serialize/DPEM.h"
#include "Crypt/Cipher/Asym/DASymCrypt.h"
#include "Crypt/Cipher/Asym/DRSAPKCS1.h"
#include "Crypt/ECC/DCurve25519.h"
#include "Crypt/ECC/DECP256.h"
#include "Crypt/ECC/DECP384.h"
#include "Crypt/ECC/DEd25519.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Misc/DSecureCompare.h"
#include "Net/TLS/DTLS12.h"
#include "Net/TLS/DTLS13CertVerify.h"
#include "Net/TLS/DTLS13Client.h"
#include "Net/TLS/DTLS13ClientAuth.h"
#include "Net/TLS/DTLS13Finished.h"
#include "Net/TLS/DTLS13KS.h"
#include "Net/TLS/DTLS13Rec.h"
#include "Net/TLS/DTLS13Wire.h"
#include "Net/TLS/DTLS13X509.h"


namespace
{

static const DInt32 kRecHdr = 5;
static const DInt32 kMaxPlainRec = 16384;
static const DInt32 kMaxCipherRec = 16384 + 256;
// RFC 8446 §5.5 AES-GCM confidentiality limit (2^23 records): rotate/fail before reaching nonce wear-out.
static const DUInt64 kAeadSoftLimit = (1ULL << 23);
static const DInt32 kMaxKeyUpdates = 64;

// RFC 8446 §4.1.3 HelloRetryRequest magic random = SHA-256("HelloRetryRequest")
static const DByte kHrrRandom[32] = { 0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C,
                                      0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB,
                                      0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C };

struct _ShInspect13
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

static DBool _InspectServerHello13(const DByte* body, DInt32 bodyLen, _ShInspect13* out)
{
    if (body == nullptr || out == nullptr || bodyLen < 2 + 32 + 1 + 2 + 1) return false;
    DStdLib::memset(out, 0, sizeof(*out));
    DInt32 p = 0;
    out->legacyVer = (DUInt16)(((DUInt16)body[p] << 8) | body[p + 1]);
    p += 2;
    out->isHrr = (DStdLib::memcmp(body + p, kHrrRandom, 32) == 0);
    p += 32;
    DInt32 sidLen = body[p++];
    if (sidLen > 32 || p + sidLen + 3 > bodyLen) return false;
    p += sidLen;
    out->cipher = (DUInt16)(((DUInt16)body[p] << 8) | body[p + 1]);
    p += 2;
    if (body[p++] != 0) return false;
    if (p == bodyLen) return true;  // TLS 1.2 ServerHello without extensions
    if (p + 2 > bodyLen) return false;
    DInt32 extTotal = ((DInt32)body[p] << 8) | body[p + 1];
    p += 2;
    if (p + extTotal != bodyLen) return false;
    while (p < bodyLen)
    {
        if (p + 4 > bodyLen) return false;
        DUInt16 extType = (DUInt16)(((DUInt16)body[p] << 8) | body[p + 1]);
        DInt32 extLen = ((DInt32)body[p + 2] << 8) | body[p + 3];
        p += 4;
        if (p + extLen > bodyLen) return false;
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
        else if (extType == 44)  // RFC 8446 §4.2.2 cookie extension
        {
            if (extLen < 3) return false;
            DInt32 clen = ((DInt32)body[p] << 8) | body[p + 1];
            if (clen <= 0 || 2 + clen != extLen) return false;
            out->cookie = body + p + 2;
            out->cookieLen = clen;
        }
        p += extLen;
    }
    return true;
}

struct _SyncTranscript
{
    DDigest_ctx ctx256;
    DDigest_sha512_ctx ctx384;
    DInt32 len;

    explicit _SyncTranscript(DInt32 hashLen)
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
        if (p == nullptr || n <= 0) return;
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
            for (DInt32 w = 0; w < 6; ++w)
            {
                DUInt64 v = ctx384.hash[w];
                for (DInt32 b = 0; b < 8; ++b)
                    out[w * 8 + b] = (DByte)((v >> ((7 - b) * 8)) & 0xFFu);
            }
        }
        else
        {
            DDigest::finalize_digest(&ctx256);
            DStdLib::memcpy(out, ctx256.hash, 32);
        }
    }
};

static DBool _FillRandom(DByte* out, DInt32 len)
{
    return DBaseAPI::SecureRandom(out, len);
}

static DVoid _UtcNow14(DByte out[14])
{
    DUInt64 fs = DTime::GetFSTimeStamp64_UTC();
    DUInt64 unixSec = (fs > 116444736000000000ULL) ? (fs - 116444736000000000ULL) / 10000000ULL : 0;
    dtm t;
    DStdLib::memset(&t, 0, sizeof(t));
    DTime::UnixTS2TM(unixSec, &t);
    DInt32 v[6] = { t.tm_year, t.tm_mon, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec };
    DInt32 w[6] = { 4, 2, 2, 2, 2, 2 };
    DInt32 pos = 0;
    for (DInt32 i = 0; i < 6; ++i)
    {
        DInt32 x = v[i];
        for (DInt32 k = w[i] - 1; k >= 0; --k)
        {
            out[pos + k] = (DByte)('0' + (x % 10));
            x /= 10;
        }
        pos += w[i];
    }
}

static DBool _LooksLikePem(const DByte* data, DInt32 len)
{
    if (data == nullptr || len < 10) return false;
    DInt32 limit = (len < 256) ? len : 256;
    for (DInt32 i = 0; i + 10 <= limit; ++i)
    {
        if (DStdLib::memcmp(data + i, "-----BEGIN", 10) == 0) return true;
    }
    return false;
}

static DBool _DecodePemCertChain(const DByte* data, DInt32 len, DBuffer& outConcatDer)
{
    outConcatDer = DBuffer();
    if (data == nullptr || len <= 0) return false;
    const DChar* p = (const DChar*)data;
    DInt32 pos = 0;
    DInt32 count = 0;
    DBuffer accum;
    static const char kBegin[] = "-----BEGIN CERTIFICATE-----";
    static const char kEnd[] = "-----END CERTIFICATE-----";
    const DInt32 beginLen = (DInt32)DStdLib::strlen(kBegin);
    const DInt32 endLen = (DInt32)DStdLib::strlen(kEnd);

    while (pos < len && count < 16)
    {
        DInt32 b = -1;
        for (DInt32 i = pos; i + beginLen <= len; ++i)
        {
            if (DStdLib::memcmp(p + i, kBegin, (DSizeT)beginLen) == 0)
            {
                b = i;
                break;
            }
        }
        if (b < 0) break;
        DInt32 e = -1;
        for (DInt32 i = b + beginLen; i + endLen <= len; ++i)
        {
            if (DStdLib::memcmp(p + i, kEnd, (DSizeT)endLen) == 0)
            {
                e = i + endLen;
                break;
            }
        }
        if (e < 0) return false;
        DInt32 blockLen = e - b;
        DBuffer oneDer((DUInt32)blockLen);
        if ((DInt32)oneDer.GetSize() < blockLen) return false;
        DInt32 dl = DPEM::Decode(p + b, blockLen, "CERTIFICATE", oneDer.GetBuf(), blockLen);
        if (dl <= 0) return false;
        DUInt32 oldSz = accum.GetSize();
        if (oldSz + (DUInt32)dl > 65536u) return false;
        DBuffer next(oldSz + (DUInt32)dl);
        if (next.GetSize() != oldSz + (DUInt32)dl) return false;
        if (oldSz > 0) DStdLib::memcpy(next.GetBuf(), accum.GetBuf(), oldSz);
        DStdLib::memcpy(next.GetBuf() + oldSz, oneDer.GetBuf(), (DSizeT)dl);
        accum = static_cast<DBuffer&&>(next);
        pos = e;
        ++count;
    }
    if (count == 0) return false;
    outConcatDer = static_cast<DBuffer&&>(accum);
    return true;
}

static DInt32 _CollectCerts13(const DByte* certBody, DInt32 certBodyLen, const DByte** certsOut, DInt32* lensOut,
                              DInt32 cap)
{
    if (certBody == nullptr || certBodyLen < 4 || cap <= 0) return -1;
    DInt32 p = 0;
    DInt32 ctxLen = certBody[p++];
    if (p + ctxLen + 3 > certBodyLen) return -1;
    p += ctxLen;
    DInt32 listLen = ((DInt32)certBody[p] << 16) | ((DInt32)certBody[p + 1] << 8) | certBody[p + 2];
    p += 3;
    DInt32 listEnd = p + listLen;
    if (listEnd > certBodyLen || listEnd != certBodyLen) return -1;
    DInt32 n = 0;
    while (p < listEnd)
    {
        if (p + 3 > listEnd || n >= cap) return -1;
        DInt32 clen = ((DInt32)certBody[p] << 16) | ((DInt32)certBody[p + 1] << 8) | certBody[p + 2];
        p += 3;
        if (clen <= 0 || p + clen > listEnd) return -1;
        certsOut[n] = certBody + p;
        lensOut[n] = clen;
        ++n;
        p += clen;
        if (p + 2 > listEnd) return -1;
        DInt32 extLen = ((DInt32)certBody[p] << 8) | certBody[p + 1];
        p += 2;
        if (p + extLen > listEnd) return -1;
        p += extLen;
    }
    return n;
}

static DInt32 _CollectCerts12(const DByte* certBody, DInt32 certBodyLen, const DByte** certsOut, DInt32* lensOut,
                              DInt32 cap)
{
    if (certBody == nullptr || certBodyLen < 3 || cap <= 0) return -1;
    DInt32 listLen = ((DInt32)certBody[0] << 16) | ((DInt32)certBody[1] << 8) | certBody[2];
    if (3 + listLen > certBodyLen || listLen <= 0) return -1;
    DInt32 p = 3;
    DInt32 end = 3 + listLen;
    DInt32 n = 0;
    while (p < end)
    {
        if (p + 3 > end || n >= cap) return -1;
        DInt32 clen = ((DInt32)certBody[p] << 16) | ((DInt32)certBody[p + 1] << 8) | certBody[p + 2];
        p += 3;
        if (clen <= 0 || p + clen > end) return -1;
        certsOut[n] = certBody + p;
        lensOut[n] = clen;
        ++n;
        p += clen;
    }
    return n;
}

static DBool _EnsureBufCap(DBuffer& buf, DInt32 need)
{
    if ((DInt32)buf.GetSize() >= need) return true;
    DInt32 nextCap = (DInt32)buf.GetSize();
    if (nextCap < 2048) nextCap = 2048;
    while (nextCap < need)
    {
        if (nextCap > 0x3FFFFFFF)
        {
            nextCap = need;
            break;
        }
        nextCap *= 2;
    }
    DBuffer nb((DUInt32)nextCap);
    if ((DInt32)nb.GetSize() < need) return false;
    if (buf.GetSize() > 0) DStdLib::memcpy(nb.GetBuf(), buf.GetBuf(), buf.GetSize());
    buf.SecureWipe();
    buf = static_cast<DBuffer&&>(nb);
    return true;
}

}  // namespace


// ============================================================================
// DTLSClientConfig
// ============================================================================

DTLSClientConfig::DTLSClientConfig()
    : enabled(false), verifyPeer(true), useSystemRoots(true), startTls(true), enablePostQuantum(true)
{
}

DTLSClientConfig::~DTLSClientConfig()
{
    clientKey.SecureWipe();
}

DVoid DTLSClientConfig::Reset()
{
    enabled = false;
    verifyPeer = true;
    useSystemRoots = true;
    startTls = true;
    enablePostQuantum = true;
    sniHost = DStringA();
    caCerts = DBuffer();
    clientCert = DBuffer();
    clientKey.SecureWipe();
    clientKey = DBuffer();
    alpn = DStringA();
}

DTLSClientConfig DTLSClientConfig::Enabled(const char* caPemOrNull, DBool verify, const char* sni)
{
    DTLSClientConfig cfg;
    cfg.enabled = true;
    cfg.verifyPeer = verify;
    cfg.useSystemRoots = true;
    if (caPemOrNull != nullptr && caPemOrNull[0] != '\0')
    {
        DUInt32 len = (DUInt32)DStdLib::strlen(caPemOrNull);
        cfg.caCerts = DBuffer((const DByte*)caPemOrNull, len);
    }
    if (sni != nullptr && sni[0] != '\0')
    {
        cfg.sniHost = sni;
    }
    return cfg;
}

DTLSClientConfig DTLSClientConfig::EnabledWithCA(const DByte* caData, DUInt32 caLen, DBool verify, const char* sni)
{
    DTLSClientConfig cfg;
    cfg.enabled = true;
    cfg.verifyPeer = verify;
    cfg.useSystemRoots = true;
    if (caData != nullptr && caLen > 0)
    {
        cfg.caCerts = DBuffer(caData, caLen);
    }
    if (sni != nullptr && sni[0] != '\0')
    {
        cfg.sniHost = sni;
    }
    return cfg;
}


// ============================================================================
// DTLSSyncClient
// ============================================================================

DTLSSyncClient::DTLSSyncClient()
    : m_hasCustomCa(false),
      m_hasClientCert(false),
      m_credsPrepared(false),
      m_credsValid(true),
      m_sock(DBadSocket),
      m_handshaked(false),
      m_isV12(false),
      m_v13Selected(false),
      m_allowFallback12(false),
      m_cipher(0),
      m_hashLen(32),
      m_keyLen(16),
      m_keyUpdateCount(0),
      m_clientAppSeq(0),
      m_serverAppSeq(0),
      m_v12KeyLen(16),
      m_v12WSeq(0),
      m_v12RSeq(0),
      m_rxSize(0),
      m_plainHead(0),
      m_plainTail(0),
      m_postHsLen(0)
{
    DStdLib::memset(m_clientAppTs, 0, sizeof(m_clientAppTs));
    DStdLib::memset(m_serverAppTs, 0, sizeof(m_serverAppTs));
    DStdLib::memset(m_clientAppKey, 0, sizeof(m_clientAppKey));
    DStdLib::memset(m_clientAppIv, 0, sizeof(m_clientAppIv));
    DStdLib::memset(m_serverAppKey, 0, sizeof(m_serverAppKey));
    DStdLib::memset(m_serverAppIv, 0, sizeof(m_serverAppIv));
    DStdLib::memset(m_v12CliKey, 0, sizeof(m_v12CliKey));
    DStdLib::memset(m_v12SrvKey, 0, sizeof(m_v12SrvKey));
    DStdLib::memset(m_v12CliSalt, 0, sizeof(m_v12CliSalt));
    DStdLib::memset(m_v12SrvSalt, 0, sizeof(m_v12SrvSalt));
}

DTLSSyncClient::~DTLSSyncClient()
{
    _WipeSessionState();
    m_clientKey.Clear();
    m_clientCertDer.SecureWipe();
    m_cfg.clientKey.SecureWipe();
}

DVoid DTLSSyncClient::SetConfig(const DTLSClientConfig& cfg)
{
    m_cfg.clientKey.SecureWipe();
    m_cfg = cfg;
    m_caStore.Clear();
    m_hasCustomCa = false;
    m_hasClientCert = false;
    m_clientCertDer.SecureWipe();
    m_clientCertDer = DBuffer();
    m_clientKey.Clear();
    m_credsPrepared = false;
    m_credsValid = true;
    m_credsError = DStringA();
    m_allowFallback12 = false;
}

const char* DTLSSyncClient::GetTlsVersionName() const
{
    if (!m_handshaked) return "";
    return m_isV12 ? "TLS 1.2" : "TLS 1.3";
}

DBool DTLSSyncClient::_PrepareCredentials()
{
    if (m_credsPrepared)
    {
        if (!m_credsValid) m_lastError = m_credsError;
        return m_credsValid;
    }
    m_credsPrepared = true;
    m_credsValid = false;
    m_credsError = DStringA();
    m_caStore.Clear();
    m_hasCustomCa = false;
    m_hasClientCert = false;
    m_clientCertDer.SecureWipe();
    m_clientCertDer = DBuffer();
    m_clientKey.Clear();

    // 1) Custom CA certificates (PEM bundle or single DER)
    if (m_cfg.caCerts.GetSize() > 0)
    {
        const DByte* p = m_cfg.caCerts.GetBuf();
        DInt32 len = (DInt32)m_cfg.caCerts.GetSize();
        if (_LooksLikePem(p, len))
        {
            DInt32 added = 0;
            if (!m_caStore.LoadFromPEMBundle((const DChar*)p, len, &added) || added <= 0)
            {
                m_credsError = "invalid custom CA PEM";
                m_lastError = m_credsError;
                return false;
            }
        }
        else
        {
            DTLS13X509::DTLS13PubKeyDesc desc;
            if (!DTLS13X509::ExtractPubKeyDesc(p, len, &desc) || !m_caStore.AddDesc(desc))
            {
                m_credsError = "invalid custom CA DER";
                m_lastError = m_credsError;
                return false;
            }
        }
        m_hasCustomCa = true;
    }

    // 2) Optional mTLS client cert + private key
    if (m_cfg.clientCert.GetSize() > 0 || m_cfg.clientKey.GetSize() > 0)
    {
        if (m_cfg.clientCert.GetSize() == 0 || m_cfg.clientKey.GetSize() == 0)
        {
            m_credsError = "mTLS requires both clientCert and clientKey";
            m_lastError = m_credsError;
            return false;
        }
        if (!DTLS13PrivKey::Parse(m_cfg.clientKey.GetBuf(), (DInt32)m_cfg.clientKey.GetSize(), &m_clientKey))
        {
            m_credsError = "invalid mTLS client private key";
            m_lastError = m_credsError;
            return false;
        }
        DBuffer rawDer;
        if (_LooksLikePem(m_cfg.clientCert.GetBuf(), (DInt32)m_cfg.clientCert.GetSize()))
        {
            if (!_DecodePemCertChain(m_cfg.clientCert.GetBuf(), (DInt32)m_cfg.clientCert.GetSize(), rawDer))
            {
                m_clientKey.Clear();
                m_credsError = "invalid mTLS client certificate PEM";
                m_lastError = m_credsError;
                return false;
            }
        }
        else
        {
            rawDer = m_cfg.clientCert;
        }
        if (!DTLS13ClientAuth::NormalizeCertificateChain(rawDer.GetBuf(), (DInt32)rawDer.GetSize(), &m_clientKey,
                                                         m_clientCertDer))
        {
            m_clientKey.Clear();
            m_credsError = "invalid mTLS client certificate chain";
            m_lastError = m_credsError;
            return false;
        }
        m_hasClientCert = true;
    }

    m_credsValid = true;
    return true;
}

DVoid DTLSSyncClient::_WipeSessionState()
{
    m_sock = DBadSocket;
    m_handshaked = false;
    m_isV12 = false;
    m_cipher = 0;
    m_hashLen = 32;
    m_keyLen = 16;
    m_keyUpdateCount = 0;
    m_clientAppSeq = 0;
    m_serverAppSeq = 0;
    m_v12KeyLen = 16;
    m_v12WSeq = 0;
    m_v12RSeq = 0;
    m_rxSize = 0;
    m_plainHead = 0;
    m_plainTail = 0;
    m_postHsLen = 0;

    DSecureZero(m_clientAppTs, sizeof(m_clientAppTs));
    DSecureZero(m_serverAppTs, sizeof(m_serverAppTs));
    DSecureZero(m_clientAppKey, sizeof(m_clientAppKey));
    DSecureZero(m_clientAppIv, sizeof(m_clientAppIv));
    DSecureZero(m_serverAppKey, sizeof(m_serverAppKey));
    DSecureZero(m_serverAppIv, sizeof(m_serverAppIv));
    DSecureZero(m_v12CliKey, sizeof(m_v12CliKey));
    DSecureZero(m_v12SrvKey, sizeof(m_v12SrvKey));
    DSecureZero(m_v12CliSalt, sizeof(m_v12CliSalt));
    DSecureZero(m_v12SrvSalt, sizeof(m_v12SrvSalt));

    m_rxBuf.SecureWipe();
    m_rxBuf = DBuffer();
    m_plainBuf.SecureWipe();
    m_plainBuf = DBuffer();
    m_postHsBuf.SecureWipe();
    m_postHsBuf = DBuffer();
}

DBool DTLSSyncClient::_SendRawAll(const DByte* data, DInt32 len)
{
    if (m_sock == DBadSocket || data == nullptr || len <= 0) return false;
    DInt32 off = 0;
    while (off < len)
    {
        DInt32 n = DNetAPI::Send(m_sock, data + off, (DUInt32)(len - off));
        if (n < 0)
        {
            if (DIOErrFromLast() == D_IOERR_INTR) continue;
            return false;
        }
        if (n == 0) return false;
        off += n;
    }
    return true;
}

// Accumulate at least wantBytes into m_rxBuf[0..m_rxSize).
// Returns:
//   1                : m_rxSize >= wantBytes
//   0                : clean peer EOF before ANY byte of current record was read (m_rxSize == 0)
//   D_IOERR_TIMEDOUT : SO_RCVTIMEO expired (partial bytes kept safely in m_rxBuf!)
//   other <0         : fatal socket/TLS error
DInt32 DTLSSyncClient::_AccumSocket(DInt32 wantBytes)
{
    if (m_rxSize >= wantBytes) return 1;
    if (m_sock == DBadSocket || wantBytes <= 0 || wantBytes > kRecHdr + kMaxCipherRec + 256)
    {
        return D_IOERR_TLS;
    }
    if (!_EnsureBufCap(m_rxBuf, wantBytes)) return D_IOERR_NOMEM;
    while (m_rxSize < wantBytes)
    {
        DInt32 cap = (DInt32)m_rxBuf.GetSize() - m_rxSize;
        if (cap > 32768) cap = 32768;
        DInt32 n = DNetAPI::Recv(m_sock, m_rxBuf.GetBuf() + m_rxSize, (DUInt32)cap);
        if (n > 0)
        {
            m_rxSize += n;
            continue;
        }
        if (n == 0)
        {
            return (m_rxSize == 0) ? 0 : D_IOERR_TLS;
        }
        DInt32 err = DIOErrFromLast();
        if (err == D_IOERR_INTR) continue;
        if (err == D_IOERR_TIMEDOUT || err == D_IOERR_AGAIN) return D_IOERR_TIMEDOUT;
        return (err < 0) ? err : D_IOERR_UNKNOWN;
    }
    return 1;
}

DVoid DTLSSyncClient::_ConsumeRx(DInt32 n)
{
    if (n <= 0) return;
    if (n >= m_rxSize)
    {
        m_rxSize = 0;
        return;
    }
    DInt32 rem = m_rxSize - n;
    DStdLib::memmove(m_rxBuf.GetBuf(), m_rxBuf.GetBuf() + n, (DSizeT)rem);
    m_rxSize = rem;
}

DBool DTLSSyncClient::_RecEncrypt13(const DByte* key, const DByte* iv, DUInt64 seq, DByte contentType, const DByte* pt,
                                    DInt32 ptLen, DByte* recOut, DInt32* recLenOut)
{
    if (m_cipher == DTLS13_CS_CHACHA20_POLY1305_SHA256)
    {
        return DTLS13Rec::Encrypt_ChaCha20_Poly1305(key, iv, seq, contentType, pt, ptLen, recOut, recLenOut);
    }
    if (m_cipher == DTLS13_CS_AES_256_GCM_SHA384)
    {
        return DTLS13Rec::Encrypt_AES256_GCM(key, iv, seq, contentType, pt, ptLen, recOut, recLenOut);
    }
    return DTLS13Rec::Encrypt_AES128_GCM(key, iv, seq, contentType, pt, ptLen, recOut, recLenOut);
}

DBool DTLSSyncClient::_RecDecrypt13(const DByte* key, const DByte* iv, DUInt64 seq, const DByte* rec, DInt32 recLen,
                                    DByte* ptOut, DInt32* ptLenOut, DByte* ctOut)
{
    if (m_cipher == DTLS13_CS_CHACHA20_POLY1305_SHA256)
    {
        return DTLS13Rec::Decrypt_ChaCha20_Poly1305(key, iv, seq, rec, recLen, ptOut, ptLenOut, ctOut);
    }
    if (m_cipher == DTLS13_CS_AES_256_GCM_SHA384)
    {
        return DTLS13Rec::Decrypt_AES256_GCM(key, iv, seq, rec, recLen, ptOut, ptLenOut, ctOut);
    }
    return DTLS13Rec::Decrypt_AES128_GCM(key, iv, seq, rec, recLen, ptOut, ptLenOut, ctOut);
}

DBool DTLSSyncClient::_SendRecord13(const DByte* key, const DByte* iv, DUInt64* seq, DByte contentType, const DByte* pt,
                                    DInt32 ptLen)
{
    if (seq == nullptr || *seq == 0xFFFFFFFFFFFFFFFFULL) return false;
    if (ptLen < 0 || ptLen > kMaxPlainRec) return false;
    DBuffer rec((DUInt32)(ptLen + 64));
    if ((DInt32)rec.GetSize() < ptLen + 64) return false;
    DInt32 recLen = 0;
    if (!_RecEncrypt13(key, iv, *seq, contentType, pt, ptLen, rec.GetBuf(), &recLen))
    {
        rec.SecureWipe();
        return false;
    }
    DBool ok = _SendRawAll(rec.GetBuf(), recLen);
    rec.SecureWipe();
    if (ok) (*seq)++;
    return ok;
}

DBool DTLSSyncClient::_SendPlainRecord12(DByte type, const DByte* data, DInt32 len)
{
    if (len < 0 || len > kMaxPlainRec + 1024) return false;
    DByte hdr[5] = { type, 0x03, 0x03, (DByte)((len >> 8) & 0xFF), (DByte)(len & 0xFF) };
    if (!_SendRawAll(hdr, 5)) return false;
    if (len > 0 && !_SendRawAll(data, len)) return false;
    return true;
}

DBool DTLSSyncClient::_RecvRecord12(DByte* typeOut, DByte* out, DInt32 outCap, DInt32* outLen)
{
    if (_AccumSocket(kRecHdr) != 1) return false;
    const DByte* h = m_rxBuf.GetBuf();
    DByte rtype = h[0];
    DInt32 blen = ((DInt32)h[3] << 8) | h[4];
    if (blen < 0 || blen > kMaxCipherRec || blen > outCap) return false;
    if (_AccumSocket(kRecHdr + blen) != 1) return false;
    if (blen > 0) DStdLib::memcpy(out, m_rxBuf.GetBuf() + kRecHdr, (DSizeT)blen);
    _ConsumeRx(kRecHdr + blen);
    *typeOut = rtype;
    *outLen = blen;
    return true;
}

DBool DTLSSyncClient::_VerifyServerChain(const DByte* const* certs, const DInt32* lens, DInt32 nCerts, const char* host)
{
    if (nCerts <= 0 || certs == nullptr || lens == nullptr)
    {
        m_lastError = "tls empty server certificate chain";
        return false;
    }
    if (!m_cfg.verifyPeer) return true;

    if (host == nullptr || host[0] == '\0')
    {
        m_lastError = "tls missing hostname for certificate verification";
        return false;
    }
    DInt32 hnLen = (DInt32)DStdLib::strlen(host);
    if (!DTLS13X509::VerifyHostname(certs[0], lens[0], (const DByte*)host, hnLen))
    {
        m_lastError = "tls certificate hostname mismatch";
        return false;
    }
    DByte now14[14];
    _UtcNow14(now14);
    if (!DTLS13X509::IsValidAt(certs[0], lens[0], now14))
    {
        m_lastError = "tls certificate expired or not yet valid";
        return false;
    }

    if (m_hasCustomCa)
    {
        if (!m_caStore.ValidateChain(certs, lens, nCerts, (const DByte*)host, hnLen, now14))
        {
            m_lastError = "tls certificate chain not trusted by configured CA";
            return false;
        }
        return true;
    }

    if (m_cfg.useSystemRoots)
    {
        DInt32 r = DBaseAPI::VerifySystemCertChain(certs, lens, nCerts, host);
        if (r > 0) return true;
        if (r == 0)
        {
            m_lastError = "tls certificate rejected by OS trust store";
            return false;
        }
        const DTLS13TrustStore* sys = DTLS13TrustStore::System();
        if (sys != nullptr && sys->GetCount() > 0 &&
            sys->ValidateChain(certs, lens, nCerts, (const DByte*)host, hnLen, now14))
        {
            return true;
        }
        m_lastError = "tls certificate chain not trusted by system roots";
        return false;
    }

    // verifyPeer=true with neither custom CA nor system roots -> fail closed
    m_lastError = "tls no trust anchor configured";
    return false;
}

DBool DTLSSyncClient::_VerifyCert13(const DByte* ch, DInt32 chLen, const DByte* sh, DInt32 shLen, const DByte* ee,
                                    DInt32 eeLen, const DByte* cr, DInt32 crLen, const DByte* certMsg,
                                    DInt32 certMsgLen, const DByte* cvMsg, DInt32 cvMsgLen, const char* host)
{
    if (certMsg == nullptr || certMsgLen <= 4 || cvMsg == nullptr || cvMsgLen <= 4)
    {
        m_lastError = "tls missing server Certificate or CertificateVerify";
        return false;
    }

    const DByte* certs[16];
    DInt32 lens[16];
    DInt32 nCerts = _CollectCerts13(certMsg + 4, certMsgLen - 4, certs, lens, 16);
    if (nCerts <= 0)
    {
        m_lastError = "tls malformed server Certificate message";
        return false;
    }
    const DByte* leaf = certs[0];
    DInt32 leafLen = lens[0];

    DUInt16 sigAlg = 0;
    const DByte* sig = nullptr;
    DInt32 sigLen = 0;
    if (!DTLS13CertVerify::ParseCertificateVerifyBody(cvMsg + 4, cvMsgLen - 4, &sigAlg, &sig, &sigLen))
    {
        m_lastError = "tls malformed CertificateVerify";
        return false;
    }

    DByte tHashCert[48];
    {
        _SyncTranscript ts(m_hashLen);
        ts.Add(ch, chLen);
        ts.Add(sh, shLen);
        ts.Add(ee, eeLen);
        if (cr != nullptr && crLen > 0) ts.Add(cr, crLen);
        ts.Add(certMsg, certMsgLen);
        ts.Finish(tHashCert);
    }

    // Always verify proof-of-possession signature (even when verifyPeer=false).
    DTLS13X509::DTLS13PubKeyDesc desc;
    if (!DTLS13X509::ExtractPubKeyDesc(leaf, leafLen, &desc))
    {
        m_lastError = "tls unsupported leaf public key";
        return false;
    }

    DBool sigOk = false;
    if (sigAlg == DTLS13_SIG_ED25519)
    {
        DByte pk[32];
        if (desc.alg == 0 && sigLen == 64 && DTLS13X509::ExtractEd25519PubKeyFromCert(leaf, leafLen, pk))
        {
            sigOk = DTLS13CertVerify::Verify_Ed25519(pk, tHashCert, sig, m_hashLen);
        }
    }
    else if (sigAlg == DTLS13_SIG_ECDSA_SECP256R1_SHA256)
    {
        DByte pk[64];
        if (desc.alg == 1 && DTLS13X509::ExtractEcdsaP256PubKeyFromCert(leaf, leafLen, pk))
        {
            sigOk = DTLS13CertVerify::Verify_ECDSA_secp256r1_SHA256(pk, tHashCert, sig, sigLen, m_hashLen);
        }
    }
    else if (sigAlg == DTLS13_SIG_ECDSA_SECP384R1_SHA384)
    {
        DByte pk[96];
        if (desc.alg == 3 && DTLS13X509::ExtractEcdsaP384PubKeyFromCert(leaf, leafLen, pk))
        {
            sigOk = DTLS13CertVerify::Verify_ECDSA_secp384r1_SHA384(pk, tHashCert, sig, sigLen, m_hashLen);
        }
    }
    else if (sigAlg == DTLS13_SIG_ECDSA_SECP521R1_SHA512)
    {
        DByte pk[132];
        if (desc.alg == 4 && DTLS13X509::ExtractEcdsaP521PubKeyFromCert(leaf, leafLen, pk))
        {
            sigOk = DTLS13CertVerify::Verify_ECDSA_secp521r1_SHA512(pk, tHashCert, sig, sigLen, m_hashLen);
        }
    }
    else if (sigAlg == DTLS13_SIG_RSA_PSS_RSAE_SHA256 || sigAlg == DTLS13_SIG_RSA_PSS_RSAE_SHA384 ||
             sigAlg == DTLS13_SIG_RSA_PSS_RSAE_SHA512)
    {
        DByte rsaN[512], rsaE[16];
        DInt32 nLen = 0, eLen = 0;
        if (desc.alg == 2 &&
            DTLS13X509::ExtractRSAPubKeyFromCert(leaf, leafLen, rsaN, (DInt32)sizeof(rsaN), &nLen, rsaE,
                                                 (DInt32)sizeof(rsaE), &eLen) &&
            DTLS13X509::IsRSAModulusAtLeast2048Bits(rsaN, nLen))
        {
            if (sigAlg == DTLS13_SIG_RSA_PSS_RSAE_SHA256)
                sigOk = DTLS13CertVerify::Verify_RSA_PSS_RSAE_SHA256(rsaN, nLen, rsaE, eLen, tHashCert, sig, sigLen,
                                                                     m_hashLen);
            else if (sigAlg == DTLS13_SIG_RSA_PSS_RSAE_SHA384)
                sigOk = DTLS13CertVerify::Verify_RSA_PSS_RSAE_SHA384(rsaN, nLen, rsaE, eLen, tHashCert, sig, sigLen,
                                                                     m_hashLen);
            else
                sigOk = DTLS13CertVerify::Verify_RSA_PSS_RSAE_SHA512(rsaN, nLen, rsaE, eLen, tHashCert, sig, sigLen,
                                                                     m_hashLen);
        }
    }
    if (!sigOk)
    {
        m_lastError = "tls CertificateVerify signature verification failed";
        return false;
    }

    return _VerifyServerChain(certs, lens, nCerts, host);
}

DBool DTLSSyncClient::Handshake(DSocket sock, const char* defaultHost)
{
    _WipeSessionState();
    m_v13Selected = false;
    m_allowFallback12 = false;
    m_lastError = DStringA();
    if (sock == DBadSocket)
    {
        m_lastError = "tls invalid socket";
        return false;
    }
    if (!_PrepareCredentials()) return false;
    m_sock = sock;

    const char* effectiveHost = (m_cfg.sniHost.GetDataLength() > 0) ? m_cfg.sniHost.GetStr() : defaultHost;
    // RFC 6066 §3: SNI host_name MUST NOT be a literal IP address.
    const char* sniArg = nullptr;
    if (effectiveHost != nullptr && effectiveHost[0] != '\0')
    {
        DByte tmpIp[16];
        DInt32 tmpIpLen = 0;
        if (!DTLS13X509::ParseIPLiteral((const DByte*)effectiveHost, (DInt32)DStdLib::strlen(effectiveHost), tmpIp,
                                        &tmpIpLen))
        {
            sniArg = effectiveHost;
        }
    }

    // 1) Ephemeral key shares (X25519 + P-256 + optional X25519MLKEM768) + ClientHello
    DByte x25519Sk[32], p256Sk[32], clientRandom[32];
    DBuffer mlkemDkBuf;
    DBuffer hybridShareBuf;
    DBool pqReady = false;
    struct _HsKeyGuard
    {
        DByte* a;
        DByte* b;
        DByte* c;
        DBuffer* d;
        DBuffer* e;
        ~_HsKeyGuard()
        {
            DSecureZero(a, 32);
            DSecureZero(b, 32);
            DSecureZero(c, 32);
            if (d) d->SecureWipe();
            if (e) e->SecureWipe();
        }
    } keyGuard = { x25519Sk, p256Sk, clientRandom, &mlkemDkBuf, &hybridShareBuf };
    (DVoid) keyGuard;

    if (!_FillRandom(x25519Sk, 32) || !_FillRandom(p256Sk, 32) || !_FillRandom(clientRandom, 32))
    {
        m_lastError = "tls CSPRNG failed";
        _WipeSessionState();
        return false;
    }
    if (m_cfg.enablePostQuantum)
    {
        mlkemDkBuf = DBuffer((DUInt32)DMLKEM768_DK_SIZE);
        hybridShareBuf = DBuffer((DUInt32)DTLS13_HYBRID_CLIENT_SHARE_SIZE);
        DByte pqRand[64];
        if (mlkemDkBuf.GetSize() == (DUInt32)DMLKEM768_DK_SIZE &&
            hybridShareBuf.GetSize() == (DUInt32)DTLS13_HYBRID_CLIENT_SHARE_SIZE && _FillRandom(pqRand, 64))
        {
            DBool okPq = DTLS13Hybrid::BuildClientShare(x25519Sk, pqRand, pqRand + 32, hybridShareBuf.GetBuf(),
                                                        mlkemDkBuf.GetBuf());
            DSecureZero(pqRand, sizeof(pqRand));
            if (okPq) pqReady = true;
        }
        else
        {
            DSecureZero(pqRand, sizeof(pqRand));
        }
    }

    DByte alpnExt[280];
    DInt32 alpnExtLen = 0;
    if (m_cfg.alpn.GetDataLength() > 0 && m_cfg.alpn.GetDataLength() <= 255)
    {
        const DByte* pList[1] = { (const DByte*)m_cfg.alpn.GetStr() };
        DInt32 pLens[1] = { (DInt32)m_cfg.alpn.GetDataLength() };
        alpnExtLen = DTLS13Wire::BuildALPNExtension(pList, pLens, 1, alpnExt, (DInt32)sizeof(alpnExt));
        if (alpnExtLen < 0) alpnExtLen = 0;
    }

    DBuffer chBuf(4096);
    if (chBuf.GetSize() < 4096)
    {
        m_lastError = "tls OOM";
        _WipeSessionState();
        return false;
    }
    DInt32 chLen = DTLS13Client::BuildClientHelloAny(
        x25519Sk, p256Sk, clientRandom, chBuf.GetBuf(), (DInt32)chBuf.GetSize(), sniArg,
        alpnExtLen > 0 ? alpnExt : nullptr, alpnExtLen, nullptr, 0, pqReady ? hybridShareBuf.GetBuf() : nullptr);
    if (chLen <= 0)
    {
        m_lastError = "tls BuildClientHello failed";
        _WipeSessionState();
        return false;
    }

    // Wrap ClientHello in plaintext TLS record (legacy_record_version = 0x0301 per RFC 8446 §5.1)
    DByte chRecHdr[5] = { DTLS13_CT_HANDSHAKE, 0x03, 0x01, (DByte)((chLen >> 8) & 0xFF), (DByte)(chLen & 0xFF) };
    if (!_SendRawAll(chRecHdr, 5) || !_SendRawAll(chBuf.GetBuf(), chLen))
    {
        m_lastError = "tls send ClientHello failed";
        _WipeSessionState();
        return false;
    }

    // 2) Receive ServerHello (supports RFC 8446 §4.1.4 HelloRetryRequest, max 1 HRR)
    DBuffer shBuf(2048);
    DInt32 shLen = 0;
    DBool didHrr = false;
    DUInt16 hrrExpectedCipher = 0;
    DUInt16 hrrExpectedGroup = 0;
    for (DInt32 round = 0; round < 2; ++round)
    {
        shLen = 0;
        DInt32 shTarget = -1;
        DInt32 shNonProg = 0;
        for (DInt32 guard = 0; (shTarget < 0 || shLen < shTarget) && guard < 256; ++guard)
        {
            if (_AccumSocket(kRecHdr) != 1)
            {
                m_lastError = "tls recv ServerHello header failed";
                _WipeSessionState();
                return false;
            }
            const DByte* h = m_rxBuf.GetBuf();
            DByte rtype = h[0];
            DInt32 blen = ((DInt32)h[3] << 8) | h[4];
            if (blen <= 0 || blen > kMaxPlainRec)
            {
                m_lastError = "tls invalid ServerHello record length";
                _WipeSessionState();
                return false;
            }
            if (_AccumSocket(kRecHdr + blen) != 1)
            {
                m_lastError = "tls recv ServerHello body failed";
                _WipeSessionState();
                return false;
            }
            if (rtype == DTLS13_CT_CCS)
            {
                // RFC 8446 §5 middlebox compatibility: only exact 1-byte 0x01 CCS is valid during handshake.
                if (blen != 1 || m_rxBuf.GetBuf()[kRecHdr] != 0x01 || ++shNonProg > 4)
                {
                    m_lastError = "tls malformed CCS during ServerHello";
                    _WipeSessionState();
                    return false;
                }
                _ConsumeRx(kRecHdr + blen);
                continue;
            }
            if (rtype == DTLS13_CT_ALERT)
            {
                const DByte* ab = m_rxBuf.GetBuf() + kRecHdr;
                DByte lvl = (blen == 2) ? ab[0] : 0;
                DByte desc = (blen == 2) ? ab[1] : 0;
                DBool isWarn = (blen == 2 && lvl == 1 && desc != 0);
                _ConsumeRx(kRecHdr + blen);
                if (isWarn)
                {
                    if (++shNonProg > 16)
                    {
                        m_lastError = "tls excessive alerts before ServerHello";
                        _WipeSessionState();
                        return false;
                    }
                    continue;
                }
                // Only permit TLS 1.2 fallback on genuine version/suite rejection before TLS 1.3 is negotiated.
                if (!m_v13Selected && !didHrr && blen == 2 &&
                    (desc == DTLS13_AD_PROTOCOL_VERSION || desc == DTLS13_AD_HANDSHAKE_FAILURE))
                {
                    m_allowFallback12 = true;
                }
                m_lastError = "tls server alert before ServerHello";
                _WipeSessionState();
                return false;
            }
            if (rtype != DTLS13_CT_HANDSHAKE)
            {
                m_lastError = "tls unexpected record type during ServerHello";
                _WipeSessionState();
                return false;
            }
            if (shLen + blen > 65536 || !_EnsureBufCap(shBuf, shLen + blen))
            {
                m_lastError = "tls ServerHello too large";
                _WipeSessionState();
                return false;
            }
            DStdLib::memcpy(shBuf.GetBuf() + shLen, m_rxBuf.GetBuf() + kRecHdr, (DSizeT)blen);
            shLen += blen;
            _ConsumeRx(kRecHdr + blen);
            if (shTarget < 0 && shLen >= 4)
            {
                const DByte* s = shBuf.GetBuf();
                if (s[0] != DTLS13_HS_SERVER_HELLO)
                {
                    m_lastError = "tls expected ServerHello";
                    _WipeSessionState();
                    return false;
                }
                DInt32 mbody = ((DInt32)s[1] << 16) | ((DInt32)s[2] << 8) | s[3];
                if (mbody <= 0 || mbody > 65532)
                {
                    m_lastError = "tls malformed ServerHello";
                    _WipeSessionState();
                    return false;
                }
                shTarget = 4 + mbody;
            }
        }
        if (shTarget < 4 || shLen != shTarget)
        {
            m_lastError = "tls incomplete ServerHello";
            _WipeSessionState();
            return false;
        }

        _ShInspect13 shInfo;
        if (!_InspectServerHello13(shBuf.GetBuf() + 4, shLen - 4, &shInfo))
        {
            m_lastError = "tls malformed ServerHello body";
            _WipeSessionState();
            return false;
        }
        if (shInfo.hasSupportedVersions && shInfo.selectedVer == 0x0304)
        {
            // Latch TLS 1.3 immediately upon peer selecting 0x0304 (including HRR) to block downgrade fallback!
            m_v13Selected = true;
            m_allowFallback12 = false;
        }
        else if (!shInfo.isHrr && round == 0 && !m_v13Selected && shInfo.legacyVer == 0x0303 &&
                 (!shInfo.hasSupportedVersions || shInfo.selectedVer == 0x0303))
        {
            // Peer explicitly answered with TLS 1.2 ServerHello -> safe to retry with TLS 1.2 (+ FALLBACK_SCSV).
            m_allowFallback12 = true;
            m_lastError = "tls server selected TLS 1.2";
            _WipeSessionState();
            return false;
        }
        else
        {
            m_lastError = "tls unsupported ServerHello version";
            _WipeSessionState();
            return false;
        }

        if (!shInfo.isHrr)
        {
            if (didHrr)
            {
                if (shInfo.cipher != hrrExpectedCipher || (hrrExpectedGroup != 0 && shInfo.ksGroup != hrrExpectedGroup))
                {
                    m_lastError = "tls ServerHello mismatch after HelloRetryRequest";
                    _WipeSessionState();
                    return false;
                }
            }
            break;
        }

        // RFC 8446 §4.1.4: at most one HelloRetryRequest per handshake.
        if (round != 0)
        {
            m_lastError = "tls duplicate HelloRetryRequest";
            _WipeSessionState();
            return false;
        }
        if (shInfo.cipher != DTLS13_CS_AES_128_GCM_SHA256 && shInfo.cipher != DTLS13_CS_AES_256_GCM_SHA384 &&
            shInfo.cipher != DTLS13_CS_CHACHA20_POLY1305_SHA256)
        {
            m_lastError = "tls HRR unsupported cipher suite";
            _WipeSessionState();
            return false;
        }
        DInt32 hrrHashLen = (shInfo.cipher == DTLS13_CS_AES_256_GCM_SHA384) ? 48 : 32;
        if (shInfo.ksGroup != 0 && shInfo.ksGroup != DTLS13_GRP_X25519 && shInfo.ksGroup != DTLS13_GRP_SECP256R1 &&
            !(pqReady && shInfo.ksGroup == DTLS13_GRP_X25519MLKEM768))
        {
            m_lastError = "tls HRR requested unsupported key_share group";
            _WipeSessionState();
            return false;
        }

        // Build synthetic message_hash = [254, 0, 0, hrrHashLen] || Hash(CH1) per RFC 8446 §4.4.1
        DByte msgHash[4 + 48];
        msgHash[0] = 254;
        msgHash[1] = 0;
        msgHash[2] = 0;
        msgHash[3] = (DByte)hrrHashLen;
        {
            _SyncTranscript t1(hrrHashLen);
            t1.Add(chBuf.GetBuf(), chLen);
            t1.Finish(msgHash + 4);
        }

        // Assemble extra_exts for CH2: optional ALPN + optional HRR cookie extension (type 44)
        DInt32 cookieExtLen = (shInfo.cookieLen > 0) ? (4 + 2 + shInfo.cookieLen) : 0;
        DInt32 extra2Len = alpnExtLen + cookieExtLen;
        DBuffer extra2Buf((DUInt32)(extra2Len > 0 ? extra2Len : 1));
        if (extra2Len > 0)
        {
            if ((DInt32)extra2Buf.GetSize() < extra2Len)
            {
                m_lastError = "tls OOM";
                _WipeSessionState();
                return false;
            }
            DInt32 ep = 0;
            if (alpnExtLen > 0)
            {
                DStdLib::memcpy(extra2Buf.GetBuf(), alpnExt, (DSizeT)alpnExtLen);
                ep += alpnExtLen;
            }
            if (shInfo.cookieLen > 0)
            {
                DByte* cp = extra2Buf.GetBuf() + ep;
                cp[0] = 0x00;
                cp[1] = 0x2C;  // extension type 44 = cookie
                DInt32 dataLen = 2 + shInfo.cookieLen;
                cp[2] = (DByte)((dataLen >> 8) & 0xFF);
                cp[3] = (DByte)(dataLen & 0xFF);
                cp[4] = (DByte)((shInfo.cookieLen >> 8) & 0xFF);
                cp[5] = (DByte)(shInfo.cookieLen & 0xFF);
                DStdLib::memcpy(cp + 6, shInfo.cookie, (DSizeT)shInfo.cookieLen);
            }
        }

        // Build ClientHello2: single requested key_share if HRR specified one, or same shares + cookie if cookie-only
        DBuffer ch2Buf((DUInt32)(4096 + cookieExtLen));
        if ((DInt32)ch2Buf.GetSize() < 4096 + cookieExtLen)
        {
            m_lastError = "tls OOM";
            _WipeSessionState();
            return false;
        }
        DInt32 ch2Len = -1;
        if (shInfo.ksGroup == 0)
        {
            ch2Len = DTLS13Client::BuildClientHelloAny(x25519Sk, p256Sk, clientRandom, ch2Buf.GetBuf(),
                                                       (DInt32)ch2Buf.GetSize(), sniArg,
                                                       extra2Len > 0 ? extra2Buf.GetBuf() : nullptr, extra2Len, nullptr,
                                                       0, pqReady ? hybridShareBuf.GetBuf() : nullptr);
        }
        else
        {
            DByte x25519Pk[32];
            DByte p256Pk64[64];
            DByte p256Point[65];
            const DByte* sharePtr = nullptr;
            DInt32 shareLen = 0;
            if (shInfo.ksGroup == DTLS13_GRP_X25519)
            {
                DCurve25519::DerivePublicKey(x25519Sk, x25519Pk);
                sharePtr = x25519Pk;
                shareLen = 32;
            }
            else if (shInfo.ksGroup == DTLS13_GRP_SECP256R1)
            {
                if (!DECP256::DerivePublicKey(p256Sk, p256Pk64))
                {
                    m_lastError = "tls HRR P-256 key derive failed";
                    _WipeSessionState();
                    return false;
                }
                p256Point[0] = 0x04;
                DStdLib::memcpy(p256Point + 1, p256Pk64, 64);
                sharePtr = p256Point;
                shareLen = 65;
            }
            else
            {
                sharePtr = hybridShareBuf.GetBuf();
                shareLen = DTLS13_HYBRID_CLIENT_SHARE_SIZE;
            }
            static const DUInt16 kDefSuites[3] = { DTLS13_CS_AES_128_GCM_SHA256, DTLS13_CS_AES_256_GCM_SHA384,
                                                   DTLS13_CS_CHACHA20_POLY1305_SHA256 };
            static const DUInt16 kSigAlgs[7] = {
                DTLS13_SIG_ECDSA_SECP256R1_SHA256, DTLS13_SIG_RSA_PSS_RSAE_SHA256, DTLS13_SIG_ED25519,
                DTLS13_SIG_ECDSA_SECP384R1_SHA384, DTLS13_SIG_RSA_PSS_RSAE_SHA384, DTLS13_SIG_ECDSA_SECP521R1_SHA512,
                DTLS13_SIG_RSA_PSS_RSAE_SHA512
            };
            DInt32 sniArgLen = (sniArg != nullptr) ? (DInt32)DStdLib::strlen(sniArg) : 0;
            DInt32 ch2BodyLen =
                DTLS13Wire::BuildClientHelloBody(clientRandom, kDefSuites, 3, shInfo.ksGroup, sharePtr, shareLen,
                                                 kSigAlgs, 7, ch2Buf.GetBuf() + 4, (DInt32)ch2Buf.GetSize() - 4, sniArg,
                                                 sniArgLen, extra2Len > 0 ? extra2Buf.GetBuf() : nullptr, extra2Len);
            if (ch2BodyLen > 0)
            {
                DTLS13Wire::BuildHsHeader(DTLS13_HS_CLIENT_HELLO, ch2BodyLen, ch2Buf.GetBuf());
                ch2Len = 4 + ch2BodyLen;
            }
        }
        if (ch2Len <= 0 || ch2Len > kMaxPlainRec)
        {
            m_lastError = "tls BuildClientHello2 failed";
            _WipeSessionState();
            return false;
        }
        // RFC 8446 §5.1: subsequent plaintext records use legacy_record_version = 0x0303
        DByte ch2RecHdr[5] = { DTLS13_CT_HANDSHAKE, 0x03, 0x03, (DByte)((ch2Len >> 8) & 0xFF), (DByte)(ch2Len & 0xFF) };
        if (!_SendRawAll(ch2RecHdr, 5) || !_SendRawAll(ch2Buf.GetBuf(), ch2Len))
        {
            m_lastError = "tls send ClientHello2 failed";
            _WipeSessionState();
            return false;
        }

        // Replace transcript head chBuf with RFC 8446 §4.4.1 synthetic sequence: message_hash || HRR || CH2
        DInt32 newChLen = (4 + hrrHashLen) + shLen + ch2Len;
        DBuffer nextTranscript((DUInt32)newChLen);
        if ((DInt32)nextTranscript.GetSize() < newChLen)
        {
            m_lastError = "tls OOM";
            _WipeSessionState();
            return false;
        }
        DStdLib::memcpy(nextTranscript.GetBuf(), msgHash, (DSizeT)(4 + hrrHashLen));
        DStdLib::memcpy(nextTranscript.GetBuf() + 4 + hrrHashLen, shBuf.GetBuf(), (DSizeT)shLen);
        DStdLib::memcpy(nextTranscript.GetBuf() + 4 + hrrHashLen + shLen, ch2Buf.GetBuf(), (DSizeT)ch2Len);
        chBuf.SecureWipe();
        chBuf = static_cast<DBuffer&&>(nextTranscript);
        chLen = newChLen;
        didHrr = true;
        hrrExpectedCipher = shInfo.cipher;
        hrrExpectedGroup = shInfo.ksGroup;
    }

    // 3) ProcessServerHelloAny -> derive handshake traffic keys
    DByte hsSecret[48], cliHsTs[48], srvHsTs[48];
    DByte cliHsKey[32], cliHsIv[12], srvHsKey[32], srvHsIv[12];
    struct _HsSecretGuard
    {
        DByte *a, *b, *c, *d, *e, *f, *g;
        ~_HsSecretGuard()
        {
            DSecureZero(a, 48);
            DSecureZero(b, 48);
            DSecureZero(c, 48);
            DSecureZero(d, 32);
            DSecureZero(e, 12);
            DSecureZero(f, 32);
            DSecureZero(g, 12);
        }
    } hsGuard = { hsSecret, cliHsTs, srvHsTs, cliHsKey, cliHsIv, srvHsKey, srvHsIv };
    (DVoid) hsGuard;

    DInt32 hashLen = 0, keyLen = 0;
    if (!DTLS13Client::ProcessServerHelloAny(chBuf.GetBuf(), chLen, shBuf.GetBuf(), shLen, x25519Sk, p256Sk, &m_cipher,
                                             &hashLen, &keyLen, hsSecret, cliHsTs, srvHsTs, cliHsKey, cliHsIv, srvHsKey,
                                             srvHsIv, nullptr, 0, pqReady ? mlkemDkBuf.GetBuf() : nullptr))
    {
        m_lastError = "tls ServerHello negotiation failed (not TLS 1.3 or unsupported suite)";
        _WipeSessionState();
        return false;
    }
    if (hashLen != 32 && hashLen != 48)
    {
        m_lastError = "tls unsupported hash length";
        _WipeSessionState();
        return false;
    }
    m_v13Selected = true;
    m_hashLen = hashLen;
    m_keyLen = keyLen;

    // 4) Receive encrypted server handshake flight: EE [CR] Cert CV SF
    DBuffer flightBuf(16384 + 256);
    DBuffer decScratch((DUInt32)(kMaxCipherRec + 32));
    if (flightBuf.GetSize() < 16384 || decScratch.GetSize() < (DUInt32)kMaxCipherRec)
    {
        m_lastError = "tls OOM";
        _WipeSessionState();
        return false;
    }
    struct _BufWipe
    {
        DBuffer* a;
        DBuffer* b;
        ~_BufWipe()
        {
            a->SecureWipe();
            b->SecureWipe();
        }
    } flightWipe = { &flightBuf, &decScratch };
    (DVoid) flightWipe;

    DInt32 flightLen = 0;
    DBool haveFinished = false;
    DUInt64 srvHsSeq = 0;
    DInt32 nonProgress = 0;
    for (DInt32 guard = 0; !haveFinished && guard < 2048; ++guard)
    {
        // Skip middlebox compatibility CCS and plaintext warning alerts
        for (;;)
        {
            if (_AccumSocket(kRecHdr) != 1)
            {
                m_lastError = "tls recv encrypted flight header failed";
                _WipeSessionState();
                return false;
            }
            const DByte* ph = m_rxBuf.GetBuf();
            if (ph[0] == DTLS13_CT_CCS)
            {
                if (++nonProgress > 16)
                {
                    m_lastError = "tls excessive CCS records";
                    _WipeSessionState();
                    return false;
                }
                DInt32 cl = ((DInt32)ph[3] << 8) | ph[4];
                // RFC 8446 §5: middlebox compatibility CCS MUST be exact single byte 0x01.
                if (cl != 1 || _AccumSocket(kRecHdr + 1) != 1 || m_rxBuf.GetBuf()[kRecHdr] != 0x01)
                {
                    m_lastError = "tls malformed CCS record";
                    _WipeSessionState();
                    return false;
                }
                _ConsumeRx(kRecHdr + 1);
                continue;
            }
            if (ph[0] == DTLS13_CT_ALERT)
            {
                if (++nonProgress > 16)
                {
                    m_lastError = "tls excessive plaintext alerts";
                    _WipeSessionState();
                    return false;
                }
                DInt32 al = ((DInt32)ph[3] << 8) | ph[4];
                if (al <= 0 || al > kMaxPlainRec || _AccumSocket(kRecHdr + al) != 1)
                {
                    m_lastError = "tls malformed alert record";
                    _WipeSessionState();
                    return false;
                }
                const DByte* ab = m_rxBuf.GetBuf() + kRecHdr;
                DBool isWarn = (al == 2 && ab[0] == 1 && ab[1] != 0);
                _ConsumeRx(kRecHdr + al);
                if (isWarn) continue;
                m_lastError = "tls fatal alert during handshake";
                _WipeSessionState();
                return false;
            }
            break;
        }

        const DByte* h = m_rxBuf.GetBuf();
        if (h[0] != DTLS13_CT_APPDATA)
        {
            m_lastError = "tls expected encrypted handshake record";
            _WipeSessionState();
            return false;
        }
        DInt32 blen = ((DInt32)h[3] << 8) | h[4];
        if (blen <= 0 || blen > kMaxCipherRec || _AccumSocket(kRecHdr + blen) != 1)
        {
            m_lastError = "tls recv encrypted handshake body failed";
            _WipeSessionState();
            return false;
        }

        DInt32 ptLen = 0;
        DByte innerCt = 0;
        if (!_RecDecrypt13(srvHsKey, srvHsIv, srvHsSeq, m_rxBuf.GetBuf(), kRecHdr + blen, decScratch.GetBuf(), &ptLen,
                           &innerCt))
        {
            m_lastError = "tls decrypt handshake record failed";
            _WipeSessionState();
            return false;
        }
        srvHsSeq++;
        _ConsumeRx(kRecHdr + blen);

        if (innerCt == DTLS13_CT_ALERT)
        {
            if (ptLen == 2 && decScratch.GetBuf()[1] == DTLS13_AD_USER_CANCELED)
            {
                if (++nonProgress > 16)
                {
                    m_lastError = "tls excessive user_canceled alerts";
                    _WipeSessionState();
                    return false;
                }
                continue;
            }
            m_lastError = "tls encrypted fatal alert during handshake";
            _WipeSessionState();
            return false;
        }
        if (innerCt != DTLS13_CT_HANDSHAKE)
        {
            m_lastError = "tls illegal inner content type during handshake";
            _WipeSessionState();
            return false;
        }
        if (ptLen <= 0)
        {
            // RFC 8446 §5.1: Handshake fragments MUST NOT be zero-length.
            m_lastError = "tls empty handshake fragment";
            _WipeSessionState();
            return false;
        }
        nonProgress = 0;
        if (flightLen + ptLen > 1024 * 1024 || !_EnsureBufCap(flightBuf, flightLen + ptLen))
        {
            m_lastError = "tls handshake flight too large";
            _WipeSessionState();
            return false;
        }
        DStdLib::memcpy(flightBuf.GetBuf() + flightLen, decScratch.GetBuf(), (DSizeT)ptLen);
        flightLen += ptLen;

        DInt32 sw = 0;
        while (sw < flightLen)
        {
            DByte mt = 0;
            DInt32 mbl = 0;
            if (!DTLS13Wire::ParseHsHeader(flightBuf.GetBuf() + sw, flightLen - sw, &mt, &mbl)) break;
            if (sw + 4 + mbl > flightLen) break;
            if (mt == DTLS13_HS_FINISHED)
            {
                haveFinished = true;
                break;
            }
            sw += 4 + mbl;
        }
    }
    if (!haveFinished)
    {
        m_lastError = "tls incomplete server handshake flight";
        _WipeSessionState();
        return false;
    }

    // 5) Validate strict RFC 8446 flight ordering: EE [CR] Cert CV SF
    const DByte* plain = flightBuf.GetBuf();
    DInt32 eeOff = -1, eeLen = 0;
    DInt32 crOff = -1, crLen = 0;
    DInt32 certOff = -1, certLen = 0;
    DInt32 cvOff = -1, cvLen = 0;
    DInt32 sfOff = -1, sfLen = 0;
    DInt32 walk = 0;
    while (walk < flightLen)
    {
        DByte mt = 0;
        DInt32 mbl = 0;
        if (!DTLS13Wire::ParseHsHeader(plain + walk, flightLen - walk, &mt, &mbl))
        {
            m_lastError = "tls malformed flight message header";
            _WipeSessionState();
            return false;
        }
        DInt32 total = 4 + mbl;
        if (walk + total > flightLen)
        {
            m_lastError = "tls truncated flight message";
            _WipeSessionState();
            return false;
        }
        if (mt == DTLS13_HS_ENCRYPTED_EXTENSIONS)
        {
            if (eeOff >= 0 || crOff >= 0 || certOff >= 0 || cvOff >= 0)
            {
                m_lastError = "tls out-of-order EncryptedExtensions";
                _WipeSessionState();
                return false;
            }
            eeOff = walk;
            eeLen = total;
        }
        else if (mt == DTLS13_HS_CERTIFICATE_REQUEST)
        {
            if (eeOff < 0 || crOff >= 0 || certOff >= 0 || cvOff >= 0)
            {
                m_lastError = "tls out-of-order CertificateRequest";
                _WipeSessionState();
                return false;
            }
            crOff = walk;
            crLen = total;
        }
        else if (mt == DTLS13_HS_CERTIFICATE)
        {
            if (eeOff < 0 || certOff >= 0 || cvOff >= 0)
            {
                m_lastError = "tls out-of-order Certificate";
                _WipeSessionState();
                return false;
            }
            certOff = walk;
            certLen = total;
        }
        else if (mt == DTLS13_HS_CERTIFICATE_VERIFY)
        {
            if (certOff < 0 || cvOff >= 0)
            {
                m_lastError = "tls out-of-order CertificateVerify";
                _WipeSessionState();
                return false;
            }
            cvOff = walk;
            cvLen = total;
        }
        else if (mt == DTLS13_HS_FINISHED)
        {
            if (eeOff < 0 || certOff < 0 || cvOff < 0)
            {
                m_lastError = "tls unexpected Finished without Cert/CV";
                _WipeSessionState();
                return false;
            }
            sfOff = walk;
            sfLen = total;
            walk += total;
            break;
        }
        else
        {
            m_lastError = "tls illegal handshake message in server flight";
            _WipeSessionState();
            return false;
        }
        walk += total;
    }
    if (eeOff < 0 || certOff < 0 || cvOff < 0 || sfOff < 0 || sfLen != 4 + m_hashLen || walk != flightLen)
    {
        m_lastError = "tls invalid server flight structure";
        _WipeSessionState();
        return false;
    }

    // 6) Verify server Finished MAC
    DByte tHashPreSF[48];
    {
        _SyncTranscript ts(m_hashLen);
        ts.Add(chBuf.GetBuf(), chLen);
        ts.Add(shBuf.GetBuf(), shLen);
        ts.Add(plain + eeOff, eeLen);
        if (crOff >= 0) ts.Add(plain + crOff, crLen);
        ts.Add(plain + certOff, certLen);
        ts.Add(plain + cvOff, cvLen);
        ts.Finish(tHashPreSF);
    }
    DBool sfOk = (m_hashLen == 48)
                     ? DTLS13Finished::VerifyPeer_SHA384(srvHsTs, tHashPreSF, plain + sfOff + 4, m_hashLen)
                     : DTLS13Finished::VerifyPeer_SHA256(srvHsTs, tHashPreSF, plain + sfOff + 4, m_hashLen);
    if (!sfOk)
    {
        m_lastError = "tls server Finished MAC mismatch";
        _WipeSessionState();
        return false;
    }

    // 7) Verify server Certificate + CertificateVerify + Trust Chain
    if (!_VerifyCert13(chBuf.GetBuf(), chLen, shBuf.GetBuf(), shLen, plain + eeOff, eeLen,
                       crOff >= 0 ? (plain + crOff) : nullptr, crLen, plain + certOff, certLen, plain + cvOff, cvLen,
                       effectiveHost))
    {
        _WipeSessionState();
        return false;
    }

    // 8) Derive application traffic keys from transcript through ServerFinished
    DByte tHashThruSF[48];
    {
        _SyncTranscript ts(m_hashLen);
        ts.Add(chBuf.GetBuf(), chLen);
        ts.Add(shBuf.GetBuf(), shLen);
        ts.Add(plain + eeOff, eeLen);
        if (crOff >= 0) ts.Add(plain + crOff, crLen);
        ts.Add(plain + certOff, certLen);
        ts.Add(plain + cvOff, cvLen);
        ts.Add(plain + sfOff, sfLen);
        ts.Finish(tHashThruSF);
    }

    DByte masterSecret[48];
    if (!DTLS13Client::DeriveAppKeysAny(m_cipher, hsSecret, tHashThruSF, masterSecret, m_clientAppTs, m_serverAppTs,
                                        m_clientAppKey, m_clientAppIv, m_serverAppKey, m_serverAppIv))
    {
        DSecureZero(masterSecret, sizeof(masterSecret));
        m_lastError = "tls DeriveAppKeys failed";
        _WipeSessionState();
        return false;
    }
    DSecureZero(masterSecret, sizeof(masterSecret));

    // 9) Optional mTLS client Certificate + CertificateVerify + Client Finished
    DUInt64 cliHsSeq = 0;
    DByte tHashForCF[48];
    DStdLib::memcpy(tHashForCF, tHashThruSF, (DSizeT)m_hashLen);

    if (crOff >= 0)
    {
        const DByte* crCtx = nullptr;
        DInt32 crCtxLen = 0;
        const DByte* srvSigAlgs = nullptr;
        DInt32 nSrvSigAlgs = 0;
        if (!DTLS13Wire::ParseCertificateRequestBody(plain + crOff + 4, crLen - 4, &crCtx, &crCtxLen, &srvSigAlgs,
                                                     &nSrvSigAlgs))
        {
            m_lastError = "tls malformed CertificateRequest";
            _WipeSessionState();
            return false;
        }
        DInt32 cliCertCap = (DInt32)m_clientCertDer.GetSize() + 512;
        DBuffer cliCertBuf((DUInt32)cliCertCap);
        DBuffer cliCvBuf(1024);
        if ((DInt32)cliCertBuf.GetSize() < cliCertCap || cliCvBuf.GetSize() < 1024)
        {
            m_lastError = "tls OOM";
            _WipeSessionState();
            return false;
        }
        DUInt16 sigScheme = 0;
        const DByte* cliCerts[16];
        DInt32 cliCertLens[16];
        DInt32 cliCertCnt = 0;
        if (m_hasClientCert)
        {
            sigScheme = DTLS13PrivKey::ChooseSigScheme(m_clientKey, srvSigAlgs, nSrvSigAlgs);
            if (sigScheme != 0)
            {
                cliCertCnt = DTLS13ClientAuth::SplitCertificateChain(
                    m_clientCertDer.GetBuf(), (DInt32)m_clientCertDer.GetSize(), cliCerts, cliCertLens, 16);
                if (cliCertCnt <= 0)
                {
                    m_lastError = "tls split mTLS client cert failed";
                    _WipeSessionState();
                    return false;
                }
            }
        }
        DInt32 cliCertLen = 0;
        DInt32 cliCvLen = 0;
        if (sigScheme != 0 && cliCertCnt > 0)
        {
            DByte dummyT[48] = {};
            DInt32 dlen = 0;
            if (!DTLS13ClientAuth::BuildResponseAny(crCtx, crCtxLen, cliCerts, cliCertLens, cliCertCnt, m_clientKey,
                                                    sigScheme, dummyT, m_hashLen, cliCertBuf.GetBuf(), cliCertCap,
                                                    &cliCertLen, cliCvBuf.GetBuf(), 1024, &dlen))
            {
                m_lastError = "tls build mTLS client Certificate failed";
                _WipeSessionState();
                return false;
            }
            DByte tHashThruCliCert[48];
            {
                _SyncTranscript ts(m_hashLen);
                ts.Add(chBuf.GetBuf(), chLen);
                ts.Add(shBuf.GetBuf(), shLen);
                ts.Add(plain + eeOff, eeLen);
                ts.Add(plain + crOff, crLen);
                ts.Add(plain + certOff, certLen);
                ts.Add(plain + cvOff, cvLen);
                ts.Add(plain + sfOff, sfLen);
                ts.Add(cliCertBuf.GetBuf(), cliCertLen);
                ts.Finish(tHashThruCliCert);
            }
            DInt32 clen2 = 0;
            if (!DTLS13ClientAuth::BuildResponseAny(crCtx, crCtxLen, cliCerts, cliCertLens, cliCertCnt, m_clientKey,
                                                    sigScheme, tHashThruCliCert, m_hashLen, cliCertBuf.GetBuf(),
                                                    cliCertCap, &clen2, cliCvBuf.GetBuf(), 1024, &cliCvLen))
            {
                m_lastError = "tls sign mTLS client CertificateVerify failed";
                _WipeSessionState();
                return false;
            }
            {
                _SyncTranscript ts(m_hashLen);
                ts.Add(chBuf.GetBuf(), chLen);
                ts.Add(shBuf.GetBuf(), shLen);
                ts.Add(plain + eeOff, eeLen);
                ts.Add(plain + crOff, crLen);
                ts.Add(plain + certOff, certLen);
                ts.Add(plain + cvOff, cvLen);
                ts.Add(plain + sfOff, sfLen);
                ts.Add(cliCertBuf.GetBuf(), cliCertLen);
                ts.Add(cliCvBuf.GetBuf(), cliCvLen);
                ts.Finish(tHashForCF);
            }
        }
        else
        {
            cliCertLen = DTLS13ClientAuth::BuildCertificateMsg(crCtx, crCtxLen, nullptr, nullptr, 0,
                                                               cliCertBuf.GetBuf(), cliCertCap);
            if (cliCertLen <= 0)
            {
                m_lastError = "tls build empty client Certificate failed";
                _WipeSessionState();
                return false;
            }
            _SyncTranscript ts(m_hashLen);
            ts.Add(chBuf.GetBuf(), chLen);
            ts.Add(shBuf.GetBuf(), shLen);
            ts.Add(plain + eeOff, eeLen);
            ts.Add(plain + crOff, crLen);
            ts.Add(plain + certOff, certLen);
            ts.Add(plain + cvOff, cvLen);
            ts.Add(plain + sfOff, sfLen);
            ts.Add(cliCertBuf.GetBuf(), cliCertLen);
            ts.Finish(tHashForCF);
        }

        // Send client Certificate (fragmenting if > 16384 bytes) + CertificateVerify
        for (DInt32 off = 0; off < cliCertLen;)
        {
            DInt32 chunk = cliCertLen - off;
            if (chunk > kMaxPlainRec) chunk = kMaxPlainRec;
            if (!_SendRecord13(cliHsKey, cliHsIv, &cliHsSeq, DTLS13_CT_HANDSHAKE, cliCertBuf.GetBuf() + off, chunk))
            {
                m_lastError = "tls send client Certificate failed";
                _WipeSessionState();
                return false;
            }
            off += chunk;
        }
        if (cliCvLen > 0)
        {
            if (!_SendRecord13(cliHsKey, cliHsIv, &cliHsSeq, DTLS13_CT_HANDSHAKE, cliCvBuf.GetBuf(), cliCvLen))
            {
                m_lastError = "tls send client CertificateVerify failed";
                _WipeSessionState();
                return false;
            }
        }
    }

    DByte cfVd[48];
    DBool cfOk = (m_hashLen == 48) ? DTLS13Finished::ComputeVerifyData_SHA384(cliHsTs, tHashForCF, cfVd)
                                   : DTLS13Finished::ComputeVerifyData_SHA256(cliHsTs, tHashForCF, cfVd);
    if (!cfOk)
    {
        DSecureZero(cfVd, sizeof(cfVd));
        m_lastError = "tls compute client Finished failed";
        _WipeSessionState();
        return false;
    }
    DByte cfMsg[52];
    DTLS13Wire::BuildHsHeader(DTLS13_HS_FINISHED, m_hashLen, cfMsg);
    DStdLib::memcpy(cfMsg + 4, cfVd, (DSizeT)m_hashLen);
    DSecureZero(cfVd, sizeof(cfVd));

    DBool sentCf = _SendRecord13(cliHsKey, cliHsIv, &cliHsSeq, DTLS13_CT_HANDSHAKE, cfMsg, 4 + m_hashLen);
    DSecureZero(cfMsg, sizeof(cfMsg));
    if (!sentCf)
    {
        m_lastError = "tls send client Finished failed";
        _WipeSessionState();
        return false;
    }

    m_isV12 = false;
    m_clientAppSeq = 0;
    m_serverAppSeq = 0;
    m_handshaked = true;
    return true;
}

DBool DTLSSyncClient::Handshake12(DSocket sock, const char* defaultHost, DBool isFallback)
{
    _WipeSessionState();
    m_v13Selected = false;
    m_allowFallback12 = false;
    m_lastError = DStringA();
    if (sock == DBadSocket)
    {
        m_lastError = "tls12 invalid socket";
        return false;
    }
    if (!_PrepareCredentials()) return false;
    m_sock = sock;

    const char* effectiveHost = (m_cfg.sniHost.GetDataLength() > 0) ? m_cfg.sniHost.GetStr() : defaultHost;
    const char* sniArg = nullptr;
    DInt32 sniLen = 0;
    if (effectiveHost != nullptr && effectiveHost[0] != '\0')
    {
        DByte tmpIp[16];
        DInt32 tmpIpLen = 0;
        DInt32 hlen = (DInt32)DStdLib::strlen(effectiveHost);
        if (!DTLS13X509::ParseIPLiteral((const DByte*)effectiveHost, hlen, tmpIp, &tmpIpLen))
        {
            sniArg = effectiveHost;
            sniLen = hlen;
        }
    }

    DByte clientRandom[32], serverRandom[32];
    if (!_FillRandom(clientRandom, 32))
    {
        m_lastError = "tls12 CSPRNG failed";
        _WipeSessionState();
        return false;
    }

    const char* alpnArg =
        (m_cfg.alpn.GetDataLength() > 0 && m_cfg.alpn.GetDataLength() <= 255) ? m_cfg.alpn.GetStr() : nullptr;
    DInt32 alpnLen = (alpnArg != nullptr) ? (DInt32)m_cfg.alpn.GetDataLength() : 0;
    DByte ch[1024];
    DInt32 chLen = DTLS12::BuildClientHello(clientRandom, sniArg, sniLen, ch, (DInt32)sizeof(ch), NULL, 0, isFallback,
                                            alpnArg, alpnLen);
    if (chLen <= 0 || !_SendPlainRecord12(DTLS12_CT_HANDSHAKE, ch, chLen))
    {
        m_lastError = "tls12 send ClientHello failed";
        _WipeSessionState();
        return false;
    }

    _SyncTranscript th(32);
    th.Add(ch, chLen);

    DInt32 prf = DTLS12_PRF_SHA256;
    DBool isEcdsa = false;
    DBool useEms = false;
    DBool gotSH = false;
    DBool gotSHD = false;
    DBool requestedCert = false;
    DUInt16 clientSigScheme = 0;
    DInt32 scalarLen = 32;
    DByte serverEcPub[97];
    DInt32 serverEcPubLen = 0;
    DUInt16 skeSigAlg = 0;
    DByte skeSig[600];
    DInt32 skeSigLen = 0;
    DByte signedParams[256];
    DInt32 signedParamsLen = 0;
    DBuffer certHold;
    const DByte* leafCert = nullptr;
    DInt32 leafCertLen = 0;

    DBuffer hsBuf(18432);
    DInt32 hsLen = 0;
    DInt32 hsPos = 0;
    const DInt32 maxFlight = 1024 * 1024;
    DInt32 nonProgress = 0;

    while (!gotSHD)
    {
        while (hsLen - hsPos < 4)
        {
            if (hsLen > maxFlight - 18432 || !_EnsureBufCap(hsBuf, hsLen + 18432))
            {
                m_lastError = "tls12 flight too large";
                _WipeSessionState();
                return false;
            }
            DByte rt = 0;
            DInt32 rl = 0;
            if (!_RecvRecord12(&rt, hsBuf.GetBuf() + hsLen, (DInt32)hsBuf.GetSize() - hsLen, &rl))
            {
                m_lastError = "tls12 recv flight failed";
                _WipeSessionState();
                return false;
            }
            if (rt == DTLS12_CT_ALERT && rl == 2 && hsBuf.GetBuf()[hsLen] == 1 && hsBuf.GetBuf()[hsLen + 1] != 0)
            {
                if (++nonProgress > 16)
                {
                    m_lastError = "tls12 excessive warning alerts";
                    _WipeSessionState();
                    return false;
                }
                continue;
            }
            if (rt != DTLS12_CT_HANDSHAKE || rl <= 0)
            {
                m_lastError = "tls12 unexpected record during handshake";
                _WipeSessionState();
                return false;
            }
            nonProgress = 0;
            hsLen += rl;
        }
        const DByte* mh = hsBuf.GetBuf() + hsPos;
        DByte mt = mh[0];
        DInt32 mbody = ((DInt32)mh[1] << 16) | ((DInt32)mh[2] << 8) | mh[3];
        if (mbody < 0 || mbody > maxFlight - hsPos - 4)
        {
            m_lastError = "tls12 malformed handshake message length";
            _WipeSessionState();
            return false;
        }
        while (hsLen - hsPos < 4 + mbody)
        {
            if (hsLen > maxFlight - 18432 || !_EnsureBufCap(hsBuf, hsLen + 18432))
            {
                m_lastError = "tls12 flight too large";
                _WipeSessionState();
                return false;
            }
            DByte rt = 0;
            DInt32 rl = 0;
            if (!_RecvRecord12(&rt, hsBuf.GetBuf() + hsLen, (DInt32)hsBuf.GetSize() - hsLen, &rl))
            {
                m_lastError = "tls12 recv message body failed";
                _WipeSessionState();
                return false;
            }
            if (rt == DTLS12_CT_ALERT && rl == 2 && hsBuf.GetBuf()[hsLen] == 1 && hsBuf.GetBuf()[hsLen + 1] != 0)
            {
                if (++nonProgress > 16)
                {
                    _WipeSessionState();
                    return false;
                }
                continue;
            }
            if (rt != DTLS12_CT_HANDSHAKE || rl <= 0)
            {
                _WipeSessionState();
                return false;
            }
            nonProgress = 0;
            hsLen += rl;
        }

        const DByte* msg = hsBuf.GetBuf() + hsPos;
        const DByte* body = msg + 4;
        if (!gotSH && mt != DTLS12_HS_SERVER_HELLO)
        {
            m_lastError = "tls12 expected ServerHello";
            _WipeSessionState();
            return false;
        }
        if (mt == DTLS12_HS_SERVER_HELLO)
        {
            if (gotSH || !DTLS12::ParseServerHello(body, mbody, serverRandom, &m_cipher, &useEms))
            {
                m_lastError = "tls12 invalid ServerHello";
                _WipeSessionState();
                return false;
            }
            // RFC 8446 §4.1.3 downgrade sentinel protection
            static const DByte kDown12[8] = { 0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01 };
            static const DByte kDown11[8] = { 0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00 };
            if (DStdLib::memcmp(serverRandom + 24, kDown12, 8) == 0 ||
                DStdLib::memcmp(serverRandom + 24, kDown11, 8) == 0)
            {
                m_lastError = "tls12 downgrade sentinel detected";
                _WipeSessionState();
                return false;
            }
            if (!DTLS12::CipherInfo(m_cipher, &m_v12KeyLen, &prf, &isEcdsa))
            {
                m_lastError = "tls12 unsupported cipher suite";
                _WipeSessionState();
                return false;
            }
            if (prf == DTLS12_PRF_SHA384)
            {
                th = _SyncTranscript(48);
                th.Add(ch, chLen);
            }
            gotSH = true;
        }
        else if (mt == DTLS12_HS_CERTIFICATE)
        {
            if (leafCert != nullptr || serverEcPubLen != 0 || requestedCert)
            {
                _WipeSessionState();
                return false;
            }
            certHold = DBuffer(body, (DUInt32)mbody);
            if (!DTLS12::ParseCertificateLeaf(certHold.GetBuf(), (DInt32)certHold.GetSize(), &leafCert, &leafCertLen))
            {
                m_lastError = "tls12 malformed Certificate";
                _WipeSessionState();
                return false;
            }
        }
        else if (mt == DTLS12_HS_SERVER_KEY_EXCHANGE)
        {
            if (leafCert == nullptr || serverEcPubLen != 0 || requestedCert)
            {
                _WipeSessionState();
                return false;
            }
            const DByte *pub = nullptr, *sig = nullptr, *sp = nullptr;
            DInt32 pubLen = 0, sigLen = 0, spLen = 0;
            DUInt16 grp = 0;
            if (!DTLS12::ParseServerKeyExchangeECDHE(body, mbody, &grp, &pub, &pubLen, &skeSigAlg, &sig, &sigLen, &sp,
                                                     &spLen))
            {
                m_lastError = "tls12 malformed ServerKeyExchange";
                _WipeSessionState();
                return false;
            }
            if (grp == DTLS12_GRP_SECP256R1)
                scalarLen = 32;
            else if (grp == DTLS12_GRP_SECP384R1)
                scalarLen = 48;
            else
            {
                m_lastError = "tls12 unsupported ECDHE curve";
                _WipeSessionState();
                return false;
            }
            if (pubLen != 1 + 2 * scalarLen || pub[0] != 0x04 || sigLen > (DInt32)sizeof(skeSig) ||
                spLen > (DInt32)sizeof(signedParams))
            {
                _WipeSessionState();
                return false;
            }
            DStdLib::memcpy(serverEcPub, pub, (DSizeT)pubLen);
            serverEcPubLen = pubLen;
            DStdLib::memcpy(skeSig, sig, (DSizeT)sigLen);
            skeSigLen = sigLen;
            DStdLib::memcpy(signedParams, sp, (DSizeT)spLen);
            signedParamsLen = spLen;
        }
        else if (mt == DTLS12_HS_CERTIFICATE_REQUEST)
        {
            if (requestedCert || serverEcPubLen == 0)
            {
                _WipeSessionState();
                return false;
            }
            const DByte *types = nullptr, *schemes = nullptr;
            DInt32 nTypes = 0, nSchemes = 0;
            if (!DTLS12::ParseCertificateRequest(body, mbody, &types, &nTypes, &schemes, &nSchemes))
            {
                _WipeSessionState();
                return false;
            }
            requestedCert = true;
            if (m_hasClientCert)
            {
                DByte wantedType = (m_clientKey.alg == DTLS13_PK_RSA) ? 1 : 64;
                DBool allowed = false;
                for (DInt32 i = 0; i < nTypes; ++i)
                    if (types[i] == wantedType) allowed = true;
                if (allowed)
                {
                    clientSigScheme = DTLS13PrivKey::ChooseSigScheme(m_clientKey, schemes, nSchemes);
                    if (clientSigScheme == 0 && m_clientKey.alg == DTLS13_PK_RSA)
                    {
                        for (DInt32 i = 0; i < nSchemes; ++i)
                        {
                            if (schemes[2 * i + 1] == 1 && schemes[2 * i] >= 4 && schemes[2 * i] <= 6)
                            {
                                clientSigScheme = (DUInt16)(((DUInt16)schemes[2 * i] << 8) | 1u);
                                break;
                            }
                        }
                    }
                }
            }
        }
        else if (mt == DTLS12_HS_SERVER_HELLO_DONE)
        {
            if (mbody != 0 || serverEcPubLen == 0)
            {
                _WipeSessionState();
                return false;
            }
            gotSHD = true;
        }
        else
        {
            _WipeSessionState();
            return false;
        }
        th.Add(msg, 4 + mbody);
        hsPos += 4 + mbody;
    }

    if (!gotSH || leafCert == nullptr || serverEcPubLen != 1 + 2 * scalarLen)
    {
        _WipeSessionState();
        return false;
    }

    // Verify ServerKeyExchange signature
    {
        DByte signMsg[32 + 32 + 256];
        DStdLib::memcpy(signMsg, clientRandom, 32);
        DStdLib::memcpy(signMsg + 32, serverRandom, 32);
        DStdLib::memcpy(signMsg + 64, signedParams, (DSizeT)signedParamsLen);
        if (isEcdsa != ((skeSigAlg & 0xFFu) == 3u) ||
            !DTLS12::VerifyServerKeyExchangeSig(skeSigAlg, leafCert, leafCertLen, signMsg, 64 + signedParamsLen, skeSig,
                                                skeSigLen))
        {
            m_lastError = "tls12 ServerKeyExchange signature failed";
            _WipeSessionState();
            return false;
        }
    }

    // Verify server certificate chain + hostname + expiry
    {
        const DByte* cc[16];
        DInt32 cl[16];
        DInt32 cn = _CollectCerts12(certHold.GetBuf(), (DInt32)certHold.GetSize(), cc, cl, 16);
        if (!_VerifyServerChain(cc, cl, cn, effectiveHost))
        {
            _WipeSessionState();
            return false;
        }
    }

    // ECDHE key agreement + master_secret + key_block
    DByte ecSk[48], ecPub[96], preMaster[48], ms[48];
    struct _V12KeyGuard
    {
        DByte *a, *b, *c, *d;
        ~_V12KeyGuard()
        {
            DSecureZero(a, 48);
            DSecureZero(b, 96);
            DSecureZero(c, 48);
            DSecureZero(d, 48);
        }
    } v12Guard = { ecSk, ecPub, preMaster, ms };
    (DVoid) v12Guard;

    if (!_FillRandom(ecSk, scalarLen))
    {
        _WipeSessionState();
        return false;
    }
    DBool ecdhOk = (scalarLen == 48)
                       ? (DECP384::DerivePublicKey(ecSk, ecPub) && DECP384::ECDH(ecSk, serverEcPub + 1, preMaster))
                       : (DECP256::DerivePublicKey(ecSk, ecPub) && DECP256::ECDH(ecSk, serverEcPub + 1, preMaster));
    if (!ecdhOk)
    {
        m_lastError = "tls12 ECDHE failed";
        _WipeSessionState();
        return false;
    }

    // Optional mTLS client Certificate
    DBuffer cliCertMsg;
    if (requestedCert)
    {
        const DByte* certs[16];
        DInt32 lens[16];
        DInt32 count = 0;
        DInt32 listLen = 0;
        if (clientSigScheme != 0)
        {
            count = DTLS13ClientAuth::SplitCertificateChain(m_clientCertDer.GetBuf(), (DInt32)m_clientCertDer.GetSize(),
                                                            certs, lens, 16);
            if (count <= 0)
            {
                _WipeSessionState();
                return false;
            }
            for (DInt32 i = 0; i < count; ++i)
                listLen += 3 + lens[i];
        }
        DInt32 total = 7 + listLen;
        cliCertMsg = DBuffer((DUInt32)total);
        if ((DInt32)cliCertMsg.GetSize() != total)
        {
            _WipeSessionState();
            return false;
        }
        DByte* p = cliCertMsg.GetBuf();
        p[0] = DTLS12_HS_CERTIFICATE;
        p[1] = (DByte)(((3 + listLen) >> 16) & 0xFF);
        p[2] = (DByte)(((3 + listLen) >> 8) & 0xFF);
        p[3] = (DByte)((3 + listLen) & 0xFF);
        p[4] = (DByte)((listLen >> 16) & 0xFF);
        p[5] = (DByte)((listLen >> 8) & 0xFF);
        p[6] = (DByte)(listLen & 0xFF);
        DInt32 cp = 7;
        for (DInt32 i = 0; i < count; ++i)
        {
            p[cp++] = (DByte)((lens[i] >> 16) & 0xFF);
            p[cp++] = (DByte)((lens[i] >> 8) & 0xFF);
            p[cp++] = (DByte)(lens[i] & 0xFF);
            DStdLib::memcpy(p + cp, certs[i], (DSizeT)lens[i]);
            cp += lens[i];
        }
        th.Add(p, total);
        for (DInt32 off = 0; off < total;)
        {
            DInt32 chunk = total - off;
            if (chunk > kMaxPlainRec) chunk = kMaxPlainRec;
            if (!_SendPlainRecord12(DTLS12_CT_HANDSHAKE, p + off, chunk))
            {
                _WipeSessionState();
                return false;
            }
            off += chunk;
        }
    }

    // ClientKeyExchange
    DByte ckePub[97];
    ckePub[0] = 0x04;
    DStdLib::memcpy(ckePub + 1, ecPub, (DSizeT)(2 * scalarLen));
    DByte cke[112];
    DInt32 ckeLen = DTLS12::BuildClientKeyExchangeECDHE(ckePub, 1 + 2 * scalarLen, cke, (DInt32)sizeof(cke));
    if (ckeLen <= 0 || !_SendPlainRecord12(DTLS12_CT_HANDSHAKE, cke, ckeLen))
    {
        _WipeSessionState();
        return false;
    }
    th.Add(cke, ckeLen);

    // RFC 7627 Extended Master Secret: session_hash covers handshake messages through ClientKeyExchange.
    if (useEms)
    {
        DByte emsHash[48];
        _SyncTranscript snap = th;
        snap.Finish(emsHash);
        DTLS12::DeriveExtendedMasterSecretEx(prf, preMaster, scalarLen, emsHash, th.Len(), ms);
        DSecureZero(emsHash, sizeof(emsHash));
    }
    else
    {
        DTLS12::DeriveMasterSecretEx(prf, preMaster, scalarLen, clientRandom, serverRandom, ms);
    }
    DTLS12::DeriveKeyBlockAESGCM(prf, m_v12KeyLen, ms, clientRandom, serverRandom, m_v12CliKey, m_v12SrvKey,
                                 m_v12CliSalt, m_v12SrvSalt);

    // Optional mTLS CertificateVerify
    if (clientSigScheme != 0)
    {
        DInt32 ccmLen = (DInt32)cliCertMsg.GetSize();
        DInt32 signedLen = chLen + hsPos + ccmLen + ckeLen;
        DBuffer signedBytes((DUInt32)signedLen);
        if ((DInt32)signedBytes.GetSize() != signedLen)
        {
            _WipeSessionState();
            return false;
        }
        DByte* p = signedBytes.GetBuf();
        DStdLib::memcpy(p, ch, (DSizeT)chLen);
        DStdLib::memcpy(p + chLen, hsBuf.GetBuf(), (DSizeT)hsPos);
        if (ccmLen > 0) DStdLib::memcpy(p + chLen + hsPos, cliCertMsg.GetBuf(), (DSizeT)ccmLen);
        DStdLib::memcpy(p + chLen + hsPos + ccmLen, cke, (DSizeT)ckeLen);

        DByte cv[8 + DTLS13_PK_RSA_MAX];
        DInt32 sigLen = 0;
        if ((clientSigScheme & 0xFFu) == 1u)
        {
            DRSAKey priv;
            if (!priv.modulus.Load(m_clientKey.rsa_n, (DUInt32)m_clientKey.rsa_n_len) ||
                !priv.exponent.Load(m_clientKey.rsa_d, (DUInt32)m_clientKey.rsa_d_len))
            {
                _WipeSessionState();
                return false;
            }
            DBool ok = false;
            if (clientSigScheme == 0x0401) ok = DRSAPKCS1::Sign_SHA256(priv, p, signedLen, cv + 8);
            if (clientSigScheme == 0x0501) ok = DRSAPKCS1::Sign_SHA384(priv, p, signedLen, cv + 8);
            if (clientSigScheme == 0x0601) ok = DRSAPKCS1::Sign_SHA512(priv, p, signedLen, cv + 8);
            priv.modulus.Free();
            priv.exponent.Free();
            if (!ok)
            {
                _WipeSessionState();
                return false;
            }
            sigLen = m_clientKey.rsa_n_len;
        }
        else if (!DTLS13PrivKey::SignTls(m_clientKey, clientSigScheme, p, signedLen, cv + 8, (DInt32)sizeof(cv) - 8,
                                         &sigLen))
        {
            _WipeSessionState();
            return false;
        }
        cv[0] = DTLS12_HS_CERTIFICATE_VERIFY;
        cv[1] = 0;
        cv[2] = (DByte)((sigLen + 4) >> 8);
        cv[3] = (DByte)((sigLen + 4) & 0xFF);
        cv[4] = (DByte)(clientSigScheme >> 8);
        cv[5] = (DByte)(clientSigScheme & 0xFF);
        cv[6] = (DByte)(sigLen >> 8);
        cv[7] = (DByte)(sigLen & 0xFF);
        th.Add(cv, sigLen + 8);
        if (!_SendPlainRecord12(DTLS12_CT_HANDSHAKE, cv, sigLen + 8))
        {
            _WipeSessionState();
            return false;
        }
    }

    // ChangeCipherSpec + encrypted client Finished
    DByte ccs = 0x01;
    if (!_SendPlainRecord12(DTLS12_CT_CCS, &ccs, 1))
    {
        _WipeSessionState();
        return false;
    }
    DByte thClient[48], cvd[12], finMsg[16], finRec[48];
    {
        _SyncTranscript snap = th;
        snap.Finish(thClient);
    }
    DTLS12::ComputeFinishedEx(prf, ms, "client finished", thClient, th.Len(), cvd);
    DSecureZero(thClient, sizeof(thClient));
    DInt32 finLen = DTLS12::BuildFinished(cvd, finMsg, (DInt32)sizeof(finMsg));
    DSecureZero(cvd, sizeof(cvd));
    DInt32 finRecLen = DTLS12::RecordSealEx(m_v12CliKey, m_v12KeyLen, m_v12CliSalt, 0, DTLS12_CT_HANDSHAKE, 0x0303,
                                            finMsg, finLen, finRec);
    if (finRecLen < 0 || !_SendPlainRecord12(DTLS12_CT_HANDSHAKE, finRec, finRecLen))
    {
        DSecureZero(finMsg, sizeof(finMsg));
        _WipeSessionState();
        return false;
    }
    th.Add(finMsg, finLen);
    DSecureZero(finMsg, sizeof(finMsg));

    // Receive server CCS + encrypted server Finished
    DBool gotServerCCS = false;
    DUInt64 srvSeq = 0;
    DInt32 warnAlerts = 0;
    for (;;)
    {
        DByte rt = 0;
        DByte rbody[2048];
        DInt32 rl = 0;
        if (!_RecvRecord12(&rt, rbody, (DInt32)sizeof(rbody), &rl))
        {
            m_lastError = "tls12 recv server Finished failed";
            _WipeSessionState();
            return false;
        }
        if (!gotServerCCS)
        {
            if (rt == DTLS12_CT_ALERT && rl == 2 && rbody[0] == 1 && rbody[1] != 0)
            {
                if (++warnAlerts > 4)
                {
                    _WipeSessionState();
                    return false;
                }
                continue;
            }
            if (rt == DTLS12_CT_CCS && rl == 1 && rbody[0] == 1)
            {
                gotServerCCS = true;
                continue;
            }
            m_lastError = "tls12 expected server CCS";
            _WipeSessionState();
            return false;
        }
        if (rt == DTLS12_CT_ALERT)
        {
            DByte al[64];
            if (rl > 24 + (DInt32)sizeof(al))
            {
                _WipeSessionState();
                return false;
            }
            DInt32 an = DTLS12::RecordOpenEx(m_v12SrvKey, m_v12KeyLen, m_v12SrvSalt, srvSeq, DTLS12_CT_ALERT, 0x0303,
                                             rbody, rl, al, (DInt32)sizeof(al));
            if (an < 0)
            {
                DSecureZero(al, sizeof(al));
                _WipeSessionState();
                return false;
            }
            srvSeq++;
            DBool isWarn = (an == 2 && al[0] == 1 && al[1] != 0);
            DSecureZero(al, sizeof(al));
            if (isWarn && ++warnAlerts <= 4) continue;
            _WipeSessionState();
            return false;
        }
        if (rt != DTLS12_CT_HANDSHAKE || rl != 24 + 4 + 12)
        {
            m_lastError = "tls12 unexpected record after server CCS";
            _WipeSessionState();
            return false;
        }
        DByte fin[64];
        DInt32 fn = DTLS12::RecordOpenEx(m_v12SrvKey, m_v12KeyLen, m_v12SrvSalt, srvSeq, DTLS12_CT_HANDSHAKE, 0x0303,
                                         rbody, rl, fin, (DInt32)sizeof(fin));
        if (fn != 16 || fin[0] != DTLS12_HS_FINISHED)
        {
            DSecureZero(fin, sizeof(fin));
            m_lastError = "tls12 decrypt server Finished failed";
            _WipeSessionState();
            return false;
        }
        srvSeq++;
        DByte thServer[48], svd[12];
        {
            _SyncTranscript snap = th;
            snap.Finish(thServer);
        }
        DTLS12::ComputeFinishedEx(prf, ms, "server finished", thServer, th.Len(), svd);
        DSecureZero(thServer, sizeof(thServer));
        DBool eq = DSecureCompare::Equal(fin + 4, svd, 12);
        DSecureZero(fin, sizeof(fin));
        DSecureZero(svd, sizeof(svd));
        if (!eq)
        {
            m_lastError = "tls12 server Finished MAC mismatch";
            _WipeSessionState();
            return false;
        }
        break;
    }

    m_isV12 = true;
    m_v12WSeq = 1;
    m_v12RSeq = srvSeq;
    m_handshaked = true;
    return true;
}

DBool DTLSSyncClient::_RotateClientAppKey13()
{
    if (m_isV12 || !m_handshaked || m_sock == DBadSocket) return false;
    if (++m_keyUpdateCount > kMaxKeyUpdates) return false;
    // Send KeyUpdate(update_not_requested=0) under old client key, then rotate client key.
    DByte kuMsg[5] = { DTLS13_HS_KEY_UPDATE, 0, 0, 1, 0 };
    if (!_SendRecord13(m_clientAppKey, m_clientAppIv, &m_clientAppSeq, DTLS13_CT_HANDSHAKE, kuMsg, 5))
    {
        return false;
    }
    DByte nextCliTs[48], nextCliKey[32], nextCliIv[12];
    DBool ok = (m_hashLen == 48) ? DTLS13KS::TrafficSecretUpdate_SHA384(m_clientAppTs, nextCliTs)
                                 : DTLS13KS::TrafficSecretUpdate_SHA256(m_clientAppTs, nextCliTs);
    if (ok)
    {
        ok = (m_hashLen == 48) ? DTLS13KS::TrafficKeyIV_SHA384(nextCliTs, m_keyLen, nextCliKey, nextCliIv)
                               : DTLS13KS::TrafficKeyIV_SHA256(nextCliTs, m_keyLen, nextCliKey, nextCliIv);
    }
    if (ok)
    {
        DStdLib::memcpy(m_clientAppTs, nextCliTs, (DSizeT)m_hashLen);
        DStdLib::memcpy(m_clientAppKey, nextCliKey, (DSizeT)m_keyLen);
        DStdLib::memcpy(m_clientAppIv, nextCliIv, 12);
        m_clientAppSeq = 0;
    }
    DSecureZero(nextCliTs, sizeof(nextCliTs));
    DSecureZero(nextCliKey, sizeof(nextCliKey));
    DSecureZero(nextCliIv, sizeof(nextCliIv));
    return ok;
}

DBool DTLSSyncClient::_HandleKeyUpdate(const DByte* body, DInt32 len)
{
    if (body == nullptr || len != 1 || (body[0] != 0 && body[0] != 1)) return false;
    if (++m_keyUpdateCount > kMaxKeyUpdates) return false;

    DByte nextSrvTs[48];
    DBool ok = (m_hashLen == 48) ? DTLS13KS::TrafficSecretUpdate_SHA384(m_serverAppTs, nextSrvTs)
                                 : DTLS13KS::TrafficSecretUpdate_SHA256(m_serverAppTs, nextSrvTs);
    if (!ok)
    {
        DSecureZero(nextSrvTs, sizeof(nextSrvTs));
        return false;
    }
    DByte nextSrvKey[32], nextSrvIv[12];
    ok = (m_hashLen == 48) ? DTLS13KS::TrafficKeyIV_SHA384(nextSrvTs, m_keyLen, nextSrvKey, nextSrvIv)
                           : DTLS13KS::TrafficKeyIV_SHA256(nextSrvTs, m_keyLen, nextSrvKey, nextSrvIv);
    if (!ok)
    {
        DSecureZero(nextSrvTs, sizeof(nextSrvTs));
        DSecureZero(nextSrvKey, sizeof(nextSrvKey));
        DSecureZero(nextSrvIv, sizeof(nextSrvIv));
        return false;
    }
    DStdLib::memcpy(m_serverAppTs, nextSrvTs, (DSizeT)m_hashLen);
    DStdLib::memcpy(m_serverAppKey, nextSrvKey, (DSizeT)m_keyLen);
    DStdLib::memcpy(m_serverAppIv, nextSrvIv, 12);
    m_serverAppSeq = 0;
    DSecureZero(nextSrvTs, sizeof(nextSrvTs));
    DSecureZero(nextSrvKey, sizeof(nextSrvKey));
    DSecureZero(nextSrvIv, sizeof(nextSrvIv));

    if (body[0] == 1)
    {
        return _RotateClientAppKey13();
    }
    return true;
}

DBool DTLSSyncClient::SendAll(const DByte* data, DUInt32 len)
{
    if (!m_handshaked || m_sock == DBadSocket || data == nullptr || len == 0) return false;
    DUInt32 off = 0;
    while (off < len)
    {
        DUInt32 rem = len - off;
        DInt32 chunk = (rem > (DUInt32)kMaxPlainRec) ? kMaxPlainRec : (DInt32)rem;
        if (m_isV12)
        {
            if (m_v12WSeq >= kAeadSoftLimit)
            {
                m_lastError = "tls12 AEAD write limit reached";
                _WipeSessionState();
                return false;
            }
            DBuffer rec((DUInt32)(chunk + 64));
            if ((DInt32)rec.GetSize() < chunk + 64)
            {
                m_lastError = "tls12 OOM";
                _WipeSessionState();
                return false;
            }
            DInt32 rl = DTLS12::RecordSealEx(m_v12CliKey, m_v12KeyLen, m_v12CliSalt, m_v12WSeq, DTLS12_CT_APPDATA,
                                             0x0303, data + off, chunk, rec.GetBuf());
            if (rl < 0)
            {
                rec.SecureWipe();
                m_lastError = "tls12 record seal failed";
                _WipeSessionState();
                return false;
            }
            DBool ok = _SendPlainRecord12(DTLS12_CT_APPDATA, rec.GetBuf(), rl);
            rec.SecureWipe();
            if (!ok)
            {
                m_lastError = "tls12 send failed";
                _WipeSessionState();
                return false;
            }
            m_v12WSeq++;
        }
        else
        {
            if (m_clientAppSeq >= kAeadSoftLimit)
            {
                if (!_RotateClientAppKey13())
                {
                    m_lastError = "tls13 automatic KeyUpdate failed";
                    _WipeSessionState();
                    return false;
                }
            }
            if (!_SendRecord13(m_clientAppKey, m_clientAppIv, &m_clientAppSeq, DTLS13_CT_APPDATA, data + off, chunk))
            {
                m_lastError = "tls13 send failed";
                _WipeSessionState();
                return false;
            }
        }
        off += (DUInt32)chunk;
    }
    return true;
}

DInt32 DTLSSyncClient::RecvSome(DByte* buf, DUInt32 maxLen)
{
    if (!m_handshaked || m_sock == DBadSocket || buf == nullptr || maxLen == 0) return D_IOERR_UNKNOWN;

    // 1) Serve already-decrypted plaintext first
    if (m_plainTail > m_plainHead)
    {
        DInt32 avail = m_plainTail - m_plainHead;
        DInt32 take = ((DUInt32)avail > maxLen) ? (DInt32)maxLen : avail;
        DStdLib::memcpy(buf, m_plainBuf.GetBuf() + m_plainHead, (DSizeT)take);
        m_plainHead += take;
        if (m_plainHead >= m_plainTail)
        {
            m_plainHead = 0;
            m_plainTail = 0;
        }
        return take;
    }

    // 2) Pull and decrypt next record(s) until application data, EOF, timeout, or error
    DBuffer decScratch((DUInt32)(kMaxCipherRec + 32));
    if (decScratch.GetSize() < (DUInt32)kMaxCipherRec)
    {
        _WipeSessionState();
        return D_IOERR_NOMEM;
    }
    struct _DecGuard
    {
        DBuffer* b;
        ~_DecGuard()
        {
            b->SecureWipe();
        }
    } decGuard = { &decScratch };
    (DVoid) decGuard;

    DInt32 nonAppCount = 0;
    for (;;)
    {
        DInt32 ar = _AccumSocket(kRecHdr);
        if (ar == D_IOERR_TIMEDOUT) return D_IOERR_TIMEDOUT;
        if (ar <= 0)
        {
            _WipeSessionState();
            return ar;  // 0 = EOF, other <0 = fatal
        }

        const DByte* h = m_rxBuf.GetBuf();
        DByte outerCt = h[0];
        DInt32 blen = ((DInt32)h[3] << 8) | h[4];
        if (blen <= 0 || blen > kMaxCipherRec)
        {
            _WipeSessionState();
            return D_IOERR_TLS;
        }

        ar = _AccumSocket(kRecHdr + blen);
        if (ar == D_IOERR_TIMEDOUT) return D_IOERR_TIMEDOUT;  // timeout preserves m_rxBuf!
        if (ar <= 0)
        {
            _WipeSessionState();
            return (ar == 0) ? D_IOERR_TLS : ar;  // EOF mid-record is fatal
        }

        if (m_isV12)
        {
            if (m_v12RSeq >= kAeadSoftLimit)
            {
                m_lastError = "tls12 AEAD read limit reached";
                _WipeSessionState();
                return D_IOERR_TLS;
            }
            if (outerCt == DTLS12_CT_APPDATA)
            {
                DInt32 ptLen = DTLS12::RecordOpenEx(m_v12SrvKey, m_v12KeyLen, m_v12SrvSalt, m_v12RSeq,
                                                    DTLS12_CT_APPDATA, 0x0303, m_rxBuf.GetBuf() + kRecHdr, blen,
                                                    decScratch.GetBuf(), (DInt32)decScratch.GetSize());
                _ConsumeRx(kRecHdr + blen);
                if (ptLen < 0)
                {
                    _WipeSessionState();
                    return D_IOERR_TLS;
                }
                m_v12RSeq++;
                if (ptLen == 0)
                {
                    if (++nonAppCount > 32)
                    {
                        _WipeSessionState();
                        return D_IOERR_TLS;
                    }
                    continue;
                }
                DInt32 take = ((DUInt32)ptLen > maxLen) ? (DInt32)maxLen : ptLen;
                if (ptLen > take)
                {
                    DInt32 left = ptLen - take;
                    if (!_EnsureBufCap(m_plainBuf, left))
                    {
                        _WipeSessionState();
                        return D_IOERR_NOMEM;
                    }
                    DStdLib::memcpy(m_plainBuf.GetBuf(), decScratch.GetBuf() + take, (DSizeT)left);
                    m_plainHead = 0;
                    m_plainTail = left;
                }
                DStdLib::memcpy(buf, decScratch.GetBuf(), (DSizeT)take);
                return take;
            }
            if (outerCt == DTLS12_CT_ALERT)
            {
                DByte al[64];
                DInt32 an = DTLS12::RecordOpenEx(m_v12SrvKey, m_v12KeyLen, m_v12SrvSalt, m_v12RSeq, DTLS12_CT_ALERT,
                                                 0x0303, m_rxBuf.GetBuf() + kRecHdr, blen, al, (DInt32)sizeof(al));
                _ConsumeRx(kRecHdr + blen);
                if (an != 2)
                {
                    DSecureZero(al, sizeof(al));
                    _WipeSessionState();
                    return D_IOERR_TLS;
                }
                m_v12RSeq++;
                DByte lvl = al[0], desc = al[1];
                DSecureZero(al, sizeof(al));
                if (desc == DTLS13_AD_CLOSE_NOTIFY)
                {
                    _WipeSessionState();
                    return 0;
                }
                if (lvl == 1 && desc == DTLS13_AD_USER_CANCELED)
                {
                    if (++nonAppCount > 16)
                    {
                        _WipeSessionState();
                        return D_IOERR_TLS;
                    }
                    continue;
                }
                _WipeSessionState();
                return D_IOERR_TLS;
            }
            _WipeSessionState();
            return D_IOERR_TLS;
        }

        // TLS 1.3 record processing: RFC 8446 §5 forbids CCS after Finished; only encrypted application_data records allowed.
        if (outerCt != DTLS13_CT_APPDATA)
        {
            _WipeSessionState();
            return D_IOERR_TLS;
        }
        DUInt64 recvLimit = (m_cipher == DTLS13_CS_CHACHA20_POLY1305_SHA256) ? 0xFFFFFFFFFFFFFFFFULL : kAeadSoftLimit;
        if (m_serverAppSeq >= recvLimit)
        {
            m_lastError = "tls13 AEAD read limit reached without KeyUpdate";
            _WipeSessionState();
            return D_IOERR_TLS;
        }

        DInt32 ptLen = 0;
        DByte innerCt = 0;
        DBool decOk = _RecDecrypt13(m_serverAppKey, m_serverAppIv, m_serverAppSeq, m_rxBuf.GetBuf(), kRecHdr + blen,
                                    decScratch.GetBuf(), &ptLen, &innerCt);
        _ConsumeRx(kRecHdr + blen);
        if (!decOk)
        {
            _WipeSessionState();
            return D_IOERR_TLS;
        }
        m_serverAppSeq++;

        if (innerCt == DTLS13_CT_APPDATA)
        {
            if (ptLen == 0)
            {
                if (++nonAppCount > 32)
                {
                    _WipeSessionState();
                    return D_IOERR_TLS;
                }
                continue;
            }
            DInt32 take = ((DUInt32)ptLen > maxLen) ? (DInt32)maxLen : ptLen;
            if (ptLen > take)
            {
                DInt32 left = ptLen - take;
                if (!_EnsureBufCap(m_plainBuf, left))
                {
                    _WipeSessionState();
                    return D_IOERR_NOMEM;
                }
                DStdLib::memcpy(m_plainBuf.GetBuf(), decScratch.GetBuf() + take, (DSizeT)left);
                m_plainHead = 0;
                m_plainTail = left;
            }
            DStdLib::memcpy(buf, decScratch.GetBuf(), (DSizeT)take);
            return take;
        }
        if (innerCt == DTLS13_CT_ALERT)
        {
            if (ptLen == 2 && decScratch.GetBuf()[1] == DTLS13_AD_CLOSE_NOTIFY)
            {
                _WipeSessionState();
                return 0;
            }
            if (ptLen == 2 && decScratch.GetBuf()[0] == 1 && decScratch.GetBuf()[1] == DTLS13_AD_USER_CANCELED)
            {
                if (++nonAppCount > 16)
                {
                    _WipeSessionState();
                    return D_IOERR_TLS;
                }
                continue;
            }
            _WipeSessionState();
            return D_IOERR_TLS;
        }
        if (innerCt == DTLS13_CT_HANDSHAKE)
        {
            // RFC 8446 §5.1: Handshake fragments MUST NOT be zero-length.
            if (ptLen <= 0 || ++nonAppCount > 64)
            {
                _WipeSessionState();
                return D_IOERR_TLS;
            }
            if (m_postHsLen + ptLen > 65536 || !_EnsureBufCap(m_postHsBuf, m_postHsLen + ptLen))
            {
                _WipeSessionState();
                return D_IOERR_TLS;
            }
            DStdLib::memcpy(m_postHsBuf.GetBuf() + m_postHsLen, decScratch.GetBuf(), (DSizeT)ptLen);
            m_postHsLen += ptLen;
            DInt32 pos = 0;
            while (pos < m_postHsLen)
            {
                DByte mt = 0;
                DInt32 mbl = 0;
                if (!DTLS13Wire::ParseHsHeader(m_postHsBuf.GetBuf() + pos, m_postHsLen - pos, &mt, &mbl)) break;
                if (pos + 4 + mbl > m_postHsLen) break;
                if (mt == DTLS13_HS_NEW_SESSION_TICKET)
                {
                    // Valid post-handshake ticket: consume and continue
                }
                else if (mt == DTLS13_HS_KEY_UPDATE)
                {
                    // RFC 8446 §5.1: KeyUpdate MUST end on a record boundary (no trailing bytes in same record).
                    if (pos + 4 + mbl != m_postHsLen)
                    {
                        _WipeSessionState();
                        return D_IOERR_TLS;
                    }
                    if (!_HandleKeyUpdate(m_postHsBuf.GetBuf() + pos + 4, mbl))
                    {
                        _WipeSessionState();
                        return D_IOERR_TLS;
                    }
                }
                else
                {
                    _WipeSessionState();
                    return D_IOERR_TLS;
                }
                pos += 4 + mbl;
            }
            if (pos > 0)
            {
                DInt32 rem = m_postHsLen - pos;
                if (rem > 0) DStdLib::memmove(m_postHsBuf.GetBuf(), m_postHsBuf.GetBuf() + pos, (DSizeT)rem);
                m_postHsLen = rem;
            }
            continue;
        }
        _WipeSessionState();
        return D_IOERR_TLS;
    }
}

DVoid DTLSSyncClient::CloseSession(DSocket sock)
{
    if (m_handshaked && sock != DBadSocket)
    {
        m_sock = sock;
        DByte alert[2] = { DTLS13_ALERT_WARNING, DTLS13_AD_CLOSE_NOTIFY };
        if (m_isV12)
        {
            if (m_v12WSeq < kAeadSoftLimit)
            {
                DByte rec[48];
                DInt32 rl = DTLS12::RecordSealEx(m_v12CliKey, m_v12KeyLen, m_v12CliSalt, m_v12WSeq, DTLS12_CT_ALERT,
                                                 0x0303, alert, 2, rec);
                if (rl > 0) _SendPlainRecord12(DTLS12_CT_ALERT, rec, rl);
            }
        }
        else if (m_clientAppSeq < 0xFFFFFFFFFFFFFFFFULL)
        {
            _SendRecord13(m_clientAppKey, m_clientAppIv, &m_clientAppSeq, DTLS13_CT_ALERT, alert, 2);
        }
    }
    _WipeSessionState();
    m_v13Selected = false;
    m_allowFallback12 = false;
}
