//
//  DTLS13TrustStore.cpp
//

#include "DTLS13TrustStore.h"
#include "Codec/Serialize/DPEM.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Base/DFile.h"
#include "Base/DAPI.h"
#include "Base/DPath.h"
#include "Base/DThread.h"
#include "Base/DNew.h"

DTLS13TrustStore::DTLS13TrustStore() : m_anchors(NULL), m_count(0), m_cap(0) {}

DTLS13TrustStore::~DTLS13TrustStore()
{
    if (m_anchors != NULL) DFREE(m_anchors);
    m_anchors = NULL;
    m_count = 0;
    m_cap = 0;
}

DTLS13TrustStore::DTLS13TrustStore(DTLS13TrustStore&& other) noexcept : m_anchors(NULL), m_count(0), m_cap(0)
{
    Swap(other);
}

DTLS13TrustStore& DTLS13TrustStore::operator=(DTLS13TrustStore&& other) noexcept
{
    if (this != &other)
    {
        DTLS13TrustStore tmp((DTLS13TrustStore&&)other);
        Swap(tmp);
    }
    return *this;
}

DVoid DTLS13TrustStore::Swap(DTLS13TrustStore& other) noexcept
{
    DTLS13X509::DTLS13PubKeyDesc* tmpA = m_anchors;
    m_anchors = other.m_anchors;
    other.m_anchors = tmpA;

    DInt32 tmpCount = m_count;
    m_count = other.m_count;
    other.m_count = tmpCount;

    DInt32 tmpCap = m_cap;
    m_cap = other.m_cap;
    other.m_cap = tmpCap;
}

DBool DTLS13TrustStore::_Reserve(DInt32 want)
{
    if (want <= m_cap) return true;
    if (want > DTLS13_TRUSTSTORE_MAX_ANCHORS) return false;
    DInt32 ncap = (m_cap == 0) ? 16 : m_cap * 2;
    if (ncap < want) ncap = want;
    if (ncap > DTLS13_TRUSTSTORE_MAX_ANCHORS) ncap = DTLS13_TRUSTSTORE_MAX_ANCHORS;
    DTLS13X509::DTLS13PubKeyDesc* na =
        (DTLS13X509::DTLS13PubKeyDesc*)DALLOC((DUInt32)(sizeof(DTLS13X509::DTLS13PubKeyDesc) * (DSizeT)ncap));
    if (na == NULL) return false;
    DStdLib::memset(na, 0, sizeof(DTLS13X509::DTLS13PubKeyDesc) * (DSizeT)ncap);
    if (m_count > 0) DStdLib::memcpy(na, m_anchors, sizeof(DTLS13X509::DTLS13PubKeyDesc) * (DSizeT)m_count);
    if (m_anchors != NULL) DFREE(m_anchors);
    m_anchors = na;
    m_cap = ncap;
    return true;
}

DBool DTLS13TrustStore::AddDesc(const DTLS13X509::DTLS13PubKeyDesc& desc)
{
    if (!_Reserve(m_count + 1)) return false;
    m_anchors[m_count] = desc;
    m_count++;
    return true;
}

DBool DTLS13TrustStore::AddEd25519(const DByte ed25519_pk[32])
{
    if (!_Reserve(m_count + 1)) return false;
    if (!ed25519_pk) return false;
    DStdLib::memset(&m_anchors[m_count], 0, sizeof(m_anchors[0]));
    m_anchors[m_count].alg = 0;
    for (DInt32 i = 0; i < 32; i++)
        m_anchors[m_count].ed25519_pk[i] = ed25519_pk[i];
    m_count++;
    return true;
}

DBool DTLS13TrustStore::AddEcdsaP256(const DByte ecdsa_pk[64])
{
    if (!_Reserve(m_count + 1)) return false;
    if (!ecdsa_pk) return false;
    DStdLib::memset(&m_anchors[m_count], 0, sizeof(m_anchors[0]));
    m_anchors[m_count].alg = 1;
    for (DInt32 i = 0; i < 64; i++)
        m_anchors[m_count].ecdsa_pk[i] = ecdsa_pk[i];
    m_count++;
    return true;
}

DBool DTLS13TrustStore::AddEcdsaP384(const DByte ecdsa_pk[96])
{
    if (!_Reserve(m_count + 1)) return false;
    if (!ecdsa_pk) return false;
    DStdLib::memset(&m_anchors[m_count], 0, sizeof(m_anchors[0]));
    m_anchors[m_count].alg = 3;
    for (DInt32 i = 0; i < 96; i++)
        m_anchors[m_count].ecdsa_p384_pk[i] = ecdsa_pk[i];
    m_count++;
    return true;
}

DBool DTLS13TrustStore::AddEcdsaP521(const DByte ecdsa_pk[132])
{
    if (!_Reserve(m_count + 1)) return false;
    if (!ecdsa_pk) return false;
    DStdLib::memset(&m_anchors[m_count], 0, sizeof(m_anchors[0]));
    m_anchors[m_count].alg = 4;
    for (DInt32 i = 0; i < 132; i++)
        m_anchors[m_count].ecdsa_p521_pk[i] = ecdsa_pk[i];
    m_count++;
    return true;
}

DBool DTLS13TrustStore::AddRSA(const DByte* n, DInt32 nLen, const DByte* e, DInt32 eLen)
{
    if (!_Reserve(m_count + 1)) return false;
    if (!n || nLen <= 0 || nLen > (DInt32)sizeof(m_anchors[0].rsa_n)) return false;
    if (!e || eLen <= 0 || eLen > (DInt32)sizeof(m_anchors[0].rsa_e)) return false;

    DStdLib::memset(&m_anchors[m_count], 0, sizeof(m_anchors[0]));
    m_anchors[m_count].alg = 2;
    // 上面已按 sizeof 上限拒绝, 这里再 clamp 一次是给 GCC -O2 的值域分析看的: 逐字节循环写
    // rsa_e[i] 在 arm64 Release 触 -Werror=stringop-overflow 误报 ("writing 1 byte into a region of size 0").
    const DInt32 nCopy = nLen < (DInt32)sizeof(m_anchors[0].rsa_n) ? nLen : (DInt32)sizeof(m_anchors[0].rsa_n);
    const DInt32 eCopy = eLen < (DInt32)sizeof(m_anchors[0].rsa_e) ? eLen : (DInt32)sizeof(m_anchors[0].rsa_e);
    DStdLib::memcpy(m_anchors[m_count].rsa_n, n, (DSizeT)nCopy);
    m_anchors[m_count].rsa_n_len = nCopy;
    DStdLib::memcpy(m_anchors[m_count].rsa_e, e, (DSizeT)eCopy);
    m_anchors[m_count].rsa_e_len = eCopy;
    m_count++;
    return true;
}

DBool DTLS13TrustStore::AddMLDSA44(const DByte pk[1312])
{
    if (!pk || !_Reserve(m_count + 1)) return false;
    DStdLib::memset(&m_anchors[m_count], 0, sizeof(m_anchors[0]));
    m_anchors[m_count].alg = 5;
    DStdLib::memcpy(m_anchors[m_count].mldsa_pk, pk, 1312);
    m_anchors[m_count].mldsa_pk_len = 1312;
    m_count++;
    return true;
}

DBool DTLS13TrustStore::AddMLDSA65(const DByte pk[1952])
{
    if (!pk || !_Reserve(m_count + 1)) return false;
    DStdLib::memset(&m_anchors[m_count], 0, sizeof(m_anchors[0]));
    m_anchors[m_count].alg = 6;
    DStdLib::memcpy(m_anchors[m_count].mldsa_pk, pk, 1952);
    m_anchors[m_count].mldsa_pk_len = 1952;
    m_count++;
    return true;
}

DBool DTLS13TrustStore::AddMLDSA87(const DByte pk[2592])
{
    if (!pk || !_Reserve(m_count + 1)) return false;
    DStdLib::memset(&m_anchors[m_count], 0, sizeof(m_anchors[0]));
    m_anchors[m_count].alg = 7;
    DStdLib::memcpy(m_anchors[m_count].mldsa_pk, pk, 2592);
    m_anchors[m_count].mldsa_pk_len = 2592;
    m_count++;
    return true;
}

DBool DTLS13TrustStore::AddSLHDSA(DInt32 alg, const DByte* pk, DInt32 pkLen)
{
    if (!pk || alg < 8 || alg > 15) return false;
    DInt32 expectLen = (alg <= 11) ? 32 : ((alg <= 13) ? 48 : 64);
    if (pkLen != expectLen || !_Reserve(m_count + 1)) return false;
    DStdLib::memset(&m_anchors[m_count], 0, sizeof(m_anchors[0]));
    m_anchors[m_count].alg = alg;
    DStdLib::memcpy(m_anchors[m_count].slhdsa_pk, pk, (DSizeT)pkLen);
    m_anchors[m_count].slhdsa_pk_len = pkLen;
    m_count++;
    return true;
}

DBool DTLS13TrustStore::ValidateChain(const DByte* const* certs, const DInt32* cert_lens, DInt32 n_certs,
                                      const DByte* hostname, DInt32 hostname_len,
                                      const DByte now_yyyymmddhhmmss[14]) const
{
    if (!certs || !cert_lens || n_certs <= 0 || !now_yyyymmddhhmmss) return false;
    if (hostname_len < 0 || (hostname_len > 0 && !hostname)) return false;
    for (DInt32 i = 0; i < m_count; i++)
    {
        if (DTLS13X509::ValidateChainAny(certs, cert_lens, n_certs, &m_anchors[i], hostname, hostname_len,
                                         now_yyyymmddhhmmss))
        {
            return true;
        }
    }
    return false;
}

DBool DTLS13TrustStore::ValidateClientChain(const DByte* const* certs, const DInt32* cert_lens, DInt32 n_certs,
                                            const DByte now_yyyymmddhhmmss[14]) const
{
    if (!certs || !cert_lens || n_certs <= 0 || !now_yyyymmddhhmmss) return false;
    for (DInt32 i = 0; i < m_count; i++)
    {
        if (DTLS13X509::ValidateClientChainAny(certs, cert_lens, n_certs, &m_anchors[i], now_yyyymmddhhmmss))
        {
            return true;
        }
    }
    return false;
}

namespace
{

// Find next "-----BEGIN CERTIFICATE-----" starting from `from`, return
// position of the '-' (start of the marker). Returns -1 if not found.
static DInt32 find_begin_cert(const DChar* buf, DInt32 buf_len, DInt32 from)
{
    if (buf == NULL || buf_len < 27 || from < 0 || from >= buf_len) return -1;
    static const DChar marker[] = "-----BEGIN CERTIFICATE-----";
    DInt32 ml = 27;
    for (DInt32 i = from; i + ml <= buf_len; i++)
    {
        DBool match = true;
        for (DInt32 j = 0; j < ml; j++)
        {
            if (buf[i + j] != marker[j])
            {
                match = false;
                break;
            }
        }
        if (match) return i;
    }
    return -1;
}

// Find next "-----END CERTIFICATE-----" starting from `from`, return
// position past the trailing '-'. Returns -1 if not found.
static DInt32 find_end_cert(const DChar* buf, DInt32 buf_len, DInt32 from)
{
    if (buf == NULL || buf_len < 25 || from < 0 || from >= buf_len) return -1;
    static const DChar marker[] = "-----END CERTIFICATE-----";
    DInt32 ml = 25;
    for (DInt32 i = from; i + ml <= buf_len; i++)
    {
        DBool match = true;
        for (DInt32 j = 0; j < ml; j++)
        {
            if (buf[i + j] != marker[j])
            {
                match = false;
                break;
            }
        }
        if (match) return i + ml;
    }
    return -1;
}

}  // namespace

DBool DTLS13TrustStore::LoadFromPEMBundle(const DChar* pem_buf, DInt32 pem_len, DInt32* added_out)
{
    if (added_out) *added_out = 0;
    if (!pem_buf || pem_len <= 0) return true;  // empty bundle is fine

    DInt32 pos = 0;
    while (pos < pem_len)
    {
        DInt32 begin = find_begin_cert(pem_buf, pem_len, pos);
        if (begin < 0) break;
        DInt32 end = find_end_cert(pem_buf, pem_len, begin);
        if (end < 0) break;

        // Decode this single cert block (dynamic cap up to 96KB PEM to accommodate PQ SLH-DSA-256f certs)
        DInt32 block_len = end - begin;
        if (block_len > 0 && block_len <= 98304)
        {
            DByte* der = (DByte*)DALLOC((DUInt32)block_len);
            if (der != NULL)
            {
                DInt32 der_len = DPEM::Decode(pem_buf + begin, block_len, "CERTIFICATE", der, block_len);
                if (der_len > 0)
                {
                    // Auto-detect algorithm + add
                    DTLS13X509::DTLS13PubKeyDesc desc;
                    if (DTLS13X509::ExtractPubKeyDesc(der, der_len, &desc))
                    {
                        if (!_Reserve(m_count + 1))
                        {
                            DFREE(der);
                            break;
                        }
                        m_anchors[m_count] = desc;
                        m_count++;
                        if (added_out) (*added_out)++;
                    }
                }
                DFREE(der);
            }
        }
        pos = end;
    }
    return true;
}

DBool DTLS13TrustStore::LoadFromFile(DCStr path, DInt32* added_out)
{
    if (added_out != NULL) *added_out = 0;
    if (path == NULL || *path == 0) return false;
    DBuffer f = DFile::FilePath2Buffer(path);
    if (f.GetSize() == 0) return false;
    DInt32 added = 0;
    DBool ok = LoadFromPEMBundle((const DChar*)f.GetBuf(), (DInt32)f.GetSize(), &added);
    if (added_out != NULL) *added_out = added;
    return ok && added > 0;
}

namespace
{
struct _DirLoadCtx
{
    DTLS13TrustStore* store;
    const char* dirPath;
    DInt32 visited;
    DInt32 added;
};

static DVoid _DirLoadCb(const char* name, DBool isDir, DVoid* ud)
{
    _DirLoadCtx* ctx = (_DirLoadCtx*)ud;
    if (ctx == NULL || isDir || name == NULL || name[0] == 0) return;
    if (ctx->visited >= 2048 || ctx->store->GetCount() >= DTLS13_TRUSTSTORE_MAX_ANCHORS) return;
    ctx->visited++;

    DStringA full = DPath::Join(ctx->dirPath, name);
    // 先 stat 判普通文件与大小上限: 跳过 POSIX FIFO/设备节点 (防 open 阻塞) 与超大文件 (防 OOM);
    // 仍跟随符号链接, 以兼容 Linux /etc/ssl/certs/*.0 -> /usr/share/ca-certificates/ 布局.
    DFileStat st;
    if (!DBaseAPI::FileStatByPath(full.GetStr(), &st) || !st.isReg || st.size == 0ULL || st.size > 262144ULL) return;

    DInt32 fd = DBaseAPI::FileOpenRW(full.GetStr(), D_FILE_RDONLY);
    if (!DBaseAPI::FileFdValid(fd)) return;
    DInt64 fsz = DBaseAPI::FileSizeFd(fd);
    if (fsz <= 0 || fsz > 262144LL)
    {
        DBaseAPI::FileCloseFd(fd);
        return;
    }
    DBuffer f((DUInt32)fsz);
    if (f.GetSize() != (DUInt32)fsz)
    {
        DBaseAPI::FileCloseFd(fd);
        return;
    }
    DInt32 total = 0;
    while (total < (DInt32)fsz)
    {
        DInt32 got = DBaseAPI::FilePRead(fd, f.GetBuf() + total, (DInt32)fsz - total, (DInt64)total);
        if (got <= 0) break;
        total += got;
    }
    DBaseAPI::FileCloseFd(fd);
    if (total <= 0) return;

    DInt32 nPem = 0;
    ctx->store->LoadFromPEMBundle((const DChar*)f.GetBuf(), total, &nPem);
    if (nPem > 0)
    {
        ctx->added += nPem;
        return;
    }
    // 非 PEM 文件尝试按单张 DER 证书解析 (部分系统/私有 CA 目录存 .der/.cer)
    if (total <= 32768)
    {
        DTLS13X509::DTLS13PubKeyDesc desc;
        if (DTLS13X509::ExtractPubKeyDesc(f.GetBuf(), total, &desc))
        {
            if (ctx->store->AddDesc(desc)) ctx->added++;
        }
    }
}
}  // namespace

DBool DTLS13TrustStore::LoadFromDirectory(DCStr dirPath, DInt32* added_out)
{
    if (added_out != NULL) *added_out = 0;
    if (dirPath == NULL || *dirPath == 0) return false;
    _DirLoadCtx ctx;
    ctx.store = this;
    ctx.dirPath = dirPath;
    ctx.visited = 0;
    ctx.added = 0;
    DInt32 listed = DBaseAPI::ListDir(dirPath, _DirLoadCb, &ctx);
    if (added_out != NULL) *added_out = ctx.added;
    return listed >= 0 && ctx.added > 0;
}

// ---- 系统 CA bundle (R1.3) ----
// 没有 OS 级链验证 API 的平台从这些文件建信任库. 顺序: Debian/Ubuntu → RHEL/Fedora → SUSE → Fedora 新式 → Alpine/mac →
// Homebrew openssl → 其它. 第一个能加进至少一个根的文件即用 (不合并多个文件).
static const DCStr kSystemBundlePaths[] = {
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
    "/usr/local/etc/openssl/cert.pem",
    "/opt/homebrew/etc/openssl@3/cert.pem",
    "/etc/openssl/certs/ca-certificates.crt",
};

// 无单一 bundle 文件的平台 (Android 14+ Conscrypt APEX、Android <=13 system cacerts、精简 Linux hash 目录)
static const DCStr kSystemCertDirs[] = {
    "/apex/com.android.conscrypt/cacerts",
    "/system/etc/security/cacerts",
    "/etc/ssl/certs",
};

static DTLS13TrustStore* s_systemStore = NULL;
static DBool s_systemTried = false;
static DMutexLock s_systemLock;

struct _DTLS13TrustStoreReaper
{
    _DTLS13TrustStoreReaper() = default;
    ~_DTLS13TrustStoreReaper()
    {
        delete s_systemStore;
        s_systemStore = NULL;
        s_systemTried = false;
    }
    D_DISALLOW_COPY_AND_ASSIGN(_DTLS13TrustStoreReaper)
};
static _DTLS13TrustStoreReaper s_systemStoreReaper;

const DTLS13TrustStore* DTLS13TrustStore::System()
{
    DMutexLockGuard g(s_systemLock);
    if (!s_systemTried)
    {
        s_systemTried = true;
        s_systemStore = ::new (DNewNothrow) DTLS13TrustStore();
        if (s_systemStore != NULL)
        {
            for (DInt32 i = 0; i < (DInt32)(sizeof(kSystemBundlePaths) / sizeof(kSystemBundlePaths[0])); i++)
            {
                DInt32 added = 0;
                if (s_systemStore->LoadFromFile(kSystemBundlePaths[i], &added) && added > 0) break;
            }
            if (s_systemStore->GetCount() == 0)
            {
                for (DInt32 i = 0; i < (DInt32)(sizeof(kSystemCertDirs) / sizeof(kSystemCertDirs[0])); i++)
                {
                    DInt32 added = 0;
                    if (s_systemStore->LoadFromDirectory(kSystemCertDirs[i], &added) && added > 0) break;
                }
            }
        }
    }
    return s_systemStore;
}
