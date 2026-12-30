//
//  DTLS13PrivKey.cpp — 私钥 PEM/DER 解析 / 编码 / TLS 1.3 签名 (见 .h)
//

#include "DTLS13PrivKey.h"
#include "DTLS13Wire.h"  // DTLS13_SIG_*
#include "Codec/Serialize/DPEM.h"
#include "Crypt/ECC/DECP256.h"
#include "Crypt/ECC/DECP384.h"
#include "Crypt/ECC/DEd25519.h"
#include "Crypt/ECC/DECDSADER.h"
#include "Crypt/Cipher/Asym/DRSAPSS.h"
#include "Crypt/Cipher/Asym/DASymCrypt.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Misc/DSecureCompare.h"
#include "Base/DStdLib.h"

namespace
{

// OID 内容字节 (不含 tag/len)
static const DByte kOidRsa[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
static const DByte kOidEcPub[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
static const DByte kOidP256[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
static const DByte kOidP384[] = { 0x2B, 0x81, 0x04, 0x00, 0x22 };
static const DByte kOidEd25519[] = { 0x2B, 0x65, 0x70 };

// ---- DER 游标 ----

// 读 tag + 长度, 返头部字节数; -1 = 坏 (不定长 / 高 tag / 溢出)
static DInt32 der_hdr(const DByte* p, DInt32 avail, DByte* tag, DInt32* clen)
{
    if (p == NULL || avail < 2 || tag == NULL || clen == NULL) return -1;
    if ((p[0] & 0x1F) == 0x1F) return -1;
    *tag = p[0];
    DByte l0 = p[1];
    if (l0 < 0x80)
    {
        *clen = (DInt32)l0;
        return 2;
    }
    if (l0 == 0x80) return -1;
    DInt32 n = l0 & 0x7F;
    if (n > 3 || avail < 2 + n) return -1;
    DInt32 v = 0;
    for (DInt32 i = 0; i < n; i++)
        v = (v << 8) | p[2 + i];
    if (v < 0) return -1;
    *clen = v;
    return 2 + n;
}

// 读 buf[*pos..end) 的下一项: expectTag != 0 时校 tag; 返内容指针/长并推进 *pos.
static DBool der_next(const DByte* buf, DInt32 end, DInt32* pos, DByte expectTag, const DByte** content, DInt32* clen,
                      DByte* tagOut = NULL)
{
    if (buf == NULL || pos == NULL || *pos < 0 || *pos >= end) return false;
    DByte tag = 0;
    DInt32 cl = 0;
    DInt32 h = der_hdr(buf + *pos, end - *pos, &tag, &cl);
    if (h < 0) return false;
    if (*pos + h + cl > end) return false;
    if (expectTag != 0 && tag != expectTag) return false;
    if (content != NULL) *content = buf + *pos + h;
    if (clen != NULL) *clen = cl;
    if (tagOut != NULL) *tagOut = tag;
    *pos += h + cl;
    return true;
}

// INTEGER 内容 → 去前导零的大端字节 (拒负数 / 空 / 超容量)
static DBool der_uint(const DByte* c, DInt32 cl, DByte* out, DInt32 cap, DInt32* outLen)
{
    if (c == NULL || cl <= 0 || out == NULL || outLen == NULL || cap <= 0) return false;
    if (c[0] & 0x80) return false;
    DInt32 i = 0;
    while (i < cl - 1 && c[i] == 0)
        i++;
    DInt32 n = cl - i;
    if (n > cap) return false;
    DStdLib::memcpy(out, c + i, n);
    *outLen = n;
    return true;
}

static DBool oid_eq(const DByte* c, DInt32 cl, const DByte* oid, DInt32 oidLen)
{
    if (c == NULL || cl <= 0 || oid == NULL || oidLen <= 0) return false;
    return cl == oidLen && DStdLib::memcmp(c, oid, oidLen) == 0;
}

// ---- DER 写 ----

static DInt32 der_len_bytes(DInt32 n)
{
    return n < 0x80 ? 1 : (n < 0x100 ? 2 : (n < 0x10000 ? 3 : 4));
}

static DInt32 der_put_hdr(DByte* out, DByte tag, DInt32 n)
{
    out[0] = tag;
    if (n < 0x80)
    {
        out[1] = (DByte)n;
        return 2;
    }
    if (n < 0x100)
    {
        out[1] = 0x81;
        out[2] = (DByte)n;
        return 3;
    }
    if (n < 0x10000)
    {
        out[1] = 0x82;
        out[2] = (DByte)(n >> 8);
        out[3] = (DByte)n;
        return 4;
    }
    out[1] = 0x83;
    out[2] = (DByte)(n >> 16);
    out[3] = (DByte)(n >> 8);
    out[4] = (DByte)n;
    return 5;
}

// 一个 TLV 写进 out; 返总长, -1 = 放不下
static DInt32 der_put_tlv(DByte* out, DInt32 cap, DByte tag, const DByte* c, DInt32 cl)
{
    if (cl < 0) return -1;
    DInt32 total = 1 + der_len_bytes(cl) + cl;
    if (out == NULL || cap < total) return -1;
    DInt32 h = der_put_hdr(out, tag, cl);
    if (cl > 0 && c != NULL) DStdLib::memcpy(out + h, c, cl);
    return total;
}

// 无符号大整数 → INTEGER (高位为 1 时补 0x00; 空 / 全零 → 单字节 0)
static DInt32 der_put_uint(DByte* out, DInt32 cap, const DByte* v, DInt32 vl)
{
    DByte zero = 0;
    const DByte* s = v;
    DInt32 n = vl;
    if (s == NULL || n <= 0)
    {
        s = &zero;
        n = 1;
    }
    else
    {
        DInt32 i = 0;
        while (i < n - 1 && s[i] == 0)
            i++;
        s += i;
        n -= i;
    }
    DBool pad = (s[0] & 0x80) != 0;
    DInt32 cl = n + (pad ? 1 : 0);
    DInt32 total = 1 + der_len_bytes(cl) + cl;
    if (out == NULL || cap < total) return -1;
    DInt32 h = der_put_hdr(out, 0x02, cl);
    if (pad) out[h++] = 0;
    DStdLib::memcpy(out + h, s, n);
    return total;
}

// 追加一段已编码字节到 out[*pos], 越界返 false
static DBool der_append(DByte* out, DInt32 cap, DInt32* pos, DInt32 n)
{
    if (n < 0 || *pos + n > cap) return false;
    *pos += n;
    return true;
}

// ---- 哈希 (大端字节输出) ----
static DVoid sha256_be(const DByte* msg, DInt32 msgLen, DByte out[32])
{
    DUInt32 h[8];
    DDigest::sha256_hash((DByte*)msg, msgLen, h);
    const DByte* src = (const DByte*)h;
    for (DInt32 i = 0; i < 32; i++)
        out[i] = src[i];
    DSecureZero(h, sizeof(h));
}

static DVoid sha384_be(const DByte* msg, DInt32 msgLen, DByte out[48])
{
    DUInt64 h[6];
    DDigest::sha384_hash((DByte*)msg, msgLen, h);
    for (DInt32 w = 0; w < 6; w++)
    {
        DUInt64 v = h[w];
        for (DInt32 b = 0; b < 8; b++)
            out[w * 8 + b] = (DByte)((v >> ((7 - b) * 8)) & 0xFF);
    }
    DSecureZero(h, sizeof(h));
}

}  // namespace


DTLS13PrivKey::DTLS13PrivKey()
{
    Clear();
}

DTLS13PrivKey::~DTLS13PrivKey()
{
    Clear();
}

DTLS13PrivKey::DTLS13PrivKey(const DTLS13PrivKey& other)
{
    DStdLib::memcpy(this, &other, sizeof(*this));
}

DTLS13PrivKey& DTLS13PrivKey::operator=(const DTLS13PrivKey& other)
{
    if (this != &other)
    {
        DStdLib::memcpy(this, &other, sizeof(*this));
    }
    return *this;
}

DTLS13PrivKey::DTLS13PrivKey(DTLS13PrivKey&& other) noexcept
{
    DStdLib::memcpy(this, &other, sizeof(*this));
    other.Clear();
}

DTLS13PrivKey& DTLS13PrivKey::operator=(DTLS13PrivKey&& other) noexcept
{
    if (this != &other)
    {
        DStdLib::memcpy(this, &other, sizeof(*this));
        other.Clear();
    }
    return *this;
}

DVoid DTLS13PrivKey::Swap(DTLS13PrivKey& other) noexcept
{
    DTLS13PrivKey tmp;
    DStdLib::memcpy(&tmp, this, sizeof(*this));
    DStdLib::memcpy(this, &other, sizeof(*this));
    DStdLib::memcpy(&other, &tmp, sizeof(*this));
    tmp.Clear();
}

DVoid DTLS13PrivKey::Clear()
{
    DSecureZero(this, sizeof(*this));
    alg = DTLS13_PK_NONE;
}


// ============================================================================
// 解析
// ============================================================================

DBool DTLS13PrivKey::Parse(const DByte* data, DInt32 len, DTLS13PrivKey* out)
{
    if (out != NULL) out->Clear();
    if (data == NULL || len <= 0 || out == NULL) return false;
    for (DInt32 i = 0; i + 11 <= len && i < 4096; i++)
    {
        if (DStdLib::memcmp(data + i, "-----BEGIN ", 11) == 0) return ParsePEM((const DChar*)data, len, out);
    }
    return ParseDER(data, len, out);
}

DBool DTLS13PrivKey::ParsePEM(const DChar* pem, DInt32 pemLen, DTLS13PrivKey* out)
{
    if (out != NULL) out->Clear();
    if (pem == NULL || pemLen <= 0 || out == NULL) return false;
    static const char* kLabels[3] = { "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY" };
    DInt32 i = 0;
    while (i + 11 <= pemLen)
    {
        if (DStdLib::memcmp(pem + i, "-----BEGIN ", 11) != 0)
        {
            i++;
            continue;
        }
        DInt32 ls = i + 11;
        DInt32 le = ls;
        while (le < pemLen && pem[le] != '-')
            le++;
        DInt32 labelLen = le - ls;
        DInt32 which = -1;
        for (DInt32 k = 0; k < 3; k++)
        {
            DInt32 kl = (DInt32)DStdLib::strlen(kLabels[k]);
            if (kl == labelLen && DStdLib::memcmp(pem + ls, kLabels[k], kl) == 0)
            {
                which = k;
                break;
            }
        }
        if (which < 0)
        {
            i = le;  // 别的块 (CERTIFICATE / ENCRYPTED PRIVATE KEY ...): 跳过
            continue;
        }
        DByte der[4096];  // 4096 位 RSA 的 PKCS#8 ≈ 2.4 KB
        DInt32 dl = DPEM::Decode(pem + i, pemLen - i, kLabels[which], der, (DInt32)sizeof(der));
        DBool ok = false;
        if (dl > 0)
        {
            if (which == 1)
                ok = ParsePKCS1RSA(der, dl, out);
            else if (which == 2)
                ok = ParseSEC1EC(der, dl, out);
            else
                ok = ParsePKCS8(der, dl, out);
        }
        DSecureZero(der, sizeof(der));
        return ok;
    }
    return false;
}

DBool DTLS13PrivKey::ParseDER(const DByte* der, DInt32 len, DTLS13PrivKey* out)
{
    if (out != NULL) out->Clear();
    if (der == NULL || len < 4 || out == NULL) return false;
    DByte tag = 0;
    DInt32 cl = 0;
    DInt32 h = der_hdr(der, len, &tag, &cl);
    if (h < 0 || tag != 0x30 || h + cl > len) return false;
    DInt32 pos = h;
    DInt32 end = h + cl;
    const DByte* c = NULL;
    DInt32 n = 0;
    if (!der_next(der, end, &pos, 0x02, &c, &n)) return false;  // version
    DByte t2 = 0;
    DInt32 l2 = 0;
    if (der_hdr(der + pos, end - pos, &t2, &l2) < 0) return false;
    if (t2 == 0x30) return ParsePKCS8(der, end, out);
    if (t2 == 0x02) return ParsePKCS1RSA(der, end, out);
    if (t2 == 0x04) return ParseSEC1EC(der, end, out);
    return false;
}

DBool DTLS13PrivKey::ParsePKCS8(const DByte* der, DInt32 len, DTLS13PrivKey* out)
{
    if (out != NULL) out->Clear();
    if (der == NULL || len < 4 || out == NULL) return false;
    DByte tag = 0;
    DInt32 cl = 0;
    DInt32 h = der_hdr(der, len, &tag, &cl);
    if (h < 0 || tag != 0x30 || h + cl > len) return false;
    DInt32 pos = h;
    DInt32 end = h + cl;
    const DByte* c = NULL;
    DInt32 n = 0;
    if (!der_next(der, end, &pos, 0x02, &c, &n)) return false;  // version 0 / 1
    const DByte* alg = NULL;
    DInt32 algLen = 0;
    if (!der_next(der, end, &pos, 0x30, &alg, &algLen)) return false;  // AlgorithmIdentifier
    DInt32 ap = 0;
    const DByte* oid = NULL;
    DInt32 oidLen = 0;
    if (!der_next(alg, algLen, &ap, 0x06, &oid, &oidLen)) return false;
    const DByte* pk = NULL;
    DInt32 pkLen = 0;
    if (!der_next(der, end, &pos, 0x04, &pk, &pkLen)) return false;  // privateKey OCTET STRING
    // attributes [0] / publicKey [1] 可选, 不看.

    if (oid_eq(oid, oidLen, kOidRsa, sizeof(kOidRsa))) return ParsePKCS1RSA(pk, pkLen, out);
    if (oid_eq(oid, oidLen, kOidEcPub, sizeof(kOidEcPub)))
    {
        DInt32 hint = DTLS13_PK_NONE;
        if (ap < algLen)
        {
            const DByte* curve = NULL;
            DInt32 curveLen = 0;
            DByte ct = 0;
            if (!der_next(alg, algLen, &ap, 0, &curve, &curveLen, &ct)) return false;
            if (ct == 0x06)
            {
                if (oid_eq(curve, curveLen, kOidP256, sizeof(kOidP256)))
                    hint = DTLS13_PK_EC_P256;
                else if (oid_eq(curve, curveLen, kOidP384, sizeof(kOidP384)))
                    hint = DTLS13_PK_EC_P384;
                else
                    return false;  // 不支持的曲线 (secp521r1 / brainpool / 显式参数)
            }
        }
        return ParseSEC1EC(pk, pkLen, out, hint);
    }
    if (oid_eq(oid, oidLen, kOidEd25519, sizeof(kOidEd25519)))
    {
        // CurvePrivateKey ::= OCTET STRING (RFC 8410 §7): 04 20 <seed>
        DInt32 sp = 0;
        const DByte* seed = NULL;
        DInt32 seedLen = 0;
        if (!der_next(pk, pkLen, &sp, 0x04, &seed, &seedLen) || seedLen != 32) return false;
        out->alg = DTLS13_PK_ED25519;
        DStdLib::memcpy(out->ed_seed, seed, 32);
        DEd25519::KeyPair(out->ed_seed, out->ed_pub, out->ed_priv);
        return true;
    }
    return false;
}

DBool DTLS13PrivKey::ParsePKCS1RSA(const DByte* der, DInt32 len, DTLS13PrivKey* out)
{
    if (out != NULL) out->Clear();
    if (der == NULL || len < 4 || out == NULL) return false;
    DByte tag = 0;
    DInt32 cl = 0;
    DInt32 h = der_hdr(der, len, &tag, &cl);
    if (h < 0 || tag != 0x30 || h + cl > len) return false;
    DInt32 pos = h;
    DInt32 end = h + cl;
    const DByte* c = NULL;
    DInt32 n = 0;
    if (!der_next(der, end, &pos, 0x02, &c, &n)) return false;  // version (0; 1 = multi-prime, 只取前两素数)
    DBool ok = true;
    if (ok && der_next(der, end, &pos, 0x02, &c, &n))
        ok = der_uint(c, n, out->rsa_n, DTLS13_PK_RSA_MAX, &out->rsa_n_len);
    else
        ok = false;
    if (ok && der_next(der, end, &pos, 0x02, &c, &n))
        ok = der_uint(c, n, out->rsa_e, 8, &out->rsa_e_len);
    else
        ok = false;
    if (ok && der_next(der, end, &pos, 0x02, &c, &n))
        ok = der_uint(c, n, out->rsa_d, DTLS13_PK_RSA_MAX, &out->rsa_d_len);
    else
        ok = false;
    // CRT 分量可选 (缺就当没有; 编码器写 0 的也当没有)
    if (ok && pos < end && der_next(der, end, &pos, 0x02, &c, &n))
        ok = der_uint(c, n, out->rsa_p, DTLS13_PK_RSA_PRIME_MAX, &out->rsa_p_len);
    if (ok && pos < end && der_next(der, end, &pos, 0x02, &c, &n))
        ok = der_uint(c, n, out->rsa_q, DTLS13_PK_RSA_PRIME_MAX, &out->rsa_q_len);
    if (ok && pos < end && der_next(der, end, &pos, 0x02, &c, &n))
        ok = der_uint(c, n, out->rsa_dp, DTLS13_PK_RSA_PRIME_MAX, &out->rsa_dp_len);
    if (ok && pos < end && der_next(der, end, &pos, 0x02, &c, &n))
        ok = der_uint(c, n, out->rsa_dq, DTLS13_PK_RSA_PRIME_MAX, &out->rsa_dq_len);
    if (ok && pos < end && der_next(der, end, &pos, 0x02, &c, &n))
        ok = der_uint(c, n, out->rsa_qinv, DTLS13_PK_RSA_PRIME_MAX, &out->rsa_qinv_len);
    if (ok && (out->rsa_n_len < 32 || (out->rsa_n[0] == 0) || out->rsa_d_len == 0)) ok = false;  // 至少 256 位
    if (ok && out->rsa_p_len == 1 && out->rsa_p[0] == 0)
    {
        // 编码器占位的 0: 视为没有 CRT 分量
        out->rsa_p_len = out->rsa_q_len = out->rsa_dp_len = out->rsa_dq_len = out->rsa_qinv_len = 0;
    }
    if (!ok)
    {
        out->Clear();
        return false;
    }
    out->alg = DTLS13_PK_RSA;
    return true;
}

DBool DTLS13PrivKey::ParseSEC1EC(const DByte* der, DInt32 len, DTLS13PrivKey* out, DInt32 curveHint)
{
    if (out != NULL) out->Clear();
    if (der == NULL || len < 4 || out == NULL) return false;
    DByte tag = 0;
    DInt32 cl = 0;
    DInt32 h = der_hdr(der, len, &tag, &cl);
    if (h < 0 || tag != 0x30 || h + cl > len) return false;
    DInt32 pos = h;
    DInt32 end = h + cl;
    const DByte* c = NULL;
    DInt32 n = 0;
    if (!der_next(der, end, &pos, 0x02, &c, &n)) return false;  // version
    if (n != 1 || c[0] != 1) return false;
    const DByte* d = NULL;
    DInt32 dLen = 0;
    if (!der_next(der, end, &pos, 0x04, &d, &dLen)) return false;  // privateKey
    DInt32 curve = curveHint;
    const DByte* pub = NULL;
    DInt32 pubLen = 0;
    while (pos < end)
    {
        const DByte* x = NULL;
        DInt32 xl = 0;
        DByte xt = 0;
        if (!der_next(der, end, &pos, 0, &x, &xl, &xt)) return false;
        if (xt == 0xA0)
        {  // parameters [0] EXPLICIT: namedCurve OID
            DInt32 xp = 0;
            const DByte* o = NULL;
            DInt32 ol = 0;
            if (!der_next(x, xl, &xp, 0x06, &o, &ol)) return false;
            if (oid_eq(o, ol, kOidP256, sizeof(kOidP256)))
                curve = DTLS13_PK_EC_P256;
            else if (oid_eq(o, ol, kOidP384, sizeof(kOidP384)))
                curve = DTLS13_PK_EC_P384;
            else
                return false;
        }
        else if (xt == 0xA1)
        {  // publicKey [1] EXPLICIT: BIT STRING 00 04 X Y
            DInt32 xp = 0;
            if (!der_next(x, xl, &xp, 0x03, &pub, &pubLen)) return false;
        }
    }
    if (curve != DTLS13_PK_EC_P256 && curve != DTLS13_PK_EC_P384) return false;
    DInt32 sl = (curve == DTLS13_PK_EC_P256) ? 32 : 48;
    // 标量: 去前导零后左补零到定长
    DInt32 i = 0;
    while (i < dLen - 1 && d[i] == 0)
        i++;
    if (dLen - i > sl || dLen - i <= 0) return false;
    DStdLib::memset(out->ec_d, 0, sizeof(out->ec_d));
    DStdLib::memcpy(out->ec_d + (sl - (dLen - i)), d + i, dLen - i);
    // 公钥: 派生; 文件带了就必须一致
    DByte derived[96];
    DBool okPub = (curve == DTLS13_PK_EC_P256) ? DECP256::DerivePublicKey(out->ec_d, derived)
                                               : DECP384::DerivePublicKey(out->ec_d, derived);
    if (!okPub)
    {
        DSecureZero(derived, sizeof(derived));
        out->Clear();
        return false;
    }
    if (pub != NULL)
    {
        if (pubLen != 2 + 2 * sl || pub[0] != 0x00 || pub[1] != 0x04 ||
            !DSecureCompare::Equal(pub + 2, derived, 2 * sl))
        {
            DSecureZero(derived, sizeof(derived));
            out->Clear();
            return false;
        }
    }
    DStdLib::memcpy(out->ec_pub, derived, 2 * sl);
    DSecureZero(derived, sizeof(derived));
    out->alg = curve;
    return true;
}


// ============================================================================
// 编码
// ============================================================================

DInt32 DTLS13PrivKey::EncodePKCS1RSA(const DTLS13PrivKey& key, DByte* out, DInt32 outCap)
{
    if (key.alg != DTLS13_PK_RSA || out == NULL || outCap <= 0) return -1;
    DByte body[9 * (DTLS13_PK_RSA_MAX + 6)];
    DInt32 bp = 0;
    DByte zero = 0;
    DInt32 cap = (DInt32)sizeof(body);
    DBool ok = der_append(body, cap, &bp, der_put_uint(body + bp, cap - bp, &zero, 1)) &&  // version 0
               der_append(body, cap, &bp, der_put_uint(body + bp, cap - bp, key.rsa_n, key.rsa_n_len)) &&
               der_append(body, cap, &bp, der_put_uint(body + bp, cap - bp, key.rsa_e, key.rsa_e_len)) &&
               der_append(body, cap, &bp, der_put_uint(body + bp, cap - bp, key.rsa_d, key.rsa_d_len)) &&
               der_append(body, cap, &bp, der_put_uint(body + bp, cap - bp, key.rsa_p, key.rsa_p_len)) &&
               der_append(body, cap, &bp, der_put_uint(body + bp, cap - bp, key.rsa_q, key.rsa_q_len)) &&
               der_append(body, cap, &bp, der_put_uint(body + bp, cap - bp, key.rsa_dp, key.rsa_dp_len)) &&
               der_append(body, cap, &bp, der_put_uint(body + bp, cap - bp, key.rsa_dq, key.rsa_dq_len)) &&
               der_append(body, cap, &bp, der_put_uint(body + bp, cap - bp, key.rsa_qinv, key.rsa_qinv_len));
    DInt32 ret = ok ? der_put_tlv(out, outCap, 0x30, body, bp) : -1;
    DSecureZero(body, sizeof(body));
    return ret;
}

// SEC1 ECPrivateKey; withParams=false 给 PKCS#8 内嵌用 (曲线在外层 AlgorithmIdentifier)
static DInt32 _EncodeSEC1(const DTLS13PrivKey& key, DBool withParams, DByte* out, DInt32 outCap)
{
    DInt32 sl = key.EcScalarLen();
    if (sl == 0 || out == NULL || outCap <= 0) return -1;
    const DByte* curveOid = (key.alg == DTLS13_PK_EC_P256) ? kOidP256 : kOidP384;
    DInt32 curveOidLen = (key.alg == DTLS13_PK_EC_P256) ? (DInt32)sizeof(kOidP256) : (DInt32)sizeof(kOidP384);
    DByte body[8 + 48 + 16 + 4 + 96];
    DInt32 bp = 0;
    DInt32 cap = (DInt32)sizeof(body);
    DByte one = 1;
    if (!der_append(body, cap, &bp, der_put_uint(body + bp, cap - bp, &one, 1)) ||
        !der_append(body, cap, &bp, der_put_tlv(body + bp, cap - bp, 0x04, key.ec_d, sl)))
    {
        DSecureZero(body, sizeof(body));
        return -1;
    }
    if (withParams)
    {
        DByte oidTlv[16];
        DInt32 ol = der_put_tlv(oidTlv, (DInt32)sizeof(oidTlv), 0x06, curveOid, curveOidLen);
        if (ol < 0 || !der_append(body, cap, &bp, der_put_tlv(body + bp, cap - bp, 0xA0, oidTlv, ol)))
        {
            DSecureZero(body, sizeof(body));
            return -1;
        }
    }
    DByte bits[2 + 96];
    bits[0] = 0x00;
    bits[1] = 0x04;
    DStdLib::memcpy(bits + 2, key.ec_pub, 2 * sl);
    DByte bsTlv[4 + 2 + 96];
    DInt32 bl = der_put_tlv(bsTlv, (DInt32)sizeof(bsTlv), 0x03, bits, 2 + 2 * sl);
    if (bl < 0 || !der_append(body, cap, &bp, der_put_tlv(body + bp, cap - bp, 0xA1, bsTlv, bl)))
    {
        DSecureZero(body, sizeof(body));
        return -1;
    }
    DInt32 ret = der_put_tlv(out, outCap, 0x30, body, bp);
    DSecureZero(body, sizeof(body));
    return ret;
}

DInt32 DTLS13PrivKey::EncodeSEC1EC(const DTLS13PrivKey& key, DByte* out, DInt32 outCap)
{
    return _EncodeSEC1(key, true, out, outCap);
}

DInt32 DTLS13PrivKey::EncodePKCS8(const DTLS13PrivKey& key, DByte* out, DInt32 outCap)
{
    if (!key.IsValid() || out == NULL || outCap <= 0) return -1;
    DByte inner[9 * (DTLS13_PK_RSA_MAX + 6) + 16];
    DInt32 il = -1;
    DByte algBody[32];
    DInt32 al = 0;
    if (key.alg == DTLS13_PK_RSA)
    {
        il = EncodePKCS1RSA(key, inner, (DInt32)sizeof(inner));
        al = der_put_tlv(algBody, (DInt32)sizeof(algBody), 0x06, kOidRsa, (DInt32)sizeof(kOidRsa));
        if (al < 0)
        {
            DSecureZero(inner, sizeof(inner));
            return -1;
        }
        DInt32 nl = der_put_tlv(algBody + al, (DInt32)sizeof(algBody) - al, 0x05, NULL, 0);  // NULL 参数
        if (nl < 0)
        {
            DSecureZero(inner, sizeof(inner));
            return -1;
        }
        al += nl;
    }
    else if (key.alg == DTLS13_PK_EC_P256 || key.alg == DTLS13_PK_EC_P384)
    {
        il = _EncodeSEC1(key, false, inner, (DInt32)sizeof(inner));
        al = der_put_tlv(algBody, (DInt32)sizeof(algBody), 0x06, kOidEcPub, (DInt32)sizeof(kOidEcPub));
        if (al < 0)
        {
            DSecureZero(inner, sizeof(inner));
            return -1;
        }
        const DByte* curveOid = (key.alg == DTLS13_PK_EC_P256) ? kOidP256 : kOidP384;
        DInt32 curveOidLen = (key.alg == DTLS13_PK_EC_P256) ? (DInt32)sizeof(kOidP256) : (DInt32)sizeof(kOidP384);
        DInt32 cl = der_put_tlv(algBody + al, (DInt32)sizeof(algBody) - al, 0x06, curveOid, curveOidLen);
        if (cl < 0)
        {
            DSecureZero(inner, sizeof(inner));
            return -1;
        }
        al += cl;
    }
    else if (key.alg == DTLS13_PK_ED25519)
    {
        il = der_put_tlv(inner, (DInt32)sizeof(inner), 0x04, key.ed_seed, 32);
        al = der_put_tlv(algBody, (DInt32)sizeof(algBody), 0x06, kOidEd25519, (DInt32)sizeof(kOidEd25519));
    }
    if (il < 0 || al < 0)
    {
        DSecureZero(inner, sizeof(inner));
        return -1;
    }

    DByte body[9 * (DTLS13_PK_RSA_MAX + 6) + 64];
    DInt32 bp = 0;
    DInt32 cap = (DInt32)sizeof(body);
    DByte zero = 0;
    DBool ok = der_append(body, cap, &bp, der_put_uint(body + bp, cap - bp, &zero, 1)) &&  // version 0
               der_append(body, cap, &bp, der_put_tlv(body + bp, cap - bp, 0x30, algBody, al)) &&
               der_append(body, cap, &bp, der_put_tlv(body + bp, cap - bp, 0x04, inner, il));
    DSecureZero(inner, sizeof(inner));
    DInt32 ret = ok ? der_put_tlv(out, outCap, 0x30, body, bp) : -1;
    DSecureZero(body, sizeof(body));
    return ret;
}


// ============================================================================
// TLS 1.3 签名
// ============================================================================

DUInt16 DTLS13PrivKey::ChooseSigScheme(const DTLS13PrivKey& key, const DByte* sig_algs, DInt32 nSig)
{
    if (!key.IsValid() || sig_algs == NULL || nSig <= 0) return 0;
    for (DInt32 i = 0; i < nSig; i++)
    {
        DUInt16 s = (DUInt16)(((DUInt16)sig_algs[2 * i] << 8) | sig_algs[2 * i + 1]);
        switch (key.alg)
        {
            case DTLS13_PK_RSA:
                if (s == DTLS13_SIG_RSA_PSS_RSAE_SHA256 || s == DTLS13_SIG_RSA_PSS_RSAE_SHA384 ||
                    s == DTLS13_SIG_RSA_PSS_RSAE_SHA512)
                    return s;
                break;
            case DTLS13_PK_EC_P256:
                if (s == DTLS13_SIG_ECDSA_SECP256R1_SHA256) return s;
                break;
            case DTLS13_PK_EC_P384:
                if (s == DTLS13_SIG_ECDSA_SECP384R1_SHA384) return s;
                break;
            case DTLS13_PK_ED25519:
                if (s == DTLS13_SIG_ED25519) return s;
                break;
            default:
                break;
        }
    }
    return 0;
}

DBool DTLS13PrivKey::SignTls(const DTLS13PrivKey& key, DUInt16 scheme, const DByte* content, DInt32 contentLen,
                             DByte* sig_out, DInt32 sig_cap, DInt32* sig_len_out)
{
    if (!key.IsValid() || content == NULL || contentLen <= 0 || sig_out == NULL || sig_len_out == NULL || sig_cap <= 0)
        return false;
    *sig_len_out = 0;
    if (key.alg == DTLS13_PK_RSA)
    {
        if (sig_cap < key.rsa_n_len) return false;
        DRSAKey priv;
        if (!priv.modulus.Load((DByte*)key.rsa_n, (DUInt32)key.rsa_n_len)) return false;
        if (!priv.exponent.Load((DByte*)key.rsa_d, (DUInt32)key.rsa_d_len)) return false;
        DBool ok = false;
        if (scheme == DTLS13_SIG_RSA_PSS_RSAE_SHA256)
            ok = DRSAPSS::SignPSS_SHA256(priv, content, contentLen, sig_out, 32);
        else if (scheme == DTLS13_SIG_RSA_PSS_RSAE_SHA384)
            ok = DRSAPSS::SignPSS_SHA384(priv, content, contentLen, sig_out, 48);
        else if (scheme == DTLS13_SIG_RSA_PSS_RSAE_SHA512)
            ok = DRSAPSS::SignPSS_SHA512(priv, content, contentLen, sig_out, 64);
        if (!ok) return false;
        *sig_len_out = key.rsa_n_len;
        return true;
    }
    if (key.alg == DTLS13_PK_EC_P256)
    {
        if (scheme != DTLS13_SIG_ECDSA_SECP256R1_SHA256 || sig_cap < DECDSA_DER_MAX_P256) return false;
        DByte digest[32];
        sha256_be(content, contentLen, digest);
        DByte raw[64];
        DBool ok = DECP256::ECDSA_Sign(key.ec_d, digest, raw);
        DSecureZero(digest, sizeof(digest));
        if (!ok)
        {
            DSecureZero(raw, sizeof(raw));
            return false;
        }
        DInt32 dl = DECDSADER::Encode64(raw, sig_out);
        DSecureZero(raw, sizeof(raw));
        if (dl <= 0) return false;
        *sig_len_out = dl;
        return true;
    }
    if (key.alg == DTLS13_PK_EC_P384)
    {
        if (scheme != DTLS13_SIG_ECDSA_SECP384R1_SHA384 || sig_cap < 2 + 2 * (2 + 49)) return false;
        DByte digest[48];
        sha384_be(content, contentLen, digest);
        DByte raw[96];
        DBool ok = DECP384::ECDSA_Sign(key.ec_d, digest, raw);
        DSecureZero(digest, sizeof(digest));
        if (!ok)
        {
            DSecureZero(raw, sizeof(raw));
            return false;
        }
        DInt32 dl = DECDSADER::Encode(raw, raw + 48, 48, sig_out);
        DSecureZero(raw, sizeof(raw));
        if (dl <= 0) return false;
        *sig_len_out = dl;
        return true;
    }
    if (key.alg == DTLS13_PK_ED25519)
    {
        if (scheme != DTLS13_SIG_ED25519 || sig_cap < 64) return false;
        DEd25519::Sign(key.ed_priv, content, contentLen, sig_out);
        *sig_len_out = 64;
        return true;
    }
    return false;
}
