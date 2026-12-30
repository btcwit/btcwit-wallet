//
//  DTLS12.cpp — TLS 1.2 client 原语实现 (见 DTLS12.h)。
//

#include "Net/TLS/DTLS12.h"
#include "Crypt/MAC/DHMAC.h"
#include "Crypt/Cipher/Sym/DAESGCM.h"
#include "Base/DStdLib.h"
#include "Base/DByteOrder.h"

DBool DTLS12::ParseCertificateRequest(const DByte* body, DInt32 bodyLen, const DByte** types, DInt32* nTypes,
                                      const DByte** sigAlgs, DInt32* nSigAlgs)
{
    if (types) *types = NULL;
    if (nTypes) *nTypes = 0;
    if (sigAlgs) *sigAlgs = NULL;
    if (nSigAlgs) *nSigAlgs = 0;
    if (!body || bodyLen < 8) return false;
    DInt32 nt = body[0];
    DInt32 pos = 1 + nt;
    if (nt == 0 || bodyLen - pos < 2) return false;
    DInt32 ns = ((DInt32)body[pos] << 8) | body[pos + 1];
    pos += 2;
    if (ns == 0 || (ns & 1) || ns > bodyLen - pos - 2) return false;
    const DByte* schemes = body + pos;
    pos += ns;
    DInt32 caLen = ((DInt32)body[pos] << 8) | body[pos + 1];
    pos += 2;
    if (caLen != bodyLen - pos) return false;
    while (pos < bodyLen)
    {
        if (bodyLen - pos < 2) return false;
        DInt32 dnLen = ((DInt32)body[pos] << 8) | body[pos + 1];
        pos += 2;
        if (dnLen == 0 || dnLen > bodyLen - pos) return false;
        pos += dnLen;
    }
    if (types) *types = body + 1;
    if (nTypes) *nTypes = nt;
    if (sigAlgs) *sigAlgs = schemes;
    if (nSigAlgs) *nSigAlgs = ns / 2;
    return true;
}


// ============================================================================
// 小工具: 大端写入 + 指针推进
// ============================================================================
namespace
{
inline DVoid put_u8(DByte*& p, DByte v)
{
    *p++ = v;
}
inline DVoid put_u16(DByte*& p, DUInt16 v)
{
    *p++ = (DByte)((v >> 8) & 0xFF);
    *p++ = (DByte)(v & 0xFF);
}
inline DVoid put_u24(DByte*& p, DInt32 v)
{
    DByteOrder::StoreBE24(p, (DUInt32)v);
    p += 3;
}
inline DVoid put_bytes(DByte*& p, const DByte* src, DInt32 n)
{
    DStdLib::memcpy(p, src, n);
    p += n;
}
inline DInt32 rd_u16(const DByte* p)
{
    return ((DInt32)p[0] << 8) | (DInt32)p[1];
}
inline DInt32 rd_u24(const DByte* p)
{
    return ((DInt32)p[0] << 16) | ((DInt32)p[1] << 8) | (DInt32)p[2];
}

// P_SHA256(secret, labelSeed) — RFC 5246 §5.
DVoid _P_SHA256(const DByte* secret, DInt32 secretLen, const DByte* labelSeed, DInt32 lsLen, DByte* out, DInt32 outLen)
{
    // A(1) = HMAC(secret, labelSeed)
    DByte A[32];
    DHMAC::HMAC_SHA256(secret, secretLen, labelSeed, lsLen, A);

    DByte tmp[32 + 512];  // A(32) || labelSeed; lsLen 上界由 caller 保证 ≤512
    DByte block[32];
    DInt32 pos = 0;
    while (pos < outLen)
    {
        DStdLib::memcpy(tmp, A, 32);
        DStdLib::memcpy(tmp + 32, labelSeed, lsLen);
        DHMAC::HMAC_SHA256(secret, secretLen, tmp, 32 + lsLen, block);

        DInt32 take = (outLen - pos) < 32 ? (outLen - pos) : 32;
        DStdLib::memcpy(out + pos, block, take);
        pos += take;

        // A(i+1) = HMAC(secret, A(i))
        DHMAC::HMAC_SHA256(secret, secretLen, A, 32, A);
    }
    DSecureZero(A, sizeof(A));
    DSecureZero(tmp, sizeof(tmp));
    DSecureZero(block, sizeof(block));
}
}  // namespace


// ============================================================================
// PRF / key schedule
// ============================================================================
DVoid DTLS12::PRF_SHA256(const DByte* secret, DInt32 secretLen, const char* label, const DByte* seed, DInt32 seedLen,
                         DByte* out, DInt32 outLen)
{
    if (out == NULL || outLen <= 0 || label == NULL || seedLen < 0 || secretLen < 0 || (seed == NULL && seedLen > 0) ||
        (secret == NULL && secretLen > 0))
        return;
    DInt32 labelLen = 0;
    while (label[labelLen] != '\0')
        labelLen++;

    DByte labelSeed[512];
    if (labelLen > (DInt32)sizeof(labelSeed) || seedLen > (DInt32)sizeof(labelSeed) - labelLen)
        return;  // 我们用例远小于此
    DStdLib::memcpy(labelSeed, label, labelLen);
    if (seedLen > 0 && seed != NULL) DStdLib::memcpy(labelSeed + labelLen, seed, seedLen);

    _P_SHA256(secret, secretLen, labelSeed, labelLen + seedLen, out, outLen);
    DSecureZero(labelSeed, sizeof(labelSeed));
}

DVoid DTLS12::DeriveMasterSecret(const DByte* preMaster, DInt32 pmLen, const DByte clientRandom[32],
                                 const DByte serverRandom[32], DByte masterSecret[48])
{
    if (clientRandom == NULL || serverRandom == NULL || masterSecret == NULL || (pmLen > 0 && preMaster == NULL) ||
        pmLen < 0)
        return;
    DByte seed[64];
    DStdLib::memcpy(seed, clientRandom, 32);
    DStdLib::memcpy(seed + 32, serverRandom, 32);
    PRF_SHA256(preMaster, pmLen, "master secret", seed, 64, masterSecret, 48);
    DSecureZero(seed, sizeof(seed));
}

DVoid DTLS12::DeriveKeyBlockAESGCM128(const DByte masterSecret[48], const DByte clientRandom[32],
                                      const DByte serverRandom[32], DByte clientKey[16], DByte serverKey[16],
                                      DByte clientSalt[4], DByte serverSalt[4])
{
    if (masterSecret == NULL || clientRandom == NULL || serverRandom == NULL || clientKey == NULL ||
        serverKey == NULL || clientSalt == NULL || serverSalt == NULL)
        return;
    // 注意: key_expansion 的 seed 是 server_random || client_random (与
    // master secret 的顺序相反, RFC 5246 §6.3)。
    DByte seed[64];
    DStdLib::memcpy(seed, serverRandom, 32);
    DStdLib::memcpy(seed + 32, clientRandom, 32);

    DByte kb[16 + 16 + 4 + 4];  // AES-128-GCM: 无 MAC key
    PRF_SHA256(masterSecret, 48, "key expansion", seed, 64, kb, (DInt32)sizeof(kb));
    DSecureZero(seed, sizeof(seed));

    DStdLib::memcpy(clientKey, kb + 0, 16);
    DStdLib::memcpy(serverKey, kb + 16, 16);
    DStdLib::memcpy(clientSalt, kb + 32, 4);
    DStdLib::memcpy(serverSalt, kb + 36, 4);
    DSecureZero(kb, sizeof(kb));
}

DVoid DTLS12::ComputeFinished(const DByte masterSecret[48], const char* finishedLabel, const DByte handshakeHash[32],
                              DByte verifyData[12])
{
    if (masterSecret == NULL || finishedLabel == NULL || handshakeHash == NULL || verifyData == NULL) return;
    PRF_SHA256(masterSecret, 48, finishedLabel, handshakeHash, 32, verifyData, 12);
}


// ============================================================================
// record 层 AES-128-GCM (RFC 5288)
// ============================================================================
DInt32 DTLS12::RecordSeal(const DByte key[16], const DByte salt[4], DUInt64 seq, DByte type, DUInt16 version,
                          const DByte* pt, DInt32 ptLen, DByte* out)
{
    if (key == NULL || salt == NULL || out == NULL || ptLen < 0 || ptLen > 16384 || (ptLen > 0 && pt == NULL))
        return -1;
    if (seq == 0xFFFFFFFFFFFFFFFFULL) return -1;  // RFC 5246 §6.1: sequence number MUST NOT wrap

    DByte nonce[12];
    DStdLib::memcpy(nonce, salt, 4);
    for (DInt32 i = 0; i < 8; i++)
        nonce[4 + i] = (DByte)((seq >> (8 * (7 - i))) & 0xFF);

    DByte aad[13];
    for (DInt32 i = 0; i < 8; i++)
        aad[i] = (DByte)((seq >> (8 * (7 - i))) & 0xFF);
    aad[8] = type;
    aad[9] = (DByte)((version >> 8) & 0xFF);
    aad[10] = (DByte)(version & 0xFF);
    aad[11] = (DByte)((ptLen >> 8) & 0xFF);
    aad[12] = (DByte)(ptLen & 0xFF);

    // out = explicit_nonce(8) || ciphertext(ptLen) || tag(16)
    DByte tag[16];
    DAESGCM::Seal128(key, nonce, aad, 13, pt, ptLen, out + 8, tag);
    DStdLib::memcpy(out, nonce + 4, 8);
    DStdLib::memcpy(out + 8 + ptLen, tag, 16);
    DSecureZero(nonce, sizeof(nonce));
    DSecureZero(tag, sizeof(tag));
    return 8 + ptLen + 16;
}

DInt32 DTLS12::RecordOpen(const DByte key[16], const DByte salt[4], DUInt64 seq, DByte type, DUInt16 version,
                          const DByte* in, DInt32 inLen, DByte* pt, DInt32 ptCap)
{
    if (key == NULL || salt == NULL || in == NULL || pt == NULL || ptCap < 0 || inLen < 8 + 16) return -1;
    if (seq == 0xFFFFFFFFFFFFFFFFULL) return -1;  // RFC 5246 §6.1: sequence number MUST NOT wrap
    DInt32 ctLen = inLen - 8 - 16;
    if (ctLen > 16384 || ctLen > ptCap) return -1;

    DByte nonce[12];
    DStdLib::memcpy(nonce, salt, 4);
    DStdLib::memcpy(nonce + 4, in, 8);  // explicit nonce 来自 wire

    DByte aad[13];
    for (DInt32 i = 0; i < 8; i++)
        aad[i] = (DByte)((seq >> (8 * (7 - i))) & 0xFF);
    aad[8] = type;
    aad[9] = (DByte)((version >> 8) & 0xFF);
    aad[10] = (DByte)(version & 0xFF);
    aad[11] = (DByte)((ctLen >> 8) & 0xFF);
    aad[12] = (DByte)(ctLen & 0xFF);

    const DByte* ct = in + 8;
    const DByte* tag = in + 8 + ctLen;
    DBool ok = DAESGCM::Open128(key, nonce, aad, 13, ct, ctLen, tag, pt);
    DSecureZero(nonce, sizeof(nonce));
    if (!ok) return -1;
    return ctLen;
}


// ============================================================================
// 握手报文
// ============================================================================
DInt32 DTLS12::BuildClientHello(const DByte clientRandom[32], const char* host, DInt32 hostLen, DByte* out,
                                DInt32 outCap, const DUInt16* suites, DInt32 nSuites, DBool sendFallbackScsv,
                                const char* alpn, DInt32 alpnLen)
{
    if (out == NULL || clientRandom == NULL) return -1;
    if (host == NULL) hostLen = 0;
    if (hostLen < 0 || hostLen > 255) return -1;
    if (alpn == NULL) alpnLen = 0;
    if (alpnLen < 0 || alpnLen > 255) return -1;
    DUInt16 defSuites[4];
    if (suites == NULL || nSuites <= 0)
    {
        nSuites = DefaultCipherSuites(defSuites, 4);
        suites = defSuites;
    }
    if (nSuites > 16) return -1;
    // 本端会验的 SKE 签名算法 (优先序): ecdsa/rsa × sha256, sha384; rsa_pss_rsae sha256/384; ecdsa/rsa sha512; pss512
    static const DUInt16 kSigAlgs[9] = { 0x0403, 0x0401, 0x0503, 0x0501, 0x0804, 0x0805, 0x0603, 0x0601, 0x0806 };
    const DInt32 nSig = 9;
    const DInt32 wireSuites = nSuites + (sendFallbackScsv ? 1 : 0);

    // 粗估上界: 头(4) + ver(2) + rand(32) + sid(1) + cs(2+2*wireSuites) + comp(2)
    //          + ext_len(2) + SNI(9+host) + groups(10) + ecpf(6) + sigalg(6+2*nSig)
    //          + EMS(4) + renegotiation_info(5) + ALPN(7+alpnLen)
    DInt32 needed = 4 + 2 + 32 + 1 + (2 + 2 * wireSuites) + 2 + 2 + (hostLen > 0 ? (9 + hostLen) : 0) + 10 + 6 +
                    (6 + 2 * nSig) + 4 + 5 + (alpnLen > 0 ? (7 + alpnLen) : 0);
    if (outCap < needed) return -1;

    DByte* base = out;
    // 4B 握手头占位 (type + len24), 末尾回填 len。
    DByte* hdr = base;
    base += 4;
    DByte* bodyStart = base;

    put_u16(base, 0x0303);              // client_version = TLS 1.2
    put_bytes(base, clientRandom, 32);  // random
    put_u8(base, 0);                    // session_id 空

    // cipher_suites (优先序 + 可选 TLS_FALLBACK_SCSV)
    put_u16(base, (DUInt16)(wireSuites * 2));
    for (DInt32 i = 0; i < nSuites; i++)
        put_u16(base, suites[i]);
    if (sendFallbackScsv) put_u16(base, DTLS12_CS_FALLBACK_SCSV);

    // compression_methods = { null }
    put_u8(base, 1);
    put_u8(base, 0);

    // extensions — 占位总长, 末尾回填
    DByte* extLenPos = base;
    base += 2;
    DByte* extStart = base;

    // ---- server_name (SNI) ----
    if (hostLen > 0)
    {
        put_u16(base, 0x0000);                  // type
        put_u16(base, (DUInt16)(5 + hostLen));  // ext_data_len
        put_u16(base, (DUInt16)(3 + hostLen));  // server_name_list_len
        put_u8(base, 0);                        // host_name
        put_u16(base, (DUInt16)hostLen);
        put_bytes(base, (const DByte*)host, hostLen);
    }

    // ---- supported_groups (elliptic_curves) ----
    put_u16(base, 0x000A);
    put_u16(base, 6);
    put_u16(base, 4);  // list len
    put_u16(base, DTLS12_GRP_SECP256R1);
    put_u16(base, DTLS12_GRP_SECP384R1);

    // ---- ec_point_formats ----
    put_u16(base, 0x000B);
    put_u16(base, 2);
    put_u8(base, 1);  // list len
    put_u8(base, 0);  // uncompressed

    // ---- signature_algorithms ----
    put_u16(base, 0x000D);
    put_u16(base, (DUInt16)(2 + 2 * nSig));
    put_u16(base, (DUInt16)(2 * nSig));  // list len
    for (DInt32 i = 0; i < nSig; i++)
        put_u16(base, kSigAlgs[i]);

    // ---- extended_master_secret (RFC 7627) ----
    put_u16(base, DTLS12_EXT_EXTENDED_MASTER_SECRET);
    put_u16(base, 0);

    // ---- renegotiation_info (RFC 5746 §3.2: empty renegotiated_connection) ----
    put_u16(base, DTLS12_EXT_RENEGOTIATION_INFO);
    put_u16(base, 1);
    put_u8(base, 0);

    // ---- application_layer_protocol_negotiation (RFC 7301, optional) ----
    if (alpnLen > 0)
    {
        put_u16(base, DTLS12_EXT_ALPN);
        put_u16(base, (DUInt16)(3 + alpnLen));
        put_u16(base, (DUInt16)(1 + alpnLen));
        put_u8(base, (DByte)alpnLen);
        put_bytes(base, (const DByte*)alpn, alpnLen);
    }

    // 回填 extensions 总长
    DInt32 extTotal = (DInt32)(base - extStart);
    extLenPos[0] = (DByte)((extTotal >> 8) & 0xFF);
    extLenPos[1] = (DByte)(extTotal & 0xFF);

    // 回填握手头
    DInt32 bodyLen = (DInt32)(base - bodyStart);
    hdr[0] = DTLS12_HS_CLIENT_HELLO;
    hdr[1] = (DByte)((bodyLen >> 16) & 0xFF);
    hdr[2] = (DByte)((bodyLen >> 8) & 0xFF);
    hdr[3] = (DByte)(bodyLen & 0xFF);

    return (DInt32)(base - out);
}

DBool DTLS12::ParseServerHello(const DByte* body, DInt32 bodyLen, DByte serverRandom[32], DUInt16* cipherOut,
                               DBool* emsOut)
{
    if (emsOut != NULL) *emsOut = false;
    if (body == NULL || bodyLen < 2 + 32 + 1 + 2 + 1) return false;
    DInt32 p = 0;
    if (body[p] != 0x03 || body[p + 1] != 0x03) return false;  // server_version must be TLS 1.2 (0x0303)
    p += 2;
    DStdLib::memcpy(serverRandom, body + p, 32);
    p += 32;
    DInt32 sidLen = body[p];
    p += 1;
    if (p + sidLen + 3 > bodyLen) return false;  // session_id + cipher(2) + comp(1)
    p += sidLen;
    if (cipherOut != NULL) *cipherOut = (DUInt16)rd_u16(body + p);
    p += 2;
    if (body[p] != 0x00) return false;  // compression_method must be null (0x00)
    p += 1;
    // 解析可选 extensions, 检测 RFC 7627 extended_master_secret (0x0017)
    if (p < bodyLen)
    {
        if (p + 2 > bodyLen) return false;
        DInt32 extTotal = rd_u16(body + p);
        p += 2;
        if (p + extTotal != bodyLen) return false;
        while (p < bodyLen)
        {
            if (p + 4 > bodyLen) return false;
            DUInt16 extType = (DUInt16)rd_u16(body + p);
            DInt32 extLen = rd_u16(body + p + 2);
            p += 4;
            if (p + extLen > bodyLen) return false;
            if (extType == DTLS12_EXT_EXTENDED_MASTER_SECRET)
            {
                if (extLen != 0) return false;
                if (emsOut != NULL) *emsOut = true;
            }
            p += extLen;
        }
    }
    return true;
}

DBool DTLS12::ParseCertificateLeaf(const DByte* body, DInt32 bodyLen, const DByte** leafOut, DInt32* leafLenOut)
{
    if (body == NULL || bodyLen < 3 + 3) return false;
    DInt32 listLen = rd_u24(body);
    if (3 + listLen > bodyLen) return false;
    DInt32 p = 3;
    if (p + 3 > bodyLen) return false;
    DInt32 certLen = rd_u24(body + p);
    p += 3;
    if (p + certLen > bodyLen) return false;
    if (leafOut != NULL) *leafOut = body + p;
    if (leafLenOut != NULL) *leafLenOut = certLen;
    return true;
}

DBool DTLS12::ParseServerKeyExchangeECDHE(const DByte* body, DInt32 bodyLen, DUInt16* namedGroupOut,
                                          const DByte** serverEcPubOut, DInt32* serverEcPubLenOut, DUInt16* sigAlgOut,
                                          const DByte** sigOut, DInt32* sigLenOut, const DByte** signedParamsOut,
                                          DInt32* signedParamsLenOut)
{
    if (body == NULL || bodyLen < 4) return false;
    DInt32 p = 0;
    // ECParameters: curve_type(1) + named_curve(2)
    if (body[p] != 3) return false;  // named_curve
    p += 1;
    DUInt16 grp = (DUInt16)rd_u16(body + p);
    p += 2;
    // ECPoint: len(1) + point
    if (p + 1 > bodyLen) return false;
    DInt32 ptLen = body[p];
    p += 1;
    if (p + ptLen > bodyLen) return false;
    const DByte* pub = body + p;
    p += ptLen;

    DInt32 signedLen = p;  // ServerECDHParams = ECParameters || ECPoint (从 body 起始)

    // SignatureAndHashAlgorithm (2) [TLS 1.2]
    if (p + 2 > bodyLen) return false;
    DUInt16 sigAlg = (DUInt16)rd_u16(body + p);
    p += 2;
    // signature: len(2) + sig
    if (p + 2 > bodyLen) return false;
    DInt32 sigLen = rd_u16(body + p);
    p += 2;
    if (p + sigLen > bodyLen) return false;
    const DByte* sig = body + p;

    if (namedGroupOut != NULL) *namedGroupOut = grp;
    if (serverEcPubOut != NULL) *serverEcPubOut = pub;
    if (serverEcPubLenOut != NULL) *serverEcPubLenOut = ptLen;
    if (sigAlgOut != NULL) *sigAlgOut = sigAlg;
    if (sigOut != NULL) *sigOut = sig;
    if (sigLenOut != NULL) *sigLenOut = sigLen;
    if (signedParamsOut != NULL) *signedParamsOut = body;
    if (signedParamsLenOut != NULL) *signedParamsLenOut = signedLen;
    return true;
}

DInt32 DTLS12::BuildClientKeyExchangeECDHE(const DByte* ecPub, DInt32 ecPubLen, DByte* out, DInt32 outCap)
{
    if (out == NULL || ecPub == NULL || ecPubLen <= 0 || ecPubLen > 255) return -1;
    if (outCap < 4 + 1 + ecPubLen) return -1;
    DByte* p = out;
    DInt32 bodyLen = 1 + ecPubLen;
    put_u8(p, DTLS12_HS_CLIENT_KEY_EXCHANGE);
    put_u24(p, bodyLen);
    put_u8(p, (DByte)ecPubLen);
    put_bytes(p, ecPub, ecPubLen);
    return (DInt32)(p - out);
}

DInt32 DTLS12::BuildFinished(const DByte verifyData[12], DByte* out, DInt32 outCap)
{
    if (out == NULL || verifyData == NULL) return -1;
    if (outCap < 4 + 12) return -1;
    DByte* p = out;
    put_u8(p, DTLS12_HS_FINISHED);
    put_u24(p, 12);
    put_bytes(p, verifyData, 12);
    return (DInt32)(p - out);
}


// ============================================================================
// 2026-09 (R2.13): 套件表 / SHA-384 PRF / AES-256-GCM 记录 / SKE 验签
// ============================================================================
#include "Net/TLS/DTLS13X509.h"
#include "Crypt/Cipher/Asym/DRSAPKCS1.h"
#include "Crypt/Cipher/Asym/DRSAPSS.h"
#include "Crypt/Hash/DDigest.h"

namespace
{
// P_SHA384(secret, labelSeed) — RFC 5246 §5 同结构, 块 48 字节。
DVoid _P_SHA384(const DByte* secret, DInt32 secretLen, const DByte* labelSeed, DInt32 lsLen, DByte* out, DInt32 outLen)
{
    DByte A[48], A2[48];
    DHMAC::HMAC_SHA384(secret, secretLen, labelSeed, lsLen, A);
    DByte tmp[48 + 512];
    DByte block[48];
    DInt32 pos = 0;
    while (pos < outLen)
    {
        DStdLib::memcpy(tmp, A, 48);
        DStdLib::memcpy(tmp + 48, labelSeed, lsLen);
        DHMAC::HMAC_SHA384(secret, secretLen, tmp, 48 + lsLen, block);
        DInt32 take = (outLen - pos) < 48 ? (outLen - pos) : 48;
        DStdLib::memcpy(out + pos, block, take);
        pos += take;
        DHMAC::HMAC_SHA384(secret, secretLen, A, 48, A2);
        DStdLib::memcpy(A, A2, 48);
    }
    DSecureZero(A, sizeof(A));
    DSecureZero(A2, sizeof(A2));
    DSecureZero(tmp, sizeof(tmp));
    DSecureZero(block, sizeof(block));
}

// TLS 1.2 HashAlgorithm 编号 (4=sha256 5=sha384 6=sha512) → 大端摘要; 返长度, 0 = 不认。
DInt32 _HashById(DInt32 hashId, const DByte* msg, DInt32 len, DByte out[64])
{
    if (hashId == 4)
    {
        DUInt32 h[8];
        DDigest::sha256_hash((DByte*)msg, len, h);
        DStdLib::memcpy(out, h, 32);  // 32 位族状态在 LE 上已翻好
        return 32;
    }
    if (hashId == 5 || hashId == 6)
    {
        DUInt64 h[8];
        DInt32 words = (hashId == 5) ? 6 : 8;
        if (hashId == 5)
            DDigest::sha384_hash((DByte*)msg, len, h);
        else
            DDigest::sha512_hash((DByte*)msg, len, h);
        for (DInt32 w = 0; w < words; w++)
        {
            DUInt64 v = h[w];
            for (DInt32 b = 0; b < 8; b++)
                out[w * 8 + b] = (DByte)((v >> ((7 - b) * 8)) & 0xFF);
        }
        return words * 8;
    }
    return 0;
}
}  // namespace

DBool DTLS12::CipherInfo(DUInt16 cs, DInt32* keyLen, DInt32* prf, DBool* isEcdsa)
{
    DInt32 kl = 0, pf = 0;
    DBool ec = false;
    switch (cs)
    {
        case DTLS12_CS_ECDHE_ECDSA_AES128_GCM_SHA256:
            kl = 16;
            pf = DTLS12_PRF_SHA256;
            ec = true;
            break;
        case DTLS12_CS_ECDHE_RSA_AES128_GCM_SHA256:
            kl = 16;
            pf = DTLS12_PRF_SHA256;
            ec = false;
            break;
        case DTLS12_CS_ECDHE_ECDSA_AES256_GCM_SHA384:
            kl = 32;
            pf = DTLS12_PRF_SHA384;
            ec = true;
            break;
        case DTLS12_CS_ECDHE_RSA_AES256_GCM_SHA384:
            kl = 32;
            pf = DTLS12_PRF_SHA384;
            ec = false;
            break;
        default:
            return false;
    }
    if (keyLen != NULL) *keyLen = kl;
    if (prf != NULL) *prf = pf;
    if (isEcdsa != NULL) *isEcdsa = ec;
    return true;
}

DInt32 DTLS12::DefaultCipherSuites(DUInt16* out, DInt32 cap)
{
    static const DUInt16 kDef[4] = { DTLS12_CS_ECDHE_ECDSA_AES128_GCM_SHA256, DTLS12_CS_ECDHE_RSA_AES128_GCM_SHA256,
                                     DTLS12_CS_ECDHE_ECDSA_AES256_GCM_SHA384, DTLS12_CS_ECDHE_RSA_AES256_GCM_SHA384 };
    if (out == NULL || cap < 4) return 0;
    for (DInt32 i = 0; i < 4; i++)
        out[i] = kDef[i];
    return 4;
}

DVoid DTLS12::PRF_SHA384(const DByte* secret, DInt32 secretLen, const char* label, const DByte* seed, DInt32 seedLen,
                         DByte* out, DInt32 outLen)
{
    if (out == NULL || outLen <= 0 || label == NULL || seedLen < 0 || secretLen < 0 || (seed == NULL && seedLen > 0) ||
        (secret == NULL && secretLen > 0))
        return;
    DInt32 labelLen = 0;
    while (label[labelLen] != '\0')
        labelLen++;
    DByte labelSeed[512];
    if (labelLen > (DInt32)sizeof(labelSeed) || seedLen > (DInt32)sizeof(labelSeed) - labelLen) return;
    DStdLib::memcpy(labelSeed, label, labelLen);
    if (seedLen > 0 && seed != NULL) DStdLib::memcpy(labelSeed + labelLen, seed, seedLen);
    _P_SHA384(secret, secretLen, labelSeed, labelLen + seedLen, out, outLen);
    DSecureZero(labelSeed, sizeof(labelSeed));
}

DVoid DTLS12::PRF(DInt32 prf, const DByte* secret, DInt32 secretLen, const char* label, const DByte* seed,
                  DInt32 seedLen, DByte* out, DInt32 outLen)
{
    if (out == NULL || outLen <= 0 || label == NULL || (seed == NULL && seedLen > 0) ||
        (secret == NULL && secretLen > 0))
        return;
    if (prf == DTLS12_PRF_SHA384)
        PRF_SHA384(secret, secretLen, label, seed, seedLen, out, outLen);
    else
        PRF_SHA256(secret, secretLen, label, seed, seedLen, out, outLen);
}

DVoid DTLS12::DeriveMasterSecretEx(DInt32 prf, const DByte* preMaster, DInt32 pmLen, const DByte clientRandom[32],
                                   const DByte serverRandom[32], DByte masterSecret[48])
{
    if (clientRandom == NULL || serverRandom == NULL || masterSecret == NULL || (pmLen > 0 && preMaster == NULL) ||
        pmLen < 0)
        return;
    DByte seed[64];
    DStdLib::memcpy(seed, clientRandom, 32);
    DStdLib::memcpy(seed + 32, serverRandom, 32);
    PRF(prf, preMaster, pmLen, "master secret", seed, 64, masterSecret, 48);
    DSecureZero(seed, sizeof(seed));
}

DVoid DTLS12::DeriveExtendedMasterSecretEx(DInt32 prf, const DByte* preMaster, DInt32 pmLen, const DByte* sessionHash,
                                           DInt32 hashLen, DByte masterSecret[48])
{
    if (sessionHash == NULL || hashLen <= 0 || masterSecret == NULL || (pmLen > 0 && preMaster == NULL) || pmLen < 0)
        return;
    PRF(prf, preMaster, pmLen, "extended master secret", sessionHash, hashLen, masterSecret, 48);
}

DVoid DTLS12::DeriveKeyBlockAESGCM(DInt32 prf, DInt32 keyLen, const DByte masterSecret[48],
                                   const DByte clientRandom[32], const DByte serverRandom[32], DByte* clientKey,
                                   DByte* serverKey, DByte clientSalt[4], DByte serverSalt[4])
{
    if (keyLen != 16 && keyLen != 32) return;
    if (masterSecret == NULL || clientRandom == NULL || serverRandom == NULL || clientKey == NULL ||
        serverKey == NULL || clientSalt == NULL || serverSalt == NULL)
        return;
    DByte seed[64];
    DStdLib::memcpy(seed, serverRandom, 32);
    DStdLib::memcpy(seed + 32, clientRandom, 32);
    DByte kb[32 + 32 + 4 + 4];
    DInt32 kbLen = 2 * keyLen + 8;
    PRF(prf, masterSecret, 48, "key expansion", seed, 64, kb, kbLen);
    DSecureZero(seed, sizeof(seed));
    DStdLib::memcpy(clientKey, kb, keyLen);
    DStdLib::memcpy(serverKey, kb + keyLen, keyLen);
    DStdLib::memcpy(clientSalt, kb + 2 * keyLen, 4);
    DStdLib::memcpy(serverSalt, kb + 2 * keyLen + 4, 4);
    DSecureZero(kb, sizeof(kb));
}

DVoid DTLS12::ComputeFinishedEx(DInt32 prf, const DByte masterSecret[48], const char* finishedLabel,
                                const DByte* handshakeHash, DInt32 hashLen, DByte verifyData[12])
{
    if (masterSecret == NULL || finishedLabel == NULL || handshakeHash == NULL || verifyData == NULL || hashLen <= 0)
        return;
    PRF(prf, masterSecret, 48, finishedLabel, handshakeHash, hashLen, verifyData, 12);
}

DInt32 DTLS12::RecordSealEx(const DByte* key, DInt32 keyLen, const DByte salt[4], DUInt64 seq, DByte type,
                            DUInt16 version, const DByte* pt, DInt32 ptLen, DByte* out)
{
    if (key == NULL || salt == NULL || out == NULL || ptLen < 0 || ptLen > 16384 || (ptLen > 0 && pt == NULL))
        return -1;
    if (seq == 0xFFFFFFFFFFFFFFFFULL) return -1;  // RFC 5246 §6.1: sequence number MUST NOT wrap
    if (keyLen == 16) return RecordSeal(key, salt, seq, type, version, pt, ptLen, out);
    if (keyLen != 32) return -1;
    DByte nonce[12];
    DStdLib::memcpy(nonce, salt, 4);
    for (DInt32 i = 0; i < 8; i++)
        nonce[4 + i] = (DByte)((seq >> (8 * (7 - i))) & 0xFF);
    DByte aad[13];
    for (DInt32 i = 0; i < 8; i++)
        aad[i] = (DByte)((seq >> (8 * (7 - i))) & 0xFF);
    aad[8] = type;
    aad[9] = (DByte)((version >> 8) & 0xFF);
    aad[10] = (DByte)(version & 0xFF);
    aad[11] = (DByte)((ptLen >> 8) & 0xFF);
    aad[12] = (DByte)(ptLen & 0xFF);
    DByte tag[16];
    DAESGCM::Seal256(key, nonce, aad, 13, pt, ptLen, out + 8, tag);
    DStdLib::memcpy(out, nonce + 4, 8);
    DStdLib::memcpy(out + 8 + ptLen, tag, 16);
    DSecureZero(nonce, sizeof(nonce));
    DSecureZero(tag, sizeof(tag));
    return 8 + ptLen + 16;
}

DInt32 DTLS12::RecordOpenEx(const DByte* key, DInt32 keyLen, const DByte salt[4], DUInt64 seq, DByte type,
                            DUInt16 version, const DByte* in, DInt32 inLen, DByte* pt, DInt32 ptCap)
{
    if (key == NULL || salt == NULL || in == NULL || pt == NULL || ptCap < 0) return -1;
    if (seq == 0xFFFFFFFFFFFFFFFFULL) return -1;  // RFC 5246 §6.1: sequence number MUST NOT wrap
    if (keyLen == 16) return RecordOpen(key, salt, seq, type, version, in, inLen, pt, ptCap);
    if (keyLen != 32 || inLen < 8 + 16) return -1;
    DInt32 ctLen = inLen - 8 - 16;
    if (ctLen > 16384 || ctLen > ptCap) return -1;
    DByte nonce[12];
    DStdLib::memcpy(nonce, salt, 4);
    DStdLib::memcpy(nonce + 4, in, 8);
    DByte aad[13];
    for (DInt32 i = 0; i < 8; i++)
        aad[i] = (DByte)((seq >> (8 * (7 - i))) & 0xFF);
    aad[8] = type;
    aad[9] = (DByte)((version >> 8) & 0xFF);
    aad[10] = (DByte)(version & 0xFF);
    aad[11] = (DByte)((ctLen >> 8) & 0xFF);
    aad[12] = (DByte)(ctLen & 0xFF);
    const DByte* ct = in + 8;
    const DByte* tag = in + 8 + ctLen;
    DBool ok = DAESGCM::Open256(key, nonce, aad, 13, ct, ctLen, tag, pt);
    DSecureZero(nonce, sizeof(nonce));
    if (!ok) return -1;
    return ctLen;
}

DBool DTLS12::VerifyServerKeyExchangeSig(DUInt16 sigAlg, const DByte* leafCert, DInt32 leafLen, const DByte* signedMsg,
                                         DInt32 signedLen, const DByte* sig, DInt32 sigLen)
{
    if (leafCert == NULL || leafLen <= 0 || signedMsg == NULL || signedLen <= 0 || sig == NULL || sigLen <= 0)
        return false;
    DTLS13X509::DTLS13PubKeyDesc pk;
    DStdLib::memset(&pk, 0, sizeof(pk));
    if (!DTLS13X509::ExtractPubKeyDesc(leafCert, leafLen, &pk)) return false;
    DInt32 hashId = (sigAlg >> 8) & 0xFF;
    DInt32 sigId = sigAlg & 0xFF;
    if (hashId == 0x08)
    {
        // rsa_pss_rsae_sha256 / 384 / 512 (0x0804 / 0x0805 / 0x0806), enforce RSA >= 2048-bit
        if (pk.alg != 2 || pk.rsa_n_len < 256 || (pk.rsa_n_len == 256 && (pk.rsa_n[0] & 0x80u) == 0) ||
            pk.rsa_e_len <= 0)
            return false;
        DRSAKey pub;
        if (!pub.modulus.Load(pk.rsa_n, (DUInt32)pk.rsa_n_len)) return false;
        if (!pub.exponent.Load(pk.rsa_e, (DUInt32)pk.rsa_e_len)) return false;
        if (sigAlg == 0x0804) return DRSAPSS::VerifyPSS_SHA256(pub, signedMsg, signedLen, sig, sigLen, 32);
        if (sigAlg == 0x0805) return DRSAPSS::VerifyPSS_SHA384(pub, signedMsg, signedLen, sig, sigLen, 48);
        if (sigAlg == 0x0806) return DRSAPSS::VerifyPSS_SHA512(pub, signedMsg, signedLen, sig, sigLen, 64);
        return false;
    }
    if (sigId == 1)
    {
        // rsa (PKCS#1 v1.5), enforce RSA >= 2048-bit
        if (pk.alg != 2 || pk.rsa_n_len < 256 || (pk.rsa_n_len == 256 && (pk.rsa_n[0] & 0x80u) == 0) ||
            pk.rsa_e_len <= 0)
            return false;
        DRSAKey pub;
        if (!pub.modulus.Load(pk.rsa_n, (DUInt32)pk.rsa_n_len)) return false;
        if (!pub.exponent.Load(pk.rsa_e, (DUInt32)pk.rsa_e_len)) return false;
        if (hashId == 4) return DRSAPKCS1::Verify_SHA256(pub, signedMsg, signedLen, sig, sigLen);
        if (hashId == 5) return DRSAPKCS1::Verify_SHA384(pub, signedMsg, signedLen, sig, sigLen);
        if (hashId == 6) return DRSAPKCS1::Verify_SHA512(pub, signedMsg, signedLen, sig, sigLen);
        return false;
    }
    if (sigId == 3)
    {
        // ecdsa
        DByte dg[64];
        DInt32 dl = _HashById(hashId, signedMsg, signedLen, dg);
        if (dl == 0) return false;
        return DTLS13X509::VerifyEcdsaDigestByDesc(&pk, dg, dl, sig, sigLen);
    }
    return false;
}

DCStr DTLS12::ContentTypeName(DUInt8 ct)
{
    switch (ct)
    {
        case DTLS12_CT_CCS:
            return "change_cipher_spec";
        case DTLS12_CT_ALERT:
            return "alert";
        case DTLS12_CT_HANDSHAKE:
            return "handshake";
        case DTLS12_CT_APPDATA:
            return "application_data";
        default:
            return "unknown";
    }
}

DCStr DTLS12::HandshakeTypeName(DUInt8 hs)
{
    switch (hs)
    {
        case DTLS12_HS_CLIENT_HELLO:
            return "ClientHello";
        case DTLS12_HS_SERVER_HELLO:
            return "ServerHello";
        case DTLS12_HS_CERTIFICATE:
            return "Certificate";
        case DTLS12_HS_SERVER_KEY_EXCHANGE:
            return "ServerKeyExchange";
        case DTLS12_HS_CERTIFICATE_REQUEST:
            return "CertificateRequest";
        case DTLS12_HS_SERVER_HELLO_DONE:
            return "ServerHelloDone";
        case DTLS12_HS_CERTIFICATE_VERIFY:
            return "CertificateVerify";
        case DTLS12_HS_CLIENT_KEY_EXCHANGE:
            return "ClientKeyExchange";
        case DTLS12_HS_FINISHED:
            return "Finished";
        default:
            return "Unknown";
    }
}

DCStr DTLS12::CipherSuiteName(DUInt16 cs)
{
    switch (cs)
    {
        case DTLS12_CS_ECDHE_RSA_AES128_GCM_SHA256:
            return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
        case DTLS12_CS_ECDHE_ECDSA_AES128_GCM_SHA256:
            return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256";
        case DTLS12_CS_ECDHE_RSA_AES256_GCM_SHA384:
            return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";
        case DTLS12_CS_ECDHE_ECDSA_AES256_GCM_SHA384:
            return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384";
        default:
            return "UNKNOWN";
    }
}
