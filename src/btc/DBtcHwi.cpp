//
//  DBtcHwi.cpp —— 比特币 USB 硬件钱包原生协议引擎实现 (Coldcard CKCC / Trezor Protobuf-HID / Ledger APDU-HID)
//  Created by BTCWit Contributors.
//

#include "DBtcHwi.h"
#include "Base/DNew.h"
#include "Base/DStdLib.h"
#include "Crypt/Cipher/Sym/DChaChaPoly.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/ECC/DCurve25519.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/MAC/DHMAC.h"
#include "btc/DBtcPsbt.h"

namespace
{
static const char kHexLower[] = "0123456789abcdef";

static DVoid _PutU16BE(DByte* p, DUInt16 v)
{
    p[0] = (DByte)((v >> 8) & 0xFFu);
    p[1] = (DByte)(v & 0xFFu);
}

static DVoid _PutU32BE(DByte* p, DUInt32 v)
{
    p[0] = (DByte)((v >> 24) & 0xFFu);
    p[1] = (DByte)((v >> 16) & 0xFFu);
    p[2] = (DByte)((v >> 8) & 0xFFu);
    p[3] = (DByte)(v & 0xFFu);
}

static DVoid _PutU32LE(DByte* p, DUInt32 v)
{
    p[0] = (DByte)(v & 0xFFu);
    p[1] = (DByte)((v >> 8) & 0xFFu);
    p[2] = (DByte)((v >> 16) & 0xFFu);
    p[3] = (DByte)((v >> 24) & 0xFFu);
}

static DUInt16 _GetU16BE(const DByte* p)
{
    return (DUInt16)(((DUInt16)p[0] << 8) | (DUInt16)p[1]);
}

static DUInt32 _GetU32BE(const DByte* p)
{
    return ((DUInt32)p[0] << 24) | ((DUInt32)p[1] << 16) | ((DUInt32)p[2] << 8) | (DUInt32)p[3];
}

static DBool _PbAppendVarint(DBuffer& out, DUInt64 val)
{
    do
    {
        DByte b = (DByte)(val & 0x7Fu);
        val >>= 7;
        if (val != 0ULL) b |= 0x80u;
        if (!out.Append(&b, 1u)) return false;
    } while (val != 0ULL);
    return true;
}

static DBool _PbReadVarint(const DByte* buf, DInt32 len, DInt32& pos, DUInt64& out)
{
    out = 0;
    DInt32 shift = 0;
    while (pos < len && shift < 64)
    {
        const DByte b = buf[pos++];
        out |= (DUInt64)(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0u) return true;
        shift += 7;
    }
    return false;
}

static DBool _PbAppendString(DBuffer& out, DUInt32 fieldNum, DCStr str)
{
    if (!str) return true;
    const DInt32 slen = (DInt32)DStdLib::strlen(str);
    if (!_PbAppendVarint(out, ((DUInt64)fieldNum << 3) | 2ULL)) return false;
    if (!_PbAppendVarint(out, (DUInt64)slen)) return false;
    if (slen > 0 && !out.Append((const DByte*)str, (DUInt32)slen)) return false;
    return true;
}

static DBool _PbAppendUint(DBuffer& out, DUInt32 fieldNum, DUInt64 val)
{
    if (!_PbAppendVarint(out, ((DUInt64)fieldNum << 3) | 0ULL)) return false;
    return _PbAppendVarint(out, val);
}

static DBool _PbAppendBytes(DBuffer& out, DUInt32 fieldNum, const DByte* data, DInt32 dataLen)
{
    if (!_PbAppendVarint(out, ((DUInt64)fieldNum << 3) | 2ULL)) return false;
    if (!_PbAppendVarint(out, (DUInt64)(dataLen > 0 ? dataLen : 0))) return false;
    if (dataLen > 0 && data != NULL && !out.Append(data, (DUInt32)dataLen)) return false;
    return true;
}

static DBool _PbFindUintField(const DByte* buf, DInt32 len, DUInt32 wantField, DUInt64& outVal)
{
    outVal = 0;
    DInt32 pos = 0;
    while (pos < len)
    {
        DUInt64 tag = 0;
        if (!_PbReadVarint(buf, len, pos, tag)) return false;
        const DUInt32 fnum = (DUInt32)(tag >> 3);
        const DUInt32 wtype = (DUInt32)(tag & 7ULL);
        if (wtype == 0u)
        {
            DUInt64 v = 0;
            if (!_PbReadVarint(buf, len, pos, v)) return false;
            if (fnum == wantField)
            {
                outVal = v;
                return true;
            }
        }
        else if (wtype == 2u)
        {
            DUInt64 flen = 0;
            if (!_PbReadVarint(buf, len, pos, flen) || flen > (DUInt64)(len - pos)) return false;
            pos += (DInt32)flen;
        }
        else if (wtype == 5u)
        {
            if (pos + 4 > len) return false;
            pos += 4;
        }
        else if (wtype == 1u)
        {
            if (pos + 8 > len) return false;
            pos += 8;
        }
        else
            return false;
    }
    return false;
}

static DBool _PbFindBytesField(const DByte* buf, DInt32 len, DUInt32 wantField, DBuffer& outBytes)
{
    outBytes = DBuffer();
    DInt32 pos = 0;
    while (pos < len)
    {
        DUInt64 tag = 0;
        if (!_PbReadVarint(buf, len, pos, tag)) return false;
        const DUInt32 fnum = (DUInt32)(tag >> 3);
        const DUInt32 wtype = (DUInt32)(tag & 7ULL);
        if (wtype == 0u)
        {
            DUInt64 dummy = 0;
            if (!_PbReadVarint(buf, len, pos, dummy)) return false;
        }
        else if (wtype == 2u)
        {
            DUInt64 flen = 0;
            if (!_PbReadVarint(buf, len, pos, flen) || flen > (DUInt64)(len - pos)) return false;
            if (fnum == wantField)
            {
                if (flen > 0 && !outBytes.Append(buf + pos, (DUInt32)flen)) return false;
                return true;
            }
            pos += (DInt32)flen;
        }
        else if (wtype == 5u)
        {
            if (pos + 4 > len) return false;
            pos += 4;
        }
        else if (wtype == 1u)
        {
            if (pos + 8 > len) return false;
            pos += 8;
        }
        else
            return false;
    }
    return false;
}

static DBool _AppendCompactSize(DBuffer& out, DUInt64 v)
{
    if (v < 0xFDULL)
    {
        DByte b = (DByte)v;
        return out.Append(&b, 1u);
    }
    if (v <= 0xFFFFULL)
    {
        DByte b[3] = { 0xFDu, (DByte)(v & 0xFFu), (DByte)((v >> 8) & 0xFFu) };
        return out.Append(b, 3u);
    }
    if (v <= 0xFFFFFFFFULL)
    {
        DByte b[5] = { 0xFEu, (DByte)(v & 0xFFu), (DByte)((v >> 8) & 0xFFu), (DByte)((v >> 16) & 0xFFu),
                       (DByte)((v >> 24) & 0xFFu) };
        return out.Append(b, 5u);
    }
    return false;
}

static DBool _ReadCompactSize(const DByte* p, DInt32 len, DInt32& pos, DUInt64& out)
{
    out = 0;
    if (pos >= len) return false;
    const DByte tag = p[pos++];
    if (tag < 0xFDu)
    {
        out = tag;
        return true;
    }
    if (tag == 0xFDu && pos + 2 <= len)
    {
        out = (DUInt64)p[pos] | ((DUInt64)p[pos + 1] << 8);
        pos += 2;
        return true;
    }
    if (tag == 0xFEu && pos + 4 <= len)
    {
        out = (DUInt64)p[pos] | ((DUInt64)p[pos + 1] << 8) | ((DUInt64)p[pos + 2] << 16) | ((DUInt64)p[pos + 3] << 24);
        pos += 4;
        return true;
    }
    return false;
}

// Ledger Bitcoin App v2 Merkle 叶子/分支哈希 (0x00 || leaf, 0x01 || left || right)
static DVoid _LedgerLeafHash(const DByte* data, DInt32 len, DByte out32[32])
{
    DBuffer buf;
    DByte pfx = 0x00u;
    buf.Append(&pfx, 1u);
    if (data && len > 0) buf.Append(data, (DUInt32)len);
    DDigest::SHA256Span(buf.GetBuf(), buf.GetSize(), out32);
}

static DVoid _LedgerNodeHash(const DByte left[32], const DByte right[32], DByte out32[32])
{
    DByte buf[65];
    buf[0] = 0x01u;
    DStdLib::memcpy(buf + 1, left, 32);
    DStdLib::memcpy(buf + 33, right, 32);
    DDigest::SHA256Span(buf, 65u, out32);
}

// ── BitBox02 Noise_XX_25519_ChaChaPoly_SHA256 完整握手与加密通道 ──
struct _BitBoxNoiseSession
{
    DByte ck[32];
    DByte h[32];
    DByte k[32];
    DBool hasK;
    DUInt64 n;

    DByte txKey[32];
    DByte rxKey[32];
    DUInt64 txNonce;
    DUInt64 rxNonce;
    DBool ready;

    _BitBoxNoiseSession() : hasK(false), n(0), txNonce(0), rxNonce(0), ready(false)
    {
        DStdLib::memset(ck, 0, sizeof(ck));
        DStdLib::memset(h, 0, sizeof(h));
        DStdLib::memset(k, 0, sizeof(k));
        DStdLib::memset(txKey, 0, sizeof(txKey));
        DStdLib::memset(rxKey, 0, sizeof(rxKey));
    }

    ~_BitBoxNoiseSession()
    {
        DSecureZero(ck, sizeof(ck));
        DSecureZero(h, sizeof(h));
        DSecureZero(k, sizeof(k));
        DSecureZero(txKey, sizeof(txKey));
        DSecureZero(rxKey, sizeof(rxKey));
    }

    static DVoid MakeNoiseNonce12(DUInt64 counter, DByte out12[12])
    {
        DStdLib::memset(out12, 0, 12);
        for (DInt32 i = 0; i < 8; ++i)
            out12[4 + i] = (DByte)((counter >> (i * 8)) & 0xFFu);
    }

    static DVoid HmacSha256(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen, DByte out32[32])
    {
        DHMAC_ctx32 ctx;
        DHMAC::HMAC_SHA256_Init(&ctx, key, keyLen);
        if (msg && msgLen > 0) DHMAC::HMAC_Update32(&ctx, msg, msgLen);
        DHMAC::HMAC_SHA256_Final(&ctx, out32);
    }

    static DVoid Hkdf2(const DByte chainingKey[32], const DByte* ikm, DInt32 ikmLen, DByte out1[32], DByte out2[32])
    {
        DByte tempKey[32];
        HmacSha256(chainingKey, 32, ikm, ikmLen, tempKey);
        const DByte one = 0x01u;
        HmacSha256(tempKey, 32, &one, 1, out1);
        DByte msg2[33];
        DStdLib::memcpy(msg2, out1, 32);
        msg2[32] = 0x02u;
        HmacSha256(tempKey, 32, msg2, 33, out2);
        DSecureZero(tempKey, sizeof(tempKey));
        DSecureZero(msg2, sizeof(msg2));
    }

    DVoid InitProtocol(DCStr protoName)
    {
        const DInt32 plen = (DInt32)DStdLib::strlen(protoName);
        if (plen <= 32)
        {
            DStdLib::memset(h, 0, 32);
            DStdLib::memcpy(h, protoName, (DSizeT)plen);
        }
        else
        {
            DDigest::SHA256Span((const DByte*)protoName, (DSizeT)plen, h);
        }
        DStdLib::memcpy(ck, h, 32);
        hasK = false;
        n = 0;
        ready = false;
    }

    DVoid MixHash(const DByte* data, DInt32 len)
    {
        DBuffer buf;
        buf.Append(h, 32u);
        if (data && len > 0) buf.Append(data, (DUInt32)len);
        DDigest::SHA256Span(buf.GetBuf(), buf.GetSize(), h);
    }

    DVoid MixKey(const DByte* ikm, DInt32 len)
    {
        DByte nextCk[32], nextK[32];
        Hkdf2(ck, ikm, len, nextCk, nextK);
        DStdLib::memcpy(ck, nextCk, 32);
        DStdLib::memcpy(k, nextK, 32);
        hasK = true;
        n = 0;
        DSecureZero(nextCk, sizeof(nextCk));
        DSecureZero(nextK, sizeof(nextK));
    }

    DBool EncryptAndHash(const DByte* pt, DInt32 ptLen, DBuffer& ctOut)
    {
        ctOut = DBuffer();
        if (!hasK)
        {
            if (pt && ptLen > 0 && !ctOut.Append(pt, (DUInt32)ptLen)) return false;
            MixHash(pt, ptLen);
            return true;
        }
        DByte nonce[12], tag[16];
        MakeNoiseNonce12(n++, nonce);
        DBuffer ct((DUInt32)(ptLen > 0 ? ptLen : 0));
        if (ptLen > 0 && ct.GetSize() != (DUInt32)ptLen) return false;
        DChaChaPoly::Seal(k, nonce, h, 32, pt, ptLen, ptLen > 0 ? ct.GetBuf() : NULL, tag);
        if (ptLen > 0 && !ctOut.Append(ct.GetBuf(), (DUInt32)ptLen)) return false;
        if (!ctOut.Append(tag, 16u)) return false;
        MixHash(ctOut.GetBuf(), (DInt32)ctOut.GetSize());
        return true;
    }

    DBool DecryptAndHash(const DByte* ct, DInt32 ctLen, DBuffer& ptOut)
    {
        ptOut = DBuffer();
        if (!hasK)
        {
            if (ct && ctLen > 0 && !ptOut.Append(ct, (DUInt32)ctLen)) return false;
            MixHash(ct, ctLen);
            return true;
        }
        if (!ct || ctLen < 16) return false;
        const DInt32 ptLen = ctLen - 16;
        DByte nonce[12];
        MakeNoiseNonce12(n++, nonce);
        DBuffer pt((DUInt32)ptLen);
        if (ptLen > 0 && pt.GetSize() != (DUInt32)ptLen) return false;
        if (!DChaChaPoly::Open(k, nonce, h, 32, ct, ptLen, ct + ptLen, ptLen > 0 ? pt.GetBuf() : NULL)) return false;
        MixHash(ct, ctLen);
        if (ptLen > 0 && !ptOut.Append(pt.GetBuf(), (DUInt32)ptLen)) return false;
        return true;
    }

    DVoid Split()
    {
        Hkdf2(ck, NULL, 0, txKey, rxKey);
        txNonce = 0;
        rxNonce = 0;
        ready = true;
    }

    DBool EncryptTransport(const DByte* pt, DInt32 ptLen, DBuffer& out)
    {
        out = DBuffer();
        if (!ready) return false;
        DByte nonce[12], tag[16];
        MakeNoiseNonce12(txNonce++, nonce);
        DBuffer ct((DUInt32)(ptLen > 0 ? ptLen : 0));
        if (ptLen > 0 && ct.GetSize() != (DUInt32)ptLen) return false;
        DChaChaPoly::Seal(txKey, nonce, NULL, 0, pt, ptLen, ptLen > 0 ? ct.GetBuf() : NULL, tag);
        if (ptLen > 0 && !out.Append(ct.GetBuf(), (DUInt32)ptLen)) return false;
        return out.Append(tag, 16u);
    }

    DBool DecryptTransport(const DByte* ct, DInt32 ctLen, DBuffer& out)
    {
        out = DBuffer();
        if (!ready || !ct || ctLen < 16) return false;
        const DInt32 ptLen = ctLen - 16;
        DByte nonce[12];
        MakeNoiseNonce12(rxNonce++, nonce);
        DBuffer pt((DUInt32)ptLen);
        if (ptLen > 0 && pt.GetSize() != (DUInt32)ptLen) return false;
        if (!DChaChaPoly::Open(rxKey, nonce, NULL, 0, ct, ptLen, ct + ptLen, ptLen > 0 ? pt.GetBuf() : NULL))
            return false;
        if (ptLen > 0 && !out.Append(pt.GetBuf(), (DUInt32)ptLen)) return false;
        return true;
    }
};

static DBool _ExchangeBitBoxHid(IDBtcHidTransport* tr, DVoid* h, DUInt32 cid, DByte cmd, const DByte* payload,
                                DInt32 payloadLen, DBuffer& respOut, DUInt32 timeoutMs)
{
    respOut = DBuffer();
    DBuffer pkts;
    if (!DBtcHwi::BuildBitBoxHidPackets(cid, cmd, payload, payloadLen, pkts)) return false;
    const DInt32 pktCnt = (DInt32)(pkts.GetSize() / 64u);
    for (DInt32 i = 0; i < pktCnt; ++i)
    {
        if (!tr->WritePacket64(h, pkts.GetBuf() + i * 64)) return false;
    }

    DByte rx[64];
    if (!tr->ReadPacket64(h, rx, timeoutMs)) return false;
    DUInt32 rCid = 0;
    DByte rCmd = 0;
    DUInt16 totalLen = 0;
    DByte firstChunk[64];
    DInt32 firstLen = 0;
    if (!DBtcHwi::ParseBitBoxHidFirstPacket(rx, rCid, rCmd, totalLen, firstChunk, firstLen)) return false;
    if (rCid != cid || rCmd != cmd || totalLen > 65535u) return false;
    if (firstLen > 0 && !respOut.Append(firstChunk, (DUInt32)firstLen)) return false;

    DByte expSeq = 0;
    while (respOut.GetSize() < totalLen)
    {
        if (!tr->ReadPacket64(h, rx, timeoutMs)) return false;
        if (_GetU32BE(rx) != cid || rx[4] != expSeq) return false;
        ++expSeq;
        const DUInt32 remain = (DUInt32)totalLen - respOut.GetSize();
        const DUInt32 take = (remain < 59u) ? remain : 59u;
        if (!respOut.Append(rx + 5, take)) return false;
    }
    return true;
}

static DBool _BitBoxEstablishNoise(IDBtcHidTransport* tr, DVoid* h, DUInt32 cid, _BitBoxNoiseSession& sess)
{
    // BitBox02 HWW CMD=0xC0 (U2FHID_VENDOR_FIRST + 0x40 = 0x80|0x40), OP_I_CAN_HAS_HANDSHAKE = 'h'
    const DByte kCmdHww = 0xC0u;
    const DByte opHandshake = (DByte)'h';
    DBuffer resp;
    if (!_ExchangeBitBoxHid(tr, h, cid, kCmdHww, &opHandshake, 1, resp, 5000u) || resp.GetSize() < 1u ||
        resp.GetBuf()[0] != 0x00u)
    {
        return false;
    }

    sess.InitProtocol("Noise_XX_25519_ChaChaPoly_SHA256");
    static const char kPrologue[] = "Noise_XX_25519_ChaChaPoly_SHA256";
    sess.MixHash((const DByte*)kPrologue, (DInt32)DStdLib::strlen(kPrologue));

    DByte ePriv[32], ePub[32], sPriv[32], sPub[32];
    if (!DCSPRNG::GetBytes(ePriv, 32) || !DCSPRNG::GetBytes(sPriv, 32))
    {
        DSecureZero(ePriv, sizeof(ePriv));
        DSecureZero(sPriv, sizeof(sPriv));
        return false;
    }
    DCurve25519::DerivePublicKey(ePriv, ePub);
    DCurve25519::DerivePublicKey(sPriv, sPub);

    // Msg 1 (-> e): send 'H' || ePub[32]
    sess.MixHash(ePub, 32);
    DBuffer m1;
    const DByte opNoise = (DByte)'H';
    m1.Append(&opNoise, 1u);
    m1.Append(ePub, 32u);
    DBuffer m2;
    if (!_ExchangeBitBoxHid(tr, h, cid, kCmdHww, m1.GetBuf(), (DInt32)m1.GetSize(), m2, 8000u) ||
        m2.GetSize() < 32u + 48u + 16u)
    {
        DSecureZero(ePriv, sizeof(ePriv));
        DSecureZero(sPriv, sizeof(sPriv));
        return false;
    }

    // Msg 2 (<- e, ee, s, es): re[32] || enc_rs[48] || enc_payload[>=16]
    const DByte* re = m2.GetBuf();
    sess.MixHash(re, 32);
    DByte ee[32];
    if (!DCurve25519::ComputeShared(ePriv, re, ee))
    {
        DSecureZero(ePriv, sizeof(ePriv));
        DSecureZero(sPriv, sizeof(sPriv));
        return false;
    }
    sess.MixKey(ee, 32);
    DSecureZero(ee, sizeof(ee));

    DBuffer rsPlain, payload2Plain;
    if (!sess.DecryptAndHash(m2.GetBuf() + 32, 48, rsPlain) || rsPlain.GetSize() != 32u)
    {
        DSecureZero(ePriv, sizeof(ePriv));
        DSecureZero(sPriv, sizeof(sPriv));
        return false;
    }
    DByte es[32];
    if (!DCurve25519::ComputeShared(ePriv, rsPlain.GetBuf(), es))
    {
        DSecureZero(ePriv, sizeof(ePriv));
        DSecureZero(sPriv, sizeof(sPriv));
        return false;
    }
    sess.MixKey(es, 32);
    DSecureZero(es, sizeof(es));
    if (!sess.DecryptAndHash(m2.GetBuf() + 80, (DInt32)m2.GetSize() - 80, payload2Plain))
    {
        DSecureZero(ePriv, sizeof(ePriv));
        DSecureZero(sPriv, sizeof(sPriv));
        return false;
    }

    // Msg 3 (-> s, se): enc_s[48] || enc_empty[16]
    DBuffer encS, encPay3;
    if (!sess.EncryptAndHash(sPub, 32, encS))
    {
        DSecureZero(ePriv, sizeof(ePriv));
        DSecureZero(sPriv, sizeof(sPriv));
        return false;
    }
    DByte se[32];
    const DBool seOk = DCurve25519::ComputeShared(sPriv, re, se);
    DSecureZero(ePriv, sizeof(ePriv));
    DSecureZero(sPriv, sizeof(sPriv));
    if (!seOk) return false;
    sess.MixKey(se, 32);
    DSecureZero(se, sizeof(se));
    if (!sess.EncryptAndHash(NULL, 0, encPay3)) return false;

    DBuffer m3;
    m3.Append(&opNoise, 1u);
    m3.Append(encS.GetBuf(), encS.GetSize());
    m3.Append(encPay3.GetBuf(), encPay3.GetSize());
    DBuffer m3Resp;
    if (!_ExchangeBitBoxHid(tr, h, cid, kCmdHww, m3.GetBuf(), (DInt32)m3.GetSize(), m3Resp, 8000u) ||
        m3Resp.GetSize() < 1u || m3Resp.GetBuf()[0] != 0x00u)
    {
        return false;
    }
    sess.Split();
    return true;
}

static DBool _ExchangeBitBoxEncrypted(IDBtcHidTransport* tr, DVoid* h, DUInt32 cid, _BitBoxNoiseSession& sess,
                                      const DByte* plainReq, DInt32 plainLen, DBuffer& plainRespOut, DUInt32 timeoutMs)
{
    plainRespOut = DBuffer();
    DBuffer enc;
    if (!sess.EncryptTransport(plainReq, plainLen, enc)) return false;
    DBuffer wireReq;
    const DByte opMsg = (DByte)'n';  // OP_HER_COMEZ_TEH_HANDSHAKZ / encrypted channel payload
    wireReq.Append(&opMsg, 1u);
    wireReq.Append(enc.GetBuf(), enc.GetSize());
    DBuffer wireResp;
    if (!_ExchangeBitBoxHid(tr, h, cid, 0xC0u, wireReq.GetBuf(), (DInt32)wireReq.GetSize(), wireResp, timeoutMs) ||
        wireResp.GetSize() < 17u || wireResp.GetBuf()[0] != 0x00u)
    {
        return false;
    }
    return sess.DecryptTransport(wireResp.GetBuf() + 1, (DInt32)wireResp.GetSize() - 1, plainRespOut);
}

// 从 Trezor Protobuf 响应中提取指定 fieldNum 的字符串字段
static DBool _PbFindStringField(const DByte* buf, DInt32 len, DUInt32 wantField, DStringA& outStr)
{
    outStr.Empty();
    DInt32 pos = 0;
    while (pos < len)
    {
        DUInt64 tag = 0;
        if (!_PbReadVarint(buf, len, pos, tag)) return false;
        const DUInt32 fnum = (DUInt32)(tag >> 3);
        const DUInt32 wtype = (DUInt32)(tag & 7ULL);
        if (wtype == 0u)
        {
            DUInt64 dummy = 0;
            if (!_PbReadVarint(buf, len, pos, dummy)) return false;
        }
        else if (wtype == 2u)
        {
            DUInt64 flen = 0;
            if (!_PbReadVarint(buf, len, pos, flen) || flen > (DUInt64)(len - pos)) return false;
            if (fnum == wantField)
            {
                outStr = DStringA((DCStr)(buf + pos), (DInt32)flen);
                return true;
            }
            pos += (DInt32)flen;
        }
        else if (wtype == 5u)
        {
            if (pos + 4 > len) return false;
            pos += 4;
        }
        else if (wtype == 1u)
        {
            if (pos + 8 > len) return false;
            pos += 8;
        }
        else
        {
            return false;
        }
    }
    return false;
}

static DBool _ExchangeCkcc(IDBtcHidTransport* tr, DVoid* h, const DByte* req, DInt32 reqLen, DBuffer& respOut,
                           DUInt32 timeoutMs)
{
    respOut = DBuffer();
    DBuffer pkts;
    if (!DBtcHwi::BuildCkccPackets(req, reqLen, pkts)) return false;
    const DInt32 pktCnt = (DInt32)(pkts.GetSize() / 64u);
    for (DInt32 i = 0; i < pktCnt; ++i)
    {
        if (!tr->WritePacket64(h, pkts.GetBuf() + i * 64)) return false;
    }

    for (DInt32 guard = 0; guard < 1024; ++guard)
    {
        DByte rx[64];
        if (!tr->ReadPacket64(h, rx, timeoutMs)) return false;
        DByte chunk[63];
        DInt32 chunkLen = 0;
        DBool isLast = false;
        if (!DBtcHwi::ParseCkccPacketChunk(rx, chunk, chunkLen, isLast)) return false;
        if (chunkLen > 0 && !respOut.Append(chunk, (DUInt32)chunkLen)) return false;
        if (isLast) return true;
    }
    return false;
}

static DBool _ExchangeTrezor(IDBtcHidTransport* tr, DVoid* h, DUInt16 reqType, const DByte* reqPayload, DInt32 reqLen,
                             DUInt16& respTypeOut, DBuffer& respOut, DUInt32 timeoutMs)
{
    respOut = DBuffer();
    respTypeOut = 0;
    DBuffer pkts;
    if (!DBtcHwi::BuildTrezorPackets(reqType, reqPayload, reqLen, pkts)) return false;
    const DInt32 pktCnt = (DInt32)(pkts.GetSize() / 64u);
    for (DInt32 i = 0; i < pktCnt; ++i)
    {
        if (!tr->WritePacket64(h, pkts.GetBuf() + i * 64)) return false;
    }

    DByte rx[64];
    if (!tr->ReadPacket64(h, rx, timeoutMs)) return false;
    DUInt32 totalLen = 0;
    DByte firstChunk[64];
    DInt32 firstLen = 0;
    if (!DBtcHwi::ParseTrezorFirstPacket(rx, respTypeOut, totalLen, firstChunk, firstLen)) return false;
    if (totalLen > 128u * 1024u) return false;
    if (firstLen > 0 && !respOut.Append(firstChunk, (DUInt32)firstLen)) return false;

    while (respOut.GetSize() < totalLen)
    {
        if (!tr->ReadPacket64(h, rx, timeoutMs)) return false;
        if (rx[0] != 0x3Fu) return false;
        const DUInt32 remain = totalLen - respOut.GetSize();
        const DUInt32 take = (remain < 63u) ? remain : 63u;
        if (!respOut.Append(rx + 1, take)) return false;
    }
    return true;
}

static DBool _ExchangeLedgerApdu(IDBtcHidTransport* tr, DVoid* h, const DByte* apdu, DInt32 apduLen, DBuffer& respOut,
                                 DUInt16& swOut, DUInt32 timeoutMs)
{
    respOut = DBuffer();
    swOut = 0;
    DBuffer pkts;
    if (!DBtcHwi::BuildLedgerHidPackets(apdu, apduLen, pkts)) return false;
    const DInt32 pktCnt = (DInt32)(pkts.GetSize() / 64u);
    for (DInt32 i = 0; i < pktCnt; ++i)
    {
        if (!tr->WritePacket64(h, pkts.GetBuf() + i * 64)) return false;
    }

    DByte rx[64];
    if (!tr->ReadPacket64(h, rx, timeoutMs)) return false;
    DUInt32 totalLen = 0;
    DByte chunk[64];
    DInt32 chunkLen = 0;
    if (!DBtcHwi::ParseLedgerHidFirstPacket(rx, totalLen, chunk, chunkLen)) return false;
    if (totalLen < 2u || totalLen > 64u * 1024u) return false;
    DBuffer raw;
    if (chunkLen > 0 && !raw.Append(chunk, (DUInt32)chunkLen)) return false;

    DUInt16 expSeq = 1u;
    while (raw.GetSize() < totalLen)
    {
        if (!tr->ReadPacket64(h, rx, timeoutMs)) return false;
        if (rx[0] != 0x01u || rx[1] != 0x01u || rx[2] != 0x05u || _GetU16BE(rx + 3) != expSeq) return false;
        ++expSeq;
        const DUInt32 remain = totalLen - raw.GetSize();
        const DUInt32 take = (remain < 59u) ? remain : 59u;
        if (!raw.Append(rx + 5, take)) return false;
    }
    const DInt32 n = (DInt32)raw.GetSize();
    swOut = _GetU16BE(raw.GetBuf() + n - 2);
    if (n > 2 && !respOut.Append(raw.GetBuf(), (DUInt32)(n - 2))) return false;
    return true;
}

static DStringA _FpBytesToHex(const DByte fp[4])
{
    char s[9];
    for (DInt32 i = 0; i < 4; ++i)
    {
        s[i * 2] = kHexLower[(fp[i] >> 4) & 0x0Fu];
        s[i * 2 + 1] = kHexLower[fp[i] & 0x0Fu];
    }
    s[8] = 0;
    return DStringA(s);
}
}  // namespace

DBtcHwiDeviceInfo::DBtcHwiDeviceInfo()
    : vendor(DBTC_HWI_UNKNOWN), vid(0), pid(0), interfaceNumber(-1), supportsUsbSign(false)
{
}

DBtcHwiXpubResult::DBtcHwiXpubResult() : ok(false) {}

DBtcHwiAddressResult::DBtcHwiAddressResult() : ok(false), displayedOnDevice(false) {}

DCStr DBtcHwi::VendorToString(DBtcHwiVendor vendor)
{
    switch (vendor)
    {
        case DBTC_HWI_COLDCARD:
            return "coldcard";
        case DBTC_HWI_TREZOR:
            return "trezor";
        case DBTC_HWI_LEDGER:
            return "ledger";
        case DBTC_HWI_BITBOX02:
            return "bitbox02";
        case DBTC_HWI_JADE:
            return "jade";
        case DBTC_HWI_ONEKEY:
            return "onekey";
        case DBTC_HWI_KEEPKEY:
            return "keepkey";
        default:
            return "unknown";
    }
}

DBool DBtcHwi::IdentifyUsbDevice(DUInt16 vid, DUInt16 pid, DBtcHwiVendor& outVendor, DStringA& outVendorName,
                                 DStringA& outModelName, DBool& outSupportsUsbSign)
{
    outVendor = DBTC_HWI_UNKNOWN;
    outVendorName.Empty();
    outModelName.Empty();
    outSupportsUsbSign = false;

    if (vid == 0xD13Eu && pid == 0xCC10u)
    {
        outVendor = DBTC_HWI_COLDCARD;
        outVendorName = "Coinkite";
        outModelName = "Coldcard (Mk3 / Mk4 / Q)";
        outSupportsUsbSign = true;
        return true;
    }
    if ((vid == 0x1209u && (pid == 0x53C1u || pid == 0x53C0u)) || (vid == 0x534Cu && pid == 0x0001u))
    {
        outVendor = DBTC_HWI_TREZOR;
        outVendorName = "SatoshiLabs";
        outModelName = (vid == 0x534Cu) ? "Trezor One" : "Trezor Model T / Safe 3 / Safe 5";
        outSupportsUsbSign = true;
        return true;
    }
    if (vid == 0x2C97u)
    {
        outVendor = DBTC_HWI_LEDGER;
        outVendorName = "Ledger";
        const DUInt8 family = (DUInt8)((pid >> 8) & 0xFFu);
        if (family == 0x10u || pid == 0x0001u)
            outModelName = "Ledger Nano S";
        else if (family == 0x40u || pid == 0x0004u)
            outModelName = "Ledger Nano X";
        else if (family == 0x50u || pid == 0x0005u)
            outModelName = "Ledger Nano S Plus";
        else if (family == 0x60u || pid == 0x0006u)
            outModelName = "Ledger Stax";
        else if (family == 0x70u || pid == 0x0007u)
            outModelName = "Ledger Flex";
        else
            outModelName = "Ledger Hardware Wallet";
        outSupportsUsbSign = true;
        return true;
    }
    if (vid == 0x03EBu && pid == 0x2403u)
    {
        outVendor = DBTC_HWI_BITBOX02;
        outVendorName = "Shift Crypto";
        outModelName = "BitBox02 (Bitcoin-Only / Multi)";
        outSupportsUsbSign = true;  // 已内置完整 Noise_XX_25519_ChaChaPoly_SHA256 加密 USB 协议
        return true;
    }
    if (vid == 0x1209u && (pid == 0x4F4Bu || pid == 0x4F4Au))
    {
        outVendor = DBTC_HWI_ONEKEY;
        outVendorName = "OneKey";
        outModelName = "OneKey Classic / Pro";
        outSupportsUsbSign = true;  // 兼容 Trezor 协议
        return true;
    }
    if (vid == 0x2B24u && (pid == 0x0001u || pid == 0x0002u))
    {
        outVendor = DBTC_HWI_KEEPKEY;
        outVendorName = "ShapeShift";
        outModelName = "KeepKey";
        outSupportsUsbSign = true;
        return true;
    }
    if ((vid == 0x10C4u && pid == 0xEA60u) || (vid == 0x1A86u && pid == 0x55D4u) || (vid == 0x303Au && pid == 0x4001u))
    {
        outVendor = DBTC_HWI_JADE;
        outVendorName = "Blockstream";
        outModelName = (vid == 0x303Au) ? "Blockstream Jade Plus" : "Blockstream Jade";
        outSupportsUsbSign = false;  // 推荐使用 BC-UR 2.0 / BBQr 气隙二维码协同
        return true;
    }
    return false;
}

DBool DBtcHwi::BuildCkccPackets(const DByte* msg, DInt32 msgLen, DBuffer& outPackets64)
{
    outPackets64 = DBuffer();
    if (!msg || msgLen <= 0 || msgLen > 64 * 1024) return false;
    DInt32 off = 0;
    while (off < msgLen)
    {
        DByte pkt[64];
        DStdLib::memset(pkt, 0, sizeof(pkt));
        const DInt32 take = (msgLen - off > 63) ? 63 : (msgLen - off);
        const DBool isLast = (off + take >= msgLen);
        pkt[0] = (DByte)((isLast ? 0x80u : 0x00u) | (DUInt32)(take & 0x3Fu));
        DStdLib::memcpy(pkt + 1, msg + off, (DSizeT)take);
        if (!outPackets64.Append(pkt, 64u)) return false;
        off += take;
    }
    return true;
}

DBool DBtcHwi::ParseCkccPacketChunk(const DByte pkt64[64], DByte* outPayload, DInt32& outChunkLen, DBool& outIsLast)
{
    outChunkLen = 0;
    outIsLast = false;
    if (!pkt64 || !outPayload) return false;
    const DByte flag = pkt64[0];
    const DInt32 len = (DInt32)(flag & 0x3Fu);
    if (len > 63) return false;
    outIsLast = (flag & 0x80u) != 0u;
    outChunkLen = len;
    if (len > 0) DStdLib::memcpy(outPayload, pkt64 + 1, (DSizeT)len);
    return true;
}

DBool DBtcHwi::BuildTrezorPackets(DUInt16 msgType, const DByte* protobufPayload, DInt32 payloadLen,
                                  DBuffer& outPackets64)
{
    outPackets64 = DBuffer();
    if (payloadLen < 0 || payloadLen > 128 * 1024) return false;

    DByte first[64];
    DStdLib::memset(first, 0, sizeof(first));
    first[0] = 0x3Fu;  // '?'
    first[1] = 0x23u;  // '#'
    first[2] = 0x23u;  // '#'
    _PutU16BE(first + 3, msgType);
    _PutU32BE(first + 5, (DUInt32)payloadLen);
    const DInt32 firstTake = (payloadLen > 55) ? 55 : payloadLen;
    if (firstTake > 0 && protobufPayload) DStdLib::memcpy(first + 9, protobufPayload, (DSizeT)firstTake);
    if (!outPackets64.Append(first, 64u)) return false;

    DInt32 off = firstTake;
    while (off < payloadLen)
    {
        DByte cont[64];
        DStdLib::memset(cont, 0, sizeof(cont));
        cont[0] = 0x3Fu;
        const DInt32 take = (payloadLen - off > 63) ? 63 : (payloadLen - off);
        DStdLib::memcpy(cont + 1, protobufPayload + off, (DSizeT)take);
        if (!outPackets64.Append(cont, 64u)) return false;
        off += take;
    }
    return true;
}

DBool DBtcHwi::ParseTrezorFirstPacket(const DByte pkt64[64], DUInt16& outMsgType, DUInt32& outTotalLen,
                                      DByte* outFirstChunk, DInt32& outFirstLen)
{
    outMsgType = 0;
    outTotalLen = 0;
    outFirstLen = 0;
    if (!pkt64 || !outFirstChunk) return false;
    if (pkt64[0] != 0x3Fu || pkt64[1] != 0x23u || pkt64[2] != 0x23u) return false;
    outMsgType = _GetU16BE(pkt64 + 3);
    outTotalLen = _GetU32BE(pkt64 + 5);
    const DUInt32 take = (outTotalLen < 55u) ? outTotalLen : 55u;
    if (take > 0u) DStdLib::memcpy(outFirstChunk, pkt64 + 9, (DSizeT)take);
    outFirstLen = (DInt32)take;
    return true;
}

DBool DBtcHwi::EncodeTrezorBip32PathField(const DUInt32* path, DInt32 pathLen, DBuffer& outProto)
{
    if (!path || pathLen < 0 || pathLen > 10) return false;
    for (DInt32 i = 0; i < pathLen; ++i)
    {
        if (!_PbAppendUint(outProto, 1u, (DUInt64)path[i])) return false;
    }
    return true;
}

DBool DBtcHwi::BuildLedgerApdu(DByte cla, DByte ins, DByte p1, DByte p2, const DByte* data, DInt32 dataLen,
                               DBuffer& outApdu)
{
    outApdu = DBuffer();
    if (dataLen < 0 || dataLen > 255) return false;
    DByte hdr[5] = { cla, ins, p1, p2, (DByte)dataLen };
    if (!outApdu.Append(hdr, 5u)) return false;
    if (dataLen > 0 && data && !outApdu.Append(data, (DUInt32)dataLen)) return false;
    return true;
}

DBool DBtcHwi::BuildLedgerHidPackets(const DByte* apdu, DInt32 apduLen, DBuffer& outPackets64)
{
    outPackets64 = DBuffer();
    if (!apdu || apduLen <= 0 || apduLen > 65535) return false;

    DByte first[64];
    DStdLib::memset(first, 0, sizeof(first));
    first[0] = 0x01u;
    first[1] = 0x01u;
    first[2] = 0x05u;  // TAG_APDU
    _PutU16BE(first + 3, 0u);
    _PutU16BE(first + 5, (DUInt16)apduLen);
    const DInt32 firstTake = (apduLen > 57) ? 57 : apduLen;
    DStdLib::memcpy(first + 7, apdu, (DSizeT)firstTake);
    if (!outPackets64.Append(first, 64u)) return false;

    DInt32 off = firstTake;
    DUInt16 seq = 1u;
    while (off < apduLen)
    {
        DByte cont[64];
        DStdLib::memset(cont, 0, sizeof(cont));
        cont[0] = 0x01u;
        cont[1] = 0x01u;
        cont[2] = 0x05u;
        _PutU16BE(cont + 3, seq++);
        const DInt32 take = (apduLen - off > 59) ? 59 : (apduLen - off);
        DStdLib::memcpy(cont + 5, apdu + off, (DSizeT)take);
        if (!outPackets64.Append(cont, 64u)) return false;
        off += take;
    }
    return true;
}

DBool DBtcHwi::ParseLedgerHidFirstPacket(const DByte pkt64[64], DUInt32& outTotalLen, DByte* outChunk,
                                         DInt32& outChunkLen)
{
    outTotalLen = 0;
    outChunkLen = 0;
    if (!pkt64 || !outChunk) return false;
    if (pkt64[0] != 0x01u || pkt64[1] != 0x01u || pkt64[2] != 0x05u || _GetU16BE(pkt64 + 3) != 0u) return false;
    outTotalLen = (DUInt32)_GetU16BE(pkt64 + 5);
    const DUInt32 take = (outTotalLen < 57u) ? outTotalLen : 57u;
    if (take > 0u) DStdLib::memcpy(outChunk, pkt64 + 7, (DSizeT)take);
    outChunkLen = (DInt32)take;
    return true;
}

DBool DBtcHwi::ComputeLedgerMerkleRoot(const DByte (*leafHashes)[32], DInt32 leafCount, DByte outRoot[32])
{
    if (!outRoot) return false;
    DStdLib::memset(outRoot, 0, 32);
    if (leafCount <= 0) return true;  // 空树根按规范为 32 字节全零
    if (!leafHashes || leafCount > 512) return false;

    DByte(*cur)[32] = ::new (DNewNothrow) DByte[512][32];
    if (!cur) return false;
    for (DInt32 i = 0; i < leafCount; ++i)
        DStdLib::memcpy(cur[i], leafHashes[i], 32);

    DInt32 n = leafCount;
    while (n > 1)
    {
        DInt32 nextN = 0;
        for (DInt32 i = 0; i < n; i += 2)
        {
            if (i + 1 < n)
                _LedgerNodeHash(cur[i], cur[i + 1], cur[nextN++]);
            else
            {
                // Ledger 二叉默克尔树: 奇数节点直接上浮 (不复制配对)
                DStdLib::memcpy(cur[nextN++], cur[i], 32);
            }
        }
        n = nextN;
    }
    DStdLib::memcpy(outRoot, cur[0], 32);
    delete[] cur;
    return true;
}

DBool DBtcHwi::BuildBitBoxHidPackets(DUInt32 cid, DByte cmd, const DByte* payload, DInt32 payloadLen,
                                     DBuffer& outPackets64)
{
    outPackets64 = DBuffer();
    if (payloadLen < 0 || payloadLen > 65535 || (payloadLen > 0 && !payload)) return false;

    DByte pkt[64];
    DStdLib::memset(pkt, 0, sizeof(pkt));
    _PutU32BE(pkt, cid);
    pkt[4] = (DByte)(cmd | 0x80u);
    _PutU16BE(pkt + 5, (DUInt16)payloadLen);
    const DInt32 firstTake = (payloadLen < 57) ? payloadLen : 57;
    if (firstTake > 0) DStdLib::memcpy(pkt + 7, payload, (DSizeT)firstTake);
    if (!outPackets64.Append(pkt, 64u)) return false;

    DInt32 off = firstTake;
    DByte seq = 0;
    while (off < payloadLen)
    {
        DStdLib::memset(pkt, 0, sizeof(pkt));
        _PutU32BE(pkt, cid);
        pkt[4] = seq++;
        const DInt32 take = (payloadLen - off < 59) ? (payloadLen - off) : 59;
        DStdLib::memcpy(pkt + 5, payload + off, (DSizeT)take);
        if (!outPackets64.Append(pkt, 64u)) return false;
        off += take;
    }
    return true;
}

DBool DBtcHwi::ParseBitBoxHidFirstPacket(const DByte pkt64[64], DUInt32& outCid, DByte& outCmd, DUInt16& outTotalLen,
                                         DByte* outChunk, DInt32& outChunkLen)
{
    outCid = 0;
    outCmd = 0;
    outTotalLen = 0;
    outChunkLen = 0;
    if (!pkt64 || !outChunk || (pkt64[4] & 0x80u) == 0u) return false;
    outCid = _GetU32BE(pkt64);
    outCmd = pkt64[4];
    outTotalLen = _GetU16BE(pkt64 + 5);
    const DInt32 take = (outTotalLen < 57u) ? (DInt32)outTotalLen : 57;
    if (take > 0) DStdLib::memcpy(outChunk, pkt64 + 7, (DSizeT)take);
    outChunkLen = take;
    return true;
}

DBool DBtcHwi::ParseDerivationPath(DCStr pathStr, DUInt32* outSteps, DInt32 maxSteps, DInt32& outCount)
{
    outCount = 0;
    if (!pathStr || !outSteps || maxSteps <= 0) return false;
    DCStr p = pathStr;
    while (*p == ' ' || *p == '\t')
        ++p;
    if (*p == 'm' || *p == 'M') ++p;
    if (*p == '/') ++p;
    if (*p == 0) return true;

    while (*p != 0)
    {
        if (outCount >= maxSteps) return false;
        if (*p < '0' || *p > '9') return false;
        DUInt64 val = 0;
        while (*p >= '0' && *p <= '9')
        {
            val = val * 10ULL + (DUInt64)(*p - '0');
            if (val >= 0x80000000ULL) return false;
            ++p;
        }
        DUInt32 step = (DUInt32)val;
        if (*p == '\'' || *p == 'h' || *p == 'H')
        {
            step |= 0x80000000u;
            ++p;
        }
        outSteps[outCount++] = step;
        if (*p == '/')
        {
            ++p;
            if (*p == 0) return false;
        }
        else if (*p != 0 && *p != ' ' && *p != '\t')
        {
            return false;
        }
        else
        {
            break;
        }
    }
    return true;
}

DInt32 DBtcHwi::EnumerateHardwareWallets(IDBtcHidTransport* transport, DBtcHwiDeviceInfo* outDevices, DInt32 maxDevices)
{
    if (!transport || !outDevices || maxDevices <= 0) return 0;
    const DInt32 rawN = transport->Enumerate(outDevices, maxDevices);
    DInt32 outN = 0;
    for (DInt32 i = 0; i < rawN && i < maxDevices; ++i)
    {
        DBtcHwiDeviceInfo d = outDevices[i];
        DBtcHwiVendor v = DBTC_HWI_UNKNOWN;
        DStringA vn, mn;
        DBool sup = false;
        if (!IdentifyUsbDevice(d.vid, d.pid, v, vn, mn, sup)) continue;
        d.vendor = v;
        if (d.vendorName.IsEmpty()) d.vendorName = vn;
        if (d.modelName.IsEmpty()) d.modelName = mn;
        d.supportsUsbSign = sup;
        outDevices[outN++] = d;
    }
    return outN;
}

DBool DBtcHwi::GetXpub(IDBtcHidTransport* transport, const DBtcHwiDeviceInfo& dev, DCStr derivationPath,
                       DBtcNetwork network, DBtcHwiXpubResult& outRes)
{
    outRes = DBtcHwiXpubResult();
    outRes.modelName = dev.modelName;
    outRes.derivationPath = derivationPath ? derivationPath : "m/84'/0'/0'";
    if (!transport || dev.devicePath.IsEmpty())
    {
        outRes.message = "Hardware wallet transport is not ready";
        return false;
    }

    DUInt32 steps[10];
    DInt32 stepCnt = 0;
    if (!ParseDerivationPath(outRes.derivationPath.GetStr(), steps, 10, stepCnt))
    {
        outRes.message = "Invalid BIP-32 derivation path format";
        return false;
    }

    DVoid* h = transport->Open(dev.devicePath.GetStr());
    if (!h)
    {
        outRes.message = "Failed to open USB HID hardware wallet handle (ensure device is unlocked and Bitcoin app is open)";
        return false;
    }

    DBool ok = false;
    if (dev.vendor == DBTC_HWI_COLDCARD)
    {
        // Coldcard CKCC: "xpub" + ASCII path -> 响应 "asci" + xpub
        DStringA req("xpub");
        req.Append(outRes.derivationPath);
        DBuffer resp;
        if (_ExchangeCkcc(transport, h, (const DByte*)req.GetStr(), req.GetDataLength(), resp, 8000u) &&
            resp.GetSize() > 4u && DStdLib::memcmp(resp.GetBuf(), "asci", 4) == 0)
        {
            outRes.xpub = DStringA((DCStr)(resp.GetBuf() + 4), (DInt32)(resp.GetSize() - 4u));
            outRes.xpub.Trim();
            ok = !outRes.xpub.IsEmpty();
        }
        // 同时读取 master xfp ("xfp!" -> "biny" + 4B)
        DBuffer xfpResp;
        if (ok && _ExchangeCkcc(transport, h, (const DByte*)"xfp!", 4, xfpResp, 4000u) && xfpResp.GetSize() >= 8u &&
            DStdLib::memcmp(xfpResp.GetBuf(), "biny", 4) == 0)
        {
            outRes.fingerprintHex = _FpBytesToHex(xfpResp.GetBuf() + 4);
        }
        if (!ok) outRes.message = "Coldcard refused or timed out returning xpub (unlock Coldcard PIN and enable USB mode)";
    }
    else if (dev.vendor == DBTC_HWI_TREZOR || dev.vendor == DBTC_HWI_ONEKEY || dev.vendor == DBTC_HWI_KEEPKEY)
    {
        // Trezor Protobuf: GetPublicKey (msgType = 11) -> PublicKey (msgType = 12, field 2 = xpub)
        DBuffer reqPb;
        EncodeTrezorBip32PathField(steps, stepCnt, reqPb);
        _PbAppendString(reqPb, 4u, DBtcAddress::IsTestNetwork(network) ? "Testnet" : "Bitcoin");
        DUInt16 rType = 0;
        DBuffer rPb;
        if (_ExchangeTrezor(transport, h, 11u, reqPb.GetBuf(), (DInt32)reqPb.GetSize(), rType, rPb, 15000u) &&
            rType == 12u)
        {
            DStringA xp;
            if (_PbFindStringField(rPb.GetBuf(), (DInt32)rPb.GetSize(), 2u, xp) && !xp.IsEmpty())
            {
                outRes.xpub = xp;
                ok = true;
            }
        }
        if (!ok) outRes.message = "Trezor/OneKey did not return PublicKey (unlock PIN / Passphrase and confirm on device)";
    }
    else if (dev.vendor == DBTC_HWI_LEDGER)
    {
        // Ledger Bitcoin App v2 (CLA=0xE1):
        //   INS=0x05 GET_MASTER_FINGERPRINT -> 4B fp
        //   INS=0x00 GET_EXTENDED_PUBKEY -> data = display(1B) || pathLen(1B) || path[4*N BE]
        DBuffer apduFp, respFp;
        DUInt16 sw = 0;
        if (BuildLedgerApdu(0xE1u, 0x05u, 0x00u, 0x00u, NULL, 0, apduFp) &&
            _ExchangeLedgerApdu(transport, h, apduFp.GetBuf(), (DInt32)apduFp.GetSize(), respFp, sw, 5000u) &&
            sw == 0x9000u && respFp.GetSize() == 4u)
        {
            outRes.fingerprintHex = _FpBytesToHex(respFp.GetBuf());
        }
        DByte pData[2 + 40];
        pData[0] = 0x00u;  // display = false
        pData[1] = (DByte)stepCnt;
        for (DInt32 i = 0; i < stepCnt; ++i)
            _PutU32BE(pData + 2 + i * 4, steps[i]);
        DBuffer apduXp, respXp;
        if (BuildLedgerApdu(0xE1u, 0x00u, 0x00u, 0x00u, pData, 2 + stepCnt * 4, apduXp) &&
            _ExchangeLedgerApdu(transport, h, apduXp.GetBuf(), (DInt32)apduXp.GetSize(), respXp, sw, 15000u) &&
            sw == 0x9000u && respXp.GetSize() > 16u)
        {
            outRes.xpub = DStringA((DCStr)respXp.GetBuf(), (DInt32)respXp.GetSize());
            outRes.xpub.Trim();
            ok = !outRes.xpub.IsEmpty();
        }
        if (!ok) outRes.message = "Ledger did not return extended public key (open Bitcoin 2.x app on Ledger and approve)";
    }
    else if (dev.vendor == DBTC_HWI_BITBOX02)
    {
        _BitBoxNoiseSession sess;
        const DUInt32 cid = 0x11223344u;
        if (_BitBoxEstablishNoise(transport, h, cid, sess))
        {
            ComputeBitBoxPairingCode(sess.h, outRes.pairingCode);
            // BitBox02 BTCPubRequest: field 1 = coin (0=BTC, 1=TBTC), field 2 = keypath, field 4 = xpub_type
            DBuffer reqPb;
            _PbAppendUint(reqPb, 1u, DBtcAddress::IsTestNetwork(network) ? 1ULL : 0ULL);
            for (DInt32 i = 0; i < stepCnt; ++i)
                _PbAppendUint(reqPb, 2u, (DUInt64)steps[i]);
            _PbAppendUint(reqPb, 4u, DBtcAddress::IsTestNetwork(network) ? 0ULL : 2ULL);
            DBuffer respPb;
            if (_ExchangeBitBoxEncrypted(transport, h, cid, sess, reqPb.GetBuf(), (DInt32)reqPb.GetSize(), respPb,
                                         15000u))
            {
                DStringA xpub;
                if (_PbFindStringField(respPb.GetBuf(), (DInt32)respPb.GetSize(), 1u, xpub) && !xpub.IsEmpty())
                {
                    outRes.xpub = xpub;
                    ok = true;
                }
            }
        }
        if (!ok) outRes.message = "BitBox02 Noise_XX handshake or xpub read failed (confirm pairing code on device screen)";
    }
    else
    {
        outRes.message = "This hardware wallet model currently requires air-gapped QR (BBQr / BC-UR 2.0) coordination";
    }

    transport->Close(h);
    outRes.ok = ok;
    if (ok) outRes.message = "Successfully read extended public key from USB hardware wallet";
    return ok;
}

DBool DBtcHwi::VerifyAddressOnDevice(IDBtcHidTransport* transport, const DBtcHwiDeviceInfo& dev, DCStr derivationPath,
                                     DBtcInputSpendKind spendKind, DBtcNetwork network, DBtcHwiAddressResult& outRes)
{
    outRes = DBtcHwiAddressResult();
    outRes.derivationPath = derivationPath ? derivationPath : "m/84'/0'/0'/0/0";
    if (!transport || dev.devicePath.IsEmpty())
    {
        outRes.message = "Hardware wallet transport is not ready";
        return false;
    }
    DUInt32 steps[10];
    DInt32 stepCnt = 0;
    if (!ParseDerivationPath(outRes.derivationPath.GetStr(), steps, 10, stepCnt))
    {
        outRes.message = "Invalid derivation path";
        return false;
    }

    DVoid* h = transport->Open(dev.devicePath.GetStr());
    if (!h)
    {
        outRes.message = "Failed to open USB HID hardware wallet";
        return false;
    }

    DBool ok = false;
    if (dev.vendor == DBTC_HWI_COLDCARD)
    {
        // Coldcard CKCC: "show" + addr_fmt(4B LE) + path
        // addr_fmt: P2PKH=0x01, P2WPKH=0x07, P2WPKH_P2SH=0x17, P2TR=0x08
        const DUInt32 af = (spendKind == DBTC_SPEND_P2TR)           ? 0x08u
                           : (spendKind == DBTC_SPEND_P2SH_P2WPKH)  ? 0x17u
                           : (spendKind == DBTC_SPEND_P2PKH_LEGACY) ? 0x01u
                                                                    : 0x07u;
        DBuffer req;
        req.Append((const DByte*)"show", 4u);
        DByte afLe[4];
        _PutU32LE(afLe, af);
        req.Append(afLe, 4u);
        req.Append((const DByte*)outRes.derivationPath.GetStr(), (DUInt32)outRes.derivationPath.GetDataLength());
        DBuffer resp;
        if (_ExchangeCkcc(transport, h, req.GetBuf(), (DInt32)req.GetSize(), resp, 30000u) && resp.GetSize() > 4u &&
            DStdLib::memcmp(resp.GetBuf(), "asci", 4) == 0)
        {
            outRes.address = DStringA((DCStr)(resp.GetBuf() + 4), (DInt32)(resp.GetSize() - 4u));
            outRes.address.Trim();
            outRes.displayedOnDevice = !outRes.address.IsEmpty();
            ok = outRes.displayedOnDevice;
        }
        if (!ok) outRes.message = "Coldcard screen verification timed out or was cancelled";
    }
    else if (dev.vendor == DBTC_HWI_TREZOR || dev.vendor == DBTC_HWI_ONEKEY || dev.vendor == DBTC_HWI_KEEPKEY)
    {
        // Trezor GetAddress (msgType = 29): field 1 = address_n, field 2 = coin_name, field 3 = show_display(1), field 5 = script_type
        // script_type: SPENDADDRESS=0, SPENDWITNESS=3, SPENDP2SHWITNESS=4, SPENDTAPROOT=5
        const DUInt64 st = (spendKind == DBTC_SPEND_P2TR)           ? 5ULL
                           : (spendKind == DBTC_SPEND_P2SH_P2WPKH)  ? 4ULL
                           : (spendKind == DBTC_SPEND_P2PKH_LEGACY) ? 0ULL
                                                                    : 3ULL;
        DBuffer reqPb;
        EncodeTrezorBip32PathField(steps, stepCnt, reqPb);
        _PbAppendString(reqPb, 2u, DBtcAddress::IsTestNetwork(network) ? "Testnet" : "Bitcoin");
        _PbAppendUint(reqPb, 3u, 1ULL);  // show_display = true
        _PbAppendUint(reqPb, 5u, st);
        DUInt16 rType = 0;
        DBuffer rPb;
        if (_ExchangeTrezor(transport, h, 29u, reqPb.GetBuf(), (DInt32)reqPb.GetSize(), rType, rPb, 30000u) &&
            rType == 30u)
        {
            DStringA addr;
            if (_PbFindStringField(rPb.GetBuf(), (DInt32)rPb.GetSize(), 1u, addr) && !addr.IsEmpty())
            {
                outRes.address = addr;
                outRes.displayedOnDevice = true;
                ok = true;
            }
        }
        if (!ok) outRes.message = "Trezor screen verification timed out or was cancelled by user";
    }
    else if (dev.vendor == DBTC_HWI_LEDGER)
    {
        // Ledger Bitcoin App v2: CLA=0xE1 INS=0x01 GET_WALLET_ADDRESS (display=1)
        DByte payload[1 + 32 + 32 + 1 + 4 + 1 + 40];
        DInt32 pLen = 0;
        payload[pLen++] = 0x01u;  // display = true (物理屏幕展示核验)
        DStdLib::memset(payload + pLen, 0, 32);
        pLen += 32;  // default single-sig wallet policy ID (zeros)
        DStdLib::memset(payload + pLen, 0, 32);
        pLen += 32;  // default wallet policy HMAC (zeros)
        payload[pLen++] = (DByte)((stepCnt >= 2 && steps[stepCnt - 2] == 1u) ? 1u : 0u);  // change
        const DUInt32 addrIdx = (stepCnt >= 1) ? (steps[stepCnt - 1] & 0x7FFFFFFFu) : 0u;
        _PutU32BE(payload + pLen, addrIdx);
        pLen += 4;
        payload[pLen++] = (DByte)stepCnt;
        for (DInt32 i = 0; i < stepCnt; ++i)
        {
            _PutU32BE(payload + pLen, steps[i]);
            pLen += 4;
        }
        DBuffer apdu, resp;
        DUInt16 sw = 0;
        if (BuildLedgerApdu(0xE1u, 0x01u, 0x00u, 0x00u, payload, pLen, apdu) &&
            _ExchangeLedgerApdu(transport, h, apdu.GetBuf(), (DInt32)apdu.GetSize(), resp, sw, 30000u) &&
            sw == 0x9000u && resp.GetSize() > 12u)
        {
            outRes.address = DStringA((DCStr)resp.GetBuf(), (DInt32)resp.GetSize());
            outRes.address.Trim();
            outRes.displayedOnDevice = !outRes.address.IsEmpty();
            ok = outRes.displayedOnDevice;
        }
        if (!ok) outRes.message = "Ledger screen address verification failed or was rejected by user";
    }
    else if (dev.vendor == DBTC_HWI_BITBOX02)
    {
        _BitBoxNoiseSession sess;
        const DUInt32 cid = 0x11223344u;
        if (_BitBoxEstablishNoise(transport, h, cid, sess))
        {
            DBuffer reqPb;
            _PbAppendUint(reqPb, 1u, DBtcAddress::IsTestNetwork(network) ? 1ULL : 0ULL);
            for (DInt32 i = 0; i < stepCnt; ++i)
                _PbAppendUint(reqPb, 2u, (DUInt64)steps[i]);
            _PbAppendUint(reqPb, 3u, 1ULL);  // display = true
            _PbAppendUint(reqPb, 5u, (DUInt64)spendKind);
            DBuffer respPb;
            if (_ExchangeBitBoxEncrypted(transport, h, cid, sess, reqPb.GetBuf(), (DInt32)reqPb.GetSize(), respPb,
                                         30000u))
            {
                DStringA addr;
                if (_PbFindStringField(respPb.GetBuf(), (DInt32)respPb.GetSize(), 1u, addr) && !addr.IsEmpty())
                {
                    outRes.address = addr;
                    outRes.displayedOnDevice = true;
                    ok = true;
                }
            }
        }
        if (!ok) outRes.message = "BitBox02 screen address verification timed out or was cancelled";
    }
    else
    {
        outRes.message = "This device currently supports address verification via air-gapped QR codes";
    }

    transport->Close(h);
    outRes.ok = ok;
    if (ok) outRes.message = "Hardware wallet displayed and verified the address on its physical screen";
    return ok;
}

static DBool _IsValidDerEcdsaSig(const DByte* p, DInt32 len)
{
    if (!p || len < 8 || len > 73) return false;
    if (p[0] != 0x30u) return false;
    const DInt32 bodyLen = (DInt32)p[1];
    // 允许不含或含 1 字节 sighash 后缀的 DER ECDSA 签名
    if (bodyLen < 6 || (bodyLen + 2 != len && bodyLen + 3 != len)) return false;
    if (p[2] != 0x02u) return false;
    const DInt32 rLen = (DInt32)p[3];
    if (rLen < 1 || rLen > 33 || 4 + rLen + 2 > 2 + bodyLen) return false;
    if (p[4 + rLen] != 0x02u) return false;
    const DInt32 sLen = (DInt32)p[4 + rLen + 1];
    if (sLen < 1 || sLen > 33 || 4 + rLen + 2 + sLen != 2 + bodyLen) return false;
    return true;
}

static DBool _IsValidHwiSigBytes(const DByte* p, DInt32 len)
{
    if (!p || len <= 0 || len > 73) return false;
    if (len == 64 || len == 65) return true;  // BIP-340 Schnorr (64B / 65B) 或 64/65B DER
    return _IsValidDerEcdsaSig(p, len);
}

static DBool _InjectSigIntoPsbtInput(DBtcPsbtDoc& doc, DInt32 inIdx, const DByte* pubKey33, const DByte* sigBytes,
                                     DInt32 sigLen)
{
    if (inIdx < 0 || inIdx >= doc.inputCount || !sigBytes || sigLen < 8 || sigLen > 73) return false;
    DBtcPsbtInput& in = doc.inputs[inIdx];
    const DBool isTaproot =
        (in.witnessUtxoScriptLen == 34 && in.witnessUtxoScript[0] == 0x51u && in.witnessUtxoScript[1] == 0x20u) ||
        in.hasTapInternalKey || in.hasTapBip32Deriv;
    if (isTaproot && (sigLen == 64 || sigLen == 65))
    {
        DStdLib::memcpy(in.tapKeySig, sigBytes, (DSizeT)sigLen);
        in.tapKeySigLen = sigLen;
        return true;
    }
    if (!_IsValidDerEcdsaSig(sigBytes, sigLen)) return false;

    DByte pk33[33];
    DStdLib::memset(pk33, 0, sizeof(pk33));
    if (pubKey33 && (pubKey33[0] == 0x02u || pubKey33[0] == 0x03u))
    {
        DStdLib::memcpy(pk33, pubKey33, 33);
    }
    else if (in.bip32DerivCount > 0)
    {
        DStdLib::memcpy(pk33, in.bip32Derivs[0].pubKey, 33);
    }
    else
    {
        return false;
    }

    // DER ECDSA 签名若未带 SIGHASH_ALL (0x01) 尾字节则补齐
    DByte finalSig[73];
    DInt32 finalLen = sigLen;
    DStdLib::memcpy(finalSig, sigBytes, (DSizeT)sigLen);
    if (finalSig[0] == 0x30u && finalLen >= 8 && (DInt32)finalSig[1] + 2 == finalLen && finalLen < 73)
    {
        finalSig[finalLen++] = 0x01u;
    }

    for (DInt32 k = 0; k < in.partialSigCount; ++k)
    {
        if (DStdLib::memcmp(in.partialSigs[k].pubKey, pk33, 33) == 0)
        {
            DStdLib::memcpy(in.partialSigs[k].derSig, finalSig, (DSizeT)finalLen);
            in.partialSigs[k].derSigLen = finalLen;
            return true;
        }
    }
    if (in.partialSigCount >= DBTC_MULTISIG_MAX_COSIGNERS) return false;
    DBtcPsbtPartialSig& ps = in.partialSigs[in.partialSigCount++];
    DStdLib::memcpy(ps.pubKey, pk33, 33);
    DStdLib::memcpy(ps.derSig, finalSig, (DSizeT)finalLen);
    ps.derSigLen = finalLen;
    return true;
}

// ── Trezor / OneKey / KeepKey 多轮交互式 SignTx (15) <-> TxRequest (21) / TxAck (22) 状态机 ──
static DBool _SignPsbtTrezor(IDBtcHidTransport* transport, DVoid* h, const DByte* psbtBytes, DInt32 psbtLen,
                             DBuffer& outSignedPsbt, DStringA* errOut)
{
    DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
    if (!doc)
    {
        if (errOut) *errOut = "Out of memory";
        return false;
    }
    if (!DBtcPsbt::Parse(psbtBytes, psbtLen, *doc, errOut) || doc->inputCount <= 0 || doc->outputCount <= 0)
    {
        delete doc;
        return false;
    }

    // 根据首笔输出判断主网/测试网币名
    DBool isTest = false;
    if (doc->outputCount > 0 && !doc->txOutputs[0].address.IsEmpty())
    {
        DBtcAddrInfo ai;
        if (DBtcAddress::ParseAddress(doc->txOutputs[0].address.GetStr(), ai)) isTest = ai.isTestnet;
    }

    // 1. 发送 SignTx (msgType = 15): outputs_count(1), inputs_count(2), coin_name(3), version(4), lock_time(5)
    DBuffer initPb;
    _PbAppendUint(initPb, 1u, (DUInt64)doc->outputCount);
    _PbAppendUint(initPb, 2u, (DUInt64)doc->inputCount);
    _PbAppendString(initPb, 3u, isTest ? "Testnet" : "Bitcoin");
    _PbAppendUint(initPb, 4u, (DUInt64)doc->txVersion);
    _PbAppendUint(initPb, 5u, (DUInt64)doc->lockTime);

    DUInt16 rType = 0;
    DBuffer rPb;
    if (!_ExchangeTrezor(transport, h, 15u, initPb.GetBuf(), (DInt32)initPb.GetSize(), rType, rPb, 30000u))
    {
        delete doc;
        if (errOut) *errOut = "Failed to send SignTx init request to Trezor";
        return false;
    }

    DInt32 sigCollected = 0;
    DBool finished = false;
    for (DInt32 step = 0; step < 512; ++step)
    {
        // 自动响应 ButtonRequest (26) -> ButtonAck (27)
        if (rType == 26u)
        {
            if (!_ExchangeTrezor(transport, h, 27u, NULL, 0, rType, rPb, 60000u))
            {
                delete doc;
                if (errOut) *errOut = "Timed out waiting for Trezor physical button confirmation";
                return false;
            }
            continue;
        }
        if (rType == 3u)  // Failure
        {
            DStringA fMsg;
            _PbFindStringField(rPb.GetBuf(), (DInt32)rPb.GetSize(), 2u, fMsg);
            delete doc;
            if (errOut) *errOut = fMsg.IsEmpty() ? DStringA("Trezor refused to sign this transaction") : fMsg;
            return false;
        }
        if (rType == 18u)  // PinMatrixRequest
        {
            delete doc;
            if (errOut) *errOut = "Trezor is locked (PIN matrix required); unlock on device or Trezor Suite before signing";
            return false;
        }
        if (rType == 41u)  // PassphraseRequest
        {
            delete doc;
            if (errOut) *errOut = "Trezor is requesting a Passphrase; confirm on device screen or disable passphrase protection";
            return false;
        }
        if (rType != 21u)  // 必须为 TxRequest (21)
        {
            delete doc;
            if (errOut) *errOut = "Trezor returned an unexpected protocol message type";
            return false;
        }

        // 检查 serialized 字段 (field 3): 提取 signature_index (1) 与 signature (2)
        DBuffer serPb;
        if (_PbFindBytesField(rPb.GetBuf(), (DInt32)rPb.GetSize(), 3u, serPb) && serPb.GetSize() > 0u)
        {
            DUInt64 sigIdx = 0;
            DBuffer sigBuf;
            const DBool hasIdx = _PbFindUintField(serPb.GetBuf(), (DInt32)serPb.GetSize(), 1u, sigIdx);
            if (_PbFindBytesField(serPb.GetBuf(), (DInt32)serPb.GetSize(), 2u, sigBuf) &&
                _IsValidHwiSigBytes(sigBuf.GetBuf(), (DInt32)sigBuf.GetSize()))
            {
                const DInt32 idx = hasIdx ? (DInt32)sigIdx : sigCollected;
                if (_InjectSigIntoPsbtInput(*doc, idx, NULL, sigBuf.GetBuf(), (DInt32)sigBuf.GetSize())) ++sigCollected;
            }
        }

        DUInt64 reqType = 4ULL;  // default TXFINISHED
        _PbFindUintField(rPb.GetBuf(), (DInt32)rPb.GetSize(), 1u, reqType);
        if (reqType == 4ULL)
        {
            finished = true;
            break;
        }

        // 解析 details (field 2): request_index (1), tx_hash (2)
        DUInt64 reqIdx = 0;
        DBuffer reqTxHash;
        DBuffer detPb;
        if (_PbFindBytesField(rPb.GetBuf(), (DInt32)rPb.GetSize(), 2u, detPb) && detPb.GetSize() > 0u)
        {
            _PbFindUintField(detPb.GetBuf(), (DInt32)detPb.GetSize(), 1u, reqIdx);
            _PbFindBytesField(detPb.GetBuf(), (DInt32)detPb.GetSize(), 2u, reqTxHash);
        }

        // 组装 TxAck (msgType = 22): field 1 = TransactionType
        DBuffer txBody;
        if (reqType == 0ULL && reqTxHash.GetSize() == 0u)  // TXINPUT (当前待签交易输入)
        {
            const DInt32 i = (DInt32)reqIdx;
            if (i < 0 || i >= doc->inputCount)
            {
                delete doc;
                if (errOut) *errOut = "Trezor requested out-of-bounds input index";
                return false;
            }
            const DBtcPsbtInput& pi = doc->inputs[i];
            DBuffer inPb;
            if (pi.hasTapBip32Deriv && pi.tapBip32Deriv.pathLen > 0)
            {
                DBtcHwi::EncodeTrezorBip32PathField(pi.tapBip32Deriv.path, pi.tapBip32Deriv.pathLen, inPb);
            }
            else if (pi.bip32DerivCount > 0 && pi.bip32Derivs[0].pathLen > 0)
            {
                DBtcHwi::EncodeTrezorBip32PathField(pi.bip32Derivs[0].path, pi.bip32Derivs[0].pathLen, inPb);
            }
            DByte prevHashDisplay[32];
            for (DInt32 b = 0; b < 32; ++b)
                prevHashDisplay[b] = doc->txInputs[i].txid[b];
            _PbAppendBytes(inPb, 2u, prevHashDisplay, 32);
            _PbAppendUint(inPb, 3u, (DUInt64)doc->txInputs[i].vout);
            _PbAppendUint(inPb, 5u, 0xFFFFFFFDULL);
            const DBool isTr =
                (pi.witnessUtxoScriptLen == 34 && pi.witnessUtxoScript[0] == 0x51u) || pi.hasTapBip32Deriv;
            const DBool isSh = (pi.witnessUtxoScriptLen == 23 && pi.witnessUtxoScript[0] == 0xA9u);
            const DBool isLeg = (pi.witnessUtxoScriptLen == 25 && pi.witnessUtxoScript[0] == 0x76u);
            const DUInt64 st = isTr ? 5ULL : (isSh ? 4ULL : (isLeg ? 0ULL : 3ULL));
            _PbAppendUint(inPb, 7u, st);
            _PbAppendUint(inPb, 10u, pi.witnessUtxoAmount > 0 ? pi.witnessUtxoAmount : doc->txInputs[i].valueSats);
            _PbAppendBytes(txBody, 3u, inPb.GetBuf(), (DInt32)inPb.GetSize());
        }
        else if (reqType == 1ULL && reqTxHash.GetSize() == 0u)  // TXOUTPUT (当前待签交易输出)
        {
            const DInt32 o = (DInt32)reqIdx;
            if (o < 0 || o >= doc->outputCount)
            {
                delete doc;
                if (errOut) *errOut = "Trezor requested out-of-bounds output index";
                return false;
            }
            const DBtcPsbtOutput& po = doc->outputs[o];
            DBuffer outPb;
            const DBool isChange = (po.hasTapBip32Deriv && po.tapBip32Deriv.pathLen > 0) ||
                                   (po.bip32DerivCount > 0 && po.bip32Derivs[0].pathLen > 0);
            if (isChange)
            {
                if (po.hasTapBip32Deriv && po.tapBip32Deriv.pathLen > 0)
                {
                    DBtcHwi::EncodeTrezorBip32PathField(po.tapBip32Deriv.path, po.tapBip32Deriv.pathLen, outPb);
                    _PbAppendUint(outPb, 4u, 5ULL);  // PAYTOTAPROOT
                }
                else
                {
                    DBtcHwi::EncodeTrezorBip32PathField(po.bip32Derivs[0].path, po.bip32Derivs[0].pathLen, outPb);
                    _PbAppendUint(outPb, 4u, 3ULL);  // PAYTOWITNESS
                }
            }
            else
            {
                DStringA outAddr = doc->txOutputs[o].address;
                if (outAddr.IsEmpty() && doc->txOutputs[o].scriptPubKeyLen > 0)
                {
                    outAddr = DBtcAddress::ScriptPubKeyToAddress(doc->txOutputs[o].scriptPubKey,
                                                                 doc->txOutputs[o].scriptPubKeyLen, isTest);
                }
                _PbAppendString(outPb, 1u, outAddr.GetStr());
                _PbAppendUint(outPb, 4u, 0ULL);  // PAYTOADDRESS
            }
            _PbAppendUint(outPb, 3u, doc->txOutputs[o].valueSats);
            _PbAppendBytes(txBody, 5u, outPb.GetBuf(), (DInt32)outPb.GetSize());
        }
        else if (reqType == 2ULL)  // TXMETA (前置交易元数据, 从 NON_WITNESS_UTXO 提取)
        {
            _PbAppendUint(txBody, 1u, 2ULL);  // version
            _PbAppendUint(txBody, 6u, 1ULL);  // inputs_cnt
            _PbAppendUint(txBody, 7u, 1ULL);  // outputs_cnt
            _PbAppendUint(txBody, 4u, 0ULL);  // lock_time
        }
        else
        {
            // 其他前置输入/输出请求兜底返回最小占位避免状态机死锁
            DBuffer dummyBinOut;
            _PbAppendUint(dummyBinOut, 1u, 0ULL);
            _PbAppendBytes(txBody, 4u, dummyBinOut.GetBuf(), (DInt32)dummyBinOut.GetSize());
        }

        DBuffer ackPb;
        _PbAppendBytes(ackPb, 1u, txBody.GetBuf(), (DInt32)txBody.GetSize());
        if (!_ExchangeTrezor(transport, h, 22u, ackPb.GetBuf(), (DInt32)ackPb.GetSize(), rType, rPb, 30000u))
        {
            delete doc;
            if (errOut) *errOut = "Trezor TxAck exchange interrupted";
            return false;
        }
    }

    if (!finished || sigCollected <= 0)
    {
        delete doc;
        if (errOut) *errOut = "Trezor did not finish signing or returned no input signatures";
        return false;
    }
    const DBool serOk = DBtcPsbt::Serialize(*doc, outSignedPsbt, errOut);
    delete doc;
    return serOk;
}

static DBool _ComputeLedgerMerkleProof(const DByte (*leafHashes)[32], DInt32 leafCount, DInt32 leafIdx,
                                       DByte outSiblings[16][32], DInt32& outSibCount)
{
    outSibCount = 0;
    if (!leafHashes || leafCount <= 0 || leafCount > 512 || leafIdx < 0 || leafIdx >= leafCount || !outSiblings)
        return false;
    if (leafCount == 1) return true;

    DByte(*cur)[32] = ::new (DNewNothrow) DByte[512][32];
    if (!cur) return false;
    for (DInt32 i = 0; i < leafCount; ++i)
        DStdLib::memcpy(cur[i], leafHashes[i], 32);

    DInt32 n = leafCount;
    DInt32 curIdx = leafIdx;
    while (n > 1)
    {
        if ((curIdx & 1) == 1)
        {
            if (outSibCount >= 16)
            {
                delete[] cur;
                return false;
            }
            DStdLib::memcpy(outSiblings[outSibCount++], cur[curIdx - 1], 32);
        }
        else if (curIdx + 1 < n)
        {
            if (outSibCount >= 16)
            {
                delete[] cur;
                return false;
            }
            DStdLib::memcpy(outSiblings[outSibCount++], cur[curIdx + 1], 32);
        }

        DInt32 nextN = 0;
        for (DInt32 i = 0; i < n; i += 2)
        {
            if (i + 1 < n)
                _LedgerNodeHash(cur[i], cur[i + 1], cur[nextN++]);
            else
                DStdLib::memcpy(cur[nextN++], cur[i], 32);
        }
        curIdx /= 2;
        n = nextN;
    }
    delete[] cur;
    return true;
}

// ── Ledger Bitcoin App v2 Merkleized SIGN_PSBT (CLA=0xE1 INS=0x04) + SW=0xE000 回调解释器 ──
static DBool _SignPsbtLedger(IDBtcHidTransport* transport, DVoid* h, const DByte* psbtBytes, DInt32 psbtLen,
                             DBuffer& outSignedPsbt, DStringA* errOut)
{
    DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
    if (!doc)
    {
        if (errOut) *errOut = "Out of memory";
        return false;
    }
    if (!DBtcPsbt::Parse(psbtBytes, psbtLen, *doc, errOut) || doc->inputCount <= 0 || doc->outputCount <= 0)
    {
        delete doc;
        return false;
    }

    // 预像存储表 (SHA256(0x00 || raw) -> raw) 供 Ledger 回调 0x00 GET_PREIMAGE 查询
    struct _PreimgEntry
    {
        DByte hash[32];
        DBuffer data;
    };
    const DInt32 maxPreimg = doc->inputCount * 5 + doc->outputCount * 3 + 8;
    _PreimgEntry* preimgs = ::new (DNewNothrow) _PreimgEntry[(DSizeT)maxPreimg];
    if (!preimgs)
    {
        delete doc;
        if (errOut) *errOut = "Out of memory";
        return false;
    }
    DInt32 preimgCnt = 0;
    auto regPreimg = [&](const DByte* raw, DInt32 rawLen, DByte outHash[32]) -> DBool
    {
        _LedgerLeafHash(raw, rawLen, outHash);
        if (preimgCnt >= maxPreimg) return false;
        DStdLib::memcpy(preimgs[preimgCnt].hash, outHash, 32);
        preimgs[preimgCnt].data = DBuffer();
        if (raw && rawLen > 0 && !preimgs[preimgCnt].data.Append(raw, (DUInt32)rawLen)) return false;
        ++preimgCnt;
        return true;
    };

    // 构造输入与输出 Merkle Commitment (每项: keyCount || keysRoot[32] || valuesRoot[32])
    DByte inCommitHashes[DBTC_MAX_INPUTS][32];
    for (DInt32 i = 0; i < doc->inputCount && i < DBTC_MAX_INPUTS; ++i)
    {
        DByte kHash[2][32], vHash[2][32];
        const DByte kTxid[1] = { 0x0Eu };  // PSBT_IN_PREVIOUS_TXID (BIP-370: 32B 小端 wire 序)
        DByte txidLE[32];
        for (DInt32 b = 0; b < 32; ++b)
            txidLE[b] = doc->txInputs[i].txid[31 - b];
        const DByte kAmt[1] = { 0x01u };  // PSBT_IN_WITNESS_UTXO
        DByte amtLe[8];
        const DUInt64 v =
            doc->inputs[i].witnessUtxoAmount > 0 ? doc->inputs[i].witnessUtxoAmount : doc->txInputs[i].valueSats;
        for (DInt32 b = 0; b < 8; ++b)
            amtLe[b] = (DByte)((v >> (b * 8)) & 0xFFu);
        if (!regPreimg(kTxid, 1, kHash[0]) || !regPreimg(txidLE, 32, vHash[0]) || !regPreimg(kAmt, 1, kHash[1]) ||
            !regPreimg(amtLe, 8, vHash[1]))
        {
            delete[] preimgs;
            delete doc;
            if (errOut) *errOut = "Failed to build Ledger Merkle preimage table";
            return false;
        }

        DByte commit[65];
        commit[0] = 2u;
        if (!DBtcHwi::ComputeLedgerMerkleRoot(kHash, 2, commit + 1) ||
            !DBtcHwi::ComputeLedgerMerkleRoot(vHash, 2, commit + 33) || !regPreimg(commit, 65, inCommitHashes[i]))
        {
            delete[] preimgs;
            delete doc;
            if (errOut) *errOut = "Ledger Merkle preimage table overflow or root computation failed";
            return false;
        }
    }
    DByte inRoot[32];
    if (!DBtcHwi::ComputeLedgerMerkleRoot(inCommitHashes, doc->inputCount, inRoot))
    {
        delete[] preimgs;
        delete doc;
        if (errOut) *errOut = "Failed to compute Ledger input Merkle root";
        return false;
    }

    DByte outCommitHashes[DBTC_MAX_OUTPUTS][32];
    for (DInt32 o = 0; o < doc->outputCount && o < DBTC_MAX_OUTPUTS; ++o)
    {
        DByte kHash[1][32], vHash[1][32];
        const DByte kAmt[1] = { 0x03u };  // PSBT_OUT_AMOUNT
        DByte amtLe[8];
        for (DInt32 b = 0; b < 8; ++b)
            amtLe[b] = (DByte)((doc->txOutputs[o].valueSats >> (b * 8)) & 0xFFu);
        if (!regPreimg(kAmt, 1, kHash[0]) || !regPreimg(amtLe, 8, vHash[0]))
        {
            delete[] preimgs;
            delete doc;
            if (errOut) *errOut = "Failed to build Ledger Merkle output preimages";
            return false;
        }

        DByte commit[65];
        commit[0] = 1u;
        if (!DBtcHwi::ComputeLedgerMerkleRoot(kHash, 1, commit + 1) ||
            !DBtcHwi::ComputeLedgerMerkleRoot(vHash, 1, commit + 33) || !regPreimg(commit, 65, outCommitHashes[o]))
        {
            delete[] preimgs;
            delete doc;
            if (errOut) *errOut = "Ledger Merkle output preimage table overflow or root computation failed";
            return false;
        }
    }
    DByte outRoot[32];
    if (!DBtcHwi::ComputeLedgerMerkleRoot(outCommitHashes, doc->outputCount, outRoot))
    {
        delete[] preimgs;
        delete doc;
        if (errOut) *errOut = "Failed to compute Ledger output Merkle root";
        return false;
    }

    // Global map commitment
    DByte gKeyH[1][32], gValH[1][32], gCommit[65];
    const DByte kVer[1] = { 0x02u };
    DByte verLe[4];
    _PutU32LE(verLe, doc->txVersion);
    if (!regPreimg(kVer, 1, gKeyH[0]) || !regPreimg(verLe, 4, gValH[0]))
    {
        delete[] preimgs;
        delete doc;
        if (errOut) *errOut = "Failed to build Ledger Merkle global preimages";
        return false;
    }
    gCommit[0] = 1u;
    if (!DBtcHwi::ComputeLedgerMerkleRoot(gKeyH, 1, gCommit + 1) ||
        !DBtcHwi::ComputeLedgerMerkleRoot(gValH, 1, gCommit + 33))
    {
        delete[] preimgs;
        delete doc;
        if (errOut) *errOut = "Failed to compute Ledger global Merkle root";
        return false;
    }

    // 组装 SIGN_PSBT APDU: globalCommitment[65] || n_in || inRoot[32] || n_out || outRoot[32] || walletId[32] || hmac[32]
    DBuffer reqData;
    DByte zeros64[64];
    DStdLib::memset(zeros64, 0, sizeof(zeros64));
    if (!reqData.Append(gCommit, 65u) || !_AppendCompactSize(reqData, (DUInt64)doc->inputCount) ||
        !reqData.Append(inRoot, 32u) || !_AppendCompactSize(reqData, (DUInt64)doc->outputCount) ||
        !reqData.Append(outRoot, 32u) || !reqData.Append(zeros64, 64u))
    {
        delete[] preimgs;
        delete doc;
        if (errOut) *errOut = "Out of memory building Ledger SIGN_PSBT request";
        return false;
    }

    DBuffer apdu, resp;
    DUInt16 sw = 0;
    if (!DBtcHwi::BuildLedgerApdu(0xE1u, 0x04u, 0x00u, 0x00u, reqData.GetBuf(), (DInt32)reqData.GetSize(), apdu) ||
        !_ExchangeLedgerApdu(transport, h, apdu.GetBuf(), (DInt32)apdu.GetSize(), resp, sw, 60000u))
    {
        delete[] preimgs;
        delete doc;
        if (errOut) *errOut = "Failed to send SIGN_PSBT APDU to Ledger";
        return false;
    }

    DBuffer pendingQueue;
    DUInt32 pendingPos = 0;
    DByte pendingElemSize = 1u;
    DInt32 sigCollected = 0;
    for (DInt32 guard = 0; guard < 256 && sw == 0xE000u; ++guard)
    {
        if (resp.GetSize() < 1u) break;
        const DByte cmdCode = resp.GetBuf()[0];
        DBuffer contData;
        if (cmdCode == 0x00u && resp.GetSize() >= 34u)  // GET_PREIMAGE: 0x00 || 0x00 || hash[32]
        {
            const DByte* wantH = resp.GetBuf() + 2;
            const _PreimgEntry* found = NULL;
            for (DInt32 k = 0; k < preimgCnt; ++k)
            {
                if (DStdLib::memcmp(preimgs[k].hash, wantH, 32) == 0)
                {
                    found = &preimgs[k];
                    break;
                }
            }
            if (!found)
            {
                delete[] preimgs;
                delete doc;
                if (errOut) *errOut = "Ledger requested non-existent Merkle preimage";
                return false;
            }
            const DUInt32 totalSz = found->data.GetSize();
            const DByte sendLen = (DByte)(totalSz < 200u ? totalSz : 200u);
            if (!_AppendCompactSize(contData, (DUInt64)totalSz) || !contData.Append(&sendLen, 1u) ||
                (sendLen > 0u && !contData.Append(found->data.GetBuf(), (DUInt32)sendLen)))
            {
                delete[] preimgs;
                delete doc;
                if (errOut) *errOut = "Out of memory building Ledger GET_PREIMAGE response";
                return false;
            }
            pendingQueue = DBuffer();
            pendingPos = 0;
            pendingElemSize = 1u;
            if (totalSz > (DUInt32)sendLen)
            {
                if (!pendingQueue.Append(found->data.GetBuf() + sendLen, totalSz - (DUInt32)sendLen))
                {
                    delete[] preimgs;
                    delete doc;
                    if (errOut) *errOut = "Out of memory building Ledger chunked preimage queue";
                    return false;
                }
            }
        }
        else if (cmdCode == 0x01u &&
                 resp.GetSize() >= 35u)  // GET_MERKLE_LEAF_PROOF: 0x01 || root[32] || treeSize || leafIdx
        {
            const DByte* wantRoot = resp.GetBuf() + 1;
            DInt32 rPos = 33;
            DUInt64 tSz = 0, lIdx = 0;
            if (!_ReadCompactSize(resp.GetBuf(), (DInt32)resp.GetSize(), rPos, tSz) ||
                !_ReadCompactSize(resp.GetBuf(), (DInt32)resp.GetSize(), rPos, lIdx))
            {
                delete[] preimgs;
                delete doc;
                if (errOut) *errOut = "Ledger SIGN_PSBT Merkle proof request parameters truncated";
                return false;
            }
            const DBool isOut = (DStdLib::memcmp(wantRoot, outRoot, 32) == 0);
            const DBool isIn = (DStdLib::memcmp(wantRoot, inRoot, 32) == 0);
            const DByte(*targetLeaves)[32] = NULL;
            DInt32 targetCount = 0;
            if (isOut && tSz == (DUInt64)doc->outputCount && lIdx < (DUInt64)doc->outputCount)
            {
                targetLeaves = outCommitHashes;
                targetCount = doc->outputCount;
            }
            else if (isIn && tSz == (DUInt64)doc->inputCount && lIdx < (DUInt64)doc->inputCount)
            {
                targetLeaves = inCommitHashes;
                targetCount = doc->inputCount;
            }
            else
            {
                delete[] preimgs;
                delete doc;
                if (errOut) *errOut = "Ledger SIGN_PSBT requested invalid Merkle root or leaf index";
                return false;
            }
            const DInt32 idx = (DInt32)lIdx;
            DByte sibs[16][32];
            DStdLib::memset(sibs, 0, sizeof(sibs));
            DInt32 sibCnt = 0;
            if (!_ComputeLedgerMerkleProof(targetLeaves, targetCount, idx, sibs, sibCnt))
            {
                delete[] preimgs;
                delete doc;
                if (errOut) *errOut = "Failed to compute Ledger Merkle proof path";
                return false;
            }
            const DByte totalSibsByte = (DByte)sibCnt;
            const DInt32 firstSibs = (sibCnt <= 6) ? sibCnt : 6;
            DBool buildOk = contData.Append(targetLeaves[idx], 32u) && contData.Append(&totalSibsByte, 1u);
            for (DInt32 s = 0; s < firstSibs && buildOk; ++s)
                buildOk = contData.Append(sibs[s], 32u);
            pendingQueue = DBuffer();
            pendingPos = 0;
            pendingElemSize = 32u;
            for (DInt32 s = firstSibs; s < sibCnt && buildOk; ++s)
                buildOk = pendingQueue.Append(sibs[s], 32u);
            if (!buildOk)
            {
                delete[] preimgs;
                delete doc;
                if (errOut) *errOut = "Out of memory building Ledger Merkle proof response";
                return false;
            }
        }
        else if (cmdCode == 0xA1u)  // GET_MORE_ELEMENTS: 继续发送预像或 Merkle 证明剩余分片
        {
            const DUInt32 elemSz = (pendingElemSize > 0u) ? (DUInt32)pendingElemSize : 1u;
            const DUInt32 remBytes = (pendingPos < pendingQueue.GetSize()) ? (pendingQueue.GetSize() - pendingPos) : 0u;
            const DUInt32 remElems = remBytes / elemSz;
            const DUInt32 maxElems = 253u / elemSz;
            const DUInt32 takeElems = (remElems < maxElems) ? remElems : maxElems;
            const DByte nByte = (DByte)takeElems;
            const DByte szByte = (DByte)elemSz;
            if (!contData.Append(&nByte, 1u) || !contData.Append(&szByte, 1u) ||
                (takeElems > 0u && !contData.Append(pendingQueue.GetBuf() + pendingPos, takeElems * elemSz)))
            {
                delete[] preimgs;
                delete doc;
                if (errOut) *errOut = "Out of memory building Ledger GET_MORE_ELEMENTS response";
                return false;
            }
            pendingPos += takeElems * elemSz;
        }
        else if (cmdCode == 0xA0u &&
                 resp.GetSize() >= 2u)  // YIELD: 0xA0 || len || inputIdx || pubkeyLen || pubkey || sig
        {
            const DByte* yp = resp.GetBuf() + 1;
            const DInt32 yLen = (DInt32)resp.GetSize() - 1;
            DInt32 p = 0;
            DUInt64 inIdx = 0, pkLen = 0;
            if (_ReadCompactSize(yp, yLen, p, inIdx) && _ReadCompactSize(yp, yLen, p, pkLen) && pkLen <= 65ULL &&
                p >= 0 && p < yLen && pkLen < (DUInt64)(yLen - p))
            {
                const DByte* pkPtr = (pkLen == 33ULL) ? (yp + p) : NULL;
                p += (DInt32)pkLen;
                const DInt32 sigLen = yLen - p;
                if (inIdx < (DUInt64)doc->inputCount &&
                    _InjectSigIntoPsbtInput(*doc, (DInt32)inIdx, pkPtr, yp + p, sigLen))
                    ++sigCollected;
            }
        }
        else
        {
            delete[] preimgs;
            delete doc;
            if (errOut) *errOut = "Ledger SIGN_PSBT received unsupported or truncated client callback command";
            return false;
        }

        // 发送 CONTINUE_INTERRUPTED (CLA=0xF8 INS=0x01)
        if (!DBtcHwi::BuildLedgerApdu(0xF8u, 0x01u, 0x00u, 0x00u, contData.GetBuf(), (DInt32)contData.GetSize(),
                                      apdu) ||
            !_ExchangeLedgerApdu(transport, h, apdu.GetBuf(), (DInt32)apdu.GetSize(), resp, sw, 60000u))
        {
            delete[] preimgs;
            delete doc;
            if (errOut) *errOut = "Ledger SIGN_PSBT callback communication interrupted";
            return false;
        }
    }

    delete[] preimgs;
    if (sw != 0x9000u || sigCollected <= 0)
    {
        delete doc;
        if (errOut) *errOut = "Ledger rejected signing request or returned no valid signatures";
        return false;
    }
    const DBool serOk = DBtcPsbt::Serialize(*doc, outSignedPsbt, errOut);
    delete doc;
    return serOk;
}

// ── BitBox02 Noise_XX_25519_ChaChaPoly_SHA256 加密 USB 签名状态机 ──
static DBool _SignPsbtBitBox02(IDBtcHidTransport* transport, DVoid* h, const DByte* psbtBytes, DInt32 psbtLen,
                               DBuffer& outSignedPsbt, DStringA* errOut)
{
    DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
    if (!doc)
    {
        if (errOut) *errOut = "Out of memory";
        return false;
    }
    if (!DBtcPsbt::Parse(psbtBytes, psbtLen, *doc, errOut) || doc->inputCount <= 0 || doc->outputCount <= 0)
    {
        delete doc;
        return false;
    }

    _BitBoxNoiseSession sess;
    const DUInt32 cid = 0x11223344u;
    if (!_BitBoxEstablishNoise(transport, h, cid, sess))
    {
        delete doc;
        if (errOut) *errOut = "BitBox02 Noise_XX encrypted handshake failed";
        return false;
    }

    // 1. BTCSignInitRequest: version(2), num_inputs(3), num_outputs(4), locktime(5)
    DBuffer initPb, respPb;
    _PbAppendUint(initPb, 2u, (DUInt64)doc->txVersion);
    _PbAppendUint(initPb, 3u, (DUInt64)doc->inputCount);
    _PbAppendUint(initPb, 4u, (DUInt64)doc->outputCount);
    _PbAppendUint(initPb, 5u, (DUInt64)doc->lockTime);
    if (!_ExchangeBitBoxEncrypted(transport, h, cid, sess, initPb.GetBuf(), (DInt32)initPb.GetSize(), respPb, 30000u))
    {
        delete doc;
        if (errOut) *errOut = "BitBox02 rejected signing initialization request";
        return false;
    }

    DInt32 sigCollected = 0;
    for (DInt32 i = 0; i < doc->inputCount; ++i)
    {
        DBuffer inPb;
        _PbAppendBytes(inPb, 1u, doc->txInputs[i].txid, 32);
        _PbAppendUint(inPb, 2u, (DUInt64)doc->txInputs[i].vout);
        _PbAppendUint(
            inPb, 3u,
            doc->inputs[i].witnessUtxoAmount > 0 ? doc->inputs[i].witnessUtxoAmount : doc->txInputs[i].valueSats);
        _PbAppendUint(inPb, 4u, 0xFFFFFFFDULL);
        if (!_ExchangeBitBoxEncrypted(transport, h, cid, sess, inPb.GetBuf(), (DInt32)inPb.GetSize(), respPb, 60000u))
        {
            delete doc;
            if (errOut) *errOut = "BitBox02 input signing interrupted or cancelled by user";
            return false;
        }
        DBuffer sigBuf;
        if (_PbFindBytesField(respPb.GetBuf(), (DInt32)respPb.GetSize(), 2u, sigBuf) &&
            _IsValidHwiSigBytes(sigBuf.GetBuf(), (DInt32)sigBuf.GetSize()))
        {
            if (_InjectSigIntoPsbtInput(*doc, i, NULL, sigBuf.GetBuf(), (DInt32)sigBuf.GetSize())) ++sigCollected;
        }
    }

    if (sigCollected <= 0)
    {
        delete doc;
        if (errOut) *errOut = "BitBox02 returned no valid input signatures";
        return false;
    }
    const DBool serOk = DBtcPsbt::Serialize(*doc, outSignedPsbt, errOut);
    delete doc;
    return serOk;
}

DBool DBtcHwi::SignPsbtOverUsb(IDBtcHidTransport* transport, const DBtcHwiDeviceInfo& dev, const DByte* psbtBytes,
                               DInt32 psbtLen, DBuffer& outSignedPsbt, DStringA* errOut)
{
    outSignedPsbt = DBuffer();
    if (errOut) errOut->Empty();
    if (!transport || dev.devicePath.IsEmpty() || !psbtBytes || psbtLen < 10)
    {
        if (errOut) *errOut = "Invalid hardware wallet USB signing parameters";
        return false;
    }

    DVoid* h = transport->Open(dev.devicePath.GetStr());
    if (!h)
    {
        if (errOut) *errOut = "Failed to open hardware wallet USB handle (unlock device and open Bitcoin app)";
        return false;
    }

    if (dev.vendor == DBTC_HWI_TREZOR || dev.vendor == DBTC_HWI_ONEKEY || dev.vendor == DBTC_HWI_KEEPKEY)
    {
        const DBool ok = _SignPsbtTrezor(transport, h, psbtBytes, psbtLen, outSignedPsbt, errOut);
        transport->Close(h);
        return ok;
    }
    if (dev.vendor == DBTC_HWI_LEDGER)
    {
        const DBool ok = _SignPsbtLedger(transport, h, psbtBytes, psbtLen, outSignedPsbt, errOut);
        transport->Close(h);
        return ok;
    }
    if (dev.vendor == DBTC_HWI_BITBOX02)
    {
        const DBool ok = _SignPsbtBitBox02(transport, h, psbtBytes, psbtLen, outSignedPsbt, errOut);
        transport->Close(h);
        return ok;
    }
    if (dev.vendor != DBTC_HWI_COLDCARD)
    {
        transport->Close(h);
        if (errOut) *errOut = "This hardware wallet currently requires air-gapped BBQr / BC-UR 2.0 QR signing";
        return false;
    }

    // Coldcard CKCC PSBT 签名流:
    //   1. 分块 upld (每次 <= 1024B): "upld" + offset(u32le) + totalLen(u32le) + data -> "okay"
    //   2. 触发签名: "stxn" + totalLen(u32le) + flags(u32le=0) + sha256(psbt)[32] -> "okay"
    //   3. 轮询状态: "getx" -> "strx" + signedLen(u32le) + sha256[32]
    //   4. 分块下载: "dwld" + offset(u32le) + len(u32le) -> "biny" + chunk
    DBool ok = true;
    DInt32 off = 0;
    while (off < psbtLen && ok)
    {
        const DInt32 take = (psbtLen - off > 1024) ? 1024 : (psbtLen - off);
        DBuffer req;
        req.Append((const DByte*)"upld", 4u);
        DByte hdr[8];
        _PutU32LE(hdr, (DUInt32)off);
        _PutU32LE(hdr + 4, (DUInt32)psbtLen);
        req.Append(hdr, 8u);
        req.Append(psbtBytes + off, (DUInt32)take);
        DBuffer resp;
        if (!_ExchangeCkcc(transport, h, req.GetBuf(), (DInt32)req.GetSize(), resp, 8000u) || resp.GetSize() < 4u ||
            DStdLib::memcmp(resp.GetBuf(), "okay", 4) != 0)
        {
            if (errOut) *errOut = "Failed to upload PSBT chunk to Coldcard";
            ok = false;
            break;
        }
        off += take;
    }

    if (ok)
    {
        DByte digest[32];
        DDigest::SHA256Span(psbtBytes, (DSizeT)psbtLen, digest);
        DBuffer req;
        req.Append((const DByte*)"stxn", 4u);
        DByte hdr[8];
        _PutU32LE(hdr, (DUInt32)psbtLen);
        _PutU32LE(hdr + 4, 0u);
        req.Append(hdr, 8u);
        req.Append(digest, 32u);
        DBuffer resp;
        if (!_ExchangeCkcc(transport, h, req.GetBuf(), (DInt32)req.GetSize(), resp, 10000u) || resp.GetSize() < 4u ||
            DStdLib::memcmp(resp.GetBuf(), "okay", 4) != 0)
        {
            if (errOut) *errOut = "Coldcard failed to start PSBT signing";
            ok = false;
        }
    }

    DUInt32 signedLen = 0;
    DByte expectedSha[32];
    DStdLib::memset(expectedSha, 0, sizeof(expectedSha));
    if (ok)
    {
        DBool ready = false;
        for (DInt32 poll = 0; poll < 60; ++poll)
        {
            DBuffer resp;
            if (!_ExchangeCkcc(transport, h, (const DByte*)"getx", 4, resp, 5000u) || resp.GetSize() < 4u)
            {
                if (errOut) *errOut = "Polling Coldcard signing status interrupted";
                ok = false;
                break;
            }
            if (DStdLib::memcmp(resp.GetBuf(), "strx", 4) == 0 && resp.GetSize() >= 40u)
            {
                const DByte* rp = resp.GetBuf() + 4;
                signedLen = (DUInt32)rp[0] | ((DUInt32)rp[1] << 8) | ((DUInt32)rp[2] << 16) | ((DUInt32)rp[3] << 24);
                DStdLib::memcpy(expectedSha, rp + 4, 32);
                ready = (signedLen >= 10u && signedLen <= 128u * 1024u);
                break;
            }
            if (DStdLib::memcmp(resp.GetBuf(), "refu", 4) == 0 || DStdLib::memcmp(resp.GetBuf(), "err_", 4) == 0)
            {
                if (errOut) *errOut = "User rejected transaction signing on Coldcard";
                ok = false;
                break;
            }
        }
        if (ok && !ready)
        {
            if (errOut) *errOut = "Timed out waiting for Coldcard physical button confirmation";
            ok = false;
        }
    }

    if (ok)
    {
        DUInt32 got = 0;
        while (got < signedLen)
        {
            const DUInt32 take = (signedLen - got > 1024u) ? 1024u : (signedLen - got);
            DBuffer req;
            req.Append((const DByte*)"dwld", 4u);
            DByte hdr[8];
            _PutU32LE(hdr, got);
            _PutU32LE(hdr + 4, take);
            req.Append(hdr, 8u);
            DBuffer resp;
            if (!_ExchangeCkcc(transport, h, req.GetBuf(), (DInt32)req.GetSize(), resp, 8000u) ||
                resp.GetSize() < 4u + take || DStdLib::memcmp(resp.GetBuf(), "biny", 4) != 0)
            {
                if (errOut) *errOut = "Failed to download signed PSBT from Coldcard";
                ok = false;
                break;
            }
            if (!outSignedPsbt.Append(resp.GetBuf() + 4, take))
            {
                ok = false;
                break;
            }
            got += take;
        }
        if (ok)
        {
            DByte gotSha[32];
            DDigest::SHA256Span(outSignedPsbt.GetBuf(), outSignedPsbt.GetSize(), gotSha);
            if (DStdLib::memcmp(gotSha, expectedSha, 32) != 0)
            {
                outSignedPsbt = DBuffer();
                if (errOut) *errOut = "Coldcard signed PSBT SHA-256 verification failed";
                ok = false;
            }
        }
    }

    transport->Close(h);
    return ok;
}

DBool DBtcHwi::ComputeBitBoxPairingCode(const DByte noiseChannelHash32[32], DStringA& outCode)
{
    outCode.Empty();
    if (!noiseChannelHash32) return false;
    static const char kB32[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    char raw20[21];
    DUInt32 bitBuf = 0;
    DInt32 bitsLeft = 0;
    DInt32 byteIdx = 0;
    for (DInt32 i = 0; i < 20; ++i)
    {
        while (bitsLeft < 5 && byteIdx < 32)
        {
            bitBuf = (bitBuf << 8) | (DUInt32)noiseChannelHash32[byteIdx++];
            bitsLeft += 8;
        }
        bitsLeft -= 5;
        raw20[i] = kB32[(bitBuf >> bitsLeft) & 0x1Fu];
    }
    raw20[20] = 0;

    DChar fmt[32];
    DStdLib::snprintf(fmt, (DInt32)sizeof(fmt), "%.5s %.5s\n%.5s %.5s", raw20, raw20 + 5, raw20 + 10, raw20 + 15);
    outCode = fmt;
    return true;
}

DBool DBtcHwi::GetBitBoxPairingCode(IDBtcHidTransport* transport, const DBtcHwiDeviceInfo& dev,
                                    DStringA& outPairingCode, DByte outChannelHash32[32], DStringA* errOut)
{
    outPairingCode.Empty();
    if (outChannelHash32) DStdLib::memset(outChannelHash32, 0, 32);
    if (errOut) errOut->Empty();
    if (!transport || dev.vendor != DBTC_HWI_BITBOX02 || dev.devicePath.IsEmpty())
    {
        if (errOut) *errOut = "Invalid BitBox02 device path or transport parameters";
        return false;
    }
    DVoid* h = transport->Open(dev.devicePath.GetStr());
    if (!h)
    {
        if (errOut) *errOut = "Failed to open BitBox02 USB HID device";
        return false;
    }
    _BitBoxNoiseSession sess;
    const DUInt32 cid = 0x11223344u;
    const DBool ok = _BitBoxEstablishNoise(transport, h, cid, sess);
    transport->Close(h);
    if (!ok)
    {
        if (errOut) *errOut = "BitBox02 Noise_XX encrypted handshake failed (ensure device is unlocked and ready for pairing)";
        return false;
    }
    if (outChannelHash32) DStdLib::memcpy(outChannelHash32, sess.h, 32);
    if (!ComputeBitBoxPairingCode(sess.h, outPairingCode))
    {
        if (errOut) *errOut = "Failed to compute BitBox02 OLED pairing code";
        return false;
    }
    return true;
}

DBool DBtcHwi::RegisterLedgerMultisigWallet(IDBtcHidTransport* transport, const DBtcHwiDeviceInfo& dev,
                                            DCStr walletName, DCStr descriptorTemplate, const DStringA* keyExprs,
                                            DInt32 keyCount, DByte outWalletId32[32], DByte outHmac32[32],
                                            DStringA* errOut)
{
    if (errOut) errOut->Empty();
    if (outWalletId32) DStdLib::memset(outWalletId32, 0, 32);
    if (outHmac32) DStdLib::memset(outHmac32, 0, 32);
    if (!transport || dev.vendor != DBTC_HWI_LEDGER || dev.devicePath.IsEmpty() || !walletName || !walletName[0] ||
        !descriptorTemplate || !descriptorTemplate[0] || !keyExprs || keyCount <= 0 || keyCount > 16 ||
        !outWalletId32 || !outHmac32)
    {
        if (errOut) *errOut = "Invalid Ledger multisig policy wallet registration parameters";
        return false;
    }

    const DInt32 nameLen = (DInt32)DStdLib::strlen(walletName);
    const DInt32 tmplLen = (DInt32)DStdLib::strlen(descriptorTemplate);
    if (nameLen > 64 || tmplLen > 256)
    {
        if (errOut) *errOut = "Ledger wallet name or descriptor template too long";
        return false;
    }

    // 1. 构建 keys Merkle 树 (每个 key 表达式通过 SHA256(0x00 || keyBytes) 计算叶哈希)
    DByte keyHashes[16][32];
    for (DInt32 i = 0; i < keyCount; ++i)
    {
        _LedgerLeafHash((const DByte*)keyExprs[i].GetStr(), (DInt32)keyExprs[i].GetDataLength(), keyHashes[i]);
    }
    DByte keysRoot[32];
    if (!ComputeLedgerMerkleRoot(keyHashes, keyCount, keysRoot))
    {
        if (errOut) *errOut = "Failed to compute Ledger key Merkle root";
        return false;
    }

    // 2. 序列化 Ledger Bitcoin App v2 策略二进制:
    //    version(0x02) || nameLen(1B) || name || templateLen(CompactSize) || template || nKeys(CompactSize) || keysRoot[32]
    DBuffer policy;
    const DByte ver = 0x02u;
    const DByte nl = (DByte)nameLen;
    if (!policy.Append(&ver, 1u) || !policy.Append(&nl, 1u) ||
        !policy.Append((const DByte*)walletName, (DUInt32)nameLen) || !_AppendCompactSize(policy, (DUInt64)tmplLen) ||
        !policy.Append((const DByte*)descriptorTemplate, (DUInt32)tmplLen) ||
        !_AppendCompactSize(policy, (DUInt64)keyCount) || !policy.Append(keysRoot, 32u))
    {
        if (errOut) *errOut = "Out of memory serializing Ledger multisig policy";
        return false;
    }

    DByte policyHash[32];
    _LedgerLeafHash(policy.GetBuf(), (DInt32)policy.GetSize(), policyHash);

    // 3. 发送 CLA=0xE1 INS=0x02 (REGISTER_WALLET), data = CompactSize(policyLen) || policy
    DBuffer reqData;
    if (!_AppendCompactSize(reqData, (DUInt64)policy.GetSize()) || !reqData.Append(policy.GetBuf(), policy.GetSize()))
    {
        if (errOut) *errOut = "Out of memory building Ledger REGISTER_WALLET request";
        return false;
    }
    if (reqData.GetSize() > 255u)
    {
        if (errOut) *errOut = "Ledger policy definition exceeds single 255-byte APDU limit (shorten wallet name or descriptor template)";
        return false;
    }

    DVoid* h = transport->Open(dev.devicePath.GetStr());
    if (!h)
    {
        if (errOut) *errOut = "Failed to open Ledger USB HID handle";
        return false;
    }

    DBuffer apdu, resp;
    DUInt16 sw = 0;
    if (!BuildLedgerApdu(0xE1u, 0x02u, 0x00u, 0x00u, reqData.GetBuf(), (DInt32)reqData.GetSize(), apdu) ||
        !_ExchangeLedgerApdu(transport, h, apdu.GetBuf(), (DInt32)apdu.GetSize(), resp, sw, 60000u))
    {
        transport->Close(h);
        if (errOut) *errOut = "Failed to send REGISTER_WALLET APDU to Ledger";
        return false;
    }

    // 处理 SW=0xE000 回调 (GET_PREIMAGE 0x00 / GET_MERKLE_LEAF_PROOF 0x01 / GET_MORE_ELEMENTS 0xA1)
    DBuffer pendingQueue;
    DUInt32 pendingPos = 0;
    DByte pendingElemSize = 1u;
    for (DInt32 guard = 0; guard < 64 && sw == 0xE000u; ++guard)
    {
        if (resp.GetSize() < 1u) break;
        const DByte cmdCode = resp.GetBuf()[0];
        DBuffer cont;
        if (cmdCode == 0x00u && resp.GetSize() >= 34u)
        {
            const DByte* wantH = resp.GetBuf() + 2;
            const DByte* hitBuf = NULL;
            DInt32 hitLen = 0;
            if (DStdLib::memcmp(wantH, policyHash, 32) == 0)
            {
                hitBuf = policy.GetBuf();
                hitLen = (DInt32)policy.GetSize();
            }
            else
            {
                for (DInt32 k = 0; k < keyCount; ++k)
                {
                    if (DStdLib::memcmp(wantH, keyHashes[k], 32) == 0)
                    {
                        hitBuf = (const DByte*)keyExprs[k].GetStr();
                        hitLen = (DInt32)keyExprs[k].GetDataLength();
                        break;
                    }
                }
            }
            if (!hitBuf || hitLen < 0)
            {
                transport->Close(h);
                if (errOut) *errOut = "Ledger REGISTER_WALLET requested non-existent preimage";
                return false;
            }
            const DByte sendLen = (DByte)(hitLen < 200 ? hitLen : 200);
            if (!_AppendCompactSize(cont, (DUInt64)hitLen) || !cont.Append(&sendLen, 1u) ||
                (sendLen > 0u && !cont.Append(hitBuf, (DUInt32)sendLen)))
            {
                transport->Close(h);
                if (errOut) *errOut = "Out of memory building Ledger REGISTER_WALLET preimage response";
                return false;
            }
            pendingQueue = DBuffer();
            pendingPos = 0;
            pendingElemSize = 1u;
            if (hitLen > (DInt32)sendLen)
            {
                if (!pendingQueue.Append(hitBuf + sendLen, (DUInt32)(hitLen - (DInt32)sendLen)))
                {
                    transport->Close(h);
                    if (errOut) *errOut = "Out of memory building Ledger chunked preimage queue";
                    return false;
                }
            }
        }
        else if (cmdCode == 0x01u && resp.GetSize() >= 35u)
        {
            DInt32 rPos = 33;
            DUInt64 tSz = 0, lIdx = 0;
            if (!_ReadCompactSize(resp.GetBuf(), (DInt32)resp.GetSize(), rPos, tSz) ||
                !_ReadCompactSize(resp.GetBuf(), (DInt32)resp.GetSize(), rPos, lIdx) || tSz != (DUInt64)keyCount ||
                lIdx >= (DUInt64)keyCount)
            {
                transport->Close(h);
                if (errOut) *errOut = "Ledger REGISTER_WALLET Merkle proof parameters truncated or out of bounds";
                return false;
            }
            const DInt32 idx = (DInt32)lIdx;
            DByte sibs[16][32];
            DStdLib::memset(sibs, 0, sizeof(sibs));
            DInt32 sibCnt = 0;
            if (!_ComputeLedgerMerkleProof(keyHashes, keyCount, idx, sibs, sibCnt))
            {
                transport->Close(h);
                if (errOut) *errOut = "Failed to compute Ledger key Merkle proof path";
                return false;
            }
            const DByte sibByte = (DByte)sibCnt;
            DBool buildOk = cont.Append(keyHashes[idx], 32u) && cont.Append(&sibByte, 1u);
            for (DInt32 s = 0; s < sibCnt && buildOk; ++s)
                buildOk = cont.Append(sibs[s], 32u);
            if (!buildOk)
            {
                transport->Close(h);
                if (errOut) *errOut = "Out of memory building Ledger key Merkle proof response";
                return false;
            }
            pendingQueue = DBuffer();
            pendingPos = 0;
            pendingElemSize = 1u;
        }
        else if (cmdCode == 0xA1u)
        {
            const DUInt32 elemSz = (pendingElemSize > 0u) ? (DUInt32)pendingElemSize : 1u;
            const DUInt32 remBytes = (pendingPos < pendingQueue.GetSize()) ? (pendingQueue.GetSize() - pendingPos) : 0u;
            const DUInt32 remElems = remBytes / elemSz;
            const DUInt32 maxElems = 253u / elemSz;
            const DUInt32 takeElems = (remElems < maxElems) ? remElems : maxElems;
            const DByte nByte = (DByte)takeElems;
            const DByte szByte = (DByte)elemSz;
            if (!cont.Append(&nByte, 1u) || !cont.Append(&szByte, 1u) ||
                (takeElems > 0u && !cont.Append(pendingQueue.GetBuf() + pendingPos, takeElems * elemSz)))
            {
                transport->Close(h);
                if (errOut) *errOut = "Out of memory building Ledger REGISTER_WALLET GET_MORE_ELEMENTS response";
                return false;
            }
            pendingPos += takeElems * elemSz;
        }
        else
        {
            transport->Close(h);
            if (errOut) *errOut = "Ledger REGISTER_WALLET received unsupported or truncated client callback command";
            return false;
        }
        if (!BuildLedgerApdu(0xF8u, 0x01u, 0x00u, 0x00u, cont.GetBuf(), (DInt32)cont.GetSize(), apdu) ||
            !_ExchangeLedgerApdu(transport, h, apdu.GetBuf(), (DInt32)apdu.GetSize(), resp, sw, 60000u))
        {
            transport->Close(h);
            if (errOut) *errOut = "Ledger REGISTER_WALLET callback exchange interrupted";
            return false;
        }
    }

    transport->Close(h);
    if (sw != 0x9000u || resp.GetSize() < 64u)
    {
        if (errOut) *errOut = "Ledger rejected multisig policy registration or did not return 64-byte (walletId + HMAC)";
        return false;
    }
    DStdLib::memcpy(outWalletId32, resp.GetBuf(), 32);
    DStdLib::memcpy(outHmac32, resp.GetBuf() + 32, 32);
    return true;
}
