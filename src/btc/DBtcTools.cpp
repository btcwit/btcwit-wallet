//
//  DBtcTools.cpp —— 对标 Sparrow Wallet 比特币标准工具集 (BIP-137 / BIP-322 / BIP-21 / BIP-329 / BBQr / WIF / BIP-85)
//  Created by BTCWit Contributors.
//

#include "DBtcTools.h"
#include "DBtcPrivacy.h"
#include "DBtcPsbt.h"
#include "Async/DEventLoop.h"
#include "Async/DScheduler.h"
#include "Base/DChecksum.h"
#include "Base/DNew.h"
#include "Base/DStdLib.h"
#include "Base/DTime.h"
#include "BitCoin/DBIP32.h"
#include "BitCoin/DBIP39.h"
#include "BitCoin/DBase58.h"
#include "Client/DHttpClient.h"
#include "Crypt/Cipher/Sym/DSymCrypt.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/ECC/DECP256K1.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Hash/DRIPEMD160.h"
#include "Crypt/KDF/DScrypt.h"
#include "Data/Serialize/DJson.h"
#include "Net/Base/DNet.h"
#include "btc/DWeb3NetLog.h"
#include "btc/DWeb3Proxy.h"

namespace
{
static const char kHexUpper[] = "0123456789ABCDEF";
static const char kBase32Alpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
static const char kBase36Alpha[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";

static DVoid _PutU32LE(DByte* p, DUInt32 v)
{
    p[0] = (DByte)(v & 0xFFu);
    p[1] = (DByte)((v >> 8) & 0xFFu);
    p[2] = (DByte)((v >> 16) & 0xFFu);
    p[3] = (DByte)((v >> 24) & 0xFFu);
}

static DVoid _PutU64LE(DByte* p, DUInt64 v)
{
    for (DInt32 i = 0; i < 8; ++i)
        p[i] = (DByte)((v >> (i * 8)) & 0xFFu);
}

static DInt32 _HexVal(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static DInt32 _Base36Val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'Z') return c - 'A' + 10;
    if (c >= 'a' && c <= 'z') return c - 'a' + 10;
    return -1;
}

static DInt32 _Base32Val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a';
    if (c >= '2' && c <= '7') return c - '2' + 26;
    return -1;
}

static DStringA _EncodeBase32NoPad(const DByte* data, DInt32 len)
{
    if (!data || len <= 0) return DStringA();
    DStringA out;
    out.Reserve((DUInt32)(((len * 8 + 4) / 5) + 4));
    DUInt32 bits = 0;
    DInt32 bitCount = 0;
    for (DInt32 i = 0; i < len; ++i)
    {
        bits = (bits << 8) | data[i];
        bitCount += 8;
        while (bitCount >= 5)
        {
            bitCount -= 5;
            char ch[2] = { kBase32Alpha[(bits >> bitCount) & 0x1Fu], 0 };
            out.Append(ch);
        }
    }
    if (bitCount > 0)
    {
        char ch[2] = { kBase32Alpha[(bits << (5 - bitCount)) & 0x1Fu], 0 };
        out.Append(ch);
    }
    return out;
}

static DBool _DecodeBase32NoPad(DCStr s, DInt32 len, DBuffer& out)
{
    out = DBuffer();
    if (!s || len <= 0) return false;
    DUInt32 bits = 0;
    DInt32 bitCount = 0;
    for (DInt32 i = 0; i < len; ++i)
    {
        if (s[i] == '=' || s[i] == ' ' || s[i] == '\r' || s[i] == '\n') continue;
        const DInt32 v = _Base32Val(s[i]);
        if (v < 0) return false;
        bits = (bits << 5) | (DUInt32)v;
        bitCount += 5;
        if (bitCount >= 8)
        {
            bitCount -= 8;
            const DByte b = (DByte)((bits >> bitCount) & 0xFFu);
            if (!out.Append(&b, 1)) return false;
        }
    }
    return out.GetSize() > 0;
}

static DVoid _HmacSha512(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen, DByte out64[64])
{
    DByte kPad[128];
    DStdLib::memset(kPad, 0, sizeof(kPad));
    if (keyLen > 128)
    {
        DDigest::SHA512Span(key, (DSizeT)keyLen, kPad);
    }
    else if (keyLen > 0)
    {
        DStdLib::memcpy(kPad, key, (DSizeT)keyLen);
    }

    DByte ipad[128], opad[128];
    for (DInt32 i = 0; i < 128; ++i)
    {
        ipad[i] = (DByte)(kPad[i] ^ 0x36u);
        opad[i] = (DByte)(kPad[i] ^ 0x5Cu);
    }

    DBuffer innerIn;
    innerIn.Append(ipad, 128);
    if (msgLen > 0 && msg) innerIn.Append(msg, (DUInt32)msgLen);
    DByte innerHash[64];
    DDigest::SHA512Span(innerIn.GetBuf(), (DSizeT)innerIn.GetSize(), innerHash);

    DByte outerIn[128 + 64];
    DStdLib::memcpy(outerIn, opad, 128);
    DStdLib::memcpy(outerIn + 128, innerHash, 64);
    DDigest::SHA512Span(outerIn, sizeof(outerIn), out64);

    DSecureZero(kPad, sizeof(kPad));
    DSecureZero(ipad, sizeof(ipad));
    DSecureZero(opad, sizeof(opad));
    DSecureZero(innerHash, sizeof(innerHash));
    DSecureZero(outerIn, sizeof(outerIn));
    if (innerIn.GetSize() > 0) DSecureZero(innerIn.GetBuf(), innerIn.GetSize());
}

static DBool _ComputeBip137Hash(DCStr message, DByte out32[32])
{
    if (!message || !out32) return false;
    static const DByte kPrefix[] =
        "\x18"
        "Bitcoin Signed Message:\n";
    const DInt32 mlen = (DInt32)DStdLib::strlen(message);
    if (mlen > 65536) return false;
    DBuffer buf;
    buf.Append(kPrefix, 25);
    DByte cs[9];
    const DInt32 csN = DBtcTx::EncodeCompactSize((DUInt64)mlen, cs, 9);
    if (csN <= 0) return false;
    buf.Append(cs, (DUInt32)csN);
    if (mlen > 0) buf.Append((const DByte*)message, (DUInt32)mlen);
    DBtcTx::Hash256(buf.GetBuf(), (DInt32)buf.GetSize(), out32);
    return true;
}

// 构造 BIP-322 虚拟交易 to_spend 并返回其大端展示序 txid
static DBool _BuildBip322ToSpendTxid(const DByte* scriptPubKey, DInt32 spkLen, DCStr message, DByte txidBEOut[32])
{
    if (!scriptPubKey || spkLen <= 0 || spkLen > DBTC_MAX_SCRIPT_SIZE || !message || !txidBEOut) return false;
    const DInt32 mlen = (DInt32)DStdLib::strlen(message);
    if (mlen > 65536) return false;

    DByte msgHash[32];
    DECP256K1::TaggedHash("BIP0322-signed-message", (const DByte*)message, mlen, msgHash);

    DByte raw[256];
    DInt32 pos = 0;
    _PutU32LE(raw + pos, 0U);  // version = 0
    pos += 4;
    raw[pos++] = 0x01u;  // vin count = 1
    DStdLib::memset(raw + pos, 0, 32);
    pos += 32;
    _PutU32LE(raw + pos, 0xFFFFFFFFu);  // vout = 0xFFFFFFFF
    pos += 4;
    raw[pos++] = 34u;    // scriptSig len = 34
    raw[pos++] = 0x00u;  // OP_0
    raw[pos++] = 0x20u;  // PUSH 32
    DStdLib::memcpy(raw + pos, msgHash, 32);
    pos += 32;
    _PutU32LE(raw + pos, 0U);  // sequence = 0
    pos += 4;
    raw[pos++] = 0x01u;          // vout count = 1
    _PutU64LE(raw + pos, 0ULL);  // value = 0
    pos += 8;
    DByte cs[9];
    const DInt32 csN = DBtcTx::EncodeCompactSize((DUInt64)spkLen, cs, 9);
    if (csN <= 0 || pos + csN + spkLen + 4 > (DInt32)sizeof(raw)) return false;
    DStdLib::memcpy(raw + pos, cs, (DSizeT)csN);
    pos += csN;
    DStdLib::memcpy(raw + pos, scriptPubKey, (DSizeT)spkLen);
    pos += spkLen;
    _PutU32LE(raw + pos, 0U);  // lockTime = 0
    pos += 4;

    DByte hLE[32];
    DBtcTx::Hash256(raw, pos, hLE);
    for (DInt32 i = 0; i < 32; ++i)
        txidBEOut[i] = hLE[31 - i];
    return true;
}

static DStringA _UrlEncode(DCStr s)
{
    if (!s) return DStringA();
    DStringA out;
    for (DCStr p = s; *p != 0; ++p)
    {
        const unsigned char c = (unsigned char)*p;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
            c == '.' || c == '~')
        {
            char ch[2] = { (char)c, 0 };
            out.Append(ch);
        }
        else
        {
            char esc[4] = { '%', kHexUpper[(c >> 4) & 0x0Fu], kHexUpper[c & 0x0Fu], 0 };
            out.Append(esc);
        }
    }
    return out;
}

static DStringA _UrlDecode(DCStr s, DInt32 len)
{
    DStringA out;
    for (DInt32 i = 0; i < len; ++i)
    {
        if (s[i] == '%' && i + 2 < len)
        {
            const DInt32 hi = _HexVal(s[i + 1]);
            const DInt32 lo = _HexVal(s[i + 2]);
            if (hi >= 0 && lo >= 0)
            {
                const char c = (char)((hi << 4) | lo);
                if (c != 0)
                {
                    char ch[2] = { c, 0 };
                    out.Append(ch);
                }
                i += 2;
                continue;
            }
        }
        else if (s[i] == '+')
        {
            out.Append(" ");
            continue;
        }
        char ch[2] = { s[i], 0 };
        out.Append(ch);
    }
    return out;
}

static DBool _ParseBtcDecimalToSats(DCStr s, DInt32 len, DUInt64& satsOut)
{
    satsOut = 0ULL;
    if (!s || len <= 0 || len > 24) return false;
    DUInt64 whole = 0, frac = 0;
    DInt32 fracDigits = 0;
    DBool seenDot = false, seenDigit = false;
    for (DInt32 i = 0; i < len; ++i)
    {
        const char c = s[i];
        if (c == '.')
        {
            if (seenDot) return false;
            seenDot = true;
            continue;
        }
        if (c < '0' || c > '9') return false;
        seenDigit = true;
        const DUInt64 d = (DUInt64)(c - '0');
        if (!seenDot)
        {
            if (whole > 21000000ULL) return false;
            whole = whole * 10ULL + d;
        }
        else
        {
            if (fracDigits >= 8) return false;
            frac = frac * 10ULL + d;
            ++fracDigits;
        }
    }
    if (!seenDigit || whole > 21000000ULL) return false;
    while (fracDigits < 8)
    {
        frac *= 10ULL;
        ++fracDigits;
    }
    if (whole == 21000000ULL && frac > 0ULL) return false;
    satsOut = whole * 100000000ULL + frac;
    return true;
}

static DStringA _FormatSatsToBtcTrim(DUInt64 sats)
{
    const DUInt64 whole = sats / 100000000ULL;
    const DUInt64 frac = sats % 100000000ULL;
    DChar buf[40];
    if (frac == 0ULL)
    {
        DStdLib::snprintf(buf, (DInt32)sizeof(buf), "%llu", (unsigned long long)whole);
        return DStringA(buf);
    }
    DStdLib::snprintf(buf, (DInt32)sizeof(buf), "%llu.%08llu", (unsigned long long)whole, (unsigned long long)frac);
    DInt32 n = (DInt32)DStdLib::strlen(buf);
    while (n > 0 && buf[n - 1] == '0')
        buf[--n] = 0;
    return DStringA(buf);
}

static DStringA _JsonEscapeUtf8(DCStr s)
{
    if (!s) return DStringA();
    DStringA out;
    for (DCStr p = s; *p != 0; ++p)
    {
        const unsigned char c = (unsigned char)*p;
        if (c == '"')
            out.Append("\\\"");
        else if (c == '\\')
            out.Append("\\\\");
        else if (c == '\n')
            out.Append("\\n");
        else if (c == '\r')
            out.Append("\\r");
        else if (c == '\t')
            out.Append("\\t");
        else if (c >= 0x20)
        {
            char ch[2] = { (char)c, 0 };
            out.Append(ch);
        }
    }
    return out;
}

static DBool _IsAllowedBip329Type(const DStringA& t)
{
    return (t == "tx" || t == "addr" || t == "pubkey" || t == "input" || t == "output" || t == "xpub");
}
}  // namespace

DBtcBip21Uri::DBtcBip21Uri() : valid(false), hasAmount(false), amountSats(0) {}

DBtcBip329Record::DBtcBip329Record() : hasSpendable(false), spendable(true) {}

DBtcWifInfo::DBtcWifInfo() : ok(false), isTestnet(false), compressed(true) {}

// ============================================================================
// 1. BIP-137 传统比特币消息签名与验签
// ============================================================================

DBool DBtcTools::SignMessageBip137(const DByte privKey32[32], DBtcInputSpendKind kind, DCStr message,
                                   DStringA& sigBase64Out, DStringA* errOut)
{
    sigBase64Out.Empty();
    if (errOut) errOut->Empty();
    if (!privKey32 || !message)
    {
        if (errOut) *errOut = "Empty parameters";
        return false;
    }
    if (kind == DBTC_SPEND_P2TR)
    {
        if (errOut) *errOut = "Taproot addresses do not support legacy BIP-137; use BIP-322 Simple signing instead";
        return false;
    }

    DByte hash32[32];
    if (!_ComputeBip137Hash(message, hash32)) return false;

    DByte sig64[64];
    DByte recId = 0;
    if (!DECP256K1::ECDSA_SignRecoverable(privKey32, hash32, sig64, &recId) || recId > 3u)
    {
        DSecureZero(sig64, sizeof(sig64));
        if (errOut) *errOut = "BIP-137 recoverable ECDSA signing failed";
        return false;
    }

    DByte headerBase = 39u;  // BIP-137: 39..42 = P2WPKH
    if (kind == DBTC_SPEND_P2SH_P2WPKH)
        headerBase = 35u;
    else if (kind == DBTC_SPEND_P2PKH_LEGACY)
        headerBase = 31u;

    DByte compact[65];
    compact[0] = (DByte)(headerBase + recId);
    DStdLib::memcpy(compact + 1, sig64, 64);
    DSecureZero(sig64, sizeof(sig64));

    sigBase64Out = DBtcPsbt::EncodeBase64(compact, 65);
    return !sigBase64Out.IsEmpty();
}

DBool DBtcTools::VerifyMessageBip137(DCStr address, DCStr message, DCStr sigBase64, DStringA* detailOut)
{
    if (detailOut) detailOut->Empty();
    if (!address || !message || !sigBase64) return false;

    DBtcAddrInfo ainfo;
    if (!DBtcAddress::ParseAddress(address, ainfo))
    {
        if (detailOut) *detailOut = "Invalid Bitcoin address";
        return false;
    }
    if (ainfo.type != DBTC_ADDR_P2PKH && ainfo.type != DBTC_ADDR_P2SH && ainfo.type != DBTC_ADDR_P2WPKH)
    {
        if (detailOut) *detailOut = "Address type does not support BIP-137; use BIP-322 verification instead";
        return false;
    }

    DBuffer raw;
    if (!DBtcPsbt::DecodeBase64(sigBase64, raw) || raw.GetSize() != 65)
    {
        if (detailOut) *detailOut = "BIP-137 signature is not a valid 65-byte Base64 payload";
        return false;
    }
    const DByte* c = raw.GetBuf();
    const DByte hdr = c[0];
    if (hdr < 27u || hdr > 42u)
    {
        if (detailOut) *detailOut = "BIP-137 signature header byte out of range (27..42)";
        return false;
    }

    const DBool uncompressed = (hdr >= 27u && hdr <= 30u);
    const DByte recId = (DByte)((hdr - 27u) & 0x03u);

    DByte hash32[32];
    if (!_ComputeBip137Hash(message, hash32)) return false;

    DByte pub64[DECP256K1_PUBKEY_SIZE];
    if (!DECP256K1::ECDSA_Recover(hash32, c + 1, recId, pub64))
    {
        if (detailOut) *detailOut = "Failed to recover secp256k1 public key from signature";
        return false;
    }

    DByte h160[20];
    if (uncompressed)
    {
        DByte sec65[65];
        if (!DECP256K1::EncodeSEC1Uncompressed(pub64, sec65)) return false;
        DRIPEMD160::Hash160(sec65, 65, h160);
    }
    else
    {
        DByte pub33[33];
        DECP256K1::CompressPubKey(pub64, pub33);
        DRIPEMD160::Hash160(pub33, 33, h160);
    }

    DBool match = false;
    if (ainfo.type == DBTC_ADDR_P2PKH || ainfo.type == DBTC_ADDR_P2WPKH)
    {
        match = (DStdLib::memcmp(h160, ainfo.program, 20) == 0);
    }
    else if (ainfo.type == DBTC_ADDR_P2SH && !uncompressed)
    {
        DByte redeem[22];
        redeem[0] = 0x00u;
        redeem[1] = 0x14u;
        DStdLib::memcpy(redeem + 2, h160, 20);
        DByte sh[20];
        DRIPEMD160::Hash160(redeem, 22, sh);
        match = (DStdLib::memcmp(sh, ainfo.program, 20) == 0);
    }

    if (detailOut) *detailOut = match ? "BIP-137 signature verified (public key matches address)" : "Recovered public key does not match address";
    return match;
}

// ============================================================================
// 2. BIP-322 Simple 通用比特币消息签名与验签 (P2WPKH / P2SH-P2WPKH / Taproot P2TR)
// ============================================================================

DBool DBtcTools::SignMessageBip322Simple(const DByte privKey32[32], DBtcInputSpendKind kind, DCStr message,
                                         DStringA& sigBase64Out, DStringA* errOut)
{
    sigBase64Out.Empty();
    if (errOut) errOut->Empty();
    if (!privKey32 || !message)
    {
        if (errOut) *errOut = "Empty parameters";
        return false;
    }
    if (kind == DBTC_SPEND_P2PKH_LEGACY)
    {
        return SignMessageBip137(privKey32, kind, message, sigBase64Out, errOut);
    }

    DByte h160[20], pub33[33];
    if (!DBtcAddress::PubKeyHashFromPrivateKey(privKey32, h160, pub33))
    {
        if (errOut) *errOut = "Invalid private key";
        return false;
    }

    DByte spk[DBTC_MAX_SCRIPT_SIZE];
    DInt32 spkLen = 0;
    DByte tweakedSk[32] = {};
    DByte tweakedX[32] = {};

    if (kind == DBTC_SPEND_P2TR)
    {
        if (!DBtcTx::DeriveTaprootOutputKey(privKey32, tweakedSk, tweakedX, NULL))
        {
            DSecureZero(h160, sizeof(h160));
            DSecureZero(pub33, sizeof(pub33));
            if (errOut) *errOut = "Taproot key derivation failed";
            return false;
        }
        spk[0] = 0x51u;
        spk[1] = 0x20u;
        DStdLib::memcpy(spk + 2, tweakedX, 32);
        spkLen = 34;
    }
    else if (kind == DBTC_SPEND_P2SH_P2WPKH)
    {
        DByte redeem[22];
        redeem[0] = 0x00u;
        redeem[1] = 0x14u;
        DStdLib::memcpy(redeem + 2, h160, 20);
        DByte sh[20];
        DRIPEMD160::Hash160(redeem, 22, sh);
        spk[0] = 0xA9u;
        spk[1] = 0x14u;
        DStdLib::memcpy(spk + 2, sh, 20);
        spk[22] = 0x87u;
        spkLen = 23;
    }
    else
    {
        spk[0] = 0x00u;
        spk[1] = 0x14u;
        DStdLib::memcpy(spk + 2, h160, 20);
        spkLen = 22;
    }

    DByte toSpendTxid[32];
    if (!_BuildBip322ToSpendTxid(spk, spkLen, message, toSpendTxid))
    {
        DSecureZero(tweakedSk, sizeof(tweakedSk));
        DSecureZero(h160, sizeof(h160));
        return false;
    }

    DBtcUtxo virtIn;
    DStdLib::memcpy(virtIn.txid, toSpendTxid, 32);
    virtIn.vout = 0U;
    virtIn.valueSats = 0ULL;
    virtIn.sequence = 0U;

    DBtcOutput virtOut;
    virtOut.valueSats = 0ULL;
    virtOut.scriptPubKey[0] = 0x6Au;  // OP_RETURN (1 byte)
    virtOut.scriptPubKeyLen = 1;

    DBuffer witness;
    DBool ok = false;
    if (kind == DBTC_SPEND_P2TR)
    {
        DByte spksArr[1][DBTC_MAX_SCRIPT_SIZE];
        DStdLib::memcpy(spksArr[0], spk, (DSizeT)spkLen);
        DInt32 spkLensArr[1] = { spkLen };
        DByte sighash[32], sig64[64];
        if (DBtcTx::ComputeTaprootSighashMulti(0U, &virtIn, spksArr, spkLensArr, 1, 0, &virtOut, 1, 0U, 0x00u,
                                               sighash) &&
            DBtcTx::SchnorrSign(tweakedSk, sighash, NULL, sig64))
        {
            const DByte hdr[2] = { 0x01u, 0x40u };
            witness.Append(hdr, 2);
            witness.Append(sig64, 64);
            ok = (witness.GetSize() == 66);
        }
        DSecureZero(sighash, sizeof(sighash));
        DSecureZero(sig64, sizeof(sig64));
    }
    else
    {
        DByte sighash[32], sig64[64], derSig[73];
        if (DBtcTx::ComputeBip143P2WPKHSigHash(0U, &virtIn, 1, 0, h160, &virtOut, 1, 0U, 0x01u, sighash) &&
            DECP256K1::ECDSA_Sign(privKey32, sighash, sig64))
        {
            const DInt32 derLen = DBtcTx::EncodeDerSigWithHashType(sig64, 0x01u, derSig);
            if (derLen > 0)
            {
                const DByte itemCnt = 0x02u;
                const DByte dl = (DByte)derLen;
                const DByte pl = 33u;
                witness.Append(&itemCnt, 1);
                witness.Append(&dl, 1);
                witness.Append(derSig, (DUInt32)derLen);
                witness.Append(&pl, 1);
                witness.Append(pub33, 33);
                ok = true;
            }
        }
        DSecureZero(sighash, sizeof(sighash));
        DSecureZero(sig64, sizeof(sig64));
    }

    DSecureZero(tweakedSk, sizeof(tweakedSk));
    DSecureZero(h160, sizeof(h160));
    DSecureZero(pub33, sizeof(pub33));
    if (!ok)
    {
        if (errOut) *errOut = "BIP-322 Simple signing failed";
        return false;
    }
    sigBase64Out = DBtcPsbt::EncodeBase64(witness.GetBuf(), (DInt32)witness.GetSize());
    return !sigBase64Out.IsEmpty();
}

DBool DBtcTools::VerifyMessageBip322Simple(DCStr address, DCStr message, DCStr sigBase64, DStringA* detailOut)
{
    if (detailOut) detailOut->Empty();
    if (!address || !message || !sigBase64) return false;

    DBtcAddrInfo ainfo;
    if (!DBtcAddress::ParseAddress(address, ainfo))
    {
        if (detailOut) *detailOut = "Invalid Bitcoin address";
        return false;
    }
    if (ainfo.type == DBTC_ADDR_P2PKH)
    {
        return VerifyMessageBip137(address, message, sigBase64, detailOut);
    }

    DBuffer wit;
    if (!DBtcPsbt::DecodeBase64(sigBase64, wit) || wit.GetSize() < 10 || wit.GetSize() > 512)
    {
        if (detailOut) *detailOut = "Invalid BIP-322 Base64 signature format or length";
        return false;
    }

    DByte toSpendTxid[32];
    if (!_BuildBip322ToSpendTxid(ainfo.scriptPubKey, ainfo.scriptPubKeyLen, message, toSpendTxid)) return false;

    DBtcUtxo virtIn;
    DStdLib::memcpy(virtIn.txid, toSpendTxid, 32);
    virtIn.vout = 0U;
    virtIn.valueSats = 0ULL;
    virtIn.sequence = 0U;

    DBtcOutput virtOut;
    virtOut.valueSats = 0ULL;
    virtOut.scriptPubKey[0] = 0x6Au;
    virtOut.scriptPubKeyLen = 1;

    const DByte* w = wit.GetBuf();
    const DInt32 wlen = (DInt32)wit.GetSize();

    if (ainfo.type == DBTC_ADDR_P2TR)
    {
        if (wlen < 66 || w[0] != 0x01u || (w[1] != 64u && w[1] != 65u) || 2 + (DInt32)w[1] != wlen)
        {
            if (detailOut) *detailOut = "Invalid Taproot BIP-322 witness structure";
            return false;
        }
        const DByte shType = (w[1] == 65u) ? w[66] : 0x00u;
        DByte spksArr[1][DBTC_MAX_SCRIPT_SIZE];
        DStdLib::memcpy(spksArr[0], ainfo.scriptPubKey, (DSizeT)ainfo.scriptPubKeyLen);
        DInt32 spkLensArr[1] = { ainfo.scriptPubKeyLen };
        DByte sighash[32];
        if (!DBtcTx::ComputeTaprootSighashMulti(0U, &virtIn, spksArr, spkLensArr, 1, 0, &virtOut, 1, 0U, shType,
                                                sighash))
            return false;
        const DBool ok = DBtcTx::SchnorrVerify(ainfo.program, sighash, w + 2);
        if (detailOut) *detailOut = ok ? "BIP-322 Simple Taproot (Schnorr) signature verified" : "Taproot Schnorr signature verification failed";
        return ok;
    }

    if (ainfo.type == DBTC_ADDR_P2WPKH || ainfo.type == DBTC_ADDR_P2SH)
    {
        if (w[0] != 0x02u)
        {
            if (detailOut) *detailOut = "SegWit BIP-322 witness must contain 2 items";
            return false;
        }
        const DInt32 derLen = (DInt32)w[1];
        if (derLen < 9 || derLen > 73 || 2 + derLen + 1 + 33 != wlen || w[2 + derLen] != 33u)
        {
            if (detailOut) *detailOut = "Invalid SegWit BIP-322 DER signature or compressed public key length";
            return false;
        }
        const DByte* derPtr = w + 2;
        const DByte* pub33 = w + 2 + derLen + 1;

        DByte h160[20];
        DRIPEMD160::Hash160(pub33, 33, h160);
        if (ainfo.type == DBTC_ADDR_P2WPKH)
        {
            if (DStdLib::memcmp(h160, ainfo.program, 20) != 0)
            {
                if (detailOut) *detailOut = "Witness public key does not match P2WPKH address";
                return false;
            }
        }
        else
        {
            DByte redeem[22];
            redeem[0] = 0x00u;
            redeem[1] = 0x14u;
            DStdLib::memcpy(redeem + 2, h160, 20);
            DByte sh[20];
            DRIPEMD160::Hash160(redeem, 22, sh);
            if (DStdLib::memcmp(sh, ainfo.program, 20) != 0)
            {
                if (detailOut) *detailOut = "Witness public key does not match P2SH-P2WPKH address";
                return false;
            }
        }

        DByte sig64[64];
        DByte shType = 0;
        if (!DBtcTx::DecodeDerSigWithHashType(derPtr, derLen, sig64, &shType)) return false;
        DByte sighash[32];
        if (!DBtcTx::ComputeBip143P2WPKHSigHash(0U, &virtIn, 1, 0, h160, &virtOut, 1, 0U, shType, sighash))
            return false;
        DByte pub64[DECP256K1_PUBKEY_SIZE];
        if (!DECP256K1::DecompressPubKey(pub33, pub64)) return false;
        const DBool ok = DECP256K1::ECDSA_VerifyLowS(pub64, sighash, sig64);
        if (detailOut) *detailOut = ok ? "BIP-322 Simple SegWit (ECDSA) signature verified" : "SegWit ECDSA signature verification failed";
        return ok;
    }

    if (detailOut) *detailOut = "BIP-322 Simple verification is not supported for this address type";
    return false;
}

// ============================================================================
// 3. BIP-21 支付 URI 编解码
// ============================================================================

DStringA DBtcTools::BuildBip21Uri(DCStr address, DUInt64 amountSats, DCStr label, DCStr message)
{
    if (!address || !address[0]) return DStringA();
    DStringA uri("bitcoin:");
    uri.Append(address);
    DBool hasQ = false;
    if (amountSats > 0ULL)
    {
        uri.Append(hasQ ? "&amount=" : "?amount=");
        uri.Append(_FormatSatsToBtcTrim(amountSats));
        hasQ = true;
    }
    if (label && label[0])
    {
        uri.Append(hasQ ? "&label=" : "?label=");
        uri.Append(_UrlEncode(label));
        hasQ = true;
    }
    if (message && message[0])
    {
        uri.Append(hasQ ? "&message=" : "?message=");
        uri.Append(_UrlEncode(message));
    }
    return uri;
}

DBool DBtcTools::ParseBip21Uri(DCStr uriStr, DBtcBip21Uri& out, DStringA* errOut)
{
    out = DBtcBip21Uri();
    if (errOut) errOut->Empty();
    if (!uriStr || !uriStr[0])
    {
        if (errOut) *errOut = "URI is empty";
        return false;
    }
    DStringA s(uriStr);
    s.Trim();
    DCStr p = s.GetStr();
    DInt32 len = s.GetDataLength();
    if (len >= 8 && (p[0] == 'b' || p[0] == 'B') && (p[1] == 'i' || p[1] == 'I') && (p[2] == 't' || p[2] == 'T') &&
        (p[3] == 'c' || p[3] == 'C') && (p[4] == 'o' || p[4] == 'O') && (p[5] == 'i' || p[5] == 'I') &&
        (p[6] == 'n' || p[6] == 'N') && p[7] == ':')
    {
        p += 8;
        len -= 8;
        if (len >= 2 && p[0] == '/' && p[1] == '/')
        {
            p += 2;
            len -= 2;
        }
    }

    const char* q = DStdLib::strchr(p, '?');
    const DInt32 addrLen = q ? (DInt32)(q - p) : len;
    DStringA addr(p, addrLen);
    addr.Trim();
    DBtcAddrInfo ainfo;
    if (!DBtcAddress::ParseAddress(addr.GetStr(), ainfo))
    {
        if (errOut) *errOut = "Invalid Bitcoin address in BIP-21 URI";
        return false;
    }
    out.address = ainfo.canonical;

    if (q)
    {
        DCStr cur = q + 1;
        while (*cur != 0)
        {
            DCStr amp = DStdLib::strchr(cur, '&');
            const DInt32 kvLen = amp ? (DInt32)(amp - cur) : (DInt32)DStdLib::strlen(cur);
            const char* eq = NULL;
            for (DInt32 i = 0; i < kvLen; ++i)
            {
                if (cur[i] == '=')
                {
                    eq = cur + i;
                    break;
                }
            }
            if (eq)
            {
                DStringA key(cur, (DInt32)(eq - cur));
                const DCStr valP = eq + 1;
                const DInt32 valL = kvLen - (DInt32)(eq - cur) - 1;
                if (key.CompareNoCase("amount") == 0)
                {
                    DUInt64 sats = 0;
                    if (!_ParseBtcDecimalToSats(valP, valL, sats))
                    {
                        if (errOut) *errOut = "Invalid BIP-21 amount format";
                        return false;
                    }
                    out.hasAmount = true;
                    out.amountSats = sats;
                }
                else if (key.CompareNoCase("label") == 0)
                {
                    out.label = _UrlDecode(valP, valL);
                }
                else if (key.CompareNoCase("message") == 0)
                {
                    out.message = _UrlDecode(valP, valL);
                }
            }
            if (!amp) break;
            cur = amp + 1;
        }
    }

    out.valid = true;
    return true;
}

// ============================================================================
// 4. BIP-329 标准钱包标签 JSON Lines 导入导出
// ============================================================================

DStringA DBtcTools::ExportBip329Jsonl(const DBtcBip329Record* records, DInt32 count)
{
    DStringA out;
    if (!records || count <= 0) return out;
    for (DInt32 i = 0; i < count; ++i)
    {
        const DBtcBip329Record& r = records[i];
        if (!_IsAllowedBip329Type(r.type) || r.ref.IsEmpty()) continue;
        out.Append("{\"type\":\"");
        out.Append(_JsonEscapeUtf8(r.type.GetStr()));
        out.Append("\",\"ref\":\"");
        out.Append(_JsonEscapeUtf8(r.ref.GetStr()));
        out.Append("\",\"label\":\"");
        out.Append(_JsonEscapeUtf8(r.label.GetStr()));
        out.Append("\"");
        if (r.type == "output" && r.hasSpendable)
        {
            out.Append(",\"spendable\":");
            out.Append(r.spendable ? "true" : "false");
        }
        out.Append("}\n");
    }
    return out;
}

DBool DBtcTools::ParseBip329Jsonl(DCStr jsonl, DBtcBip329Record* outRecords, DInt32 maxRecords, DInt32& countOut,
                                  DStringA* errOut)
{
    countOut = 0;
    if (errOut) errOut->Empty();
    if (!jsonl)
    {
        if (errOut) *errOut = "BIP-329 input is empty";
        return false;
    }

    DCStr p = jsonl;
    while (*p != 0 && countOut < maxRecords)
    {
        while (*p == '\r' || *p == '\n' || *p == ' ' || *p == '\t')
            ++p;
        if (*p == 0) break;
        DCStr nl = p;
        while (*nl != 0 && *nl != '\n' && *nl != '\r')
            ++nl;
        DStringA line(p, (DInt32)(nl - p));
        line.Trim();
        p = nl;
        if (line.IsEmpty()) continue;

        DJsonValue root;
        if (DJson::Parse(&root, line.GetStr()) != DJSON_PARSE_OK || DJson::Get_type(&root) != DJSON_TYPE_JSON)
        {
            DJson::FreeValue(&root);
            if (errOut) *errOut = "BIP-329 contains an invalid JSON line";
            return false;
        }
        DJsonValue* tv = DJson::Find_object_value(&root, "type");
        DJsonValue* rv = DJson::Find_object_value(&root, "ref");
        DJsonValue* lv = DJson::Find_object_value(&root, "label");
        DJsonValue* sv = DJson::Find_object_value(&root, "spendable");

        if (!tv || DJson::Get_type(tv) != DJSON_TYPE_STRING || !rv || DJson::Get_type(rv) != DJSON_TYPE_STRING)
        {
            DJson::FreeValue(&root);
            if (errOut) *errOut = "BIP-329 record missing required type or ref field";
            return false;
        }
        DBtcBip329Record rec;
        rec.type = DStringA(DJson::Get_string(tv), (DInt32)DJson::Get_string_length(tv));
        rec.ref = DStringA(DJson::Get_string(rv), (DInt32)DJson::Get_string_length(rv));
        if (!_IsAllowedBip329Type(rec.type) || rec.ref.IsEmpty() || rec.ref.GetDataLength() > 256)
        {
            DJson::FreeValue(&root);
            if (errOut) *errOut = "BIP-329 record has invalid type or ref out of bounds";
            return false;
        }
        if (lv && DJson::Get_type(lv) == DJSON_TYPE_STRING)
            rec.label = DStringA(DJson::Get_string(lv), (DInt32)DJson::Get_string_length(lv));
        if (sv && (DJson::Get_type(sv) == DJSON_TYPE_TRUE || DJson::Get_type(sv) == DJSON_TYPE_FALSE))
        {
            rec.hasSpendable = true;
            rec.spendable = (DJson::Get_type(sv) == DJSON_TYPE_TRUE);
        }
        DJson::FreeValue(&root);

        if (outRecords) outRecords[countOut] = rec;
        ++countOut;
    }
    return true;
}

// ============================================================================
// 5. BBQr (Better Bitcoin QR) 多帧动画二维码编解码
// ============================================================================

DBool DBtcTools::EncodeBbqr(const DByte* data, DInt32 len, char fileType, char encoding, DInt32 maxCharsPerPart,
                            DStringA* outParts, DInt32 maxParts, DInt32& partCountOut, DStringA* errOut)
{
    partCountOut = 0;
    if (errOut) errOut->Empty();
    if (!data || len <= 0 || len > DBTC_PSBT_MAX_BYTES || !outParts || maxParts <= 0)
    {
        if (errOut) *errOut = "Invalid BBQr encoding parameters";
        return false;
    }
    if (encoding != '2' && encoding != 'H') encoding = '2';
    if (fileType != 'P' && fileType != 'T' && fileType != 'U' && fileType != 'J') fileType = 'P';
    if (maxCharsPerPart < 64) maxCharsPerPart = 64;
    if (maxCharsPerPart > 1200) maxCharsPerPart = 1200;

    DStringA payload;
    DInt32 alignStep = 1;
    if (encoding == 'H')
    {
        payload.Reserve((DUInt32)(len * 2 + 2));
        for (DInt32 i = 0; i < len; ++i)
        {
            char pair[3] = { kHexUpper[(data[i] >> 4) & 0x0Fu], kHexUpper[data[i] & 0x0Fu], 0 };
            payload.Append(pair);
        }
        alignStep = 2;
    }
    else
    {
        payload = _EncodeBase32NoPad(data, len);
        alignStep = 8;  // BBQr 规范: Base32 非末片长度为 8 字符倍数
    }

    DInt32 chunkBody = maxCharsPerPart - 8;
    chunkBody = (chunkBody / alignStep) * alignStep;
    if (chunkBody < alignStep) chunkBody = alignStep;

    const DInt32 totalLen = payload.GetDataLength();
    const DInt32 nParts = (totalLen + chunkBody - 1) / chunkBody;
    if (nParts <= 0 || nParts > maxParts || nParts > DBTC_BBQR_MAX_PARTS || nParts >= 1296)
    {
        if (errOut) *errOut = "BBQr part count exceeds limit";
        return false;
    }

    for (DInt32 i = 0; i < nParts; ++i)
    {
        const DInt32 off = i * chunkBody;
        const DInt32 segLen = (off + chunkBody <= totalLen) ? chunkBody : (totalLen - off);
        char hdr[9];
        hdr[0] = 'B';
        hdr[1] = '$';
        hdr[2] = encoding;
        hdr[3] = fileType;
        hdr[4] = kBase36Alpha[(nParts / 36) % 36];
        hdr[5] = kBase36Alpha[nParts % 36];
        hdr[6] = kBase36Alpha[(i / 36) % 36];
        hdr[7] = kBase36Alpha[i % 36];
        hdr[8] = 0;

        DStringA part(hdr);
        part.Append(DStringA(payload.GetStr() + off, segLen));
        outParts[i] = part;
    }
    partCountOut = nParts;
    return true;
}

DBool DBtcTools::DecodeBbqr(const DStringA* parts, DInt32 partCount, DBuffer& outData, char* fileTypeOut,
                            DStringA* errOut)
{
    outData = DBuffer();
    if (fileTypeOut) *fileTypeOut = 0;
    if (errOut) errOut->Empty();
    if (!parts || partCount <= 0 || partCount > DBTC_BBQR_MAX_PARTS)
    {
        if (errOut) *errOut = "Invalid BBQr part count";
        return false;
    }

    char enc = 0, ft = 0;
    DInt32 expectedTotal = 0;
    DStringA ordered[DBTC_BBQR_MAX_PARTS];
    DBool seen[DBTC_BBQR_MAX_PARTS];
    DStdLib::memset(seen, 0, sizeof(seen));

    for (DInt32 i = 0; i < partCount; ++i)
    {
        DStringA p = parts[i];
        p.Trim();
        if (p.GetDataLength() < 9 || p.GetStr()[0] != 'B' || p.GetStr()[1] != '$')
        {
            if (errOut) *errOut = "BBQr part missing B$ header";
            return false;
        }
        const char pe = p.GetStr()[2];
        const char pf = p.GetStr()[3];
        if (pe != '2' && pe != 'H')
        {
            if (errOut) *errOut = "Unsupported BBQr encoding type (supported: Base32 '2' and Hex 'H')";
            return false;
        }
        const DInt32 t1 = _Base36Val(p.GetStr()[4]);
        const DInt32 t0 = _Base36Val(p.GetStr()[5]);
        const DInt32 s1 = _Base36Val(p.GetStr()[6]);
        const DInt32 s0 = _Base36Val(p.GetStr()[7]);
        if (t1 < 0 || t0 < 0 || s1 < 0 || s0 < 0)
        {
            if (errOut) *errOut = "Invalid BBQr part sequence format";
            return false;
        }
        const DInt32 tot = t1 * 36 + t0;
        const DInt32 seq = s1 * 36 + s0;
        if (tot <= 0 || tot > DBTC_BBQR_MAX_PARTS || seq < 0 || seq >= tot)
        {
            if (errOut) *errOut = "BBQr part total or index out of range";
            return false;
        }
        if (i == 0)
        {
            enc = pe;
            ft = pf;
            expectedTotal = tot;
        }
        else if (pe != enc || pf != ft || tot != expectedTotal)
        {
            if (errOut) *errOut = "Inconsistent BBQr part headers";
            return false;
        }
        ordered[seq] = DStringA(p.GetStr() + 8, p.GetDataLength() - 8);
        seen[seq] = true;
    }

    DStringA joined;
    for (DInt32 i = 0; i < expectedTotal; ++i)
    {
        if (!seen[i])
        {
            if (errOut) *errOut = "Missing BBQr part(s); scan all frames";
            return false;
        }
        joined.Append(ordered[i]);
    }

    if (enc == 'H')
    {
        const DInt32 n = joined.GetDataLength();
        if (n <= 0 || (n & 1) != 0)
        {
            if (errOut) *errOut = "BBQr hex payload has odd length";
            return false;
        }
        for (DInt32 i = 0; i < n; i += 2)
        {
            const DInt32 hi = _HexVal(joined.GetStr()[i]);
            const DInt32 lo = _HexVal(joined.GetStr()[i + 1]);
            if (hi < 0 || lo < 0) return false;
            const DByte b = (DByte)((hi << 4) | lo);
            if (!outData.Append(&b, 1)) return false;
        }
    }
    else
    {
        if (!_DecodeBase32NoPad(joined.GetStr(), joined.GetDataLength(), outData))
        {
            if (errOut) *errOut = "BBQr Base32 decoding failed";
            return false;
        }
    }
    if (fileTypeOut) *fileTypeOut = ft;
    return outData.GetSize() > 0;
}

// ============================================================================
// 6. WIF 私钥解析 (供纸钱包 / 外部单私钥一键 Sweep 扫币)
// ============================================================================

DBool DBtcTools::InspectWifKey(DCStr wif, DBtcNetwork net, DBtcWifInfo& outInfo, DByte privKeyOut32[32])
{
    outInfo = DBtcWifInfo();
    if (!wif || !wif[0])
    {
        outInfo.message = "WIF private key is empty";
        return false;
    }
    DStringA cleaned(wif);
    cleaned.Trim();

    DByte sk[32];
    DByte ver = 0;
    DBool comp = true;
    const DBool ok = DBIP32::ParseWIF(cleaned.GetStr(), sk, &ver, &comp);
    cleaned.Zero();
    if (!ok || (ver != 0x80u && ver != 0xEFu))
    {
        DSecureZero(sk, sizeof(sk));
        outInfo.message = "WIF private key Base58Check checksum failed or invalid version byte";
        return false;
    }

    outInfo.isTestnet = (ver == 0xEFu);
    outInfo.compressed = comp;

    DByte pub64[DECP256K1_PUBKEY_SIZE];
    if (!DECP256K1::DerivePublicKey(sk, pub64))
    {
        DSecureZero(sk, sizeof(sk));
        outInfo.message = "WIF private key is outside valid secp256k1 range";
        return false;
    }

    const DBtcNetwork effNet =
        outInfo.isTestnet ? (DBtcAddress::IsTestNetwork(net) ? net : DBTC_NET_TESTNET4) : DBTC_NET_MAINNET;
    const DBool isTest = DBtcAddress::IsTestNetwork(effNet);

    if (comp)
    {
        DByte pub33[33], h160[20];
        DECP256K1::CompressPubKey(pub64, pub33);
        DRIPEMD160::Hash160(pub33, 33, h160);
        outInfo.p2wpkhAddress = DBtcAddress::ToBech32P2WPKHNet(h160, effNet);
        outInfo.p2shP2wpkhAddress = DBtcAddress::ToBase58NestedP2WPKH(h160, isTest);
        outInfo.p2pkhAddress = DBtcAddress::ToBase58P2PKH(h160, isTest);

        DByte twkSk[32], twkX[32];
        if (DBtcTx::DeriveTaprootOutputKey(sk, twkSk, twkX, NULL))
            outInfo.p2trAddress = DBtcAddress::ToBech32mP2TRNet(twkX, effNet);
        DSecureZero(twkSk, sizeof(twkSk));
    }
    else
    {
        DByte sec65[65], h160[20];
        if (DECP256K1::EncodeSEC1Uncompressed(pub64, sec65))
        {
            DRIPEMD160::Hash160(sec65, 65, h160);
            outInfo.p2pkhAddress = DBtcAddress::ToBase58P2PKH(h160, isTest);
        }
    }

    DSecureZero(pub64, sizeof(pub64));
    if (privKeyOut32) DStdLib::memcpy(privKeyOut32, sk, 32);
    DSecureZero(sk, sizeof(sk));
    outInfo.ok = !outInfo.p2pkhAddress.IsEmpty();
    return outInfo.ok;
}

// ============================================================================
// 7. BIP-85 确定性子助记词派生 (m/83696968'/39'/0'/{12|24}'/{index}')
// ============================================================================

DBool DBtcTools::DeriveBip85MnemonicFromMaster(const DByte masterPriv[32], const DByte masterChain[32],
                                               DInt32 wordCount, DUInt32 index, DStringA& outMnemonic, DStringA* errOut)
{
    outMnemonic.Zero();
    outMnemonic.Empty();
    if (errOut) errOut->Empty();
    if (!masterPriv || !masterChain || (wordCount != 12 && wordCount != 18 && wordCount != 24) || index >= 0x80000000U)
    {
        if (errOut) *errOut = "Invalid BIP-85 parameters (word count must be 12/18/24 and index < 2^31)";
        return false;
    }

    DChar path[64];
    DStdLib::snprintf(path, (DInt32)sizeof(path), "m/83696968'/39'/0'/%d'/%u'", wordCount, index);
    DByte childPriv[32], childChain[32];
    if (!DBIP32::DerivePrivByPath(masterPriv, masterChain, path, childPriv, childChain))
    {
        DSecureZero(childPriv, sizeof(childPriv));
        DSecureZero(childChain, sizeof(childChain));
        if (errOut) *errOut = "BIP-85 child path derivation failed";
        return false;
    }
    DSecureZero(childChain, sizeof(childChain));

    static const DByte kBip85Key[] = "bip-entropy-from-k";
    DByte entropy64[64];
    _HmacSha512(kBip85Key, 18, childPriv, 32, entropy64);
    DSecureZero(childPriv, sizeof(childPriv));

    const DInt32 entBytes = (wordCount == 12) ? 16 : (wordCount == 18 ? 24 : 32);
    const DBool ok = DBIP39::EntropyToMnemonic(entropy64, entBytes, outMnemonic);
    DSecureZero(entropy64, sizeof(entropy64));
    if (!ok && errOut) *errOut = "Failed to convert BIP-85 entropy to mnemonic";
    return ok;
}

DBool DBtcTools::DeriveBip85MnemonicFromSeed(const DByte seed64[64], DInt32 wordCount, DUInt32 index,
                                             DStringA& outMnemonic, DStringA* errOut)
{
    if (!seed64) return false;
    DByte mPriv[32], mChain[32];
    if (!DBIP32::MasterFromSeed(seed64, 64, mPriv, mChain))
    {
        if (errOut) *errOut = "Failed to derive BIP-32 master key from seed";
        return false;
    }
    const DBool ok = DeriveBip85MnemonicFromMaster(mPriv, mChain, wordCount, index, outMnemonic, errOut);
    DSecureZero(mPriv, sizeof(mPriv));
    DSecureZero(mChain, sizeof(mChain));
    return ok;
}

// ============================================================================
// 8. XRandom 多源物理熵增强 (OS CSPRNG + 物理熵 SHA-512 域分离混合)
// ============================================================================

DBool DBtcTools::MixExtraEntropy32(const DByte osEntropy32[32], const DByte* extraEntropy, DInt32 extraLen,
                                   DByte outMixed32[32])
{
    if (!osEntropy32 || !outMixed32) return false;
    if (extraLen < 0 || (extraLen > 0 && !extraEntropy)) return false;
    if (extraLen > 65536) extraLen = 65536;

    // 若未提供额外物理熵, 依然做一次域分离哈希? 不, 若 extraLen==0 直接拷贝 osEntropy32 保持标准兼容;
    // 若提供任意物理熵, 用 SHA-512(domain || osEntropy32 || lenLE4 || extraEntropy) 与 osEntropy32 混合,
    // 数学上保证只要 OS CSPRNG 或物理熵任一具备 256-bit 熵, 输出即具备不可区分随机性 (只增不降)。
    if (extraLen == 0)
    {
        DStdLib::memcpy(outMixed32, osEntropy32, 32);
        return true;
    }

    static const char kDomain[] = "BTCWitWallet-XRandom-v1";
    const DInt32 domLen = 19;
    const DUInt32 totalLen = (DUInt32)(domLen + 32 + 4 + extraLen);
    DBuffer msg(totalLen);
    if (msg.GetSize() != totalLen) return false;
    DByte* p = msg.GetBuf();
    DStdLib::memcpy(p, kDomain, (DSizeT)domLen);
    p += domLen;
    DStdLib::memcpy(p, osEntropy32, 32);
    p += 32;
    _PutU32LE(p, (DUInt32)extraLen);
    p += 4;
    DStdLib::memcpy(p, extraEntropy, (DSizeT)extraLen);

    DByte h64[64];
    DDigest::SHA512Span(msg.GetBuf(), (DSizeT)msg.GetSize(), h64);
    DSecureZero(msg.GetBuf(), msg.GetSize());
    for (DInt32 i = 0; i < 32; ++i)
        outMixed32[i] = (DByte)(h64[i] ^ h64[32 + i]);
    DSecureZero(h64, sizeof(h64));
    return true;
}

DBool DBtcTools::GenerateMnemonicWithXRandom(DInt32 wordCount, const DByte* extraEntropy, DInt32 extraLen,
                                             DStringA& outMnemonic, DStringA* errOut)
{
    outMnemonic.Zero();
    outMnemonic.Empty();
    if (errOut) errOut->Empty();
    if (wordCount != 12 && wordCount != 24)
    {
        if (errOut) *errOut = "Mnemonic word count must be 12 or 24";
        return false;
    }
    DByte osEnt[32], mixed[32];
    if (!DCSPRNG::GetBytes(osEnt, (DInt32)sizeof(osEnt)))
    {
        DSecureZero(osEnt, sizeof(osEnt));
        if (errOut) *errOut = "OS CSPRNG random byte generation failed";
        return false;
    }
    const DBool mixOk = MixExtraEntropy32(osEnt, extraEntropy, extraLen, mixed);
    DSecureZero(osEnt, sizeof(osEnt));
    if (!mixOk)
    {
        DSecureZero(mixed, sizeof(mixed));
        if (errOut) *errOut = "XRandom physical entropy mixing failed";
        return false;
    }
    const DInt32 entLen = (wordCount == 24) ? 32 : 16;
    const DBool ok = DBIP39::EntropyToMnemonic(mixed, entLen, outMnemonic);
    DSecureZero(mixed, sizeof(mixed));
    if (!ok && errOut) *errOut = "Failed to convert entropy to mnemonic";
    return ok;
}

// ============================================================================
// 9. BIP-38 密码加密纸钱包私钥 (6P..., Scrypt N=16384 r=8 p=8 + AES-256-ECB)
// ============================================================================

DBool DBtcTools::IsBip38EncryptedKey(DCStr str)
{
    if (!str) return false;
    DStringA s(str);
    s.Trim();
    if (s.GetDataLength() != 58) return false;
    return s.GetStr()[0] == '6' && s.GetStr()[1] == 'P';
}

DStringA DBtcTools::EncodeWif(const DByte privKey32[32], DBool compressed, DBool testnet)
{
    if (!privKey32) return DStringA();
    DByte raw[34];
    raw[0] = testnet ? 0xEFu : 0x80u;
    DStdLib::memcpy(raw + 1, privKey32, 32);
    DInt32 rawLen = 33;
    if (compressed)
    {
        raw[33] = 0x01u;
        rawLen = 34;
    }
    DStringA out = DBase58::EncodeCheck(raw, rawLen);
    DSecureZero(raw, sizeof(raw));
    return out;
}

static DBool _PrivKeyToMainnetP2pkhAddress(const DByte privKey32[32], DBool compressed, DStringA& addrOut)
{
    addrOut.Empty();
    DByte pub64[64];
    if (!DECP256K1::DerivePublicKey(privKey32, pub64))
    {
        DSecureZero(pub64, sizeof(pub64));
        return false;
    }
    DByte h160[20];
    DBool ok = false;
    if (compressed)
    {
        DByte pub33[33];
        DECP256K1::CompressPubKey(pub64, pub33);
        DRIPEMD160::Hash160(pub33, 33, h160);
        ok = true;
    }
    else
    {
        DByte sec65[65];
        if (DECP256K1::EncodeSEC1Uncompressed(pub64, sec65))
        {
            DRIPEMD160::Hash160(sec65, 65, h160);
            ok = true;
        }
    }
    DSecureZero(pub64, sizeof(pub64));
    if (!ok) return false;
    addrOut = DBtcAddress::ToBase58P2PKH(h160, false);
    return !addrOut.IsEmpty();
}

static DVoid _Sha256d(const DByte* data, DSizeT len, DByte out32[32])
{
    DByte h1[32];
    DDigest::SHA256Span(data, len, h1);
    DDigest::SHA256Span(h1, 32, out32);
}

DBool DBtcTools::EncryptBip38(const DByte privKey32[32], DBool compressed, DCStr passphrase, DStringA& outBip38,
                              DStringA* errOut)
{
    outBip38.Empty();
    if (errOut) errOut->Empty();
    if (!privKey32 || !passphrase || !passphrase[0])
    {
        if (errOut) *errOut = "BIP-38 encryption requires a valid private key and non-empty passphrase";
        return false;
    }
    DStringA p2pkhAddr;
    if (!_PrivKeyToMainnetP2pkhAddress(privKey32, compressed, p2pkhAddr))
    {
        if (errOut) *errOut = "Invalid private key; cannot derive BIP-38 verification address";
        return false;
    }
    DByte addrHash32[32];
    _Sha256d((const DByte*)p2pkhAddr.GetStr(), (DSizeT)p2pkhAddr.GetDataLength(), addrHash32);
    const DByte* addrHash4 = addrHash32;

    DByte derived[64];
    const DInt32 passLen = (DInt32)DStdLib::strlen(passphrase);
    if (!DScrypt::Derive((const DByte*)passphrase, passLen, addrHash4, 4, 16384u, 8u, 8u, derived, 64))
    {
        DSecureZero(derived, sizeof(derived));
        if (errOut) *errOut = "BIP-38 Scrypt key derivation failed";
        return false;
    }

    DByte b1[16], b2[16], enc1[16], enc2[16];
    for (DInt32 i = 0; i < 16; ++i)
    {
        b1[i] = (DByte)(privKey32[i] ^ derived[i]);
        b2[i] = (DByte)(privKey32[16 + i] ^ derived[16 + i]);
    }

    DSymCrypt::AESKey aes;
    if (!aes.InitEncrypt(derived + 32, 32))
    {
        DSecureZero(derived, sizeof(derived));
        DSecureZero(b1, sizeof(b1));
        DSecureZero(b2, sizeof(b2));
        if (errOut) *errOut = "BIP-38 AES-256 initialization failed";
        return false;
    }
    aes.EncryptBlock(b1, enc1);
    aes.EncryptBlock(b2, enc2);
    DSecureZero(derived, sizeof(derived));
    DSecureZero(b1, sizeof(b1));
    DSecureZero(b2, sizeof(b2));

    DByte payload[39];
    payload[0] = 0x01u;
    payload[1] = 0x42u;
    payload[2] = compressed ? 0xE0u : 0xC0u;
    DStdLib::memcpy(payload + 3, addrHash4, 4);
    DStdLib::memcpy(payload + 7, enc1, 16);
    DStdLib::memcpy(payload + 23, enc2, 16);
    outBip38 = DBase58::EncodeCheck(payload, 39);
    DSecureZero(payload, sizeof(payload));
    return !outBip38.IsEmpty();
}

// 256 位标量乘法 mod secp256k1 阶 n (用于 BIP-38 0x01 0x43 EC-Multiplied 解密)
static DBool _ScalarMulModN(const DByte aBE[32], const DByte bBE[32], DByte outBE[32])
{
    static const DUInt32 kN[8] = { 0xD0364141u, 0xBFD25E8Cu, 0xAF48A03Bu, 0xBAAEDCE6u,
                                   0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };
    auto loadLE = [](const DByte be[32], DUInt32 w[8])
    {
        for (DInt32 i = 0; i < 8; ++i)
        {
            const DInt32 o = (7 - i) * 4;
            w[i] = ((DUInt32)be[o] << 24) | ((DUInt32)be[o + 1] << 16) | ((DUInt32)be[o + 2] << 8) | (DUInt32)be[o + 3];
        }
    };
    auto cmpGE = [](const DUInt32 x[8], const DUInt32 y[8]) -> DBool
    {
        for (DInt32 i = 7; i >= 0; --i)
        {
            if (x[i] != y[i]) return x[i] > y[i];
        }
        return true;
    };
    auto subN = [](DUInt32 x[8])
    {
        DUInt64 borrow = 0;
        for (DInt32 i = 0; i < 8; ++i)
        {
            const DUInt64 xi = x[i];
            const DUInt64 yi = (DUInt64)kN[i] + borrow;
            borrow = (xi < yi) ? 1ULL : 0ULL;
            x[i] = (DUInt32)(xi - yi);
        }
    };
    auto addModN = [&](DUInt32 acc[8], const DUInt32 v[8])
    {
        DUInt64 carry = 0;
        for (DInt32 i = 0; i < 8; ++i)
        {
            const DUInt64 s = (DUInt64)acc[i] + (DUInt64)v[i] + carry;
            acc[i] = (DUInt32)(s & 0xFFFFFFFFULL);
            carry = s >> 32;
        }
        if (carry || cmpGE(acc, kN)) subN(acc);
    };

    DUInt32 a[8], b[8], res[8];
    loadLE(aBE, a);
    loadLE(bBE, b);
    while (cmpGE(a, kN))
        subN(a);
    while (cmpGE(b, kN))
        subN(b);
    DStdLib::memset(res, 0, sizeof(res));

    // 双倍-加法按 MSB -> LSB 遍历 256 位 (时间常量化：每步执行一次加或加零)
    DUInt32 zeroW[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    for (DInt32 i = 7; i >= 0; --i)
    {
        for (DInt32 bit = 31; bit >= 0; --bit)
        {
            addModN(res, res);
            if (((b[i] >> bit) & 1u) != 0u)
                addModN(res, a);
            else
                addModN(res, zeroW);
        }
    }

    DBool isZero = true;
    for (DInt32 i = 0; i < 8; ++i)
    {
        if (res[i] != 0u) isZero = false;
        const DInt32 o = (7 - i) * 4;
        outBE[o] = (DByte)((res[i] >> 24) & 0xFFu);
        outBE[o + 1] = (DByte)((res[i] >> 16) & 0xFFu);
        outBE[o + 2] = (DByte)((res[i] >> 8) & 0xFFu);
        outBE[o + 3] = (DByte)(res[i] & 0xFFu);
    }
    DSecureZero(a, sizeof(a));
    DSecureZero(b, sizeof(b));
    DSecureZero(res, sizeof(res));
    return !isZero;
}

DBool DBtcTools::DecryptBip38(DCStr bip38Str, DCStr passphrase, DBtcNetwork net, DBtcWifInfo& outInfo,
                              DByte privKeyOut32[32], DStringA* errOut)
{
    outInfo = DBtcWifInfo();
    if (errOut) errOut->Empty();
    if (!bip38Str || !bip38Str[0] || !passphrase || !passphrase[0])
    {
        if (errOut) *errOut = "Provide a 6P... BIP-38 ciphertext and decryption passphrase";
        outInfo.message = "Provide a 6P... BIP-38 ciphertext and decryption passphrase";
        return false;
    }
    DStringA s(bip38Str);
    s.Trim();
    DBuffer raw = DBase58::DecodeCheck(s.GetStr());
    if (raw.GetSize() != 39u)
    {
        if (errOut) *errOut = "BIP-38 Base58Check checksum failed or length is not 39 bytes";
        outInfo.message = "Invalid BIP-38 format or checksum";
        return false;
    }
    const DByte* p = raw.GetBuf();
    if (p[0] != 0x01u || (p[1] != 0x42u && p[1] != 0x43u))
    {
        if (errOut) *errOut = "Invalid BIP-38 encrypted private key header";
        outInfo.message = "Not a valid BIP-38 encrypted private key";
        return false;
    }

    const DByte flag = p[2];
    const DBool compressed = (flag & 0x20u) != 0;
    const DByte* addrHash4 = p + 3;
    const DInt32 passLen = (DInt32)DStdLib::strlen(passphrase);
    DByte sk[32];
    DStdLib::memset(sk, 0, sizeof(sk));

    if (p[1] == 0x43u)
    {
        // BIP-38 §EC-Multiplied 模式 (0x01 0x43, 兼容带/不带 Lot & Sequence 两种变体)
        const DBool hasLotSeq = (flag & 0x04u) != 0;
        const DByte* ownerEntropy = p + 7;   // 8 字节
        const DByte* encPart1Head = p + 15;  // 8 字节
        const DByte* encPart2 = p + 23;      // 16 字节
        const DInt32 saltLen = hasLotSeq ? 4 : 8;

        DByte prefactor[32], passfactor[32];
        if (!DScrypt::Derive((const DByte*)passphrase, passLen, ownerEntropy, saltLen, 16384u, 8u, 8u, prefactor, 32))
        {
            DSecureZero(prefactor, sizeof(prefactor));
            if (errOut) *errOut = "BIP-38 EC-Multiply Scrypt derivation failed";
            outInfo.message = "BIP-38 EC-Multiply derivation failed";
            return false;
        }
        if (hasLotSeq)
        {
            DByte cat[40];
            DStdLib::memcpy(cat, prefactor, 32);
            DStdLib::memcpy(cat + 32, ownerEntropy, 8);
            _Sha256d(cat, 40, passfactor);
            DSecureZero(cat, sizeof(cat));
        }
        else
        {
            DStdLib::memcpy(passfactor, prefactor, 32);
        }
        DSecureZero(prefactor, sizeof(prefactor));

        DByte pub64[64], passpoint[33];
        if (!DECP256K1::DerivePublicKey(passfactor, pub64))
        {
            DSecureZero(passfactor, sizeof(passfactor));
            if (errOut) *errOut = "BIP-38 EC-Multiply passpoint derivation failed";
            outInfo.message = "Invalid BIP-38 passpoint";
            return false;
        }
        DECP256K1::CompressPubKey(pub64, passpoint);
        DSecureZero(pub64, sizeof(pub64));

        DByte salt2[12];
        DStdLib::memcpy(salt2, addrHash4, 4);
        DStdLib::memcpy(salt2 + 4, ownerEntropy, 8);
        DByte derived[64];
        const DBool sc2Ok = DScrypt::Derive(passpoint, 33, salt2, 12, 1024u, 1u, 1u, derived, 64);
        DSecureZero(passpoint, sizeof(passpoint));
        if (!sc2Ok)
        {
            DSecureZero(passfactor, sizeof(passfactor));
            DSecureZero(derived, sizeof(derived));
            if (errOut) *errOut = "BIP-38 secondary Scrypt derivation failed";
            outInfo.message = "BIP-38 secondary Scrypt derivation failed";
            return false;
        }

        DSymCrypt::AESKey aes;
        if (!aes.InitDecrypt(derived + 32, 32))
        {
            DSecureZero(passfactor, sizeof(passfactor));
            DSecureZero(derived, sizeof(derived));
            if (errOut) *errOut = "BIP-38 AES-256 initialization failed";
            outInfo.message = "BIP-38 AES-256 initialization failed";
            return false;
        }

        DByte dec2[16], part2Out[16], encPart1Full[16], dec1[16], seedb[24], factorb[32];
        aes.DecryptBlock(encPart2, dec2);
        for (DInt32 i = 0; i < 16; ++i)
            part2Out[i] = (DByte)(dec2[i] ^ derived[16 + i]);
        DStdLib::memcpy(encPart1Full, encPart1Head, 8);
        DStdLib::memcpy(encPart1Full + 8, part2Out, 8);
        aes.DecryptBlock(encPart1Full, dec1);
        for (DInt32 i = 0; i < 16; ++i)
            seedb[i] = (DByte)(dec1[i] ^ derived[i]);
        DStdLib::memcpy(seedb + 16, part2Out + 8, 8);

        _Sha256d(seedb, 24, factorb);
        const DBool mulOk = _ScalarMulModN(passfactor, factorb, sk);
        DSecureZero(passfactor, sizeof(passfactor));
        DSecureZero(derived, sizeof(derived));
        DSecureZero(dec2, sizeof(dec2));
        DSecureZero(part2Out, sizeof(part2Out));
        DSecureZero(encPart1Full, sizeof(encPart1Full));
        DSecureZero(dec1, sizeof(dec1));
        DSecureZero(seedb, sizeof(seedb));
        DSecureZero(factorb, sizeof(factorb));
        if (!mulOk)
        {
            DSecureZero(sk, sizeof(sk));
            if (errOut) *errOut = "Invalid BIP-38 EC-Multiply scalar product";
            outInfo.message = "BIP-38 decryption failed";
            return false;
        }
    }
    else
    {
        if ((flag & 0xC0u) != 0xC0u)
        {
            if (errOut) *errOut = "Invalid BIP-38 flag byte";
            outInfo.message = "Invalid BIP-38 flag byte";
            return false;
        }

        DByte derived[64];
        if (!DScrypt::Derive((const DByte*)passphrase, passLen, addrHash4, 4, 16384u, 8u, 8u, derived, 64))
        {
            DSecureZero(derived, sizeof(derived));
            if (errOut) *errOut = "BIP-38 Scrypt derivation failed";
            outInfo.message = "BIP-38 Scrypt derivation failed";
            return false;
        }

        DSymCrypt::AESKey aes;
        if (!aes.InitDecrypt(derived + 32, 32))
        {
            DSecureZero(derived, sizeof(derived));
            if (errOut) *errOut = "BIP-38 AES-256 initialization failed";
            outInfo.message = "BIP-38 AES-256 initialization failed";
            return false;
        }

        DByte dec1[16], dec2[16];
        aes.DecryptBlock(p + 7, dec1);
        aes.DecryptBlock(p + 23, dec2);
        for (DInt32 i = 0; i < 16; ++i)
        {
            sk[i] = (DByte)(dec1[i] ^ derived[i]);
            sk[16 + i] = (DByte)(dec2[i] ^ derived[16 + i]);
        }
        DSecureZero(derived, sizeof(derived));
        DSecureZero(dec1, sizeof(dec1));
        DSecureZero(dec2, sizeof(dec2));
    }

    // 严格核验 addressHash (常量时间 4 字节比较, 防止错口令静默产出错误私钥!)
    DStringA chkAddr;
    DByte chkHash[32];
    DBool hashMatch = false;
    if (_PrivKeyToMainnetP2pkhAddress(sk, compressed, chkAddr))
    {
        _Sha256d((const DByte*)chkAddr.GetStr(), (DSizeT)chkAddr.GetDataLength(), chkHash);
        DByte diff = 0;
        for (DInt32 i = 0; i < 4; ++i)
            diff |= (DByte)(chkHash[i] ^ addrHash4[i]);
        hashMatch = (diff == 0);
    }
    if (!hashMatch)
    {
        DSecureZero(sk, sizeof(sk));
        if (errOut) *errOut = "Wrong BIP-38 passphrase or corrupted ciphertext (address checksum mismatch)";
        outInfo.message = "Wrong BIP-38 passphrase or corrupted ciphertext";
        return false;
    }

    // 复用 WIF 检查逻辑填充全部 4 类地址
    DStringA tmpWif = EncodeWif(sk, compressed, DBtcAddress::IsTestNetwork(net));
    const DBool ok = InspectWifKey(tmpWif.GetStr(), net, outInfo, privKeyOut32);
    tmpWif.Zero();
    DSecureZero(sk, sizeof(sk));
    if (!ok && errOut) *errOut = outInfo.message;
    return ok;
}

// ============================================================================
// 10. BC-UR 2.0 动画二维码编解码 (BCR-2020-005 / 010 / 012)
// ============================================================================

namespace
{
static const char kBytewordsMin512[] =
    "aeadaoaxaaahamatayasbkbdbnbtbabs"
    "bebybgbwbbbzcmchcscfcycwcecackct"
    "cxclcpcndkdadsdidedtdrdndwdpdmdl"
    "dyeheyeoeeecenemetesftfrfnfsfmfh"
    "fzfpfwfxfyfefgflfdgagegrgsgtglgw"
    "gdgygmgughgohfhghdhkhthphhhlhyhe"
    "hnhsidiaieihiyioisinimjejzjnjtjl"
    "jojsjpjkjykpkoktkskkknkgkekikblb"
    "lalylflslrlplnltloldlelulklgmnmy"
    "mhmemomumwmdmtmsmknlnyndnsntnnne"
    "nboyoeotoxonolospdptpkpypspmplpe"
    "pfpaprqdqzrerprlrorhrdrkrfryrnrs"
    "rtsesasrssskswstspsosgsbsfsntotk"
    "titttdtetytltbtstptatnuyuoutueur"
    "vtvyvovlvevwvavdvswlwdwmwpwewyws"
    "wtwnwzwfwkykynylyaytzszoztzczezm";

static DInt32 _BytewordsMinLookup(char c0, char c1)
{
    if (c0 >= 'A' && c0 <= 'Z') c0 = (char)(c0 - 'A' + 'a');
    if (c1 >= 'A' && c1 <= 'Z') c1 = (char)(c1 - 'A' + 'a');
    for (DInt32 i = 0; i < 256; ++i)
    {
        if (kBytewordsMin512[i * 2] == c0 && kBytewordsMin512[i * 2 + 1] == c1) return i;
    }
    return -1;
}

static DStringA _EncodeBytewordsMinWithCrc(const DByte* data, DInt32 len, DBool upper)
{
    DStringA out;
    if (!data || len < 0) return out;
    const DUInt32 crc = DChecksum::CRC32(data, (DSizeT)len);
    DByte crcBe[4] = { (DByte)((crc >> 24) & 0xFFu), (DByte)((crc >> 16) & 0xFFu), (DByte)((crc >> 8) & 0xFFu),
                       (DByte)(crc & 0xFFu) };
    auto emitByte = [&](DByte b)
    {
        char pair[3] = { kBytewordsMin512[(DInt32)b * 2], kBytewordsMin512[(DInt32)b * 2 + 1], 0 };
        if (upper)
        {
            if (pair[0] >= 'a' && pair[0] <= 'z') pair[0] = (char)(pair[0] - 'a' + 'A');
            if (pair[1] >= 'a' && pair[1] <= 'z') pair[1] = (char)(pair[1] - 'a' + 'A');
        }
        out.Append(pair);
    };
    for (DInt32 i = 0; i < len; ++i)
        emitByte(data[i]);
    for (DInt32 i = 0; i < 4; ++i)
        emitByte(crcBe[i]);
    return out;
}

static DBool _DecodeBytewordsMinWithCrc(DCStr text, DInt32 textLen, DBuffer& outBytes)
{
    outBytes = DBuffer();
    if (!text || textLen < 8 || (textLen & 1) != 0) return false;
    const DInt32 byteCount = textLen / 2;
    if (byteCount < 4 || byteCount > 256 * 1024) return false;
    DBuffer tmp((DUInt32)byteCount);
    if (tmp.GetSize() != (DUInt32)byteCount) return false;
    for (DInt32 i = 0; i < byteCount; ++i)
    {
        const DInt32 v = _BytewordsMinLookup(text[i * 2], text[i * 2 + 1]);
        if (v < 0) return false;
        tmp.GetBuf()[i] = (DByte)v;
    }
    const DInt32 payloadLen = byteCount - 4;
    const DByte* p = tmp.GetBuf();
    const DUInt32 gotCrc = ((DUInt32)p[payloadLen] << 24) | ((DUInt32)p[payloadLen + 1] << 16) |
                           ((DUInt32)p[payloadLen + 2] << 8) | (DUInt32)p[payloadLen + 3];
    const DUInt32 expCrc = DChecksum::CRC32(p, (DSizeT)payloadLen);
    if (gotCrc != expCrc) return false;
    if (payloadLen > 0)
    {
        if (!outBytes.Append(p, (DUInt32)payloadLen)) return false;
    }
    return true;
}

static DBool _CborAppendUint(DBuffer& out, DByte majorType, DUInt64 val)
{
    const DByte hi = (DByte)(majorType << 5);
    if (val < 24ULL)
    {
        DByte b = (DByte)(hi | (DByte)val);
        return out.Append(&b, 1u);
    }
    if (val <= 0xFFULL)
    {
        DByte b[2] = { (DByte)(hi | 24u), (DByte)val };
        return out.Append(b, 2u);
    }
    if (val <= 0xFFFFULL)
    {
        DByte b[3] = { (DByte)(hi | 25u), (DByte)(val >> 8), (DByte)val };
        return out.Append(b, 3u);
    }
    if (val <= 0xFFFFFFFFULL)
    {
        DByte b[5] = { (DByte)(hi | 26u), (DByte)(val >> 24), (DByte)(val >> 16), (DByte)(val >> 8), (DByte)val };
        return out.Append(b, 5u);
    }
    DByte b[9];
    b[0] = (DByte)(hi | 27u);
    for (DInt32 i = 0; i < 8; ++i)
        b[1 + i] = (DByte)(val >> ((7 - i) * 8));
    return out.Append(b, 9u);
}

static DBool _CborReadHeader(const DByte* buf, DInt32 len, DInt32& pos, DByte& majorOut, DUInt64& valOut)
{
    if (pos >= len) return false;
    const DByte init = buf[pos++];
    majorOut = (DByte)(init >> 5);
    const DByte ai = (DByte)(init & 0x1Fu);
    if (ai < 24u)
    {
        valOut = ai;
        return true;
    }
    if (ai == 24u)
    {
        if (pos + 1 > len) return false;
        valOut = buf[pos++];
        return true;
    }
    if (ai == 25u)
    {
        if (pos + 2 > len) return false;
        valOut = ((DUInt64)buf[pos] << 8) | (DUInt64)buf[pos + 1];
        pos += 2;
        return true;
    }
    if (ai == 26u)
    {
        if (pos + 4 > len) return false;
        valOut = ((DUInt64)buf[pos] << 24) | ((DUInt64)buf[pos + 1] << 16) | ((DUInt64)buf[pos + 2] << 8) |
                 (DUInt64)buf[pos + 3];
        pos += 4;
        return true;
    }
    if (ai == 27u)
    {
        if (pos + 8 > len) return false;
        DUInt64 v = 0;
        for (DInt32 i = 0; i < 8; ++i)
            v = (v << 8) | (DUInt64)buf[pos + i];
        pos += 8;
        valOut = v;
        return true;
    }
    return false;
}

static DBool _CborWrapBytes(const DByte* data, DInt32 len, DBuffer& cborOut)
{
    cborOut = DBuffer();
    if (!data || len < 0) return false;
    if (!_CborAppendUint(cborOut, 2u, (DUInt64)len)) return false;
    if (len > 0 && !cborOut.Append(data, (DUInt32)len)) return false;
    return true;
}

static DBool _CborUnwrapBytes(const DByte* cbor, DInt32 len, DBuffer& outData)
{
    outData = DBuffer();
    DInt32 pos = 0;
    DByte major = 0;
    DUInt64 bLen = 0;
    if (!_CborReadHeader(cbor, len, pos, major, bLen) || major != 2u) return false;
    if (bLen > (DUInt64)(len - pos)) return false;
    if (bLen > 0 && !outData.Append(cbor + pos, (DUInt32)bLen)) return false;
    return (pos + (DInt32)bLen == len);
}
}  // namespace

// ── BCR-2020-012 BC-UR 2.0 喷泉码 (Luby Transform: xoshiro256** + Vose Alias 1/k + GF(2) 高斯消元) ──
namespace
{
struct _Xoshiro256SS
{
    DUInt64 s[4];

    static DUInt64 _Rotl(DUInt64 x, DInt32 k)
    {
        return (x << k) | (x >> (64 - k));
    }

    DVoid SeedFrom(DUInt32 seqNum, DUInt32 checksum)
    {
        DByte seedIn[8];
        seedIn[0] = (DByte)((seqNum >> 24) & 0xFFu);
        seedIn[1] = (DByte)((seqNum >> 16) & 0xFFu);
        seedIn[2] = (DByte)((seqNum >> 8) & 0xFFu);
        seedIn[3] = (DByte)(seqNum & 0xFFu);
        seedIn[4] = (DByte)((checksum >> 24) & 0xFFu);
        seedIn[5] = (DByte)((checksum >> 16) & 0xFFu);
        seedIn[6] = (DByte)((checksum >> 8) & 0xFFu);
        seedIn[7] = (DByte)(checksum & 0xFFu);
        DByte h[32];
        DDigest::SHA256Span(seedIn, 8u, h);
        for (DInt32 i = 0; i < 4; ++i)
        {
            DUInt64 v = 0;
            for (DInt32 b = 0; b < 8; ++b)
                v = (v << 8) | (DUInt64)h[i * 8 + b];
            s[i] = v;
        }
    }

    DUInt64 NextU64()
    {
        const DUInt64 res = _Rotl(s[1] * 5ULL, 7) * 9ULL;
        const DUInt64 t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = _Rotl(s[3], 45);
        return res;
    }

    double NextDouble()
    {
        return (double)NextU64() / 18446744073709551615.0;
    }

    DInt32 NextInt(DInt32 low, DInt32 high)
    {
        if (high <= low) return low;
        const double span = (double)(high - low + 1);
        DInt32 v = low + (DInt32)(NextDouble() * span);
        if (v < low) v = low;
        if (v > high) v = high;
        return v;
    }
};

struct _UrMask128
{
    DUInt64 lo;
    DUInt64 hi;

    _UrMask128() : lo(0ULL), hi(0ULL) {}
    DVoid SetBit(DInt32 i)
    {
        if (i < 64)
            lo |= (1ULL << i);
        else if (i < 128)
            hi |= (1ULL << (i - 64));
    }
    DBool TestBit(DInt32 i) const
    {
        if (i < 64) return ((lo >> i) & 1ULL) != 0ULL;
        if (i < 128) return ((hi >> (i - 64)) & 1ULL) != 0ULL;
        return false;
    }
    DVoid XorWith(const _UrMask128& o)
    {
        lo ^= o.lo;
        hi ^= o.hi;
    }
    DBool IsZero() const
    {
        return lo == 0ULL && hi == 0ULL;
    }
    DInt32 PopCount() const
    {
        DInt32 c = 0;
        DUInt64 a = lo, b = hi;
        while (a)
        {
            a &= (a - 1ULL);
            ++c;
        }
        while (b)
        {
            b &= (b - 1ULL);
            ++c;
        }
        return c;
    }
    DInt32 FirstBit() const
    {
        for (DInt32 i = 0; i < 64; ++i)
        {
            if (((lo >> i) & 1ULL) != 0ULL) return i;
        }
        for (DInt32 i = 0; i < 64; ++i)
        {
            if (((hi >> i) & 1ULL) != 0ULL) return 64 + i;
        }
        return -1;
    }
};

// BCR-2020-012 精确 choose_fragments(seqNum, seqLen, checksum) (与 Keystone/SeedSigner/Passport/Sparrow 逐位一致)
static _UrMask128 _BcUrChooseFragments(DUInt32 seqNum, DUInt32 seqLen, DUInt32 checksum)
{
    _UrMask128 mask;
    if (seqLen == 0u || seqLen > (DUInt32)DBTC_BBQR_MAX_PARTS) return mask;
    if (seqNum >= 1u && seqNum <= seqLen)
    {
        mask.SetBit((DInt32)(seqNum - 1u));
        return mask;
    }

    _Xoshiro256SS rng;
    rng.SeedFrom(seqNum, checksum);

    // 1. Vose Alias 采样器 (权重 w[i] = 1/(i+1), i = 0..seqLen-1)
    const DInt32 n = (DInt32)seqLen;
    double probs[DBTC_BBQR_MAX_PARTS];
    double P[DBTC_BBQR_MAX_PARTS];
    DInt32 A[DBTC_BBQR_MAX_PARTS];
    DInt32 S[DBTC_BBQR_MAX_PARTS];
    DInt32 L[DBTC_BBQR_MAX_PARTS];
    DInt32 sCnt = 0, lCnt = 0;
    double sum = 0.0;
    for (DInt32 i = 0; i < n; ++i)
    {
        probs[i] = 1.0 / (double)(i + 1);
        sum += probs[i];
        P[i] = 0.0;
        A[i] = 0;
    }
    for (DInt32 i = 0; i < n; ++i)
    {
        probs[i] = (probs[i] / sum) * (double)n;
        if (probs[i] < 1.0)
            S[sCnt++] = i;
        else
            L[lCnt++] = i;
    }
    while (sCnt > 0 && lCnt > 0)
    {
        const DInt32 a = S[--sCnt];
        const DInt32 g = L[--lCnt];
        P[a] = probs[a];
        A[a] = g;
        probs[g] = (probs[g] + probs[a]) - 1.0;
        if (probs[g] < 1.0)
            S[sCnt++] = g;
        else
            L[lCnt++] = g;
    }
    while (lCnt > 0)
        P[L[--lCnt]] = 1.0;
    while (sCnt > 0)
        P[S[--sCnt]] = 1.0;

    const double r1 = rng.NextDouble();
    const double r2 = rng.NextDouble();
    DInt32 idx = (DInt32)(r1 * (double)n);
    if (idx < 0) idx = 0;
    if (idx >= n) idx = n - 1;
    const DInt32 degree = ((r2 < P[idx]) ? idx : A[idx]) + 1;

    // 2. Blockchain Commons shuffled() 确定性抽取 degree 个不重复分片下标
    DInt32 rem[DBTC_BBQR_MAX_PARTS];
    for (DInt32 i = 0; i < n; ++i)
        rem[i] = i;
    DInt32 remLen = n;
    for (DInt32 k = 0; k < degree && remLen > 0; ++k)
    {
        const DInt32 pick = rng.NextInt(0, remLen - 1);
        mask.SetBit(rem[pick]);
        for (DInt32 j = pick; j + 1 < remLen; ++j)
            rem[j] = rem[j + 1];
        --remLen;
    }
    return mask;
}
}  // namespace

DBool DBtcTools::EncodeBcUrFountain(DCStr urType, const DByte* data, DInt32 len, DInt32 maxFragmentBytes,
                                    DInt32 extraFountainParts, DStringA* outParts, DInt32 maxParts,
                                    DInt32& partCountOut, DStringA* errOut)
{
    partCountOut = 0;
    if (errOut) errOut->Empty();
    if (!urType || !urType[0] || !data || len <= 0 || !outParts || maxParts <= 0)
    {
        if (errOut) *errOut = "Invalid BC-UR encoding parameters";
        return false;
    }
    if (maxFragmentBytes < 20) maxFragmentBytes = 20;
    if (maxFragmentBytes > 240) maxFragmentBytes = 240;
    if (extraFountainParts < 0) extraFountainParts = 0;

    DStringA typeUpper;
    for (DCStr p = urType; *p != 0; ++p)
    {
        char c = *p;
        if (c >= 'a' && c <= 'z')
            c = (char)(c - 'a' + 'A');
        else if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'))
        {
            if (errOut) *errOut = "BC-UR type name contains illegal characters";
            return false;
        }
        char ch[2] = { c, 0 };
        typeUpper.Append(ch);
    }

    DBuffer cbor;
    if (!_CborWrapBytes(data, len, cbor))
    {
        if (errOut) *errOut = "CBOR wrapping failed";
        return false;
    }

    const DInt32 cborLen = (DInt32)cbor.GetSize();
    if (cborLen <= maxFragmentBytes && extraFountainParts == 0)
    {
        DStringA part("UR:");
        part.Append(typeUpper);
        part.Append("/");
        part.Append(_EncodeBytewordsMinWithCrc(cbor.GetBuf(), cborLen, true));
        outParts[0] = part;
        partCountOut = 1;
        return true;
    }

    const DInt32 seqLen = (cborLen + maxFragmentBytes - 1) / maxFragmentBytes;
    const DInt32 totalOut = seqLen + extraFountainParts;
    if (seqLen <= 0 || seqLen > DBTC_BBQR_MAX_PARTS || totalOut > maxParts)
    {
        if (errOut) *errOut = "BC-UR part count exceeds limit";
        return false;
    }
    const DInt32 fragLen = (cborLen + seqLen - 1) / seqLen;
    const DUInt32 fullCrc = DChecksum::CRC32(cbor.GetBuf(), (DSizeT)cborLen);

    DBuffer frag((DUInt32)fragLen);
    if (frag.GetSize() != (DUInt32)fragLen)
    {
        if (errOut) *errOut = "Out of memory";
        return false;
    }

    for (DInt32 i = 0; i < totalOut; ++i)
    {
        const DUInt32 seqNum = (DUInt32)(i + 1);
        DStdLib::memset(frag.GetBuf(), 0, (DSizeT)fragLen);
        const _UrMask128 mask = _BcUrChooseFragments(seqNum, (DUInt32)seqLen, fullCrc);
        for (DInt32 f = 0; f < seqLen; ++f)
        {
            if (!mask.TestBit(f)) continue;
            const DInt32 off = f * fragLen;
            const DInt32 take = (off + fragLen <= cborLen) ? fragLen : (cborLen > off ? cborLen - off : 0);
            for (DInt32 b = 0; b < take; ++b)
                frag.GetBuf()[b] ^= cbor.GetBuf()[off + b];
        }

        DBuffer partCbor;
        DByte arr5 = 0x85u;
        if (!partCbor.Append(&arr5, 1u) || !_CborAppendUint(partCbor, 0u, (DUInt64)seqNum) ||
            !_CborAppendUint(partCbor, 0u, (DUInt64)seqLen) || !_CborAppendUint(partCbor, 0u, (DUInt64)cborLen) ||
            !_CborAppendUint(partCbor, 0u, (DUInt64)fullCrc) || !_CborAppendUint(partCbor, 2u, (DUInt64)fragLen) ||
            !partCbor.Append(frag.GetBuf(), (DUInt32)fragLen))
        {
            if (errOut) *errOut = "Failed to build BC-UR part CBOR";
            return false;
        }

        DChar hdr[64];
        DStdLib::snprintf(hdr, (DInt32)sizeof(hdr), "UR:%s/%u-%d/", typeUpper.GetStr(), seqNum, seqLen);
        DStringA ur(hdr);
        ur.Append(_EncodeBytewordsMinWithCrc(partCbor.GetBuf(), (DInt32)partCbor.GetSize(), true));
        outParts[i] = ur;
    }
    partCountOut = totalOut;
    return true;
}

DBool DBtcTools::EncodeBcUr(DCStr urType, const DByte* data, DInt32 len, DInt32 maxFragmentBytes, DStringA* outParts,
                            DInt32 maxParts, DInt32& partCountOut, DStringA* errOut)
{
    return EncodeBcUrFountain(urType, data, len, maxFragmentBytes, 0, outParts, maxParts, partCountOut, errOut);
}

DBool DBtcTools::DecodeBcUr(const DStringA* parts, DInt32 partCount, DBuffer& outData, DStringA* urTypeOut,
                            DStringA* errOut)
{
    outData = DBuffer();
    if (urTypeOut) urTypeOut->Empty();
    if (errOut) errOut->Empty();
    if (!parts || partCount <= 0)
    {
        if (errOut) *errOut = "No BC-UR QR frames provided";
        return false;
    }

    DStringA expectedType;
    DUInt32 expectedSeqLen = 0;
    DUInt32 expectedMsgLen = 0;
    DUInt32 expectedCrc = 0;
    DInt32 expectedFragLen = 0;

    // 增量 GF(2) 高斯消元表：pivotRows[col] 保存主元为 col 的规范化方程 (mask, data)
    DBuffer* pivotData = ::new (DNewNothrow) DBuffer[DBTC_BBQR_MAX_PARTS];
    _UrMask128* pivotMask = ::new (DNewNothrow) _UrMask128[DBTC_BBQR_MAX_PARTS];
    DBool hasPivot[DBTC_BBQR_MAX_PARTS];
    DStdLib::memset(hasPivot, 0, sizeof(hasPivot));
    if (!pivotData || !pivotMask)
    {
        delete[] pivotData;
        delete[] pivotMask;
        if (errOut) *errOut = "Out of memory";
        return false;
    }

    for (DInt32 i = 0; i < partCount; ++i)
    {
        DStringA line = parts[i];
        line.Trim();
        if (line.GetDataLength() < 12) continue;
        DCStr s = line.GetStr();
        if (!((s[0] == 'u' || s[0] == 'U') && (s[1] == 'r' || s[1] == 'R') && s[2] == ':'))
        {
            delete[] pivotData;
            delete[] pivotMask;
            if (errOut) *errOut = "Invalid BC-UR prefix (must start with ur:)";
            return false;
        }
        DCStr slash1 = DStdLib::strchr(s + 3, '/');
        if (!slash1 || slash1 == s + 3)
        {
            delete[] pivotData;
            delete[] pivotMask;
            if (errOut) *errOut = "BC-UR missing type separator";
            return false;
        }
        DStringA curType;
        for (DCStr q = s + 3; q < slash1; ++q)
        {
            char c = *q;
            if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
            char ch[2] = { c, 0 };
            curType.Append(ch);
        }
        if (expectedType.IsEmpty())
            expectedType = curType;
        else if (expectedType != curType)
        {
            delete[] pivotData;
            delete[] pivotMask;
            if (errOut) *errOut = "Mixed BC-UR frames with different types";
            return false;
        }

        DCStr rest = slash1 + 1;
        DCStr slash2 = DStdLib::strchr(rest, '/');
        if (!slash2)
        {
            DBuffer cbor;
            if (!_DecodeBytewordsMinWithCrc(rest, (DInt32)DStdLib::strlen(rest), cbor))
            {
                delete[] pivotData;
                delete[] pivotMask;
                if (errOut) *errOut = "BC-UR single-frame Bytewords or CRC-32 check failed";
                return false;
            }
            if (!_CborUnwrapBytes(cbor.GetBuf(), (DInt32)cbor.GetSize(), outData))
            {
                delete[] pivotData;
                delete[] pivotMask;
                if (errOut) *errOut = "BC-UR CBOR payload unwrap failed";
                return false;
            }
            if (urTypeOut) *urTypeOut = expectedType;
            delete[] pivotData;
            delete[] pivotMask;
            return true;
        }

        DCStr body = slash2 + 1;
        DBuffer partCbor;
        if (!_DecodeBytewordsMinWithCrc(body, (DInt32)DStdLib::strlen(body), partCbor))
        {
            delete[] pivotData;
            delete[] pivotMask;
            if (errOut) *errOut = "BC-UR part Bytewords or CRC-32 check failed";
            return false;
        }
        const DByte* cb = partCbor.GetBuf();
        const DInt32 cbLen = (DInt32)partCbor.GetSize();
        DInt32 pos = 0;
        DByte maj = 0;
        DUInt64 arrCnt = 0, seqNum = 0, seqLen = 0, msgLen = 0, msgCrc = 0, fLen = 0;
        if (!_CborReadHeader(cb, cbLen, pos, maj, arrCnt) || maj != 4u || arrCnt != 5u ||
            !_CborReadHeader(cb, cbLen, pos, maj, seqNum) || maj != 0u ||
            !_CborReadHeader(cb, cbLen, pos, maj, seqLen) || maj != 0u ||
            !_CborReadHeader(cb, cbLen, pos, maj, msgLen) || maj != 0u ||
            !_CborReadHeader(cb, cbLen, pos, maj, msgCrc) || maj != 0u || !_CborReadHeader(cb, cbLen, pos, maj, fLen) ||
            maj != 2u)
        {
            delete[] pivotData;
            delete[] pivotMask;
            if (errOut) *errOut = "Invalid BC-UR multi-part CBOR header format";
            return false;
        }
        if (seqLen == 0ULL || seqLen > (DUInt64)DBTC_BBQR_MAX_PARTS || seqNum == 0ULL || seqNum > 0xFFFFFFFFULL ||
            fLen == 0ULL || fLen > (DUInt64)(cbLen - pos) || msgLen == 0ULL || msgLen > 256ULL * 1024ULL)
        {
            delete[] pivotData;
            delete[] pivotMask;
            if (errOut) *errOut = "BC-UR part parameters out of range";
            return false;
        }
        if (expectedSeqLen == 0u)
        {
            expectedSeqLen = (DUInt32)seqLen;
            expectedMsgLen = (DUInt32)msgLen;
            expectedCrc = (DUInt32)msgCrc;
            expectedFragLen = (DInt32)fLen;
        }
        else if (expectedSeqLen != (DUInt32)seqLen || expectedMsgLen != (DUInt32)msgLen ||
                 expectedCrc != (DUInt32)msgCrc || expectedFragLen != (DInt32)fLen)
        {
            delete[] pivotData;
            delete[] pivotMask;
            if (errOut) *errOut = "Inconsistent BC-UR multi-part metadata (frames from different transactions may be mixed)";
            return false;
        }

        // 将系统帧 (seqNum <= seqLen) 或喷泉帧 (seqNum > seqLen) 注入 GF(2) 高斯消元矩阵
        _UrMask128 rowMask = _BcUrChooseFragments((DUInt32)seqNum, expectedSeqLen, expectedCrc);
        DBuffer rowBuf;
        if (!rowBuf.Append(cb + pos, (DUInt32)expectedFragLen))
        {
            delete[] pivotData;
            delete[] pivotMask;
            if (errOut) *errOut = "Out of memory";
            return false;
        }
        while (!rowMask.IsZero())
        {
            const DInt32 piv = rowMask.FirstBit();
            if (piv < 0 || piv >= (DInt32)expectedSeqLen) break;
            if (hasPivot[piv])
            {
                rowMask.XorWith(pivotMask[piv]);
                DByte* dst = rowBuf.GetBuf();
                const DByte* src = pivotData[piv].GetBuf();
                for (DInt32 b = 0; b < expectedFragLen; ++b)
                    dst[b] ^= src[b];
            }
            else
            {
                pivotMask[piv] = rowMask;
                pivotData[piv] = rowBuf;
                hasPivot[piv] = true;
                break;
            }
        }
    }

    if (expectedSeqLen == 0u)
    {
        delete[] pivotData;
        delete[] pivotMask;
        if (errOut) *errOut = "No valid BC-UR frames parsed";
        return false;
    }

    DInt32 rank = 0;
    for (DUInt32 k = 0; k < expectedSeqLen; ++k)
    {
        if (hasPivot[k]) ++rank;
    }
    if (rank < (DInt32)expectedSeqLen)
    {
        DChar msg[128];
        DStdLib::snprintf(msg, (DInt32)sizeof(msg), "BC-UR insufficient independent parts: rank %d / %u (keep scanning fountain frames)",
                          rank, expectedSeqLen);
        delete[] pivotData;
        delete[] pivotMask;
        if (errOut) *errOut = msg;
        return false;
    }

    // 回代消元 (Back-substitution): 把上三角 GF(2) 矩阵化为单位阵，得到全部 seqLen 个原始分片
    for (DInt32 col = (DInt32)expectedSeqLen - 1; col >= 0; --col)
    {
        for (DInt32 row = 0; row < col; ++row)
        {
            if (pivotMask[row].TestBit(col))
            {
                pivotMask[row].XorWith(pivotMask[col]);
                DByte* dst = pivotData[row].GetBuf();
                const DByte* src = pivotData[col].GetBuf();
                for (DInt32 b = 0; b < expectedFragLen; ++b)
                    dst[b] ^= src[b];
            }
        }
    }

    DBuffer fullCbor;
    for (DUInt32 k = 0; k < expectedSeqLen; ++k)
    {
        const DUInt32 curSz = fullCbor.GetSize();
        if (curSz >= expectedMsgLen) break;
        const DUInt32 remain = expectedMsgLen - curSz;
        const DUInt32 take = (pivotData[k].GetSize() < remain) ? pivotData[k].GetSize() : remain;
        if (!fullCbor.Append(pivotData[k].GetBuf(), take))
        {
            delete[] pivotData;
            delete[] pivotMask;
            if (errOut) *errOut = "Out of memory";
            return false;
        }
    }
    delete[] pivotData;
    delete[] pivotMask;

    if (fullCbor.GetSize() != expectedMsgLen)
    {
        if (errOut) *errOut = "BC-UR reassembled length mismatch";
        return false;
    }
    if (DChecksum::CRC32(fullCbor.GetBuf(), (DSizeT)fullCbor.GetSize()) != expectedCrc)
    {
        if (errOut) *errOut = "BC-UR payload CRC-32 checksum failed";
        return false;
    }
    if (!_CborUnwrapBytes(fullCbor.GetBuf(), (DInt32)fullCbor.GetSize(), outData))
    {
        if (errOut) *errOut = "BC-UR payload CBOR unwrap failed";
        return false;
    }
    if (urTypeOut) *urTypeOut = expectedType;
    return true;
}

// ============================================================================
// 11. SeedQR & Compact SeedQR (SeedSigner 标准助记词二维码编解码)
// ============================================================================

DBool DBtcTools::EncodeSeedQr(DCStr mnemonic, DBool compact, DBuffer& outBytes, DStringA* outDigits, DStringA* errOut)
{
    outBytes = DBuffer();
    if (outDigits) outDigits->Empty();
    if (errOut) errOut->Empty();
    if (!mnemonic || !mnemonic[0])
    {
        if (errOut) *errOut = "Mnemonic is empty";
        return false;
    }

    DByte ent[DBIP39_MAX_ENTROPY];
    DInt32 entLen = 0;
    if (!DBIP39::MnemonicToEntropy(mnemonic, ent, &entLen) || (entLen != 16 && entLen != 32))
    {
        DSecureZero(ent, sizeof(ent));
        if (errOut) *errOut = "Invalid mnemonic (SeedQR only supports valid 12-word or 24-word BIP-39 mnemonics)";
        return false;
    }

    if (compact)
    {
        const DBool ok = outBytes.Append(ent, (DUInt32)entLen);
        DSecureZero(ent, sizeof(ent));
        if (!ok && errOut) *errOut = "Out of memory";
        return ok;
    }

    // Standard SeedQR: 每词 4 位十进制词表下标 (0000..2047), 共 48 位 (12词) 或 96 位 (24词)
    DByte hash[32];
    DDigest::SHA256Span(ent, (DSizeT)entLen, hash);
    const DInt32 wordCount = (entLen == 32) ? 24 : 12;
    DByte bits[33];
    DStdLib::memcpy(bits, ent, (DSizeT)entLen);
    bits[entLen] = hash[0];  // 12 词取高 4 位, 24 词取全 8 位

    DStringA digits;
    digits.Reserve((DUInt32)(wordCount * 4 + 1));
    for (DInt32 w = 0; w < wordCount; ++w)
    {
        DUInt32 idx = 0;
        const DInt32 bitStart = w * 11;
        for (DInt32 b = 0; b < 11; ++b)
        {
            const DInt32 bp = bitStart + b;
            const DUInt32 bit = (bits[bp >> 3] >> (7 - (bp & 7))) & 1u;
            idx = (idx << 1) | bit;
        }
        DChar d4[8];
        DStdLib::snprintf(d4, (DInt32)sizeof(d4), "%04u", (unsigned)idx);
        digits.Append(d4);
    }
    DSecureZero(ent, sizeof(ent));
    DSecureZero(bits, sizeof(bits));
    DSecureZero(hash, sizeof(hash));

    if (!outBytes.Append((const DByte*)digits.GetStr(), (DUInt32)digits.GetDataLength()))
    {
        digits.Zero();
        if (errOut) *errOut = "Out of memory";
        return false;
    }
    if (outDigits) *outDigits = digits;
    digits.Zero();
    return true;
}

DBool DBtcTools::DecodeSeedQr(const DByte* data, DInt32 len, DStringA& outMnemonic, DBool* outWasCompact,
                              DStringA* errOut)
{
    outMnemonic.Zero();
    outMnemonic.Empty();
    if (outWasCompact) *outWasCompact = false;
    if (errOut) errOut->Empty();
    if (!data || len <= 0)
    {
        if (errOut) *errOut = "SeedQR data is empty";
        return false;
    }

    // 1. Compact SeedQR (16B = 12 词, 32B = 24 词)
    if (len == 16 || len == 32)
    {
        if (outWasCompact) *outWasCompact = true;
        if (!DBIP39::EntropyToMnemonic(data, len, outMnemonic))
        {
            if (errOut) *errOut = "Failed to restore mnemonic from Compact SeedQR entropy";
            return false;
        }
        return true;
    }

    // 2. Standard SeedQR (48 位或 96 位纯十进制数字, 允许首尾空白)
    DInt32 start = 0;
    DInt32 end = len;
    while (start < end && (data[start] == ' ' || data[start] == '\r' || data[start] == '\n' || data[start] == '\t'))
        ++start;
    while (end > start &&
           (data[end - 1] == ' ' || data[end - 1] == '\r' || data[end - 1] == '\n' || data[end - 1] == '\t'))
        --end;
    const DInt32 n = end - start;
    if (n != 48 && n != 96)
    {
        if (errOut) *errOut = "Invalid SeedQR length (Standard requires 48/96 digits; Compact requires 16/32 bytes)";
        return false;
    }

    const DInt32 wordCount = n / 4;
    const DInt32 entLen = (wordCount == 24) ? 32 : 16;
    const DInt32 csBits = entLen / 4;
    DByte bits[33];
    DStdLib::memset(bits, 0, sizeof(bits));

    for (DInt32 w = 0; w < wordCount; ++w)
    {
        DUInt32 idx = 0;
        for (DInt32 k = 0; k < 4; ++k)
        {
            const DByte ch = data[start + w * 4 + k];
            if (ch < '0' || ch > '9')
            {
                DSecureZero(bits, sizeof(bits));
                if (errOut) *errOut = "Standard SeedQR contains non-digit characters";
                return false;
            }
            idx = idx * 10u + (DUInt32)(ch - '0');
        }
        if (idx >= 2048u)
        {
            DSecureZero(bits, sizeof(bits));
            if (errOut) *errOut = "SeedQR wordlist index out of range 0..2047";
            return false;
        }
        const DInt32 bitStart = w * 11;
        for (DInt32 b = 0; b < 11; ++b)
        {
            const DInt32 bp = bitStart + b;
            if (((idx >> (10 - b)) & 1u) != 0u) bits[bp >> 3] |= (DByte)(1u << (7 - (bp & 7)));
        }
    }

    // 严格核验 BIP-39 SHA-256 校验位
    DByte hash[32];
    DDigest::SHA256Span(bits, (DSizeT)entLen, hash);
    const DByte csMask = (csBits == 8) ? 0xFFu : 0xF0u;
    if ((bits[entLen] & csMask) != (hash[0] & csMask))
    {
        DSecureZero(bits, sizeof(bits));
        DSecureZero(hash, sizeof(hash));
        if (errOut) *errOut = "Standard SeedQR BIP-39 checksum mismatch";
        return false;
    }
    DSecureZero(hash, sizeof(hash));
    const DBool ok = DBIP39::EntropyToMnemonic(bits, entLen, outMnemonic);
    DSecureZero(bits, sizeof(bits));
    if (!ok && errOut) *errOut = "Failed to restore mnemonic from SeedQR";
    return ok;
}

DBtcBip353Result::DBtcBip353Result() : ok(false), dnssecValidated(false), hasAmount(false), amountSats(0) {}

namespace
{
static DBool _IsBip353DnsLabelChar(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
}

static DBool _IsBip353UserChar(char c)
{
    return _IsBip353DnsLabelChar(c) || c == '.';
}

static DStringA _UnquoteDnsTxtRecord(DCStr raw)
{
    if (!raw || !raw[0]) return DStringA();
    DStringA s(raw);
    s.Trim();
    if (s.GetDataLength() == 0) return DStringA();
    if (s.GetStr()[0] != '"') return s;

    // 按 RFC 1035 拼接相邻的 "..." "..." TXT 字符串分片 (BIP-353 允许长 URI 跨 255B 分片)
    DStringA out;
    out.Reserve((DUInt32)s.GetDataLength());
    const DInt32 len = s.GetDataLength();
    DCStr p = s.GetStr();
    DInt32 i = 0;
    while (i < len)
    {
        while (i < len && (p[i] == ' ' || p[i] == '\t'))
            ++i;
        if (i >= len) break;
        if (p[i] != '"') return DStringA();
        ++i;
        while (i < len && p[i] != '"')
        {
            if (p[i] == '\\' && i + 1 < len)
            {
                ++i;
                if (p[i] >= '0' && p[i] <= '9' && i + 2 < len && p[i + 1] >= '0' && p[i + 1] <= '9' &&
                    p[i + 2] >= '0' && p[i + 2] <= '9')
                {
                    const DInt32 dec = (p[i] - '0') * 100 + (p[i + 1] - '0') * 10 + (p[i + 2] - '0');
                    if (dec >= 0 && dec <= 255)
                    {
                        char ch[2] = { (char)dec, 0 };
                        out.Append(ch);
                    }
                    i += 3;
                    continue;
                }
            }
            char ch[2] = { p[i], 0 };
            out.Append(ch);
            ++i;
        }
        if (i >= len || p[i] != '"') return DStringA();
        ++i;
    }
    return out;
}

static DStringA _UrlDecodePct(DCStr s, DInt32 len)
{
    DStringA out;
    if (!s || len <= 0) return out;
    out.Reserve((DUInt32)len + 1u);
    auto hv = [](char c) -> DInt32
    {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (DInt32 i = 0; i < len; ++i)
    {
        if (s[i] == '%' && i + 2 < len)
        {
            const DInt32 hi = hv(s[i + 1]);
            const DInt32 lo = hv(s[i + 2]);
            if (hi >= 0 && lo >= 0)
            {
                char ch[2] = { (char)((hi << 4) | lo), 0 };
                out.Append(ch);
                i += 2;
                continue;
            }
        }
        char ch[2] = { s[i], 0 };
        out.Append(ch);
    }
    return out;
}

static DBool _IsBlockedSsrfHostTools(const DStringA& hostIn)
{
    DStringA h(hostIn);
    h.Trim();
    h.MakeLower();
    if (h.IsEmpty() || h.GetStr()[0] == '.' || h.Find("..") >= 0) return true;
    if (h.GetStr()[0] == '[' && h.GetStr()[h.GetDataLength() - 1] == ']')
        h = DStringA(h.GetStr() + 1, h.GetDataLength() - 2);
    while (h.GetDataLength() > 0 && h.GetStr()[h.GetDataLength() - 1] == '.')
        h = DStringA(h.GetStr(), h.GetDataLength() - 1);
    if (h.IsEmpty()) return true;
    if (h == "localhost" || h.EndsWith(".localhost") || h == "local" || h.EndsWith(".local") ||
        h.EndsWith(".localdomain") || h.EndsWith(".internal") || h.EndsWith(".lan") || h.EndsWith(".arpa") ||
        h == "metadata" || h == "0" || h == "::" || h == "::1" || h == "0:0:0:0:0:0:0:0" || h == "0:0:0:0:0:0:0:1")
        return true;
    if (h.Find(':') >= 0)
    {
        // Reject IPv6 unspecified/loopback/IPv4-mapped/compatible, link-local (fe80::/10),
        // unique local (fc00::/7), multicast (ff00::/8), discard (100::/64), and doc (2001:db8::/32).
        if (h.StartsWith("::") || h.StartsWith("0:") || h.StartsWith("fe8") || h.StartsWith("fe9") ||
            h.StartsWith("fea") || h.StartsWith("feb") || h.StartsWith("fc") || h.StartsWith("fd") ||
            h.StartsWith("ff") || h.StartsWith("100:") || h.StartsWith("2001:db8:"))
            return true;
        return false;
    }
    DInt32 lastDot = -1;
    DInt32 dots = 0;
    for (DInt32 i = 0; i < h.GetDataLength(); ++i)
    {
        if (h.GetStr()[i] == '.')
        {
            lastDot = i;
            ++dots;
        }
    }
    if (lastDot < 0 || lastDot + 1 >= h.GetDataLength()) return true;
    const char tld0 = h.GetStr()[lastDot + 1];
    if (tld0 >= '0' && tld0 <= '9')
    {
        if (dots != 3) return true;  // Reject ambiguous integer/short IPv4 encodings
        DUInt32 oct[4] = { 0, 0, 0, 0 };
        DInt32 oi = 0;
        DCStr p = h.GetStr();
        while (*p && oi < 4)
        {
            if (*p == '0' && p[1] >= '0' && p[1] <= '9') return true;  // Reject octal ambiguity
            DUInt32 v = 0;
            DInt32 d = 0;
            while (*p >= '0' && *p <= '9')
            {
                v = v * 10u + (DUInt32)(*p - '0');
                if (++d > 3 || v > 255u) return true;
                ++p;
            }
            if (d == 0) return true;
            oct[oi++] = v;
            if (*p == '.') ++p;
        }
        if (oi != 4 || *p != '\0') return true;
        if (oct[0] == 0u || oct[0] == 10u || oct[0] == 127u) return true;
        if (oct[0] == 100u && oct[1] >= 64u && oct[1] <= 127u) return true;
        if (oct[0] == 169u && oct[1] == 254u) return true;
        if (oct[0] == 172u && oct[1] >= 16u && oct[1] <= 31u) return true;
        if (oct[0] == 192u && oct[1] == 0u && (oct[2] == 0u || oct[2] == 2u)) return true;
        if (oct[0] == 192u && oct[1] == 168u) return true;
        if (oct[0] == 198u && (oct[1] == 18u || oct[1] == 19u)) return true;
        if (oct[0] >= 224u) return true;
    }
    return false;
}

static DBool _IsSafeHttpsDohUrl(const DStringA& u)
{
    const DInt32 len = u.GetDataLength();
    if (len < 12 || len > 256) return false;
    if (DStdLib::strncmp(u.GetStr(), "https://", 8) != 0) return false;
    for (DInt32 i = 0; i < len; ++i)
    {
        const DByte c = (DByte)u.GetStr()[i];
        if (c <= 0x20u || c >= 0x7Fu || c == '\\') return false;
    }
    DCStr s = u.GetStr();
    DInt32 authEnd = 8;
    while (authEnd < len && s[authEnd] != '/' && s[authEnd] != '?' && s[authEnd] != '#')
        ++authEnd;
    if (authEnd <= 8) return false;
    DStringA auth(s + 8, authEnd - 8);
    if (auth.Find('@') >= 0) return false;
    DStringA host;
    if (auth.GetStr()[0] == '[')
    {
        const DInt32 rb = auth.Find(']');
        if (rb <= 1) return false;
        host = DStringA(auth.GetStr(), rb + 1);
    }
    else
    {
        const DInt32 colon = auth.Find(':');
        host = (colon >= 0) ? DStringA(auth.GetStr(), colon) : auth;
    }
    return !_IsBlockedSsrfHostTools(host);
}

template <typename Fn>
struct _ToolsBlockingCtx
{
    DEventLoop* loop;
    Fn* fn;
    DBool ok;
};

template <typename Fn>
static DVoid _ToolsBlockingEntry(DVoid* ud)
{
    _ToolsBlockingCtx<Fn>* ctx = (_ToolsBlockingCtx<Fn>*)ud;
    ctx->ok = (*ctx->fn)(ctx->loop);
    ctx->loop->Stop();
}

template <typename Fn>
static DBool _RunToolsBlocking(Fn fn)
{
    DNet::Init();
    DEventLoop loop;
    DScheduler sched(&loop);
    _ToolsBlockingCtx<Fn> ctx = { &loop, &fn, false };
    sched.Spawn(&_ToolsBlockingEntry<Fn>, &ctx, 256 * 1024);
    if (sched.GetAliveCount() > 0) loop.Run();
    return ctx.ok;
}
}  // namespace

DBool DBtcTools::BuildBip353QueryName(DCStr humanAddr, DStringA& outNormalizedHuman, DStringA& outQname,
                                      DStringA* errOut)
{
    outNormalizedHuman.Empty();
    outQname.Empty();
    if (errOut) errOut->Empty();
    if (!humanAddr || !humanAddr[0])
    {
        if (errOut) *errOut = "BIP-353 human-readable address is empty";
        return false;
    }

    DStringA s(humanAddr);
    s.Trim();
    // 兼容剥离标准 BIP-353 前缀符号 ₿ (UTF-8: E2 82 BF)
    if (s.GetDataLength() >= 3 && (DByte)s.GetStr()[0] == 0xE2u && (DByte)s.GetStr()[1] == 0x82u &&
        (DByte)s.GetStr()[2] == 0xBFu)
    {
        s = DStringA(s.GetStr() + 3, s.GetDataLength() - 3);
        s.Trim();
    }

    const DInt32 atPos = s.Find('@');
    if (atPos <= 0 || atPos != s.ReverseFind('@') || atPos >= s.GetDataLength() - 1)
    {
        if (errOut) *errOut = "BIP-353 address must use user@domain.com format";
        return false;
    }

    DStringA user(s.GetStr(), atPos);
    DStringA domain(s.GetStr() + atPos + 1, s.GetDataLength() - atPos - 1);
    while (domain.GetDataLength() > 0 && domain.GetStr()[domain.GetDataLength() - 1] == '.')
        domain = DStringA(domain.GetStr(), domain.GetDataLength() - 1);
    user.MakeLower();
    domain.MakeLower();

    if (user.GetDataLength() < 1 || user.GetDataLength() > 63 || domain.GetDataLength() < 3 ||
        domain.GetDataLength() > 180)
    {
        if (errOut) *errOut = "BIP-353 username or domain length violates DNS limits";
        return false;
    }
    for (DInt32 i = 0; i < user.GetDataLength(); ++i)
    {
        const char c = user.GetStr()[i];
        if (!_IsBip353UserChar(c))
        {
            if (errOut) *errOut = "BIP-353 username may only contain ASCII letters, digits, '.', '_', '-'";
            return false;
        }
    }
    if (user.GetStr()[0] == '.' || user.GetStr()[user.GetDataLength() - 1] == '.')
    {
        if (errOut) *errOut = "BIP-353 username cannot start or end with a dot";
        return false;
    }

    // 校验域名必须包含至少两个合法 DNS 标签且非纯数字/保留本地域
    DInt32 labelCount = 0;
    DInt32 curLabelLen = 0;
    DBool allDigitsOrDot = true;
    for (DInt32 i = 0; i <= domain.GetDataLength(); ++i)
    {
        const char c = (i < domain.GetDataLength()) ? domain.GetStr()[i] : '.';
        if (c == '.')
        {
            if (curLabelLen == 0 || curLabelLen > 63)
            {
                if (errOut) *errOut = "BIP-353 domain contains an empty or oversized DNS label";
                return false;
            }
            if (domain.GetStr()[i - curLabelLen] == '-' || domain.GetStr()[i - 1] == '-')
            {
                if (errOut) *errOut = "BIP-353 domain label cannot start or end with a hyphen";
                return false;
            }
            ++labelCount;
            curLabelLen = 0;
        }
        else
        {
            if (!_IsBip353DnsLabelChar(c))
            {
                if (errOut) *errOut = "BIP-353 domain contains illegal characters";
                return false;
            }
            if (c < '0' || c > '9') allDigitsOrDot = false;
            ++curLabelLen;
        }
    }
    if (labelCount < 2 || allDigitsOrDot || domain.EndsWith(".local") || domain.EndsWith(".localhost") ||
        domain.EndsWith(".internal") || domain == "localhost")
    {
        if (errOut) *errOut = "BIP-353 domain must be a valid public domain name";
        return false;
    }

    outNormalizedHuman = user;
    outNormalizedHuman.Append("@");
    outNormalizedHuman.Append(domain);

    outQname = user;
    outQname.Append(".user._bitcoin-payment.");
    outQname.Append(domain);
    if (outQname.GetDataLength() > 253)
    {
        outNormalizedHuman.Empty();
        outQname.Empty();
        if (errOut) *errOut = "Constructed BIP-353 DNS QNAME exceeds 253-byte limit";
        return false;
    }
    return true;
}

DBool DBtcTools::ParseBip353BitcoinUri(DCStr uri, DBtcBip353Result& outRes, DStringA* errOut)
{
    if (errOut) errOut->Empty();
    if (!uri || !uri[0])
    {
        if (errOut) *errOut = "BIP-353 bitcoin: URI is empty";
        return false;
    }
    DStringA s(uri);
    s.Trim();
    if (s.GetDataLength() < 9 || DStdLib::strncmp(s.GetStr(), "bitcoin:", 8) != 0)
    {
        // 兼容大小写 scheme: BITCOIN:
        if (s.GetDataLength() < 9)
        {
            if (errOut) *errOut = "BIP-353 TXT record must start with bitcoin:";
            return false;
        }
        DStringA pfx(s.GetStr(), 8);
        pfx.MakeLower();
        if (pfx != "bitcoin:")
        {
            if (errOut) *errOut = "BIP-353 TXT record must start with bitcoin:";
            return false;
        }
    }

    outRes.bitcoinUri = s;
    const DInt32 qPos = s.Find('?');
    DStringA pathAddr =
        (qPos >= 0) ? DStringA(s.GetStr() + 8, qPos - 8) : DStringA(s.GetStr() + 8, s.GetDataLength() - 8);
    pathAddr.Trim();
    if (!pathAddr.IsEmpty())
    {
        DStringA canon;
        if (!DBtcAddress::Validate(pathAddr.GetStr(), &canon, NULL))
        {
            if (errOut) *errOut = "Invalid on-chain Bitcoin address in BIP-353 URI";
            return false;
        }
        outRes.address = canon;
    }

    if (qPos >= 0 && qPos + 1 < s.GetDataLength())
    {
        DCStr qp = s.GetStr() + qPos + 1;
        while (*qp != 0)
        {
            DCStr segStart = qp;
            while (*qp != 0 && *qp != '&')
                ++qp;
            const DInt32 segLen = (DInt32)(qp - segStart);
            if (*qp == '&') ++qp;
            if (segLen <= 0) continue;

            const DInt32 eq = DStringA(segStart, segLen).Find('=');
            if (eq <= 0) continue;
            DStringA key(segStart, eq);
            key.MakeLower();
            DStringA val = _UrlDecodePct(segStart + eq + 1, segLen - eq - 1);
            val.Trim();
            if (key == "sp" && !val.IsEmpty())
            {
                DByte scan33[33], spend33[33];
                if (!DBtcPrivacy::ParseSilentPaymentAddress(val.GetStr(), scan33, spend33, NULL, errOut)) return false;
                val.MakeLower();
                outRes.silentPaymentAddress = val;
            }
            else if (key == "bc" && outRes.address.IsEmpty() && !val.IsEmpty())
            {
                DStringA canon;
                if (!DBtcAddress::Validate(val.GetStr(), &canon, NULL))
                {
                    if (errOut) *errOut = "Invalid BIP-353 bc= on-chain address";
                    return false;
                }
                outRes.address = canon;
            }
            else if (key == "pj" && !val.IsEmpty())
            {
                if (DBtcPrivacy::IsSafePayJoinEndpoint(val.GetStr())) outRes.payjoinEndpoint = val;
            }
            else if (key == "label")
            {
                outRes.label = val;
            }
            else if (key == "message")
            {
                outRes.message = val;
            }
            else if (key == "amount" && !val.IsEmpty())
            {
                // 复用 BIP-21 金额解析逻辑 (通过临时构造 bitcoin:bc1q... 检查? 或直接精确解析 BTC 十进制到 sats)
                DBtcBip21Uri tmpUri;
                DStringA synth("bitcoin:");
                synth.Append(!outRes.address.IsEmpty() ? outRes.address.GetStr()
                                                       : "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
                synth.Append("?amount=");
                synth.Append(val);
                if (ParseBip21Uri(synth.GetStr(), tmpUri, NULL) && tmpUri.hasAmount)
                {
                    outRes.hasAmount = true;
                    outRes.amountSats = tmpUri.amountSats;
                }
            }
        }
    }

    if (outRes.address.IsEmpty() && outRes.silentPaymentAddress.IsEmpty())
    {
        if (errOut) *errOut = "BIP-353 TXT record contains neither a valid on-chain address nor a BIP-352 Silent Payment address";
        return false;
    }
    outRes.ok = true;
    return true;
}

DBool DBtcTools::ParseBip353DohJson(DCStr json, DCStr humanAddr, DCStr qname, DBtcBip353Result& outRes,
                                    DStringA* errOut)
{
    outRes = DBtcBip353Result();
    outRes.humanAddress = humanAddr ? humanAddr : "";
    outRes.qname = qname ? qname : "";
    if (errOut) errOut->Empty();
    if (!json || !json[0])
    {
        if (errOut) *errOut = "DoH response is empty";
        return false;
    }

    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK || DJson::Get_type(&root) != DJSON_TYPE_JSON)
    {
        DJson::FreeValue(&root);
        if (errOut) *errOut = "Invalid DNS-JSON format returned by DoH";
        return false;
    }

    const DJsonValue* vStatus = DJson::Find_object_value(&root, "Status");
    if (!vStatus || DJson::Get_type(vStatus) != DJSON_TYPE_NUMBER || (DInt32)DJson::Get_number(vStatus) != 0)
    {
        DJson::FreeValue(&root);
        if (errOut) *errOut = "DNS lookup found no BIP-353 payment record (NXDOMAIN / SERVFAIL)";
        return false;
    }

    // 按 BIP-353 强制安全规范: 必须通过 DNSSEC 验签 (AD == true), 否则 fail-closed 拒绝解析防 DNS 投毒!
    const DJsonValue* vAd = DJson::Find_object_value(&root, "AD");
    const DBool adOk = (vAd != NULL && DJson::Get_type(vAd) == DJSON_TYPE_TRUE);
    outRes.dnssecValidated = adOk;
    if (!adOk)
    {
        DJson::FreeValue(&root);
        if (errOut) *errOut = "BIP-353 security rejection: domain does not pass DNSSEC validation (AD=false)";
        return false;
    }

    const DJsonValue* vAns = DJson::Find_object_value(&root, "Answer");
    if (!vAns || DJson::Get_type(vAns) != DJSON_TYPE_ARRAY || DJson::Get_array_size(vAns) == 0u)
    {
        DJson::FreeValue(&root);
        if (errOut) *errOut = "No TXT Answer records in DNS response";
        return false;
    }

    DStringA matchedUri;
    DInt32 bitcoinTxtCount = 0;
    const DSizeT nAns = DJson::Get_array_size(vAns);
    for (DSizeT i = 0; i < nAns; ++i)
    {
        const DJsonValue* item = DJson::Get_array_element(vAns, i);
        if (!item || DJson::Get_type(item) != DJSON_TYPE_JSON) continue;
        const DJsonValue* vType = DJson::Find_object_value(item, "type");
        if (!vType || DJson::Get_type(vType) != DJSON_TYPE_NUMBER || (DInt32)DJson::Get_number(vType) != 16) continue;
        const DJsonValue* vData = DJson::Find_object_value(item, "data");
        if (!vData || DJson::Get_type(vData) != DJSON_TYPE_STRING) continue;
        DStringA rawTxt(DJson::Get_string(vData), (DInt32)DJson::Get_string_length(vData));
        DStringA txt = _UnquoteDnsTxtRecord(rawTxt.GetStr());
        txt.Trim();
        if (txt.GetDataLength() >= 8)
        {
            DStringA pfx(txt.GetStr(), 8);
            pfx.MakeLower();
            if (pfx == "bitcoin:")
            {
                ++bitcoinTxtCount;
                matchedUri = txt;
            }
        }
    }
    DJson::FreeValue(&root);

    if (bitcoinTxtCount == 0)
    {
        if (errOut) *errOut = "No bitcoin: BIP-353 payment instruction found in TXT records";
        return false;
    }
    if (bitcoinTxtCount > 1)
    {
        if (errOut) *errOut = "BIP-353 spec rejection: multiple conflicting bitcoin: TXT records found";
        return false;
    }
    return ParseBip353BitcoinUri(matchedUri.GetStr(), outRes, errOut);
}

DBool DBtcTools::ResolveBip353(DCStr humanAddr, DCStr dohEndpointUrl, DCStr proxyUrl, DUInt32 timeoutMs,
                               DBtcBip353Result& outRes, DStringA* errOut)
{
    outRes = DBtcBip353Result();
    if (errOut) errOut->Empty();
    DStringA normHuman, qname;
    if (!BuildBip353QueryName(humanAddr, normHuman, qname, errOut)) return false;

    DStringA endpoints[2];
    DInt32 epCnt = 0;
    if (dohEndpointUrl && dohEndpointUrl[0])
    {
        DStringA custom(dohEndpointUrl);
        custom.Trim();
        if (!_IsSafeHttpsDohUrl(custom))
        {
            if (errOut) *errOut = "Custom DoH endpoint must be a valid https:// URL";
            return false;
        }
        endpoints[epCnt++] = custom;
    }
    else
    {
        endpoints[epCnt++] = "https://cloudflare-dns.com/dns-query";
        endpoints[epCnt++] = "https://dns.google/resolve";
    }

    if (timeoutMs < 2000u) timeoutMs = 10000u;
    DStringA lastErr;
    for (DInt32 e = 0; e < epCnt; ++e)
    {
        DStringA fullUrl = endpoints[e];
        fullUrl.Append((fullUrl.Find('?') >= 0) ? "&name=" : "?name=");
        fullUrl.Append(qname);
        fullUrl.Append("&type=TXT&do=1");

        DHttpResponse resp;
        DStringA proxyErr;
        const DUInt64 t0 = DTime::MonotonicMs();
        const DBool reqOk = _RunToolsBlocking(
            [&](DEventLoop* loop) -> DBool
            {
                DHttpClient http(loop);
                http.SetMaxRedirects(0);
                http.AddHeader("Accept: application/dns-json");
                if (!DWeb3ApplyProxy(http, proxyUrl ? proxyUrl : "", fullUrl.GetStr(), &proxyErr)) return false;
                return http.CoGet(fullUrl.GetStr(), resp, timeoutMs);
            });
        const DUInt64 dur = DTime::MonotonicMs() - t0;

        DStringA body;
        if (resp.body.GetSize() > 0u && resp.body.GetSize() <= 256u * 1024u)
            body = DStringA((DCStr)resp.body.GetBuf(), (DInt32)resp.body.GetSize());

        const DBool httpOk = (reqOk && resp.status >= 200 && resp.status < 300 && !body.IsEmpty());
        if (DWeb3NetLogHasSink())
        {
            DWeb3NetLogRaw rec;
            rec.chain = "BTC";
            rec.method = "DOH";
            rec.operation = "bip353.resolve";
            rec.rawUrl = fullUrl.GetStr();
            rec.rawProxy = proxyUrl ? proxyUrl : "";
            rec.statusCode = resp.status;
            rec.durationMs = dur;
            rec.ok = httpOk;
            rec.responseBody = body.GetStr();
            rec.responseLen = body.GetDataLength();
            rec.error = httpOk ? "" : (proxyErr.IsEmpty() ? "DoH request failed" : proxyErr.GetStr());
            DWeb3NetLogEmit(rec);
        }

        if (!httpOk)
        {
            lastErr = !proxyErr.IsEmpty() ? proxyErr : DStringA("Failed to connect to DoH DNS resolver");
            continue;
        }
        DStringA parseErr;
        if (ParseBip353DohJson(body.GetStr(), normHuman.GetStr(), qname.GetStr(), outRes, &parseErr))
        {
            outRes.dohEndpoint = endpoints[e];
            return true;
        }
        // DNSSEC 失败或明确 NXDOMAIN / 非法记录不盲目重试其他节点，直接 fail-closed 返回
        lastErr = parseErr;
        break;
    }
    if (errOut) *errOut = lastErr.IsEmpty() ? DStringA("BIP-353 address resolution failed") : lastErr;
    return false;
}
