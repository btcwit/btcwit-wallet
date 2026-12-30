//
//  DBtcPsbt.cpp —— 比特币 BIP-174 PSBT (Partially Signed Bitcoin Transaction) 多签协作引擎
//  Created by BTCWit Contributors.
//

#include "DBtcPsbt.h"
#include "Base/DNew.h"
#include "Base/DStdLib.h"
#include "BitCoin/DBIP32.h"
#include "BitCoin/DBIP39.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/ECC/DECP256K1.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Hash/DRIPEMD160.h"

namespace
{
static const DByte kPsbtMagic[5] = { 0x70u, 0x73u, 0x62u, 0x74u, 0xFFu };
static const char kHexLower[] = "0123456789abcdef";
static const char kB64Table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// BIP-174 (v0) & BIP-370 (v2) 标准键类型常量
static const DByte kPsbtGlobalUnsignedTx = 0x00u;
static const DByte kPsbtGlobalTxVersion = 0x02u;
static const DByte kPsbtGlobalFallbackLocktime = 0x03u;
static const DByte kPsbtGlobalInputCount = 0x04u;
static const DByte kPsbtGlobalOutputCount = 0x05u;
static const DByte kPsbtGlobalVersion = 0xFBu;

static const DByte kPsbtInNonWitnessUtxo = 0x00u;
static const DByte kPsbtInWitnessUtxo = 0x01u;
static const DByte kPsbtInPartialSig = 0x02u;
static const DByte kPsbtInSighashType = 0x03u;
static const DByte kPsbtInRedeemScript = 0x04u;
static const DByte kPsbtInWitnessScript = 0x05u;
static const DByte kPsbtInBip32Deriv = 0x06u;
static const DByte kPsbtInFinalScriptSig = 0x07u;
static const DByte kPsbtInFinalScriptWitness = 0x08u;
static const DByte kPsbtInPreviousTxid = 0x0Eu;
static const DByte kPsbtInOutputIndex = 0x0Fu;
static const DByte kPsbtInSequence = 0x10u;
static const DByte kPsbtInTapKeySig = 0x13u;
static const DByte kPsbtInTapScriptSig = 0x14u;
static const DByte kPsbtInTapLeafScript = 0x15u;
static const DByte kPsbtInTapBip32Deriv = 0x16u;
static const DByte kPsbtInTapInternalKey = 0x17u;
static const DByte kPsbtInTapMerkleRoot = 0x18u;

static const DByte kPsbtOutWitnessScript = 0x01u;
static const DByte kPsbtOutBip32Deriv = 0x02u;
static const DByte kPsbtOutAmount = 0x03u;
static const DByte kPsbtOutScript = 0x04u;
static const DByte kPsbtOutTapInternalKey = 0x05u;
static const DByte kPsbtOutTapBip32Deriv = 0x07u;

// 解析任意前序原始交易 (支持 Legacy 与 SegWit), 计算去见证后的标准 TXID 并提取指定 vout 的金额和脚本
static DBool _VerifyNonWitnessUtxo(const DByte* raw, DInt32 rawLen, const DByte expectedTxidBE[32], DUInt32 vout,
                                   DUInt64& outAmount, DByte outSpk[DBTC_MAX_SCRIPT_SIZE], DInt32& outSpkLen)
{
    outAmount = 0;
    outSpkLen = 0;
    if (!raw || rawLen < 10 || rawLen > 256 * 1024) return false;

    DInt32 pos = 0;
    if (pos + 4 > rawLen) return false;
    DBuffer stripped;
    if (!stripped.Append(raw, 4u)) return false;
    pos += 4;

    DBool hasWitness = false;
    if (pos + 2 <= rawLen && raw[pos] == 0x00u && raw[pos + 1] == 0x01u)
    {
        hasWitness = true;
        pos += 2;
    }

    const DInt32 inStart = pos;
    DUInt64 inCnt = 0;
    DInt32 cs = 0;
    if (!DBtcTx::DecodeCompactSize(raw + pos, rawLen - pos, inCnt, &cs) || inCnt == 0 || inCnt > 4096ULL) return false;
    pos += cs;
    for (DUInt64 i = 0; i < inCnt; ++i)
    {
        if (pos + 36 > rawLen) return false;
        pos += 36;
        DUInt64 slen = 0;
        if (!DBtcTx::DecodeCompactSize(raw + pos, rawLen - pos, slen, &cs)) return false;
        pos += cs;
        if (slen > (DUInt64)(rawLen - pos)) return false;
        pos += (DInt32)slen;
        if (pos + 4 > rawLen) return false;
        pos += 4;
    }

    DUInt64 outCnt = 0;
    if (!DBtcTx::DecodeCompactSize(raw + pos, rawLen - pos, outCnt, &cs) || outCnt == 0 || outCnt > 4096ULL)
        return false;
    pos += cs;
    DBool foundVout = false;
    for (DUInt64 o = 0; o < outCnt; ++o)
    {
        if (pos + 8 > rawLen) return false;
        DUInt64 val = 0;
        for (DInt32 b = 0; b < 8; ++b)
            val |= ((DUInt64)raw[pos + b]) << (b * 8);
        pos += 8;
        DUInt64 slen = 0;
        if (!DBtcTx::DecodeCompactSize(raw + pos, rawLen - pos, slen, &cs)) return false;
        pos += cs;
        if (slen > (DUInt64)(rawLen - pos)) return false;
        if (o == (DUInt64)vout)
        {
            if (slen == 0 || slen > (DUInt64)DBTC_MAX_SCRIPT_SIZE) return false;
            outAmount = val;
            DStdLib::memcpy(outSpk, raw + pos, (DSizeT)slen);
            outSpkLen = (DInt32)slen;
            foundVout = true;
        }
        pos += (DInt32)slen;
    }
    if (!foundVout) return false;
    if (!stripped.Append(raw + inStart, (DUInt32)(pos - inStart))) return false;

    if (hasWitness)
    {
        for (DUInt64 i = 0; i < inCnt; ++i)
        {
            DUInt64 wCnt = 0;
            if (!DBtcTx::DecodeCompactSize(raw + pos, rawLen - pos, wCnt, &cs) || wCnt > 1024ULL) return false;
            pos += cs;
            for (DUInt64 w = 0; w < wCnt; ++w)
            {
                DUInt64 itemLen = 0;
                if (!DBtcTx::DecodeCompactSize(raw + pos, rawLen - pos, itemLen, &cs)) return false;
                pos += cs;
                if (itemLen > (DUInt64)(rawLen - pos)) return false;
                pos += (DInt32)itemLen;
            }
        }
    }
    if (pos + 4 != rawLen) return false;
    if (!stripped.Append(raw + pos, 4u)) return false;

    DByte h1[32], h2[32];
    DDigest::SHA256Span(stripped.GetBuf(), stripped.GetSize(), h1);
    DDigest::SHA256Span(h1, 32, h2);
    // expectedTxidBE 是大端显示序 (txid[0] 对应 wire 逆序末尾)
    for (DInt32 b = 0; b < 32; ++b)
    {
        if (h2[31 - b] != expectedTxidBE[b]) return false;
    }
    return true;
}

static DBool _IsP2trSpk(const DByte* spk, DInt32 len)
{
    return (spk && len == 34 && spk[0] == 0x51u && spk[1] == 0x20u);
}

static DBool _IsP2wpkhSpk(const DByte* spk, DInt32 len)
{
    return (spk && len == 22 && spk[0] == 0x00u && spk[1] == 0x14u);
}

static DBool _IsP2shSpk(const DByte* spk, DInt32 len)
{
    return (spk && len == 23 && spk[0] == 0xA9u && spk[1] == 0x14u && spk[22] == 0x87u);
}

static DBool _IsP2pkhSpk(const DByte* spk, DInt32 len)
{
    return (spk && len == 25 && spk[0] == 0x76u && spk[1] == 0xA9u && spk[2] == 0x14u && spk[23] == 0x88u &&
            spk[24] == 0xACu);
}

static DBool _BuildAllInputSpks(const DBtcPsbtDoc& doc, DByte spks[DBTC_MAX_INPUTS][DBTC_MAX_SCRIPT_SIZE],
                                DInt32 lens[DBTC_MAX_INPUTS])
{
    for (DInt32 i = 0; i < doc.inputCount; ++i)
    {
        if (!doc.inputs[i].hasWitnessUtxo || doc.inputs[i].witnessUtxoScriptLen <= 0 ||
            doc.inputs[i].witnessUtxoScriptLen > DBTC_MAX_SCRIPT_SIZE)
            return false;
        DStdLib::memcpy(spks[i], doc.inputs[i].witnessUtxoScript, (DSizeT)doc.inputs[i].witnessUtxoScriptLen);
        lens[i] = doc.inputs[i].witnessUtxoScriptLen;
    }
    return true;
}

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

static DUInt32 _GetU32LE(const DByte* p)
{
    return (DUInt32)p[0] | ((DUInt32)p[1] << 8) | ((DUInt32)p[2] << 16) | ((DUInt32)p[3] << 24);
}

static DUInt64 _GetU64LE(const DByte* p)
{
    DUInt64 v = 0;
    for (DInt32 i = 0; i < 8; ++i)
        v |= ((DUInt64)p[i] << (i * 8));
    return v;
}

static DStringA _HexOf(const DByte* data, DInt32 len)
{
    if (!data || len <= 0) return DStringA();
    DStringA out;
    out.Reserve((DUInt32)(len * 2 + 1));
    for (DInt32 i = 0; i < len; ++i)
    {
        char pair[3] = { kHexLower[(data[i] >> 4) & 0x0Fu], kHexLower[data[i] & 0x0Fu], 0 };
        out.Append(pair);
    }
    return out;
}

static DBool _BufAppend(DBuffer& buf, const DByte* data, DInt32 len)
{
    if (len < 0) return false;
    if (len == 0) return true;
    const DUInt32 cur = buf.GetSize();
    if ((DUInt64)cur + (DUInt64)len > (DUInt64)DBTC_PSBT_MAX_BYTES) return false;
    buf.Append(data, (DUInt32)len);
    return buf.GetSize() == cur + (DUInt32)len;
}

static DBool _BufAppendByte(DBuffer& buf, DByte b)
{
    return _BufAppend(buf, &b, 1);
}

static DBool _BufAppendCompact(DBuffer& buf, DUInt64 v)
{
    DByte cs[9];
    const DInt32 n = DBtcTx::EncodeCompactSize(v, cs, 9);
    if (n <= 0) return false;
    return _BufAppend(buf, cs, n);
}

static DBool _BufAppendKV(DBuffer& buf, const DByte* key, DInt32 keyLen, const DByte* val, DInt32 valLen)
{
    if (!_BufAppendCompact(buf, (DUInt64)keyLen)) return false;
    if (!_BufAppend(buf, key, keyLen)) return false;
    if (!_BufAppendCompact(buf, (DUInt64)valLen)) return false;
    if (!_BufAppend(buf, val, valLen)) return false;
    return true;
}

static DBool _ResolveOutputScript(const DBtcOutput& item, DByte out[DBTC_MAX_SCRIPT_SIZE], DInt32& outLen)
{
    if (item.scriptPubKeyLen > 0 && item.scriptPubKeyLen <= DBTC_MAX_SCRIPT_SIZE)
    {
        DStdLib::memcpy(out, item.scriptPubKey, (DSizeT)item.scriptPubKeyLen);
        outLen = item.scriptPubKeyLen;
        return true;
    }
    DBtcAddrInfo info;
    if (!DBtcAddress::ParseAddress(item.address.GetStr(), info)) return false;
    DStdLib::memcpy(out, info.scriptPubKey, (DSizeT)info.scriptPubKeyLen);
    outLen = info.scriptPubKeyLen;
    return true;
}

// 序列化标准非见证未签名交易 (BIP-174 PSBT_GLOBAL_UNSIGNED_TX 强制要求无 witness 且 scriptSig 均为空)
static DBool _SerializeUnsignedTx(const DBtcPsbtDoc& doc, DBuffer& outTx)
{
    outTx = DBuffer();
    if (doc.inputCount <= 0 || doc.inputCount > DBTC_MAX_INPUTS || doc.outputCount <= 0 ||
        doc.outputCount > DBTC_MAX_OUTPUTS)
        return false;

    DByte u32[4];
    _PutU32LE(u32, doc.txVersion);
    if (!_BufAppend(outTx, u32, 4)) return false;
    if (!_BufAppendCompact(outTx, (DUInt64)doc.inputCount)) return false;
    for (DInt32 i = 0; i < doc.inputCount; ++i)
    {
        DByte txidLE[32];
        for (DInt32 b = 0; b < 32; ++b)
            txidLE[b] = doc.txInputs[i].txid[31 - b];
        if (!_BufAppend(outTx, txidLE, 32)) return false;
        _PutU32LE(u32, doc.txInputs[i].vout);
        if (!_BufAppend(outTx, u32, 4)) return false;
        if (!_BufAppendByte(outTx, 0x00u)) return false;  // empty scriptSig (BIP-174 强制)
        _PutU32LE(u32, doc.txInputs[i].sequence);
        if (!_BufAppend(outTx, u32, 4)) return false;
    }

    if (!_BufAppendCompact(outTx, (DUInt64)doc.outputCount)) return false;
    for (DInt32 i = 0; i < doc.outputCount; ++i)
    {
        DByte script[DBTC_MAX_SCRIPT_SIZE];
        DInt32 scriptLen = 0;
        if (!_ResolveOutputScript(doc.txOutputs[i], script, scriptLen)) return false;
        const DBool isZeroAllowed =
            (scriptLen > 0 && (script[0] == 0x6Au || (scriptLen == 4 && script[0] == 0x51u && script[1] == 0x02u &&
                                                      script[2] == 0x4Eu && script[3] == 0x73u)));
        if (doc.txOutputs[i].valueSats == 0ULL && !isZeroAllowed) return false;
        DByte u64[8];
        _PutU64LE(u64, doc.txOutputs[i].valueSats);
        if (!_BufAppend(outTx, u64, 8)) return false;
        if (!_BufAppendCompact(outTx, (DUInt64)scriptLen)) return false;
        if (!_BufAppend(outTx, script, scriptLen)) return false;
    }

    _PutU32LE(u32, doc.lockTime);
    if (!_BufAppend(outTx, u32, 4)) return false;
    return true;
}

static DBool _ParseUnsignedTx(const DByte* data, DInt32 len, DBtcPsbtDoc& doc, DStringA* errOut)
{
    if (!data || len < 10)
    {
        if (errOut) *errOut = "PSBT unsigned transaction is too short";
        return false;
    }
    DInt32 pos = 0;
    doc.txVersion = _GetU32LE(data + pos);
    pos += 4;

    // BIP-174 禁止全局未签名交易带 SegWit marker/flag (0x00 0x01)
    if (pos + 2 <= len && data[pos] == 0x00u && data[pos + 1] == 0x01u)
    {
        if (errOut) *errOut = "PSBT global unsigned transaction must not contain SegWit witness marker";
        return false;
    }

    DUInt64 inCnt = 0;
    DInt32 consumed = 0;
    if (!DBtcTx::DecodeCompactSize(data + pos, len - pos, inCnt, &consumed) || inCnt == 0 ||
        inCnt > (DUInt64)DBTC_MAX_INPUTS)
    {
        if (errOut) *errOut = "PSBT input count is invalid or exceeds limit of 32";
        return false;
    }
    pos += consumed;
    doc.inputCount = (DInt32)inCnt;

    for (DInt32 i = 0; i < doc.inputCount; ++i)
    {
        if (pos + 36 > len) return false;
        for (DInt32 b = 0; b < 32; ++b)
            doc.txInputs[i].txid[b] = data[pos + 31 - b];
        pos += 32;
        doc.txInputs[i].vout = _GetU32LE(data + pos);
        pos += 4;

        DUInt64 ssLen = 0;
        if (!DBtcTx::DecodeCompactSize(data + pos, len - pos, ssLen, &consumed)) return false;
        pos += consumed;
        if (ssLen != 0)
        {
            if (errOut) *errOut = "BIP-174 requires empty scriptSig for every input in unsigned transaction";
            return false;
        }
        if (pos + 4 > len) return false;
        doc.txInputs[i].sequence = _GetU32LE(data + pos);
        pos += 4;
    }

    DUInt64 outCnt = 0;
    if (!DBtcTx::DecodeCompactSize(data + pos, len - pos, outCnt, &consumed) || outCnt == 0 ||
        outCnt > (DUInt64)DBTC_MAX_OUTPUTS)
    {
        if (errOut) *errOut = "PSBT output count is invalid or exceeds limit of 32";
        return false;
    }
    pos += consumed;
    doc.outputCount = (DInt32)outCnt;

    for (DInt32 i = 0; i < doc.outputCount; ++i)
    {
        if (pos + 8 > len) return false;
        doc.txOutputs[i].valueSats = _GetU64LE(data + pos);
        pos += 8;
        DUInt64 spkLen = 0;
        if (!DBtcTx::DecodeCompactSize(data + pos, len - pos, spkLen, &consumed)) return false;
        pos += consumed;
        if (spkLen == 0 || spkLen > (DUInt64)DBTC_MAX_SCRIPT_SIZE || pos + (DInt32)spkLen > len)
        {
            if (errOut) *errOut = "PSBT output script length exceeds supported limit";
            return false;
        }
        DStdLib::memcpy(doc.txOutputs[i].scriptPubKey, data + pos, (DSizeT)spkLen);
        doc.txOutputs[i].scriptPubKeyLen = (DInt32)spkLen;
        pos += (DInt32)spkLen;
    }

    if (pos + 4 != len)
    {
        if (errOut) *errOut = "Trailing bytes at end of PSBT unsigned transaction";
        return false;
    }
    doc.lockTime = _GetU32LE(data + pos);
    return true;
}

static DBool _ReadPsbtKV(const DByte* data, DInt32 len, DInt32& pos, const DByte*& keyOut, DInt32& keyLenOut,
                         const DByte*& valOut, DInt32& valLenOut, DBool& isEndOfMap)
{
    isEndOfMap = false;
    keyOut = NULL;
    keyLenOut = 0;
    valOut = NULL;
    valLenOut = 0;
    if (pos >= len) return false;
    DUInt64 kLen = 0;
    DInt32 c = 0;
    if (!DBtcTx::DecodeCompactSize(data + pos, len - pos, kLen, &c)) return false;
    pos += c;
    if (kLen == 0)
    {
        isEndOfMap = true;
        return true;
    }
    if (kLen > (DUInt64)(len - pos)) return false;
    keyOut = data + pos;
    keyLenOut = (DInt32)kLen;
    pos += keyLenOut;

    DUInt64 vLen = 0;
    if (!DBtcTx::DecodeCompactSize(data + pos, len - pos, vLen, &c)) return false;
    pos += c;
    if (vLen > (DUInt64)(len - pos)) return false;
    valOut = data + pos;
    valLenOut = (DInt32)vLen;
    pos += valLenOut;
    return true;
}

static DBool _FillBip32DerivForAddr(const DBtcMultisigPolicy& policy, const DBtcMultisigAddress& addr,
                                    DBtcPsbtBip32Deriv outDerivs[DBTC_MULTISIG_MAX_COSIGNERS], DInt32& outCount)
{
    outCount = 0;
    for (DInt32 k = 0; k < addr.total && k < DBTC_MULTISIG_MAX_COSIGNERS; ++k)
    {
        const DInt32 origIdx = addr.cosignerOrder[k];
        if (origIdx < 0 || origIdx >= policy.total) continue;
        const DBtcCosigner& cs = policy.cosigners[origIdx];
        if (!cs.hasMasterFp) continue;

        DBtcPsbtBip32Deriv& d = outDerivs[outCount];
        DStdLib::memcpy(d.pubKey, addr.sortedPubKeys[k], 33);
        DStdLib::memcpy(d.masterFp, cs.masterFp, 4);
        d.pathLen = 0;
        if (!cs.originPath.IsEmpty())
        {
            const DInt32 n = DBIP32::ParsePath(cs.originPath.GetStr(), d.path, DBTC_PSBT_MAX_PATH_DEPTH - 2);
            if (n > 0) d.pathLen = n;
        }
        if (d.pathLen + 2 <= DBTC_PSBT_MAX_PATH_DEPTH)
        {
            d.path[d.pathLen++] = addr.changeBranch;
            d.path[d.pathLen++] = addr.addressIndex;
            ++outCount;
        }
    }
    return true;
}

static DBool _CheckInputWitnessScriptMatch(const DBtcPsbtInput& in)
{
    if (!in.hasWitnessUtxo || in.witnessUtxoScriptLen != 34 || in.witnessUtxoScript[0] != 0x00u ||
        in.witnessUtxoScript[1] != 0x20u)
        return false;
    if (in.witnessScriptLen <= 0 || in.witnessScriptLen > DBTC_MULTISIG_MAX_WITNESS_SCRIPT) return false;
    DByte expectedSpk[34];
    if (!DBtcMultisig::WitnessScriptToScriptPubKey(in.witnessScript, in.witnessScriptLen, expectedSpk, NULL, false))
        return false;
    return DStdLib::memcmp(expectedSpk, in.witnessUtxoScript, 34) == 0;
}

static DBool _HasPartialSigForPubKey(const DBtcPsbtInput& in, const DByte pubKey[33], DInt32* idxOut = NULL)
{
    for (DInt32 i = 0; i < in.partialSigCount; ++i)
    {
        if (DStdLib::memcmp(in.partialSigs[i].pubKey, pubKey, 33) == 0)
        {
            if (idxOut) *idxOut = i;
            return true;
        }
    }
    return false;
}

static DBool _IsAllowedBtcBip32Path(const DUInt32* path, DInt32 pathLen)
{
    if (!path || pathLen < 4 || pathLen > DBTC_PSBT_MAX_PATH_DEPTH) return false;
    // 严格白名单: 仅允许比特币标准 purpose (44'/49'/84'/86'/48') + coin_type (0'/1') + hardened account,
    // 严禁恶意 PSBT 诱导钱包派生以太坊 (44'/60') / 波场 (44'/195') 等跨链私钥签名!
    const DUInt32 p0 = path[0];
    const DUInt32 p1 = path[1];
    const DUInt32 p2 = path[2];
    if ((p0 & DBIP32_HARDENED) == 0u || (p1 & DBIP32_HARDENED) == 0u || (p2 & DBIP32_HARDENED) == 0u) return false;
    const DUInt32 purpose = p0 & ~DBIP32_HARDENED;
    const DUInt32 coin = p1 & ~DBIP32_HARDENED;
    if (purpose != 44u && purpose != 49u && purpose != 84u && purpose != 86u && purpose != 48u) return false;
    if (coin != 0u && coin != 1u) return false;
    return true;
}

static DBool _IsValidWitnessStackFraming(const DBuffer& wit)
{
    const DByte* p = wit.GetBuf();
    const DInt32 len = (DInt32)wit.GetSize();
    if (!p || len <= 0) return false;
    DUInt64 nItems = 0;
    DInt32 used = 0;
    if (!DBtcTx::DecodeCompactSize(p, len, nItems, &used) || nItems > 100ULL) return false;
    DInt32 pos = used;
    for (DUInt64 k = 0; k < nItems; ++k)
    {
        if (pos >= len) return false;
        DUInt64 itemLen = 0;
        DInt32 c = 0;
        if (!DBtcTx::DecodeCompactSize(p + pos, len - pos, itemLen, &c)) return false;
        pos += c;
        if (itemLen > (DUInt64)(len - pos)) return false;
        pos += (DInt32)itemLen;
    }
    return pos == len;
}

static DBool _ComputeUnsignedTxId(const DBtcPsbtDoc& doc, DByte txidOut[32])
{
    DBuffer raw;
    if (!_SerializeUnsignedTx(doc, raw)) return false;
    DByte h[32];
    DBtcTx::Hash256(raw.GetBuf(), (DInt32)raw.GetSize(), h);
    for (DInt32 i = 0; i < 32; ++i)
        txidOut[i] = h[31 - i];
    return true;
}

static DBool _IsValidSchnorrSigLenAndSighash(const DByte* sig, DInt32 sigLen)
{
    if (!sig) return false;
    if (sigLen == 64) return true;
    if (sigLen == 65) return sig[64] != 0x00u;
    return false;
}

static DBool _ComputeTapLeafHash(DByte leafVersion, const DByte* script, DInt32 scriptLen, DByte out32[32])
{
    if (scriptLen < 0 || (scriptLen > 0 && !script)) return false;
    DBuffer pre;
    if (!_BufAppendByte(pre, leafVersion) || !_BufAppendCompact(pre, (DUInt64)scriptLen)) return false;
    if (scriptLen > 0 && !_BufAppend(pre, script, scriptLen)) return false;
    DECP256K1::TaggedHash("TapLeaf", pre.GetBuf(), (DInt32)pre.GetSize(), out32);
    return true;
}

static DVoid _ComputeTapBranchHash(const DByte a[32], const DByte b[32], DByte out32[32])
{
    DByte cat[64];
    if (DStdLib::memcmp(a, b, 32) <= 0)
    {
        DStdLib::memcpy(cat, a, 32);
        DStdLib::memcpy(cat + 32, b, 32);
    }
    else
    {
        DStdLib::memcpy(cat, b, 32);
        DStdLib::memcpy(cat + 32, a, 32);
    }
    DECP256K1::TaggedHash("TapBranch", cat, 64, out32);
}

static DBool _VerifyTapLeafControlBlock(const DBtcPsbtTapLeafScript& leaf, const DByte outputXOnly32[32],
                                        DByte outLeafHash32[32])
{
    const DInt32 cbLen = (DInt32)leaf.controlBlock.GetSize();
    const DInt32 scLen = (DInt32)leaf.script.GetSize();
    if (cbLen < 33 || ((cbLen - 33) % 32) != 0 || cbLen > 33 + 128 * 32 || scLen <= 0) return false;
    const DByte* cb = leaf.controlBlock.GetBuf();
    if (leaf.leafVersion != 0xC0u || (cb[0] & 0xFEu) != 0xC0u) return false;

    if (!_ComputeTapLeafHash(leaf.leafVersion, leaf.script.GetBuf(), scLen, outLeafHash32)) return false;
    DByte cur[32];
    DStdLib::memcpy(cur, outLeafHash32, 32);
    const DInt32 depth = (cbLen - 33) / 32;
    for (DInt32 d = 0; d < depth; ++d)
    {
        DByte next[32];
        _ComputeTapBranchHash(cur, cb + 33 + d * 32, next);
        DStdLib::memcpy(cur, next, 32);
    }

    DByte intPub33[33], intPub64[64];
    intPub33[0] = 0x02u;
    DStdLib::memcpy(intPub33 + 1, cb + 1, 32);
    if (!DECP256K1::DecompressPubKey(intPub33, intPub64)) return false;

    DByte tweakIn[64], tweak[32], outPub64[64];
    DStdLib::memcpy(tweakIn, cb + 1, 32);
    DStdLib::memcpy(tweakIn + 32, cur, 32);
    DECP256K1::TaggedHash("TapTweak", tweakIn, 64, tweak);
    if (!DECP256K1::PointAddScalarG(tweak, intPub64, outPub64)) return false;

    const DByte parity = (DByte)(outPub64[63] & 1u);
    return (DStdLib::memcmp(outPub64, outputXOnly32, 32) == 0) && (parity == (cb[0] & 1u));
}

static DBool _HasTapScriptSig(const DBtcPsbtInput& in, const DByte xonly32[32], const DByte leafHash32[32],
                              DInt32* idxOut = NULL)
{
    for (DInt32 i = 0; i < in.tapScriptSigCount; ++i)
    {
        if (DStdLib::memcmp(in.tapScriptSigs[i].xonlyPubKey, xonly32, 32) == 0 &&
            DStdLib::memcmp(in.tapScriptSigs[i].leafHash, leafHash32, 32) == 0)
        {
            if (idxOut) *idxOut = i;
            return true;
        }
    }
    return false;
}

static DBool _ComputeTapscriptSighash(const DBtcPsbtDoc& doc,
                                      const DByte allInSpks[DBTC_MAX_INPUTS][DBTC_MAX_SCRIPT_SIZE],
                                      const DInt32 allInSpkLens[DBTC_MAX_INPUTS], DInt32 inIdx,
                                      const DByte leafHash32[32], DByte shType, DByte out32[32])
{
    if (inIdx < 0 || inIdx >= doc.inputCount || doc.outputCount <= 0) return false;
    if (shType != 0x00u && shType != 0x01u) return false;

    DBuffer prevouts, amounts, spks, seqs, outs;
    for (DInt32 i = 0; i < doc.inputCount; ++i)
    {
        DByte txidLE[32], u32[4], u64[8];
        for (DInt32 b = 0; b < 32; ++b)
            txidLE[b] = doc.txInputs[i].txid[31 - b];
        _PutU32LE(u32, doc.txInputs[i].vout);
        if (!_BufAppend(prevouts, txidLE, 32) || !_BufAppend(prevouts, u32, 4)) return false;

        _PutU64LE(u64, doc.inputs[i].witnessUtxoAmount);
        if (!_BufAppend(amounts, u64, 8)) return false;

        if (!_BufAppendCompact(spks, (DUInt64)allInSpkLens[i]) || !_BufAppend(spks, allInSpks[i], allInSpkLens[i]))
            return false;

        _PutU32LE(u32, doc.txInputs[i].sequence);
        if (!_BufAppend(seqs, u32, 4)) return false;
    }
    for (DInt32 o = 0; o < doc.outputCount; ++o)
    {
        DByte spk[DBTC_MAX_SCRIPT_SIZE];
        DInt32 spkLen = 0;
        if (!_ResolveOutputScript(doc.txOutputs[o], spk, spkLen)) return false;
        DByte u64[8];
        _PutU64LE(u64, doc.txOutputs[o].valueSats);
        if (!_BufAppend(outs, u64, 8) || !_BufAppendCompact(outs, (DUInt64)spkLen) || !_BufAppend(outs, spk, spkLen))
            return false;
    }

    DByte shaPrevouts[32], shaAmounts[32], shaSpks[32], shaSeqs[32], shaOuts[32];
    DDigest::SHA256Span(prevouts.GetBuf(), prevouts.GetSize(), shaPrevouts);
    DDigest::SHA256Span(amounts.GetBuf(), amounts.GetSize(), shaAmounts);
    DDigest::SHA256Span(spks.GetBuf(), spks.GetSize(), shaSpks);
    DDigest::SHA256Span(seqs.GetBuf(), seqs.GetSize(), shaSeqs);
    DDigest::SHA256Span(outs.GetBuf(), outs.GetSize(), shaOuts);

    DBuffer sigMsg;
    const DByte hdr[2] = { 0x00u, shType };
    DByte vLe[4], ltLe[4], idxLe[4];
    _PutU32LE(vLe, doc.txVersion);
    _PutU32LE(ltLe, doc.lockTime);
    _PutU32LE(idxLe, (DUInt32)inIdx);
    const DByte spendType = 0x02u;  // ext_flag = 1 (Tapscript), no annex
    const DByte kvCodeSep[5] = { 0x00u, 0xFFu, 0xFFu, 0xFFu, 0xFFu };

    if (!_BufAppend(sigMsg, hdr, 2) || !_BufAppend(sigMsg, vLe, 4) || !_BufAppend(sigMsg, ltLe, 4) ||
        !_BufAppend(sigMsg, shaPrevouts, 32) || !_BufAppend(sigMsg, shaAmounts, 32) ||
        !_BufAppend(sigMsg, shaSpks, 32) || !_BufAppend(sigMsg, shaSeqs, 32) || !_BufAppend(sigMsg, shaOuts, 32) ||
        !_BufAppendByte(sigMsg, spendType) || !_BufAppend(sigMsg, idxLe, 4) || !_BufAppend(sigMsg, leafHash32, 32) ||
        !_BufAppend(sigMsg, kvCodeSep, 5))
        return false;

    DECP256K1::TaggedHash("TapSighash", sigMsg.GetBuf(), (DInt32)sigMsg.GetSize(), out32);
    return true;
}

// 解析标准 BIP-342 Tapscript 叶子脚本: 支持 pk(X) / and_v(v:pk(X), older|after) / multi_a(k, X1..Xn) /
// and_v(v:multi_a(k, X1..Xn), older|after)
static DBool _ParseTapLeafPolicy(const DByte* sc, DInt32 scLen, DByte outPubs[DBTC_PSBT_MAX_TAP_SIGS][32],
                                 DInt32& outPubCount, DInt32& outThreshold, DBool& outIsMultiA)
{
    outPubCount = 0;
    outThreshold = 0;
    outIsMultiA = false;
    if (!sc || scLen < 34 || sc[0] != 0x20u) return false;

    auto isValidTimelockTail = [](const DByte* p, DInt32 rem) -> DBool
    {
        if (rem <= 0) return false;
        DInt32 pos = 0;
        if (p[pos] >= 0x51u && p[pos] <= 0x60u)
        {
            pos += 1;
        }
        else if (p[pos] >= 0x01u && p[pos] <= 0x05u)
        {
            const DInt32 nBytes = (DInt32)p[pos];
            if (pos + 1 + nBytes >= rem) return false;
            if (nBytes == 1)
            {
                // BIP-342 MINIMALDATA: 1..16 必须使用 OP_1..OP_16, 0/负零/负数均非法
                if (p[pos + 1] < 17u || p[pos + 1] > 127u) return false;
            }
            else
            {
                const DByte msb = p[pos + nBytes];
                if ((msb & 0x80u) != 0u) return false;
                if (msb == 0x00u && (p[pos + nBytes - 1] & 0x80u) == 0u) return false;
            }
            pos += 1 + nBytes;
        }
        else
        {
            return false;
        }
        if (pos >= rem) return false;
        if (p[pos] != 0xB1u && p[pos] != 0xB2u) return false;
        ++pos;
        return pos == rem;
    };

    // Case 1: 单密钥 pk(X) 或 and_v(v:pk(X), older/after)
    if (scLen == 34 && sc[33] == 0xACu)
    {
        DStdLib::memcpy(outPubs[0], sc + 1, 32);
        outPubCount = 1;
        outThreshold = 1;
        outIsMultiA = false;
        return true;
    }
    if (scLen > 34 && sc[33] == 0xADu && isValidTimelockTail(sc + 34, scLen - 34))
    {
        DStdLib::memcpy(outPubs[0], sc + 1, 32);
        outPubCount = 1;
        outThreshold = 1;
        outIsMultiA = false;
        return true;
    }

    // Case 2: multi_a(k, X1..Xn): 0x20 <X1> OP_CHECKSIG (0x20 <Xi> OP_CHECKSIGADD)* <push k> (OP_NUMEQUAL |
    // OP_NUMEQUALVERIFY <timelock>)
    if (sc[33] != 0xACu) return false;
    DStdLib::memcpy(outPubs[0], sc + 1, 32);
    DInt32 n = 1;
    DInt32 pos = 34;
    while (pos + 34 <= scLen && sc[pos] == 0x20u && sc[pos + 33] == 0xBAu)
    {
        if (n >= DBTC_PSBT_MAX_TAP_SIGS) return false;
        DStdLib::memcpy(outPubs[n++], sc + pos + 1, 32);
        pos += 34;
    }
    if (pos >= scLen) return false;

    DInt32 k = 0;
    if (sc[pos] >= 0x51u && sc[pos] <= 0x60u)
    {
        k = (DInt32)(sc[pos] - 0x50u);
        ++pos;
    }
    else if (sc[pos] == 0x01u && pos + 1 < scLen && sc[pos + 1] >= 17u && sc[pos + 1] <= 127u)
    {
        k = (DInt32)sc[pos + 1];
        pos += 2;
    }
    else
    {
        return false;
    }
    if (k < 1 || k > n || pos >= scLen) return false;

    if (sc[pos] == 0x9Cu && pos + 1 == scLen)
    {
        outPubCount = n;
        outThreshold = k;
        outIsMultiA = true;
        return true;
    }
    if (sc[pos] == 0x9Du && isValidTimelockTail(sc + pos + 1, scLen - pos - 1))
    {
        outPubCount = n;
        outThreshold = k;
        outIsMultiA = true;
        return true;
    }
    return false;
}
}  // namespace

DBtcPsbtPartialSig::DBtcPsbtPartialSig() : derSigLen(0)
{
    DStdLib::memset(pubKey, 0, sizeof(pubKey));
    DStdLib::memset(derSig, 0, sizeof(derSig));
}

DBtcPsbtBip32Deriv::DBtcPsbtBip32Deriv() : pathLen(0)
{
    DStdLib::memset(pubKey, 0, sizeof(pubKey));
    DStdLib::memset(masterFp, 0, sizeof(masterFp));
    DStdLib::memset(path, 0, sizeof(path));
}

DBtcPsbtTapBip32Deriv::DBtcPsbtTapBip32Deriv() : pathLen(0)
{
    DStdLib::memset(xonlyPubKey, 0, sizeof(xonlyPubKey));
    DStdLib::memset(masterFp, 0, sizeof(masterFp));
    DStdLib::memset(path, 0, sizeof(path));
}

DBtcPsbtTapLeafScript::DBtcPsbtTapLeafScript() : leafVersion(0xC0u) {}

DBtcPsbtTapScriptSig::DBtcPsbtTapScriptSig() : sigLen(0)
{
    DStdLib::memset(xonlyPubKey, 0, sizeof(xonlyPubKey));
    DStdLib::memset(leafHash, 0, sizeof(leafHash));
    DStdLib::memset(sig, 0, sizeof(sig));
}

DBtcPsbtInput::DBtcPsbtInput()
    : hasWitnessUtxo(false),
      witnessUtxoAmount(0),
      witnessUtxoScriptLen(0),
      witnessScriptLen(0),
      redeemScriptLen(0),
      hasTapInternalKey(false),
      hasTapBip32Deriv(false),
      tapKeySigLen(0),
      hasTapMerkleRoot(false),
      tapLeafScriptCount(0),
      tapScriptSigCount(0),
      hasSighashType(false),
      sighashType(1),
      partialSigCount(0),
      bip32DerivCount(0)
{
    DStdLib::memset(witnessUtxoScript, 0, sizeof(witnessUtxoScript));
    DStdLib::memset(witnessScript, 0, sizeof(witnessScript));
    DStdLib::memset(redeemScript, 0, sizeof(redeemScript));
    DStdLib::memset(tapInternalKey, 0, sizeof(tapInternalKey));
    DStdLib::memset(tapKeySig, 0, sizeof(tapKeySig));
    DStdLib::memset(tapMerkleRoot, 0, sizeof(tapMerkleRoot));
}

DBtcPsbtOutput::DBtcPsbtOutput()
    : witnessScriptLen(0), hasTapInternalKey(false), hasTapBip32Deriv(false), bip32DerivCount(0)
{
    DStdLib::memset(witnessScript, 0, sizeof(witnessScript));
    DStdLib::memset(tapInternalKey, 0, sizeof(tapInternalKey));
}

DBtcPsbtDoc::DBtcPsbtDoc() : psbtVersion(0), txVersion(2), lockTime(0), inputCount(0), outputCount(0) {}

DVoid DBtcPsbtDoc::Reset()
{
    psbtVersion = 0;
    txVersion = 2;
    lockTime = 0;
    for (DInt32 i = 0; i < inputCount && i < DBTC_MAX_INPUTS; ++i)
    {
        txInputs[i] = DBtcUtxo();
        inputs[i] = DBtcPsbtInput();
    }
    inputCount = 0;
    for (DInt32 i = 0; i < outputCount && i < DBTC_MAX_OUTPUTS; ++i)
    {
        txOutputs[i] = DBtcOutput();
        outputs[i] = DBtcPsbtOutput();
    }
    outputCount = 0;
}

DBtcPsbtInputSummary::DBtcPsbtInputSummary()
    : vout(0), valueSats(0), threshold(0), total(0), validSigCount(0), finalized(false), signedPubKeyCount(0)
{
}

DBtcPsbtOutputSummary::DBtcPsbtOutputSummary() : valueSats(0), isOwnChange(false), changeBranch(0), changeIndex(0) {}

DBtcPsbtInspectSummary::DBtcPsbtInspectSummary()
    : ok(false),
      psbtVersion(0),
      totalInSats(0),
      totalOutSats(0),
      feeSats(0),
      estimatedVSize(0),
      feeRateSatVb(0),
      threshold(0),
      totalCosigners(0),
      minSignedCount(0),
      maxSignedCount(0),
      readyToFinalize(false),
      alreadyFinalized(false),
      inputCount(0),
      outputCount(0)
{
}

DVoid DBtcPsbtInspectSummary::Reset()
{
    ok = false;
    psbtVersion = 0;
    txidHex.Empty();
    totalInSats = 0;
    totalOutSats = 0;
    feeSats = 0;
    estimatedVSize = 0;
    feeRateSatVb = 0;
    threshold = 0;
    totalCosigners = 0;
    minSignedCount = 0;
    maxSignedCount = 0;
    readyToFinalize = false;
    alreadyFinalized = false;
    for (DInt32 i = 0; i < inputCount && i < DBTC_MAX_INPUTS; ++i)
        inputs[i] = DBtcPsbtInputSummary();
    inputCount = 0;
    for (DInt32 i = 0; i < outputCount && i < DBTC_MAX_OUTPUTS; ++i)
        outputs[i] = DBtcPsbtOutputSummary();
    outputCount = 0;
    message.Empty();
}

DStringA DBtcPsbt::EncodeBase64(const DByte* data, DInt32 len)
{
    if (!data || len <= 0) return DStringA();
    DStringA out;
    out.Reserve((DUInt32)(((len + 2) / 3) * 4 + 1));
    for (DInt32 i = 0; i < len; i += 3)
    {
        const DUInt32 b0 = data[i];
        const DUInt32 b1 = (i + 1 < len) ? data[i + 1] : 0u;
        const DUInt32 b2 = (i + 2 < len) ? data[i + 2] : 0u;
        const DUInt32 triple = (b0 << 16) | (b1 << 8) | b2;
        char quad[5];
        quad[0] = kB64Table[(triple >> 18) & 0x3Fu];
        quad[1] = kB64Table[(triple >> 12) & 0x3Fu];
        quad[2] = (i + 1 < len) ? kB64Table[(triple >> 6) & 0x3Fu] : '=';
        quad[3] = (i + 2 < len) ? kB64Table[triple & 0x3Fu] : '=';
        quad[4] = 0;
        out.Append(quad);
    }
    return out;
}

DBool DBtcPsbt::DecodeBase64(DCStr b64, DBuffer& outBytes)
{
    outBytes = DBuffer();
    if (!b64 || !b64[0]) return false;

    DInt32 vals[4];
    DInt32 vPos = 0;
    DInt32 padSeen = 0;
    for (DCStr p = b64; *p != 0; ++p)
    {
        char c = *p;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (padSeen > 0 && c != '=') return false;

        DInt32 v = -1;
        if (c >= 'A' && c <= 'Z')
            v = c - 'A';
        else if (c >= 'a' && c <= 'z')
            v = c - 'a' + 26;
        else if (c >= '0' && c <= '9')
            v = c - '0' + 52;
        else if (c == '+')
            v = 62;
        else if (c == '/')
            v = 63;
        else if (c == '=')
        {
            v = -2;
            ++padSeen;
            if (padSeen > 2) return false;
        }
        else
            return false;

        vals[vPos++] = v;
        if (vPos == 4)
        {
            if (vals[0] < 0 || vals[1] < 0) return false;
            DByte out3[3];
            DInt32 outN = 1;
            out3[0] = (DByte)((vals[0] << 2) | (vals[1] >> 4));
            if (vals[2] == -2)
            {
                if (vals[3] != -2) return false;
                if ((vals[1] & 0x0F) != 0) return false;
            }
            else if (vals[3] == -2)
            {
                if ((vals[2] & 0x03) != 0) return false;
                out3[1] = (DByte)(((vals[1] & 0x0F) << 4) | (vals[2] >> 2));
                outN = 2;
            }
            else
            {
                out3[1] = (DByte)(((vals[1] & 0x0F) << 4) | (vals[2] >> 2));
                out3[2] = (DByte)(((vals[2] & 0x03) << 6) | vals[3]);
                outN = 3;
            }
            if (!_BufAppend(outBytes, out3, outN)) return false;
            vPos = 0;
        }
    }
    return vPos == 0 && outBytes.GetSize() > 0;
}

DBool DBtcPsbt::Serialize(const DBtcPsbtDoc& doc, DBuffer& outBytes, DStringA* errOut)
{
    outBytes = DBuffer();
    if (errOut) *errOut = DStringA();

    // 1. Magic + Global map (BIP-174 v0 或 BIP-370 v2)
    if (!_BufAppend(outBytes, kPsbtMagic, 5)) return false;
    if (doc.psbtVersion == 2U)
    {
        if (doc.inputCount <= 0 || doc.inputCount > DBTC_MAX_INPUTS || doc.outputCount <= 0 ||
            doc.outputCount > DBTC_MAX_OUTPUTS)
            return false;
        DByte v4[4];
        _PutU32LE(v4, doc.txVersion);
        if (!_BufAppendKV(outBytes, &kPsbtGlobalTxVersion, 1, v4, 4)) return false;
        if (doc.lockTime != 0U)
        {
            _PutU32LE(v4, doc.lockTime);
            if (!_BufAppendKV(outBytes, &kPsbtGlobalFallbackLocktime, 1, v4, 4)) return false;
        }
        DByte cs[9];
        DInt32 csN = DBtcTx::EncodeCompactSize((DUInt64)doc.inputCount, cs, 9);
        if (csN <= 0 || !_BufAppendKV(outBytes, &kPsbtGlobalInputCount, 1, cs, csN)) return false;
        csN = DBtcTx::EncodeCompactSize((DUInt64)doc.outputCount, cs, 9);
        if (csN <= 0 || !_BufAppendKV(outBytes, &kPsbtGlobalOutputCount, 1, cs, csN)) return false;
        _PutU32LE(v4, 2U);
        if (!_BufAppendKV(outBytes, &kPsbtGlobalVersion, 1, v4, 4)) return false;
        if (!_BufAppendByte(outBytes, 0x00u)) return false;
    }
    else
    {
        DBuffer unsignedTx;
        if (!_SerializeUnsignedTx(doc, unsignedTx))
        {
            if (errOut) *errOut = "Failed to serialize PSBT unsigned transaction";
            return false;
        }
        const DByte gKey = kPsbtGlobalUnsignedTx;
        if (!_BufAppendKV(outBytes, &gKey, 1, unsignedTx.GetBuf(), (DInt32)unsignedTx.GetSize())) return false;
        if (!_BufAppendByte(outBytes, 0x00u)) return false;  // end of global map
    }

    // 2. Per-input maps
    for (DInt32 i = 0; i < doc.inputCount; ++i)
    {
        const DBtcPsbtInput& in = doc.inputs[i];
        if (doc.psbtVersion == 2U)
        {
            DByte txidLE[32];
            for (DInt32 b = 0; b < 32; ++b)
                txidLE[b] = doc.txInputs[i].txid[31 - b];
            if (!_BufAppendKV(outBytes, &kPsbtInPreviousTxid, 1, txidLE, 32)) return false;
            DByte u4[4];
            _PutU32LE(u4, doc.txInputs[i].vout);
            if (!_BufAppendKV(outBytes, &kPsbtInOutputIndex, 1, u4, 4)) return false;
            _PutU32LE(u4, doc.txInputs[i].sequence);
            if (!_BufAppendKV(outBytes, &kPsbtInSequence, 1, u4, 4)) return false;
        }
        if (in.nonWitnessUtxo.GetSize() > 0)
        {
            if (!_BufAppendKV(outBytes, &kPsbtInNonWitnessUtxo, 1, in.nonWitnessUtxo.GetBuf(),
                              (DInt32)in.nonWitnessUtxo.GetSize()))
                return false;
        }
        if (in.hasWitnessUtxo)
        {
            DByte val[8 + 9 + DBTC_MAX_SCRIPT_SIZE];
            _PutU64LE(val, in.witnessUtxoAmount);
            const DInt32 csN = DBtcTx::EncodeCompactSize((DUInt64)in.witnessUtxoScriptLen, val + 8, 9);
            if (csN <= 0 || in.witnessUtxoScriptLen <= 0 || in.witnessUtxoScriptLen > DBTC_MAX_SCRIPT_SIZE)
                return false;
            DStdLib::memcpy(val + 8 + csN, in.witnessUtxoScript, (DSizeT)in.witnessUtxoScriptLen);
            const DByte k = kPsbtInWitnessUtxo;
            if (!_BufAppendKV(outBytes, &k, 1, val, 8 + csN + in.witnessUtxoScriptLen)) return false;
        }
        for (DInt32 s = 0; s < in.partialSigCount; ++s)
        {
            DByte k[34];
            k[0] = kPsbtInPartialSig;
            DStdLib::memcpy(k + 1, in.partialSigs[s].pubKey, 33);
            if (!_BufAppendKV(outBytes, k, 34, in.partialSigs[s].derSig, in.partialSigs[s].derSigLen)) return false;
        }
        if (in.hasSighashType)
        {
            DByte v[4];
            _PutU32LE(v, in.sighashType);
            const DByte k = kPsbtInSighashType;
            if (!_BufAppendKV(outBytes, &k, 1, v, 4)) return false;
        }
        if (in.redeemScriptLen > 0)
        {
            if (!_BufAppendKV(outBytes, &kPsbtInRedeemScript, 1, in.redeemScript, in.redeemScriptLen)) return false;
        }
        if (in.witnessScriptLen > 0)
        {
            const DByte k = kPsbtInWitnessScript;
            if (!_BufAppendKV(outBytes, &k, 1, in.witnessScript, in.witnessScriptLen)) return false;
        }
        for (DInt32 d = 0; d < in.bip32DerivCount; ++d)
        {
            DByte k[34];
            k[0] = kPsbtInBip32Deriv;
            DStdLib::memcpy(k + 1, in.bip32Derivs[d].pubKey, 33);
            DByte v[4 + DBTC_PSBT_MAX_PATH_DEPTH * 4];
            DStdLib::memcpy(v, in.bip32Derivs[d].masterFp, 4);
            for (DInt32 p = 0; p < in.bip32Derivs[d].pathLen; ++p)
                _PutU32LE(v + 4 + p * 4, in.bip32Derivs[d].path[p]);
            if (!_BufAppendKV(outBytes, k, 34, v, 4 + in.bip32Derivs[d].pathLen * 4)) return false;
        }
        if (in.finalScriptSig.GetSize() > 0)
        {
            if (!_BufAppendKV(outBytes, &kPsbtInFinalScriptSig, 1, in.finalScriptSig.GetBuf(),
                              (DInt32)in.finalScriptSig.GetSize()))
                return false;
        }
        if (in.finalScriptWitness.GetSize() > 0)
        {
            const DByte k = kPsbtInFinalScriptWitness;
            if (!_BufAppendKV(outBytes, &k, 1, in.finalScriptWitness.GetBuf(), (DInt32)in.finalScriptWitness.GetSize()))
                return false;
        }
        if (in.tapKeySigLen == 64 || in.tapKeySigLen == 65)
        {
            if (!_BufAppendKV(outBytes, &kPsbtInTapKeySig, 1, in.tapKeySig, in.tapKeySigLen)) return false;
        }
        for (DInt32 ts = 0; ts < in.tapScriptSigCount; ++ts)
        {
            if (in.tapScriptSigs[ts].sigLen != 64 && in.tapScriptSigs[ts].sigLen != 65) continue;
            DByte k[65];
            k[0] = kPsbtInTapScriptSig;
            DStdLib::memcpy(k + 1, in.tapScriptSigs[ts].xonlyPubKey, 32);
            DStdLib::memcpy(k + 33, in.tapScriptSigs[ts].leafHash, 32);
            if (!_BufAppendKV(outBytes, k, 65, in.tapScriptSigs[ts].sig, in.tapScriptSigs[ts].sigLen)) return false;
        }
        for (DInt32 tl = 0; tl < in.tapLeafScriptCount; ++tl)
        {
            const DBtcPsbtTapLeafScript& lf = in.tapLeafScripts[tl];
            if (lf.controlBlock.GetSize() < 33u || lf.script.GetSize() == 0u) continue;
            DBuffer kBuf, vBuf;
            if (!_BufAppendByte(kBuf, kPsbtInTapLeafScript) ||
                !_BufAppend(kBuf, lf.controlBlock.GetBuf(), (DInt32)lf.controlBlock.GetSize()) ||
                !_BufAppend(vBuf, lf.script.GetBuf(), (DInt32)lf.script.GetSize()) ||
                !_BufAppendByte(vBuf, lf.leafVersion) ||
                !_BufAppendKV(outBytes, kBuf.GetBuf(), (DInt32)kBuf.GetSize(), vBuf.GetBuf(), (DInt32)vBuf.GetSize()))
                return false;
        }
        if (in.hasTapBip32Deriv && in.tapBip32Deriv.pathLen >= 0 &&
            in.tapBip32Deriv.pathLen <= DBTC_PSBT_MAX_PATH_DEPTH)
        {
            DByte k[33];
            k[0] = kPsbtInTapBip32Deriv;
            DStdLib::memcpy(k + 1, in.tapBip32Deriv.xonlyPubKey, 32);
            DByte v[1 + 4 + DBTC_PSBT_MAX_PATH_DEPTH * 4];
            v[0] = 0x00u;  // 0 leaf hashes (key-path Taproot)
            DStdLib::memcpy(v + 1, in.tapBip32Deriv.masterFp, 4);
            for (DInt32 p = 0; p < in.tapBip32Deriv.pathLen; ++p)
                _PutU32LE(v + 5 + p * 4, in.tapBip32Deriv.path[p]);
            if (!_BufAppendKV(outBytes, k, 33, v, 5 + in.tapBip32Deriv.pathLen * 4)) return false;
        }
        if (in.hasTapInternalKey)
        {
            if (!_BufAppendKV(outBytes, &kPsbtInTapInternalKey, 1, in.tapInternalKey, 32)) return false;
        }
        if (in.hasTapMerkleRoot)
        {
            if (!_BufAppendKV(outBytes, &kPsbtInTapMerkleRoot, 1, in.tapMerkleRoot, 32)) return false;
        }
        if (!_BufAppendByte(outBytes, 0x00u)) return false;
    }

    // 3. Per-output maps
    for (DInt32 i = 0; i < doc.outputCount; ++i)
    {
        const DBtcPsbtOutput& out = doc.outputs[i];
        if (doc.psbtVersion == 2U)
        {
            DByte amt8[8];
            _PutU64LE(amt8, doc.txOutputs[i].valueSats);
            if (!_BufAppendKV(outBytes, &kPsbtOutAmount, 1, amt8, 8)) return false;
            DByte spk[DBTC_MAX_SCRIPT_SIZE];
            DInt32 spkLen = 0;
            if (!_ResolveOutputScript(doc.txOutputs[i], spk, spkLen)) return false;
            if (!_BufAppendKV(outBytes, &kPsbtOutScript, 1, spk, spkLen)) return false;
        }
        if (out.witnessScriptLen > 0)
        {
            const DByte k = kPsbtOutWitnessScript;
            if (!_BufAppendKV(outBytes, &k, 1, out.witnessScript, out.witnessScriptLen)) return false;
        }
        for (DInt32 d = 0; d < out.bip32DerivCount; ++d)
        {
            DByte k[34];
            k[0] = kPsbtOutBip32Deriv;
            DStdLib::memcpy(k + 1, out.bip32Derivs[d].pubKey, 33);
            DByte v[4 + DBTC_PSBT_MAX_PATH_DEPTH * 4];
            DStdLib::memcpy(v, out.bip32Derivs[d].masterFp, 4);
            for (DInt32 p = 0; p < out.bip32Derivs[d].pathLen; ++p)
                _PutU32LE(v + 4 + p * 4, out.bip32Derivs[d].path[p]);
            if (!_BufAppendKV(outBytes, k, 34, v, 4 + out.bip32Derivs[d].pathLen * 4)) return false;
        }
        if (out.hasTapInternalKey)
        {
            if (!_BufAppendKV(outBytes, &kPsbtOutTapInternalKey, 1, out.tapInternalKey, 32)) return false;
        }
        if (out.hasTapBip32Deriv && out.tapBip32Deriv.pathLen >= 0 &&
            out.tapBip32Deriv.pathLen <= DBTC_PSBT_MAX_PATH_DEPTH)
        {
            DByte k[33];
            k[0] = kPsbtOutTapBip32Deriv;
            DStdLib::memcpy(k + 1, out.tapBip32Deriv.xonlyPubKey, 32);
            DByte v[1 + 4 + DBTC_PSBT_MAX_PATH_DEPTH * 4];
            v[0] = 0x00u;
            DStdLib::memcpy(v + 1, out.tapBip32Deriv.masterFp, 4);
            for (DInt32 p = 0; p < out.tapBip32Deriv.pathLen; ++p)
                _PutU32LE(v + 5 + p * 4, out.tapBip32Deriv.path[p]);
            if (!_BufAppendKV(outBytes, k, 33, v, 5 + out.tapBip32Deriv.pathLen * 4)) return false;
        }
        if (!_BufAppendByte(outBytes, 0x00u)) return false;
    }
    return true;
}

DBool DBtcPsbt::Parse(const DByte* data, DInt32 len, DBtcPsbtDoc& outDoc, DStringA* errOut)
{
    outDoc.Reset();
    if (errOut) *errOut = DStringA();
    if (!data || len < 7 || len > DBTC_PSBT_MAX_BYTES)
    {
        if (errOut) *errOut = "PSBT data is empty or exceeds 64KB size limit";
        return false;
    }
    if (DStdLib::memcmp(data, kPsbtMagic, 5) != 0)
    {
        if (errOut) *errOut = "Not a valid BIP-174/370 PSBT (missing psbt\\xff magic header)";
        return false;
    }

    DInt32 pos = 5;
    DBool hasUnsignedTx = false;
    DBool hasGlobalVer = false;
    DBool hasV2TxVer = false, hasV2LockTime = false, hasV2InCnt = false, hasV2OutCnt = false;
    DUInt32 parsedPsbtVer = 0U;
    DUInt32 v2TxVer = 2U;
    DUInt32 v2LockTime = 0U;
    DInt32 v2InCnt = 0, v2OutCnt = 0;

    // 1. 解析 Global Map (同时支持 BIP-174 v0 与 BIP-370 v2, 严格拦截重复键)
    while (true)
    {
        const DByte *k = NULL, *v = NULL;
        DInt32 kLen = 0, vLen = 0;
        DBool endMap = false;
        if (!_ReadPsbtKV(data, len, pos, k, kLen, v, vLen, endMap))
        {
            if (errOut) *errOut = "PSBT global key-value pair truncated or corrupted";
            return false;
        }
        if (endMap) break;
        const DByte kt = k[0];
        if (kt == kPsbtGlobalUnsignedTx)
        {
            if (kLen != 1 || hasUnsignedTx)
            {
                if (errOut) *errOut = "Duplicate or invalid global unsigned transaction key in PSBT";
                return false;
            }
            if (!_ParseUnsignedTx(v, vLen, outDoc, errOut)) return false;
            hasUnsignedTx = true;
        }
        else if (kt == kPsbtGlobalVersion)
        {
            if (kLen != 1 || vLen != 4 || hasGlobalVer)
            {
                if (errOut) *errOut = "Duplicate or invalid PSBT_GLOBAL_VERSION length";
                return false;
            }
            parsedPsbtVer = _GetU32LE(v);
            if (parsedPsbtVer != 0U && parsedPsbtVer != 2U)
            {
                if (errOut) *errOut = "Unsupported PSBT version (only v0 / v2 supported)";
                return false;
            }
            hasGlobalVer = true;
        }
        else if (kt == kPsbtGlobalTxVersion)
        {
            if (kLen != 1 || vLen != 4 || hasV2TxVer)
            {
                if (errOut) *errOut = "Duplicate or invalid PSBT v2 TX_VERSION length";
                return false;
            }
            v2TxVer = _GetU32LE(v);
            hasV2TxVer = true;
        }
        else if (kt == kPsbtGlobalFallbackLocktime)
        {
            if (kLen != 1 || vLen != 4 || hasV2LockTime)
            {
                if (errOut) *errOut = "Duplicate or invalid PSBT v2 FALLBACK_LOCKTIME length";
                return false;
            }
            v2LockTime = _GetU32LE(v);
            hasV2LockTime = true;
        }
        else if (kt == kPsbtGlobalInputCount)
        {
            if (kLen != 1 || hasV2InCnt)
            {
                if (errOut) *errOut = "Duplicate or invalid PSBT v2 INPUT_COUNT key length";
                return false;
            }
            DUInt64 c = 0;
            DInt32 used = 0;
            if (!DBtcTx::DecodeCompactSize(v, vLen, c, &used) || used != vLen || c == 0 || c > (DUInt64)DBTC_MAX_INPUTS)
            {
                if (errOut) *errOut = "PSBT v2 input count out of range";
                return false;
            }
            v2InCnt = (DInt32)c;
            hasV2InCnt = true;
        }
        else if (kt == kPsbtGlobalOutputCount)
        {
            if (kLen != 1 || hasV2OutCnt)
            {
                if (errOut) *errOut = "Duplicate or invalid PSBT v2 OUTPUT_COUNT key length";
                return false;
            }
            DUInt64 c = 0;
            DInt32 used = 0;
            if (!DBtcTx::DecodeCompactSize(v, vLen, c, &used) || used != vLen || c == 0 ||
                c > (DUInt64)DBTC_MAX_OUTPUTS)
            {
                if (errOut) *errOut = "PSBT v2 output count out of range";
                return false;
            }
            v2OutCnt = (DInt32)c;
            hasV2OutCnt = true;
        }
    }

    outDoc.psbtVersion = parsedPsbtVer;
    if (parsedPsbtVer == 2U)
    {
        if (hasUnsignedTx || !hasV2TxVer || !hasV2InCnt || !hasV2OutCnt)
        {
            if (errOut) *errOut = "BIP-370 PSBT v2 missing required global fields or illegally contains UNSIGNED_TX";
            return false;
        }
        outDoc.txVersion = v2TxVer;
        outDoc.lockTime = v2LockTime;
        outDoc.inputCount = v2InCnt;
        outDoc.outputCount = v2OutCnt;
    }
    else
    {
        if (!hasUnsignedTx)
        {
            if (errOut) *errOut = "PSBT missing global unsigned transaction (PSBT_GLOBAL_UNSIGNED_TX)";
            return false;
        }
    }

    // 2. 解析每个输入的 Map
    for (DInt32 i = 0; i < outDoc.inputCount; ++i)
    {
        DBtcPsbtInput& in = outDoc.inputs[i];
        DBool hasPrevTxid = (parsedPsbtVer != 2U);
        DBool hasOutIdx = (parsedPsbtVer != 2U);
        DBool seenPrevTxid = false;
        DBool seenOutIdx = false;
        DBool seenSeq = false;
        while (true)
        {
            const DByte *k = NULL, *v = NULL;
            DInt32 kLen = 0, vLen = 0;
            DBool endMap = false;
            if (!_ReadPsbtKV(data, len, pos, k, kLen, v, vLen, endMap))
            {
                if (errOut) *errOut = "PSBT input key-value pair truncated or corrupted";
                return false;
            }
            if (endMap) break;
            const DByte kt = k[0];
            if (kt == kPsbtInNonWitnessUtxo && kLen == 1)
            {
                if (in.nonWitnessUtxo.GetSize() > 0 || vLen < 10 || vLen > 256 * 1024)
                {
                    if (errOut) *errOut = "Duplicate or invalid PSBT input nonWitnessUtxo length";
                    return false;
                }
                in.nonWitnessUtxo = DBuffer();
                if (!_BufAppend(in.nonWitnessUtxo, v, vLen)) return false;
            }
            else if (kt == kPsbtInPreviousTxid)
            {
                if (kLen != 1 || vLen != 32 || seenPrevTxid || parsedPsbtVer != 2U)
                {
                    if (errOut) *errOut = "Duplicate, version-mismatched, or invalid PSBT input PREVIOUS_TXID";
                    return false;
                }
                for (DInt32 b = 0; b < 32; ++b)
                    outDoc.txInputs[i].txid[b] = v[31 - b];
                hasPrevTxid = true;
                seenPrevTxid = true;
            }
            else if (kt == kPsbtInOutputIndex)
            {
                if (kLen != 1 || vLen != 4 || seenOutIdx || parsedPsbtVer != 2U)
                {
                    if (errOut) *errOut = "Duplicate, version-mismatched, or invalid PSBT input OUTPUT_INDEX";
                    return false;
                }
                outDoc.txInputs[i].vout = _GetU32LE(v);
                hasOutIdx = true;
                seenOutIdx = true;
            }
            else if (kt == kPsbtInSequence)
            {
                if (kLen != 1 || vLen != 4 || seenSeq || parsedPsbtVer != 2U)
                {
                    if (errOut) *errOut = "Duplicate, version-mismatched, or invalid PSBT input SEQUENCE";
                    return false;
                }
                outDoc.txInputs[i].sequence = _GetU32LE(v);
                seenSeq = true;
            }
            else if (kt == kPsbtInWitnessUtxo)
            {
                if (kLen != 1 || in.hasWitnessUtxo || vLen < 10)
                {
                    if (errOut) *errOut = "Duplicate or invalid PSBT input witnessUtxo";
                    return false;
                }
                in.witnessUtxoAmount = _GetU64LE(v);
                DUInt64 slen = 0;
                DInt32 cs = 0;
                if (!DBtcTx::DecodeCompactSize(v + 8, vLen - 8, slen, &cs) || slen == 0 ||
                    slen > (DUInt64)DBTC_MAX_SCRIPT_SIZE || 8 + cs + (DInt32)slen != vLen)
                {
                    if (errOut) *errOut = "Invalid PSBT input witnessUtxo script length";
                    return false;
                }
                DStdLib::memcpy(in.witnessUtxoScript, v + 8 + cs, (DSizeT)slen);
                in.witnessUtxoScriptLen = (DInt32)slen;
                in.hasWitnessUtxo = true;
                outDoc.txInputs[i].valueSats = in.witnessUtxoAmount;
            }
            else if (kt == kPsbtInPartialSig)
            {
                if (kLen != 34 || vLen < 9 || vLen > 73)
                {
                    if (errOut) *errOut = "Invalid PSBT partial signature public key or DER length";
                    return false;
                }
                if (_HasPartialSigForPubKey(in, k + 1, NULL))
                {
                    if (errOut) *errOut = "Duplicate partial signature public key in PSBT";
                    return false;
                }
                if (in.partialSigCount >= DBTC_MULTISIG_MAX_COSIGNERS)
                {
                    if (errOut) *errOut = "PSBT input partial signature count exceeds limit";
                    return false;
                }
                DBtcPsbtPartialSig& ps = in.partialSigs[in.partialSigCount++];
                DStdLib::memcpy(ps.pubKey, k + 1, 33);
                DStdLib::memcpy(ps.derSig, v, (DSizeT)vLen);
                ps.derSigLen = vLen;
            }
            else if (kt == kPsbtInSighashType)
            {
                if (kLen != 1 || vLen != 4 || in.hasSighashType)
                {
                    if (errOut) *errOut = "Duplicate or invalid PSBT sighashType key length";
                    return false;
                }
                in.sighashType = _GetU32LE(v);
                in.hasSighashType = true;
            }
            else if (kt == kPsbtInRedeemScript)
            {
                if (kLen != 1 || in.redeemScriptLen > 0 || vLen <= 0 || vLen > DBTC_MAX_SCRIPT_SIZE)
                {
                    if (errOut) *errOut = "Duplicate or invalid PSBT redeemScript length";
                    return false;
                }
                DStdLib::memcpy(in.redeemScript, v, (DSizeT)vLen);
                in.redeemScriptLen = vLen;
            }
            else if (kt == kPsbtInWitnessScript)
            {
                if (kLen != 1 || in.witnessScriptLen > 0 || vLen <= 0 || vLen > DBTC_MULTISIG_MAX_WITNESS_SCRIPT)
                {
                    if (errOut) *errOut = "Duplicate or invalid PSBT witnessScript length";
                    return false;
                }
                DStdLib::memcpy(in.witnessScript, v, (DSizeT)vLen);
                in.witnessScriptLen = vLen;
            }
            else if (kt == kPsbtInBip32Deriv)
            {
                if (kLen != 34 || vLen < 4 || ((vLen - 4) % 4) != 0)
                {
                    if (errOut) *errOut = "Invalid PSBT BIP-32 derivation key length";
                    return false;
                }
                const DInt32 depth = (vLen - 4) / 4;
                if (depth > DBTC_PSBT_MAX_PATH_DEPTH || in.bip32DerivCount >= DBTC_MULTISIG_MAX_COSIGNERS) continue;
                for (DInt32 d = 0; d < in.bip32DerivCount; ++d)
                {
                    if (DStdLib::memcmp(in.bip32Derivs[d].pubKey, k + 1, 33) == 0)
                    {
                        if (errOut) *errOut = "Duplicate BIP-32 derivation public key in PSBT";
                        return false;
                    }
                }
                DBtcPsbtBip32Deriv& drv = in.bip32Derivs[in.bip32DerivCount++];
                DStdLib::memcpy(drv.pubKey, k + 1, 33);
                DStdLib::memcpy(drv.masterFp, v, 4);
                drv.pathLen = depth;
                for (DInt32 p = 0; p < depth; ++p)
                    drv.path[p] = _GetU32LE(v + 4 + p * 4);
            }
            else if (kt == kPsbtInFinalScriptSig)
            {
                if (kLen != 1 || in.finalScriptSig.GetSize() > 0) return false;
                in.finalScriptSig = DBuffer();
                if (!_BufAppend(in.finalScriptSig, v, vLen)) return false;
            }
            else if (kt == kPsbtInFinalScriptWitness)
            {
                if (kLen != 1 || in.finalScriptWitness.GetSize() > 0)
                {
                    if (errOut) *errOut = "Duplicate or invalid PSBT finalScriptWitness";
                    return false;
                }
                in.finalScriptWitness = DBuffer();
                if (!_BufAppend(in.finalScriptWitness, v, vLen)) return false;
            }
            else if (kt == kPsbtInTapKeySig)
            {
                if (kLen != 1 || in.tapKeySigLen > 0 || !_IsValidSchnorrSigLenAndSighash(v, vLen))
                {
                    if (errOut) *errOut = "Invalid PSBT Taproot key-path signature length or sighash byte";
                    return false;
                }
                DStdLib::memcpy(in.tapKeySig, v, (DSizeT)vLen);
                in.tapKeySigLen = vLen;
            }
            else if (kt == kPsbtInTapScriptSig)
            {
                if (kLen != 65 || !_IsValidSchnorrSigLenAndSighash(v, vLen))
                {
                    if (errOut) *errOut = "Invalid PSBT BIP-371 Tapscript partial signature key/value length or sighash byte";
                    return false;
                }
                if (_HasTapScriptSig(in, k + 1, k + 33, NULL))
                {
                    if (errOut) *errOut = "Duplicate Tapscript partial signature key in PSBT";
                    return false;
                }
                if (in.tapScriptSigCount >= DBTC_PSBT_MAX_TAP_SIGS)
                {
                    if (errOut) *errOut = "PSBT input Tapscript signature count exceeds limit";
                    return false;
                }
                DBtcPsbtTapScriptSig& ts = in.tapScriptSigs[in.tapScriptSigCount++];
                DStdLib::memcpy(ts.xonlyPubKey, k + 1, 32);
                DStdLib::memcpy(ts.leafHash, k + 33, 32);
                DStdLib::memcpy(ts.sig, v, (DSizeT)vLen);
                ts.sigLen = vLen;
            }
            else if (kt == kPsbtInTapLeafScript)
            {
                if (kLen < 34 || ((kLen - 34) % 32) != 0 || kLen > 1 + 33 + 128 * 32 || vLen < 2 || vLen > 3601)
                {
                    if (errOut) *errOut = "Invalid PSBT BIP-371 Tapscript leaf control block or script length";
                    return false;
                }
                const DByte leafVer = v[vLen - 1];
                if (leafVer != 0xC0u || (k[1] & 0xFEu) != 0xC0u)
                {
                    if (errOut) *errOut = "PSBT BIP-371 Tapscript leaf version only supports BIP-342 (0xC0)";
                    return false;
                }
                for (DInt32 tl = 0; tl < in.tapLeafScriptCount; ++tl)
                {
                    if (in.tapLeafScripts[tl].controlBlock.GetSize() == (DUInt32)(kLen - 1) &&
                        DStdLib::memcmp(in.tapLeafScripts[tl].controlBlock.GetBuf(), k + 1, (DSizeT)(kLen - 1)) == 0)
                    {
                        if (errOut) *errOut = "Duplicate Tapscript leaf control block key in PSBT";
                        return false;
                    }
                }
                if (in.tapLeafScriptCount >= DBTC_PSBT_MAX_TAP_LEAVES)
                {
                    if (errOut) *errOut = "PSBT input Tapscript leaf count exceeds limit";
                    return false;
                }
                DBtcPsbtTapLeafScript& lf = in.tapLeafScripts[in.tapLeafScriptCount];
                lf.controlBlock = DBuffer();
                lf.script = DBuffer();
                if (!_BufAppend(lf.controlBlock, k + 1, kLen - 1) || !_BufAppend(lf.script, v, vLen - 1)) return false;
                lf.leafVersion = leafVer;
                ++in.tapLeafScriptCount;
            }
            else if (kt == kPsbtInTapMerkleRoot)
            {
                if (kLen != 1 || vLen != 32 || in.hasTapMerkleRoot)
                {
                    if (errOut) *errOut = "Duplicate or invalid PSBT Taproot Merkle Root length";
                    return false;
                }
                DStdLib::memcpy(in.tapMerkleRoot, v, 32);
                in.hasTapMerkleRoot = true;
            }
            else if (kt == kPsbtInTapBip32Deriv)
            {
                if (kLen != 33 || vLen < 5)
                {
                    if (errOut) *errOut = "Invalid PSBT Taproot BIP-32 derivation key length";
                    return false;
                }
                DUInt64 leafCnt = 0;
                DInt32 cs = 0;
                if (!DBtcTx::DecodeCompactSize(v, vLen, leafCnt, &cs) || leafCnt > 64ULL)
                {
                    if (errOut) *errOut = "Invalid PSBT Taproot derivation leaf hash count";
                    return false;
                }
                const DInt32 fpOff = cs + (DInt32)(leafCnt * 32ULL);
                if (fpOff + 4 > vLen || ((vLen - fpOff - 4) % 4) != 0)
                {
                    if (errOut) *errOut = "PSBT Taproot derivation path truncated";
                    return false;
                }
                const DInt32 depth = (vLen - fpOff - 4) / 4;
                if (in.hasTapBip32Deriv && DStdLib::memcmp(in.tapBip32Deriv.xonlyPubKey, k + 1, 32) == 0)
                {
                    if (errOut) *errOut = "Duplicate Taproot BIP-32 derivation key in PSBT input";
                    return false;
                }
                if (depth <= DBTC_PSBT_MAX_PATH_DEPTH && !in.hasTapBip32Deriv)
                {
                    DStdLib::memcpy(in.tapBip32Deriv.xonlyPubKey, k + 1, 32);
                    DStdLib::memcpy(in.tapBip32Deriv.masterFp, v + fpOff, 4);
                    in.tapBip32Deriv.pathLen = depth;
                    for (DInt32 p = 0; p < depth; ++p)
                        in.tapBip32Deriv.path[p] = _GetU32LE(v + fpOff + 4 + p * 4);
                    in.hasTapBip32Deriv = true;
                }
            }
            else if (kt == kPsbtInTapInternalKey)
            {
                if (kLen != 1 || vLen != 32 || in.hasTapInternalKey)
                {
                    if (errOut) *errOut = "Duplicate or invalid PSBT Taproot internal key length";
                    return false;
                }
                DStdLib::memcpy(in.tapInternalKey, v, 32);
                in.hasTapInternalKey = true;
            }
        }
        if (!hasPrevTxid || !hasOutIdx)
        {
            if (errOut) *errOut = "PSBT v2 input missing previous txid or output index";
            return false;
        }
        if (in.nonWitnessUtxo.GetSize() > 0)
        {
            DUInt64 prevAmt = 0;
            DByte prevSpk[DBTC_MAX_SCRIPT_SIZE];
            DInt32 prevSpkLen = 0;
            if (!_VerifyNonWitnessUtxo(in.nonWitnessUtxo.GetBuf(), (DInt32)in.nonWitnessUtxo.GetSize(),
                                       outDoc.txInputs[i].txid, outDoc.txInputs[i].vout, prevAmt, prevSpk, prevSpkLen))
            {
                if (errOut) *errOut = "PSBT nonWitnessUtxo (0x00) previous tx hash does not match input prevTxid/vout";
                return false;
            }
            if (!in.hasWitnessUtxo)
            {
                in.hasWitnessUtxo = true;
                in.witnessUtxoAmount = prevAmt;
                DStdLib::memcpy(in.witnessUtxoScript, prevSpk, (DSizeT)prevSpkLen);
                in.witnessUtxoScriptLen = prevSpkLen;
                outDoc.txInputs[i].valueSats = prevAmt;
            }
            else if (in.witnessUtxoAmount != prevAmt || in.witnessUtxoScriptLen != prevSpkLen ||
                     DStdLib::memcmp(in.witnessUtxoScript, prevSpk, (DSizeT)prevSpkLen) != 0)
            {
                if (errOut) *errOut = "PSBT witnessUtxo conflicts with nonWitnessUtxo amount or scriptPubKey (possible fee spoofing attack)";
                return false;
            }
        }
    }

    // 3. 解析每个输出的 Map
    for (DInt32 i = 0; i < outDoc.outputCount; ++i)
    {
        DBtcPsbtOutput& out = outDoc.outputs[i];
        DBool hasAmt = (parsedPsbtVer != 2U);
        DBool hasSc = (parsedPsbtVer != 2U);
        DBool seenAmt = false;
        DBool seenSc = false;
        while (true)
        {
            const DByte *k = NULL, *v = NULL;
            DInt32 kLen = 0, vLen = 0;
            DBool endMap = false;
            if (!_ReadPsbtKV(data, len, pos, k, kLen, v, vLen, endMap))
            {
                if (errOut) *errOut = "PSBT output key-value pair truncated or corrupted";
                return false;
            }
            if (endMap) break;
            const DByte kt = k[0];
            if (kt == kPsbtOutAmount)
            {
                if (kLen != 1 || vLen != 8 || seenAmt || parsedPsbtVer != 2U)
                {
                    if (errOut) *errOut = "Duplicate, version-mismatched, or invalid PSBT output AMOUNT";
                    return false;
                }
                outDoc.txOutputs[i].valueSats = _GetU64LE(v);
                hasAmt = true;
                seenAmt = true;
            }
            else if (kt == kPsbtOutScript)
            {
                if (kLen != 1 || vLen <= 0 || vLen > DBTC_MAX_SCRIPT_SIZE || seenSc || parsedPsbtVer != 2U)
                {
                    if (errOut) *errOut = "Duplicate, version-mismatched, or invalid PSBT output SCRIPT";
                    return false;
                }
                DStdLib::memcpy(outDoc.txOutputs[i].scriptPubKey, v, (DSizeT)vLen);
                outDoc.txOutputs[i].scriptPubKeyLen = vLen;
                hasSc = true;
                seenSc = true;
            }
            else if (kt == kPsbtOutWitnessScript)
            {
                if (kLen != 1 || out.witnessScriptLen > 0 || vLen <= 0 || vLen > DBTC_MULTISIG_MAX_WITNESS_SCRIPT)
                {
                    if (errOut) *errOut = "Duplicate or invalid PSBT output witnessScript length";
                    return false;
                }
                DStdLib::memcpy(out.witnessScript, v, (DSizeT)vLen);
                out.witnessScriptLen = vLen;
            }
            else if (kt == kPsbtOutBip32Deriv)
            {
                if (kLen != 34 || vLen < 4 || ((vLen - 4) % 4) != 0)
                {
                    if (errOut) *errOut = "Invalid PSBT output BIP-32 derivation key length";
                    return false;
                }
                const DInt32 depth = (vLen - 4) / 4;
                if (depth > DBTC_PSBT_MAX_PATH_DEPTH || out.bip32DerivCount >= DBTC_MULTISIG_MAX_COSIGNERS) continue;
                for (DInt32 d = 0; d < out.bip32DerivCount; ++d)
                {
                    if (DStdLib::memcmp(out.bip32Derivs[d].pubKey, k + 1, 33) == 0)
                    {
                        if (errOut) *errOut = "Duplicate BIP-32 derivation public key in PSBT output";
                        return false;
                    }
                }
                DBtcPsbtBip32Deriv& drv = out.bip32Derivs[out.bip32DerivCount++];
                DStdLib::memcpy(drv.pubKey, k + 1, 33);
                DStdLib::memcpy(drv.masterFp, v, 4);
                drv.pathLen = depth;
                for (DInt32 p = 0; p < depth; ++p)
                    drv.path[p] = _GetU32LE(v + 4 + p * 4);
            }
            else if (kt == kPsbtOutTapInternalKey)
            {
                if (kLen != 1 || vLen != 32 || out.hasTapInternalKey)
                {
                    if (errOut) *errOut = "Duplicate or invalid PSBT output Taproot internal key";
                    return false;
                }
                DStdLib::memcpy(out.tapInternalKey, v, 32);
                out.hasTapInternalKey = true;
            }
            else if (kt == kPsbtOutTapBip32Deriv)
            {
                if (kLen != 33 || vLen < 5)
                {
                    if (errOut) *errOut = "Invalid PSBT output Taproot BIP-32 derivation key";
                    return false;
                }
                DUInt64 leafCnt = 0;
                DInt32 cs = 0;
                if (!DBtcTx::DecodeCompactSize(v, vLen, leafCnt, &cs) || leafCnt > 64ULL) return false;
                const DInt32 fpOff = cs + (DInt32)(leafCnt * 32ULL);
                if (fpOff + 4 > vLen || ((vLen - fpOff - 4) % 4) != 0) return false;
                const DInt32 depth = (vLen - fpOff - 4) / 4;
                if (out.hasTapBip32Deriv && DStdLib::memcmp(out.tapBip32Deriv.xonlyPubKey, k + 1, 32) == 0)
                {
                    if (errOut) *errOut = "Duplicate Taproot BIP-32 derivation key in PSBT output";
                    return false;
                }
                if (depth <= DBTC_PSBT_MAX_PATH_DEPTH && !out.hasTapBip32Deriv)
                {
                    DStdLib::memcpy(out.tapBip32Deriv.xonlyPubKey, k + 1, 32);
                    DStdLib::memcpy(out.tapBip32Deriv.masterFp, v + fpOff, 4);
                    out.tapBip32Deriv.pathLen = depth;
                    for (DInt32 p = 0; p < depth; ++p)
                        out.tapBip32Deriv.path[p] = _GetU32LE(v + fpOff + 4 + p * 4);
                    out.hasTapBip32Deriv = true;
                }
            }
        }
        if (!hasAmt || !hasSc)
        {
            if (errOut) *errOut = "PSBT v2 output missing amount or scriptPubKey";
            return false;
        }
    }

    if (pos != len)
    {
        if (errOut) *errOut = "Trailing unparsed bytes at end of PSBT";
        return false;
    }
    return true;
}

DBool DBtcPsbt::ToBase64(const DBtcPsbtDoc& doc, DStringA& outBase64, DStringA* errOut)
{
    outBase64.Empty();
    DBuffer bin;
    if (!Serialize(doc, bin, errOut)) return false;
    outBase64 = EncodeBase64(bin.GetBuf(), (DInt32)bin.GetSize());
    return !outBase64.IsEmpty();
}

DBool DBtcPsbt::FromBase64(DCStr b64, DBtcPsbtDoc& outDoc, DStringA* errOut)
{
    DBuffer bin;
    if (!DecodeBase64(b64, bin))
    {
        if (errOut) *errOut = "Invalid PSBT Base64 encoding";
        return false;
    }
    return Parse(bin.GetBuf(), (DInt32)bin.GetSize(), outDoc, errOut);
}

DBool DBtcPsbt::CreateMultisig(const DBtcMultisigPolicy& policy, DUInt32 spendBranch, DUInt32 spendIndex,
                               const DBtcUtxo* availableUtxos, DInt32 utxoCount, const DBtcOutput* recipients,
                               DInt32 recipientCount, DUInt64 feeRateSatVb, DUInt32 changeIndex, DBtcPsbtDoc& outDoc,
                               DStringA* errOut)
{
    outDoc.Reset();
    if (errOut) *errOut = DStringA();
    if (!DBtcMultisig::ValidatePolicy(policy, errOut)) return false;
    if (!availableUtxos || utxoCount <= 0 || !recipients || recipientCount <= 0 || recipientCount >= DBTC_MAX_OUTPUTS)
    {
        if (errOut) *errOut = "Available UTXOs or recipient outputs are empty";
        return false;
    }
    if (feeRateSatVb == 0) feeRateSatVb = 2ULL;
    if (feeRateSatVb > 1000000ULL)
    {
        if (errOut) *errOut = "PSBT multisig fee rate exceeds safety limit (1000000 sat/vB)";
        return false;
    }

    DBtcMultisigAddress spendAddr, changeAddr;
    if (!DBtcMultisig::DeriveAddress(policy, spendBranch, spendIndex, spendAddr, errOut)) return false;
    if (!DBtcMultisig::DeriveAddress(policy, 1U, changeIndex, changeAddr, errOut)) return false;

    // 校验所有收款输出并累加目标金额
    DUInt64 targetSats = 0;
    DBtcOutput normRecips[DBTC_MAX_OUTPUTS];
    for (DInt32 i = 0; i < recipientCount; ++i)
    {
        if (recipients[i].valueSats < DBTC_DUST_THRESHOLD_SATS)
        {
            if (errOut) *errOut = "Recipient amount is below BTC dust limit (546 sats)";
            return false;
        }
        if (targetSats > 0xFFFFFFFFFFFFFFFFULL - recipients[i].valueSats)
        {
            if (errOut) *errOut = "Total recipient amount overflow";
            return false;
        }
        targetSats += recipients[i].valueSats;
        normRecips[i] = recipients[i];
        DInt32 slen = 0;
        if (!_ResolveOutputScript(normRecips[i], normRecips[i].scriptPubKey, slen))
        {
            if (errOut) *errOut = "Invalid recipient Bitcoin address";
            return false;
        }
        normRecips[i].scriptPubKeyLen = slen;
    }

    // Largest-First 选币 (最多 32 个输入, 按 P2WSH M-of-N 精准估算 vbytes)
    DInt32 usableCount = utxoCount > DBTC_MAX_INPUTS ? DBTC_MAX_INPUTS : utxoCount;
    DInt32 sortedIdx[DBTC_MAX_INPUTS];
    for (DInt32 i = 0; i < usableCount; ++i)
        sortedIdx[i] = i;
    for (DInt32 i = 1; i < usableCount; ++i)
    {
        const DInt32 cur = sortedIdx[i];
        DInt32 j = i - 1;
        while (j >= 0 && availableUtxos[sortedIdx[j]].valueSats < availableUtxos[cur].valueSats)
        {
            sortedIdx[j + 1] = sortedIdx[j];
            --j;
        }
        sortedIdx[j + 1] = cur;
    }

    DInt32 pickedCount = 0;
    DUInt64 totalIn = 0;
    DUInt64 changeSats = 0;
    DBool hasChange = false;
    DBool enough = false;

    for (DInt32 i = 0; i < usableCount; ++i)
    {
        const DBtcUtxo& u = availableUtxos[sortedIdx[i]];
        if (u.valueSats == 0) continue;
        if (totalIn > 0xFFFFFFFFFFFFFFFFULL - u.valueSats) break;
        totalIn += u.valueSats;
        outDoc.txInputs[pickedCount] = u;
        ++pickedCount;

        const DUInt32 vsNoChg =
            DBtcMultisig::EstimateP2WSHVSize(pickedCount, recipientCount, policy.threshold, policy.total);
        const DUInt32 vsWithChg =
            DBtcMultisig::EstimateP2WSHVSize(pickedCount, recipientCount + 1, policy.threshold, policy.total);
        if ((DUInt64)vsNoChg > ~0ULL / feeRateSatVb || (DUInt64)vsWithChg > ~0ULL / feeRateSatVb)
        {
            if (errOut) *errOut = "PSBT miner fee calculation overflow";
            return false;
        }
        const DUInt64 feeNoChg = (DUInt64)vsNoChg * feeRateSatVb;
        const DUInt64 feeWithChg = (DUInt64)vsWithChg * feeRateSatVb;

        if (feeWithChg <= ~0ULL - targetSats && totalIn >= targetSats + feeWithChg &&
            totalIn - targetSats - feeWithChg >= DBTC_DUST_THRESHOLD_SATS)
        {
            hasChange = true;
            changeSats = totalIn - targetSats - feeWithChg;
            enough = true;
            break;
        }
        if (feeNoChg <= ~0ULL - targetSats && totalIn >= targetSats + feeNoChg)
        {
            hasChange = false;
            changeSats = 0;
            enough = true;
            break;
        }
    }

    if (!enough || pickedCount <= 0)
    {
        if (errOut) *errOut = "Multisig address balance is insufficient to cover amount and P2WSH miner fee";
        return false;
    }

    outDoc.txVersion = 2;
    outDoc.lockTime = 0;
    outDoc.inputCount = pickedCount;
    for (DInt32 i = 0; i < pickedCount; ++i)
    {
        DBtcPsbtInput& pi = outDoc.inputs[i];
        pi.hasWitnessUtxo = true;
        pi.witnessUtxoAmount = outDoc.txInputs[i].valueSats;
        DStdLib::memcpy(pi.witnessUtxoScript, spendAddr.scriptPubKey, 34);
        pi.witnessUtxoScriptLen = 34;
        DStdLib::memcpy(pi.witnessScript, spendAddr.witnessScript, (DSizeT)spendAddr.witnessScriptLen);
        pi.witnessScriptLen = spendAddr.witnessScriptLen;
        pi.hasSighashType = true;
        pi.sighashType = 1U;  // SIGHASH_ALL
        _FillBip32DerivForAddr(policy, spendAddr, pi.bip32Derivs, pi.bip32DerivCount);
    }

    outDoc.outputCount = recipientCount;
    for (DInt32 i = 0; i < recipientCount; ++i)
        outDoc.txOutputs[i] = normRecips[i];

    if (hasChange)
    {
        const DInt32 chgIdx = outDoc.outputCount++;
        outDoc.txOutputs[chgIdx].address = changeAddr.address;
        outDoc.txOutputs[chgIdx].valueSats = changeSats;
        DStdLib::memcpy(outDoc.txOutputs[chgIdx].scriptPubKey, changeAddr.scriptPubKey, 34);
        outDoc.txOutputs[chgIdx].scriptPubKeyLen = 34;

        DBtcPsbtOutput& po = outDoc.outputs[chgIdx];
        DStdLib::memcpy(po.witnessScript, changeAddr.witnessScript, (DSizeT)changeAddr.witnessScriptLen);
        po.witnessScriptLen = changeAddr.witnessScriptLen;
        _FillBip32DerivForAddr(policy, changeAddr, po.bip32Derivs, po.bip32DerivCount);
    }
    return true;
}

static DVoid _FillSingleBip32Deriv(const DBtcSingleDescriptor& desc, const DByte childPub33[33], DUInt32 branch,
                                   DUInt32 idx, DBtcPsbtBip32Deriv* outArr, DInt32& outCount)
{
    outCount = 0;
    if (!desc.hasMasterFp || !childPub33) return;
    DBtcPsbtBip32Deriv& d = outArr[0];
    DStdLib::memcpy(d.pubKey, childPub33, 33);
    DStdLib::memcpy(d.masterFp, desc.masterFp, 4);
    d.pathLen = 0;
    if (!desc.originPath.IsEmpty())
    {
        const DInt32 n = DBIP32::ParsePath(desc.originPath.GetStr(), d.path, DBTC_PSBT_MAX_PATH_DEPTH - 2);
        if (n > 0) d.pathLen = n;
    }
    if (d.pathLen + 2 <= DBTC_PSBT_MAX_PATH_DEPTH)
    {
        d.path[d.pathLen++] = branch;
        d.path[d.pathLen++] = idx;
        outCount = 1;
    }
}

DBool DBtcPsbt::CreateSingleSig(const DBtcSingleDescriptor& desc, const DBtcUtxo* utxos, const DUInt32* utxoBranches,
                                const DUInt32* utxoIndices, DInt32 utxoCount, const DBtcOutput* recipients,
                                DInt32 recipientCount, DUInt64 feeRateSatVb, DUInt32 changeIndex, DUInt32 psbtVersion,
                                DBtcPsbtDoc& outDoc, DStringA* errOut)
{
    outDoc.Reset();
    if (errOut) errOut->Empty();
    if (!desc.isValid || !utxos || !utxoBranches || !utxoIndices || utxoCount <= 0 || utxoCount > DBTC_MAX_INPUTS ||
        !recipients || recipientCount <= 0 || recipientCount > DBTC_MAX_OUTPUTS - 1)
    {
        if (errOut) *errOut = "Invalid single-sig PSBT creation parameters";
        return false;
    }
    if (psbtVersion != 0U && psbtVersion != 2U) psbtVersion = 0U;
    if (feeRateSatVb == 0ULL) feeRateSatVb = 2ULL;
    if (feeRateSatVb > 1000000ULL)
    {
        if (errOut) *errOut = "Single-sig PSBT fee rate exceeds safety limit (1000000 sat/vB)";
        return false;
    }

    const DUInt64 kMaxBtcSats = 21000000ULL * 100000000ULL;
    DUInt64 targetSats = 0;
    DBtcOutput normRecips[DBTC_MAX_OUTPUTS];
    for (DInt32 i = 0; i < recipientCount; ++i)
    {
        normRecips[i] = recipients[i];
        DByte spk[DBTC_MAX_SCRIPT_SIZE];
        DInt32 spkLen = 0;
        if (!_ResolveOutputScript(normRecips[i], spk, spkLen))
        {
            if (errOut) *errOut = "Invalid recipient address format";
            return false;
        }
        DStdLib::memcpy(normRecips[i].scriptPubKey, spk, (DSizeT)spkLen);
        normRecips[i].scriptPubKeyLen = spkLen;
        const DBool isZeroOk = (normRecips[i].valueSats == 0ULL && spkLen > 0 &&
                                (spk[0] == 0x6Au || (spkLen == 4 && spk[0] == 0x51u && spk[1] == 0x02u)));
        if (!isZeroOk &&
            (normRecips[i].valueSats < DBTC_DUST_THRESHOLD_SATS || normRecips[i].valueSats > kMaxBtcSats - targetSats))
        {
            if (errOut) *errOut = "Recipient amount is below dust threshold (546 sats) or overflows";
            return false;
        }
        targetSats += normRecips[i].valueSats;
    }

    DStringA chgAddr;
    DByte chgSpk[DBTC_MAX_SCRIPT_SIZE];
    DInt32 chgSpkLen = 0;
    DByte chgPub33[33];
    DByte chgTapX[32];
    if (!DBtcDescriptor::DeriveAddress(desc, 1U, changeIndex, chgAddr, chgSpk, &chgSpkLen, chgPub33, chgTapX))
    {
        if (errOut) *errOut = "Failed to derive single-sig change address";
        return false;
    }

    DUInt64 totalIn = 0;
    for (DInt32 i = 0; i < utxoCount; ++i)
    {
        if (utxos[i].valueSats == 0 || utxos[i].valueSats > kMaxBtcSats - totalIn)
        {
            if (errOut) *errOut = "Input UTXO amount is invalid or overflows";
            return false;
        }
        totalIn += utxos[i].valueSats;
    }

    const DUInt32 perInVb = (desc.spendKind == DBTC_SPEND_P2TR)           ? 58U
                            : (desc.spendKind == DBTC_SPEND_P2SH_P2WPKH)  ? 91U
                            : (desc.spendKind == DBTC_SPEND_P2PKH_LEGACY) ? 148U
                                                                          : 68U;
    const DUInt32 vsNoChg = 11U + perInVb * (DUInt32)utxoCount + 34U * (DUInt32)recipientCount;
    const DUInt32 vsWithChg = 11U + perInVb * (DUInt32)utxoCount + 34U * (DUInt32)(recipientCount + 1);
    if ((DUInt64)vsNoChg > ~0ULL / feeRateSatVb || (DUInt64)vsWithChg > ~0ULL / feeRateSatVb)
    {
        if (errOut) *errOut = "Single-sig PSBT fee calculation overflow";
        return false;
    }
    const DUInt64 feeNoChg = (DUInt64)vsNoChg * feeRateSatVb;
    const DUInt64 feeWithChg = (DUInt64)vsWithChg * feeRateSatVb;

    if (feeNoChg > ~0ULL - targetSats || totalIn < targetSats + feeNoChg)
    {
        if (errOut) *errOut = "Selected UTXO balance is insufficient to cover amount and miner fee";
        return false;
    }
    DBool hasChange = false;
    DUInt64 changeSats = 0;
    if (feeWithChg <= ~0ULL - targetSats && targetSats + feeWithChg <= ~0ULL - DBTC_DUST_THRESHOLD_SATS &&
        totalIn >= targetSats + feeWithChg + DBTC_DUST_THRESHOLD_SATS)
    {
        hasChange = true;
        changeSats = totalIn - targetSats - feeWithChg;
    }

    outDoc.psbtVersion = psbtVersion;
    outDoc.txVersion = 2u;
    outDoc.lockTime = 0u;
    outDoc.inputCount = utxoCount;
    for (DInt32 i = 0; i < utxoCount; ++i)
    {
        outDoc.txInputs[i] = utxos[i];
        outDoc.txInputs[i].sequence = DBTC_DEFAULT_SEQUENCE;
        DStringA inAddr;
        DByte inSpk[DBTC_MAX_SCRIPT_SIZE];
        DInt32 inSpkLen = 0;
        DByte inPub33[33];
        DByte inTapX[32];
        if (!DBtcDescriptor::DeriveAddress(desc, utxoBranches[i], utxoIndices[i], inAddr, inSpk, &inSpkLen, inPub33,
                                           inTapX))
        {
            if (errOut) *errOut = "Failed to derive input UTXO scriptPubKey from descriptor";
            return false;
        }
        DBtcPsbtInput& pi = outDoc.inputs[i];
        pi.hasWitnessUtxo = true;
        pi.witnessUtxoAmount = utxos[i].valueSats;
        DStdLib::memcpy(pi.witnessUtxoScript, inSpk, (DSizeT)inSpkLen);
        pi.witnessUtxoScriptLen = inSpkLen;
        if (desc.spendKind == DBTC_SPEND_P2TR)
        {
            pi.hasTapInternalKey = true;
            DStdLib::memcpy(pi.tapInternalKey, inTapX, 32);
        }
        else
        {
            pi.hasSighashType = true;
            pi.sighashType = 1U;
            if (desc.spendKind == DBTC_SPEND_P2SH_P2WPKH)
            {
                DByte h160[20];
                DRIPEMD160::Hash160(inPub33, 33, h160);
                pi.redeemScript[0] = 0x00u;
                pi.redeemScript[1] = 0x14u;
                DStdLib::memcpy(pi.redeemScript + 2, h160, 20);
                pi.redeemScriptLen = 22;
            }
        }
        _FillSingleBip32Deriv(desc, inPub33, utxoBranches[i], utxoIndices[i], pi.bip32Derivs, pi.bip32DerivCount);
        if (desc.spendKind == DBTC_SPEND_P2TR && pi.bip32DerivCount > 0)
        {
            pi.hasTapBip32Deriv = true;
            DStdLib::memcpy(pi.tapBip32Deriv.xonlyPubKey, inTapX, 32);
            DStdLib::memcpy(pi.tapBip32Deriv.masterFp, pi.bip32Derivs[0].masterFp, 4);
            pi.tapBip32Deriv.pathLen = pi.bip32Derivs[0].pathLen;
            for (DInt32 p = 0; p < pi.bip32Derivs[0].pathLen; ++p)
                pi.tapBip32Deriv.path[p] = pi.bip32Derivs[0].path[p];
        }
    }

    outDoc.outputCount = recipientCount;
    for (DInt32 i = 0; i < recipientCount; ++i)
        outDoc.txOutputs[i] = normRecips[i];

    if (hasChange)
    {
        const DInt32 chgIdx = outDoc.outputCount++;
        outDoc.txOutputs[chgIdx].address = chgAddr;
        outDoc.txOutputs[chgIdx].valueSats = changeSats;
        DStdLib::memcpy(outDoc.txOutputs[chgIdx].scriptPubKey, chgSpk, (DSizeT)chgSpkLen);
        outDoc.txOutputs[chgIdx].scriptPubKeyLen = chgSpkLen;
        _FillSingleBip32Deriv(desc, chgPub33, 1U, changeIndex, outDoc.outputs[chgIdx].bip32Derivs,
                              outDoc.outputs[chgIdx].bip32DerivCount);
        if (desc.spendKind == DBTC_SPEND_P2TR)
        {
            outDoc.outputs[chgIdx].hasTapInternalKey = true;
            DStdLib::memcpy(outDoc.outputs[chgIdx].tapInternalKey, chgTapX, 32);
            if (outDoc.outputs[chgIdx].bip32DerivCount > 0)
            {
                outDoc.outputs[chgIdx].hasTapBip32Deriv = true;
                DStdLib::memcpy(outDoc.outputs[chgIdx].tapBip32Deriv.xonlyPubKey, chgTapX, 32);
                DStdLib::memcpy(outDoc.outputs[chgIdx].tapBip32Deriv.masterFp,
                                outDoc.outputs[chgIdx].bip32Derivs[0].masterFp, 4);
                outDoc.outputs[chgIdx].tapBip32Deriv.pathLen = outDoc.outputs[chgIdx].bip32Derivs[0].pathLen;
                for (DInt32 p = 0; p < outDoc.outputs[chgIdx].bip32Derivs[0].pathLen; ++p)
                    outDoc.outputs[chgIdx].tapBip32Deriv.path[p] = outDoc.outputs[chgIdx].bip32Derivs[0].path[p];
            }
        }
    }
    return true;
}

DBool DBtcPsbt::AttachNonWitnessUtxo(DBtcPsbtDoc& doc, DInt32 inputIdx, const DByte* prevRawTx, DInt32 prevRawTxLen,
                                     DStringA* errOut)
{
    if (errOut) errOut->Empty();
    if (inputIdx < 0 || inputIdx >= doc.inputCount || !prevRawTx || prevRawTxLen < 10)
    {
        if (errOut) *errOut = "Invalid PSBT input index or previous raw transaction";
        return false;
    }
    DUInt64 prevAmt = 0;
    DByte prevSpk[DBTC_MAX_SCRIPT_SIZE];
    DInt32 prevSpkLen = 0;
    if (!_VerifyNonWitnessUtxo(prevRawTx, prevRawTxLen, doc.txInputs[inputIdx].txid, doc.txInputs[inputIdx].vout,
                               prevAmt, prevSpk, prevSpkLen))
    {
        if (errOut) *errOut = "Previous raw transaction hash does not match PSBT input prevTxid/vout";
        return false;
    }
    DBtcPsbtInput& in = doc.inputs[inputIdx];
    if (in.hasWitnessUtxo && (in.witnessUtxoAmount != prevAmt || in.witnessUtxoScriptLen != prevSpkLen ||
                              DStdLib::memcmp(in.witnessUtxoScript, prevSpk, (DSizeT)prevSpkLen) != 0))
    {
        if (errOut) *errOut = "Previous transaction amount or script conflicts with PSBT witnessUtxo";
        return false;
    }
    in.nonWitnessUtxo = DBuffer();
    if (!in.nonWitnessUtxo.Append(prevRawTx, (DUInt32)prevRawTxLen))
    {
        if (errOut) *errOut = "Out of memory";
        return false;
    }
    if (!in.hasWitnessUtxo)
    {
        in.hasWitnessUtxo = true;
        in.witnessUtxoAmount = prevAmt;
        DStdLib::memcpy(in.witnessUtxoScript, prevSpk, (DSizeT)prevSpkLen);
        in.witnessUtxoScriptLen = prevSpkLen;
        doc.txInputs[inputIdx].valueSats = prevAmt;
    }
    return true;
}

static DBool _InspectInternal(const DBtcPsbtDoc& doc, const DBtcMultisigPolicy* optionalPolicy,
                              const DBtcSingleDescriptor* optionalSingleDesc, DBtcNetwork net,
                              DBtcPsbtInspectSummary& outSummary)
{
    outSummary.Reset();
    outSummary.psbtVersion = doc.psbtVersion;
    if (doc.inputCount <= 0 || doc.outputCount <= 0)
    {
        outSummary.message = "PSBT contains no valid inputs or outputs";
        return false;
    }

    DByte txid[32];
    if (!_ComputeUnsignedTxId(doc, txid))
    {
        outSummary.message = "Failed to compute PSBT transaction hash";
        return false;
    }
    outSummary.txidHex = DBtcTx::TxidToHex(txid);
    outSummary.inputCount = doc.inputCount;
    outSummary.outputCount = doc.outputCount;

    DInt32 minSigs = 999;
    DInt32 maxSigs = 0;
    DBool allReady = true;
    DBool allFinalized = true;
    DBool hasMultisigIn = false;

    DByte allInSpks[DBTC_MAX_INPUTS][DBTC_MAX_SCRIPT_SIZE];
    DInt32 allInSpkLens[DBTC_MAX_INPUTS];
    const DBool allSpksOk = _BuildAllInputSpks(doc, allInSpks, allInSpkLens);

    for (DInt32 i = 0; i < doc.inputCount; ++i)
    {
        const DBtcPsbtInput& in = doc.inputs[i];
        DBtcPsbtInputSummary& isum = outSummary.inputs[i];
        isum.txidHex = DBtcTx::TxidToHex(doc.txInputs[i].txid);
        isum.vout = doc.txInputs[i].vout;
        isum.finalized = (in.finalScriptWitness.GetSize() > 0 || in.finalScriptSig.GetSize() > 0);
        if (!isum.finalized) allFinalized = false;

        if (!in.hasWitnessUtxo)
        {
            outSummary.message = "Input missing witnessUtxo amount; refusing to sign to prevent fee attack";
            return false;
        }
        if (outSummary.totalInSats > 0xFFFFFFFFFFFFFFFFULL - in.witnessUtxoAmount)
        {
            outSummary.message = "PSBT total input amount overflow";
            return false;
        }
        outSummary.totalInSats += in.witnessUtxoAmount;
        isum.valueSats = in.witnessUtxoAmount;
        isum.address = DBtcAddress::ScriptPubKeyToAddressNet(in.witnessUtxoScript, in.witnessUtxoScriptLen, net);

        // A. Taproot P2TR Key-Path 或 BIP-371 Tapscript 路径输入
        if (in.witnessScriptLen == 0 && _IsP2trSpk(in.witnessUtxoScript, in.witnessUtxoScriptLen))
        {
            if (in.tapKeySigLen != 0 && !_IsValidSchnorrSigLenAndSighash(in.tapKeySig, in.tapKeySigLen))
            {
                outSummary.message = "PSBT contains invalid Taproot key-path Schnorr signature (65-byte trailing 0x00 forbidden)";
                return false;
            }
            for (DInt32 ts = 0; ts < in.tapScriptSigCount; ++ts)
            {
                if (!_IsValidSchnorrSigLenAndSighash(in.tapScriptSigs[ts].sig, in.tapScriptSigs[ts].sigLen))
                {
                    outSummary.message = "PSBT contains invalid Tapscript Schnorr signature (65-byte trailing 0x00 forbidden)";
                    return false;
                }
            }
            if (in.tapLeafScriptCount > 0 && in.tapKeySigLen == 0 && allSpksOk)
            {
                DInt32 bestThreshold = 1;
                DInt32 bestTotal = 1;
                DInt32 bestValid = 0;
                DBool anyLeafReady = false;
                for (DInt32 li = 0; li < in.tapLeafScriptCount; ++li)
                {
                    DByte leafHash[32];
                    if (!_VerifyTapLeafControlBlock(in.tapLeafScripts[li], in.witnessUtxoScript + 2, leafHash))
                        continue;
                    DByte pubs[DBTC_PSBT_MAX_TAP_SIGS][32];
                    DInt32 pubCnt = 0, thresh = 0;
                    DBool isMultiA = false;
                    if (!_ParseTapLeafPolicy(in.tapLeafScripts[li].script.GetBuf(),
                                             (DInt32)in.tapLeafScripts[li].script.GetSize(), pubs, pubCnt, thresh,
                                             isMultiA))
                        continue;
                    DInt32 validCount = 0;
                    for (DInt32 p = 0; p < pubCnt; ++p)
                    {
                        DInt32 sigIdx = -1;
                        if (!_HasTapScriptSig(in, pubs[p], leafHash, &sigIdx)) continue;
                        const DBtcPsbtTapScriptSig& ts = in.tapScriptSigs[sigIdx];
                        const DByte shType = (ts.sigLen == 65) ? ts.sig[64] : 0x00u;
                        DByte sh[32];
                        if (_ComputeTapscriptSighash(doc, allInSpks, allInSpkLens, i, leafHash, shType, sh) &&
                            DBtcTx::SchnorrVerify(pubs[p], sh, ts.sig))
                        {
                            if (isum.signedPubKeyCount < DBTC_MULTISIG_MAX_COSIGNERS)
                                isum.signedPubKeysHex[isum.signedPubKeyCount++] = _HexOf(pubs[p], 32);
                            ++validCount;
                        }
                    }
                    if (li == 0 || validCount > bestValid)
                    {
                        bestThreshold = thresh;
                        bestTotal = pubCnt;
                        bestValid = validCount;
                    }
                    if (validCount >= thresh) anyLeafReady = true;
                }
                isum.threshold = bestThreshold;
                isum.total = bestTotal;
                if (outSummary.threshold == 0)
                {
                    outSummary.threshold = bestThreshold;
                    outSummary.totalCosigners = bestTotal;
                }
                isum.validSigCount = bestValid;
                if (bestValid < minSigs) minSigs = bestValid;
                if (bestValid > maxSigs) maxSigs = bestValid;
                if (!isum.finalized && !anyLeafReady) allReady = false;
                continue;
            }

            isum.threshold = 1;
            isum.total = 1;
            if (outSummary.threshold == 0)
            {
                outSummary.threshold = 1;
                outSummary.totalCosigners = 1;
            }
            DInt32 validCount = 0;
            if ((in.tapKeySigLen == 64 || in.tapKeySigLen == 65) && allSpksOk)
            {
                const DByte shType = (in.tapKeySigLen == 65) ? in.tapKeySig[64] : 0x00u;
                DByte sighash[32];
                if (DBtcTx::ComputeTaprootSighashMulti(doc.txVersion, doc.txInputs, allInSpks, allInSpkLens,
                                                       doc.inputCount, i, doc.txOutputs, doc.outputCount, doc.lockTime,
                                                       shType, sighash) &&
                    DBtcTx::SchnorrVerify(in.witnessUtxoScript + 2, sighash, in.tapKeySig))
                {
                    if (isum.signedPubKeyCount < DBTC_MULTISIG_MAX_COSIGNERS)
                        isum.signedPubKeysHex[isum.signedPubKeyCount++] = _HexOf(in.witnessUtxoScript + 2, 32);
                    validCount = 1;
                }
            }
            isum.validSigCount = validCount;
            if (validCount < minSigs) minSigs = validCount;
            if (validCount > maxSigs) maxSigs = validCount;
            if (!isum.finalized && validCount < 1) allReady = false;
            continue;
        }

        // B. P2WPKH 原生隔离见证单签 / CoinJoin 输入
        if (in.witnessScriptLen == 0 && _IsP2wpkhSpk(in.witnessUtxoScript, in.witnessUtxoScriptLen))
        {
            isum.threshold = 1;
            isum.total = 1;
            if (outSummary.threshold == 0)
            {
                outSummary.threshold = 1;
                outSummary.totalCosigners = doc.inputCount > 1 ? doc.inputCount : 1;
            }
            DByte sighash[32];
            const DByte shType = in.hasSighashType ? (DByte)(in.sighashType & 0xFFu) : 0x01u;
            if (shType != 0x01u || !DBtcTx::ComputeBip143P2WPKHSigHash(doc.txVersion, doc.txInputs, doc.inputCount, i,
                                                                       in.witnessUtxoScript + 2, doc.txOutputs,
                                                                       doc.outputCount, doc.lockTime, shType, sighash))
            {
                outSummary.message = "Failed to compute P2WPKH PSBT sighash";
                return false;
            }
            DInt32 validCount = 0;
            for (DInt32 s = 0; s < in.partialSigCount; ++s)
            {
                DByte h160[20];
                DRIPEMD160::Hash160(in.partialSigs[s].pubKey, 33, h160);
                if (DStdLib::memcmp(h160, in.witnessUtxoScript + 2, 20) != 0) continue;
                if (DBtcMultisig::VerifyP2WSHInputSig(in.partialSigs[s].pubKey, sighash, in.partialSigs[s].derSig,
                                                      in.partialSigs[s].derSigLen))
                {
                    if (isum.signedPubKeyCount < DBTC_MULTISIG_MAX_COSIGNERS)
                        isum.signedPubKeysHex[isum.signedPubKeyCount++] = _HexOf(in.partialSigs[s].pubKey, 33);
                    ++validCount;
                }
            }
            isum.validSigCount = validCount;
            if (validCount < minSigs) minSigs = validCount;
            if (validCount > maxSigs) maxSigs = validCount;
            if (!isum.finalized && validCount < 1) allReady = false;
            continue;
        }

        // C. Nested SegWit P2SH-P2WPKH 单签输入
        if (in.witnessScriptLen == 0 && _IsP2shSpk(in.witnessUtxoScript, in.witnessUtxoScriptLen) &&
            in.redeemScriptLen == 22 && in.redeemScript[0] == 0x00u && in.redeemScript[1] == 0x14u)
        {
            DByte shCheck[20];
            DRIPEMD160::Hash160(in.redeemScript, 22, shCheck);
            if (DStdLib::memcmp(shCheck, in.witnessUtxoScript + 2, 20) != 0)
            {
                outSummary.message = "P2SH-P2WPKH redeemScript does not match scriptPubKey hash";
                return false;
            }
            isum.threshold = 1;
            isum.total = 1;
            if (outSummary.threshold == 0)
            {
                outSummary.threshold = 1;
                outSummary.totalCosigners = 1;
            }
            DByte sighash[32];
            const DByte shType = in.hasSighashType ? (DByte)(in.sighashType & 0xFFu) : 0x01u;
            if (shType != 0x01u ||
                !DBtcTx::ComputeBip143P2WPKHSigHash(doc.txVersion, doc.txInputs, doc.inputCount, i, in.redeemScript + 2,
                                                    doc.txOutputs, doc.outputCount, doc.lockTime, shType, sighash))
                return false;
            DInt32 validCount = 0;
            for (DInt32 s = 0; s < in.partialSigCount; ++s)
            {
                DByte h160[20];
                DRIPEMD160::Hash160(in.partialSigs[s].pubKey, 33, h160);
                if (DStdLib::memcmp(h160, in.redeemScript + 2, 20) != 0) continue;
                if (DBtcMultisig::VerifyP2WSHInputSig(in.partialSigs[s].pubKey, sighash, in.partialSigs[s].derSig,
                                                      in.partialSigs[s].derSigLen))
                {
                    if (isum.signedPubKeyCount < DBTC_MULTISIG_MAX_COSIGNERS)
                        isum.signedPubKeysHex[isum.signedPubKeyCount++] = _HexOf(in.partialSigs[s].pubKey, 33);
                    ++validCount;
                }
            }
            isum.validSigCount = validCount;
            if (validCount < minSigs) minSigs = validCount;
            if (validCount > maxSigs) maxSigs = validCount;
            if (!isum.finalized && validCount < 1) allReady = false;
            continue;
        }

        // D. Legacy P2PKH 单签输入
        if (in.witnessScriptLen == 0 && _IsP2pkhSpk(in.witnessUtxoScript, in.witnessUtxoScriptLen))
        {
            isum.threshold = 1;
            isum.total = 1;
            if (outSummary.threshold == 0)
            {
                outSummary.threshold = 1;
                outSummary.totalCosigners = 1;
            }
            DByte sighash[32];
            const DByte shType = in.hasSighashType ? (DByte)(in.sighashType & 0xFFu) : 0x01u;
            if (shType != 0x01u ||
                !DBtcTx::ComputeLegacyP2PKHSigHash(doc.txVersion, doc.txInputs, doc.inputCount, i, in.witnessUtxoScript,
                                                   25, doc.txOutputs, doc.outputCount, doc.lockTime, shType, sighash))
                return false;
            DInt32 validCount = 0;
            for (DInt32 s = 0; s < in.partialSigCount; ++s)
            {
                DByte h160[20];
                DRIPEMD160::Hash160(in.partialSigs[s].pubKey, 33, h160);
                if (DStdLib::memcmp(h160, in.witnessUtxoScript + 3, 20) != 0) continue;
                if (DBtcMultisig::VerifyP2WSHInputSig(in.partialSigs[s].pubKey, sighash, in.partialSigs[s].derSig,
                                                      in.partialSigs[s].derSigLen))
                {
                    if (isum.signedPubKeyCount < DBTC_MULTISIG_MAX_COSIGNERS)
                        isum.signedPubKeysHex[isum.signedPubKeyCount++] = _HexOf(in.partialSigs[s].pubKey, 33);
                    ++validCount;
                }
            }
            isum.validSigCount = validCount;
            if (validCount < minSigs) minSigs = validCount;
            if (validCount > maxSigs) maxSigs = validCount;
            if (!isum.finalized && validCount < 1) allReady = false;
            continue;
        }

        // E. P2WSH M-of-N 多签输入
        hasMultisigIn = true;
        if (!_CheckInputWitnessScriptMatch(in))
        {
            outSummary.message = "Input witnessScript does not match witnessUtxo scriptPubKey hash";
            return false;
        }

        DInt32 m = 0, n = 0;
        DByte wsPubs[DBTC_MULTISIG_MAX_COSIGNERS][33];
        if (!DBtcMultisig::ParseWitnessScript(in.witnessScript, in.witnessScriptLen, m, n, wsPubs))
        {
            outSummary.message = "Input witnessScript is not a valid M-of-N multisig script";
            return false;
        }
        isum.threshold = m;
        isum.total = n;
        if (outSummary.threshold == 0)
        {
            outSummary.threshold = m;
            outSummary.totalCosigners = n;
        }

        DByte sighash[32];
        const DByte shType = in.hasSighashType ? (DByte)(in.sighashType & 0xFFu) : 0x01u;
        if (shType != 0x01u || !DBtcMultisig::ComputeP2WSHSigHash(doc.txVersion, doc.txInputs, doc.inputCount, i,
                                                                  in.witnessScript, in.witnessScriptLen, doc.txOutputs,
                                                                  doc.outputCount, doc.lockTime, shType, sighash))
        {
            outSummary.message = "Failed to compute input BIP-143 P2WSH sighash or non-SIGHASH_ALL type present";
            return false;
        }

        DInt32 validCount = 0;
        for (DInt32 s = 0; s < in.partialSigCount; ++s)
        {
            DBool inScript = false;
            for (DInt32 k = 0; k < n; ++k)
            {
                if (DStdLib::memcmp(in.partialSigs[s].pubKey, wsPubs[k], 33) == 0)
                {
                    inScript = true;
                    break;
                }
            }
            if (!inScript) continue;
            if (DBtcMultisig::VerifyP2WSHInputSig(in.partialSigs[s].pubKey, sighash, in.partialSigs[s].derSig,
                                                  in.partialSigs[s].derSigLen))
            {
                if (isum.signedPubKeyCount < DBTC_MULTISIG_MAX_COSIGNERS)
                {
                    isum.signedPubKeysHex[isum.signedPubKeyCount++] = _HexOf(in.partialSigs[s].pubKey, 33);
                }
                ++validCount;
            }
        }
        isum.validSigCount = validCount;
        if (validCount < minSigs) minSigs = validCount;
        if (validCount > maxSigs) maxSigs = validCount;
        if (!isum.finalized && validCount < m) allReady = false;
    }

    for (DInt32 i = 0; i < doc.outputCount; ++i)
    {
        DBtcPsbtOutputSummary& osum = outSummary.outputs[i];
        osum.valueSats = doc.txOutputs[i].valueSats;
        if (outSummary.totalOutSats > 0xFFFFFFFFFFFFFFFFULL - osum.valueSats)
        {
            outSummary.message = "PSBT total output amount overflow";
            return false;
        }
        outSummary.totalOutSats += osum.valueSats;
        osum.address =
            DBtcAddress::ScriptPubKeyToAddressNet(doc.txOutputs[i].scriptPubKey, doc.txOutputs[i].scriptPubKeyLen, net);
        if (optionalPolicy != NULL)
        {
            DUInt32 br = 0, idx = 0;
            if (DBtcMultisig::MatchScriptPubKey(*optionalPolicy, doc.txOutputs[i].scriptPubKey,
                                                doc.txOutputs[i].scriptPubKeyLen, 40U, &br, &idx))
            {
                osum.isOwnChange = true;
                osum.changeBranch = br;
                osum.changeIndex = idx;
            }
        }
        else if (optionalSingleDesc != NULL)
        {
            DUInt32 br = 0, idx = 0;
            if (DBtcDescriptor::MatchScriptPubKey(*optionalSingleDesc, doc.txOutputs[i].scriptPubKey,
                                                  doc.txOutputs[i].scriptPubKeyLen, 40U, &br, &idx))
            {
                osum.isOwnChange = true;
                osum.changeBranch = br;
                osum.changeIndex = idx;
            }
        }
    }

    if (outSummary.totalInSats < outSummary.totalOutSats)
    {
        outSummary.message = "PSBT total input amount is less than total output amount";
        return false;
    }
    outSummary.feeSats = outSummary.totalInSats - outSummary.totalOutSats;
    outSummary.estimatedVSize =
        hasMultisigIn ? DBtcMultisig::EstimateP2WSHVSize(doc.inputCount, doc.outputCount,
                                                         outSummary.threshold > 0 ? outSummary.threshold : 2,
                                                         outSummary.totalCosigners > 0 ? outSummary.totalCosigners : 3)
                      : DBtcTx::EstimateP2WPKHVSize(doc.inputCount, doc.outputCount);
    outSummary.feeRateSatVb =
        outSummary.estimatedVSize > 0
            ? ((outSummary.feeSats + outSummary.estimatedVSize - 1ULL) / outSummary.estimatedVSize)
            : 0ULL;
    outSummary.minSignedCount = (minSigs == 999) ? 0 : minSigs;
    outSummary.maxSignedCount = maxSigs;
    outSummary.readyToFinalize = allReady;
    outSummary.alreadyFinalized = allFinalized;
    outSummary.ok = true;
    return true;
}

DBool DBtcPsbt::Inspect(const DBtcPsbtDoc& doc, const DBtcMultisigPolicy* optionalPolicy, DBool testnet,
                        DBtcPsbtInspectSummary& outSummary)
{
    return _InspectInternal(doc, optionalPolicy, NULL, testnet ? DBTC_NET_TESTNET3 : DBTC_NET_MAINNET, outSummary);
}

DBool DBtcPsbt::InspectWithSingleDesc(const DBtcPsbtDoc& doc, const DBtcSingleDescriptor* optionalDesc, DBtcNetwork net,
                                      DBtcPsbtInspectSummary& outSummary)
{
    return _InspectInternal(doc, NULL, optionalDesc, net, outSummary);
}

DBool DBtcPsbt::SignWithSeed(DBtcPsbtDoc& doc, const DByte seed64[64], DUInt32 accountIndex, DBool testnet,
                             DInt32& outAddedSigs, DStringA* errOut)
{
    outAddedSigs = 0;
    if (errOut) *errOut = DStringA();
    if (!seed64 || doc.inputCount <= 0 || doc.outputCount <= 0)
    {
        if (errOut) *errOut = "Invalid seed or PSBT document";
        return false;
    }

    DBtcCosigner localCosigner;
    if (!DBtcMultisig::ExportBip48CosignerFromSeed(seed64, accountIndex, testnet, localCosigner, NULL, errOut))
        return false;

    DByte mPriv[32], mChain[32];
    if (!DBIP32::MasterFromSeed(seed64, 64, mPriv, mChain))
    {
        if (errOut) *errOut = "Failed to derive BIP-32 master key from seed";
        return false;
    }

    DByte allInSpks[DBTC_MAX_INPUTS][DBTC_MAX_SCRIPT_SIZE];
    DInt32 allInSpkLens[DBTC_MAX_INPUTS];
    const DBool allSpksOk = _BuildAllInputSpks(doc, allInSpks, allInSpkLens);

    DBool ok = true;
    for (DInt32 i = 0; i < doc.inputCount; ++i)
    {
        DBtcPsbtInput& in = doc.inputs[i];
        if (in.finalScriptWitness.GetSize() > 0 || in.finalScriptSig.GetSize() > 0) continue;

        // ── 单签输入路径 (P2TR / P2WPKH / P2SH-P2WPKH / P2PKH) ──
        const DBool isSingleP2tr =
            (in.witnessScriptLen == 0 && _IsP2trSpk(in.witnessUtxoScript, in.witnessUtxoScriptLen));
        const DBool isSingleP2wpkh =
            (in.witnessScriptLen == 0 && _IsP2wpkhSpk(in.witnessUtxoScript, in.witnessUtxoScriptLen));
        const DBool isSingleNested =
            (in.witnessScriptLen == 0 && _IsP2shSpk(in.witnessUtxoScript, in.witnessUtxoScriptLen) &&
             in.redeemScriptLen == 22 && in.redeemScript[0] == 0x00u && in.redeemScript[1] == 0x14u);
        const DBool isSingleLegacy =
            (in.witnessScriptLen == 0 && _IsP2pkhSpk(in.witnessUtxoScript, in.witnessUtxoScriptLen));

        if (isSingleP2tr || isSingleP2wpkh || isSingleNested || isSingleLegacy)
        {
            if (isSingleP2tr && in.tapKeySigLen > 0) continue;
            // 安全门禁 1: 严格校验 sighashType (仅允许 SIGHASH_ALL 或 Taproot SIGHASH_DEFAULT)
            if (in.hasSighashType)
            {
                const DBool shAllowed =
                    isSingleP2tr ? (in.sighashType == 0U || in.sighashType == 1U) : (in.sighashType == 1U);
                if (!shAllowed)
                {
                    if (errOut) *errOut = "Security policy rejects non-SIGHASH_ALL / SIGHASH_DEFAULT single-sig PSBT signing request";
                    ok = false;
                    break;
                }
            }
            // 安全门禁 2: P2SH-P2WPKH 必须校验 Hash160(redeemScript) == witnessUtxoScript[2..21]
            if (isSingleNested)
            {
                DByte rsH160[20];
                DRIPEMD160::Hash160(in.redeemScript, 22, rsH160);
                if (DStdLib::memcmp(rsH160, in.witnessUtxoScript + 2, 20) != 0)
                {
                    if (errOut) *errOut = "P2SH-P2WPKH redeemScript hash does not match witnessUtxoScript; signing refused";
                    ok = false;
                    break;
                }
            }
            // 安全门禁 3: Legacy P2PKH 必须提供经双 SHA-256 验真的完整 nonWitnessUtxo (防御 CVE-2020-14199)
            if (isSingleLegacy)
            {
                if (in.nonWitnessUtxo.GetSize() == 0u)
                {
                    if (errOut) *errOut = "Legacy P2PKH input missing full previous transaction (nonWitnessUtxo); signing refused";
                    ok = false;
                    break;
                }
                DUInt64 prevAmt = 0;
                DByte prevSpk[DBTC_MAX_SCRIPT_SIZE];
                DInt32 prevSpkLen = 0;
                if (!_VerifyNonWitnessUtxo(in.nonWitnessUtxo.GetBuf(), (DInt32)in.nonWitnessUtxo.GetSize(),
                                           doc.txInputs[i].txid, doc.txInputs[i].vout, prevAmt, prevSpk, prevSpkLen) ||
                    prevAmt != in.witnessUtxoAmount || prevSpkLen != in.witnessUtxoScriptLen ||
                    DStdLib::memcmp(prevSpk, in.witnessUtxoScript, (DSizeT)prevSpkLen) != 0)
                {
                    if (errOut) *errOut = "Legacy P2PKH nonWitnessUtxo failed txid/vout/amount/script verification; signing refused";
                    ok = false;
                    break;
                }
            }

            auto derivedKeyMatchesInput = [&](const DByte priv32[32], const DByte pub33[33]) -> DBool
            {
                if (isSingleP2tr)
                {
                    DByte twkSk[32], twkX[32];
                    const DBool m = DBtcTx::DeriveTaprootOutputKey(priv32, twkSk, twkX, NULL) &&
                                    DStdLib::memcmp(twkX, in.witnessUtxoScript + 2, 32) == 0;
                    DSecureZero(twkSk, sizeof(twkSk));
                    return m;
                }
                DByte h160[20];
                DRIPEMD160::Hash160(pub33, 33, h160);
                const DByte* targetH160 = isSingleP2wpkh
                                              ? (in.witnessUtxoScript + 2)
                                              : (isSingleNested ? (in.redeemScript + 2) : (in.witnessUtxoScript + 3));
                return DStdLib::memcmp(h160, targetH160, 20) == 0;
            };

            DByte matchedPriv[32];
            DByte matchedPub[33];
            DStdLib::memset(matchedPriv, 0, sizeof(matchedPriv));
            DStdLib::memset(matchedPub, 0, sizeof(matchedPub));
            DBool foundSingle = false;

            // 1. 按 BIP-32 derivation 精确匹配本机主指纹与白名单 BTC 路径, 并严格校验派生公钥匹配锁定脚本!
            for (DInt32 d = 0; d < in.bip32DerivCount && !foundSingle; ++d)
            {
                if (DStdLib::memcmp(in.bip32Derivs[d].masterFp, localCosigner.masterFp, 4) != 0) continue;
                if (!_IsAllowedBtcBip32Path(in.bip32Derivs[d].path, in.bip32Derivs[d].pathLen))
                {
                    if (errOut) *errOut = "Security block: PSBT requested non-Bitcoin BIP-32 derivation path (possible cross-chain key misuse)";
                    ok = false;
                    break;
                }
                DByte curP[32], curC[32];
                DStdLib::memcpy(curP, mPriv, 32);
                DStdLib::memcpy(curC, mChain, 32);
                DBool pathOk = true;
                for (DInt32 step = 0; step < in.bip32Derivs[d].pathLen; ++step)
                {
                    DByte nxtP[32], nxtC[32];
                    if (!DBIP32::DeriveChildPriv(curP, curC, in.bip32Derivs[d].path[step], nxtP, nxtC))
                    {
                        pathOk = false;
                        break;
                    }
                    DStdLib::memcpy(curP, nxtP, 32);
                    DStdLib::memcpy(curC, nxtC, 32);
                    DSecureZero(nxtP, sizeof(nxtP));
                    DSecureZero(nxtC, sizeof(nxtC));
                }
                if (pathOk)
                {
                    DByte p64[DECP256K1_PUBKEY_SIZE], p33[33];
                    if (DECP256K1::DerivePublicKey(curP, p64))
                    {
                        DECP256K1::CompressPubKey(p64, p33);
                        DSecureZero(p64, sizeof(p64));
                        if (DStdLib::memcmp(p33, in.bip32Derivs[d].pubKey, 33) == 0 &&
                            derivedKeyMatchesInput(curP, p33))
                        {
                            DStdLib::memcpy(matchedPriv, curP, 32);
                            DStdLib::memcpy(matchedPub, p33, 33);
                            foundSingle = true;
                        }
                    }
                }
                DSecureZero(curP, sizeof(curP));
                DSecureZero(curC, sizeof(curC));
            }
            if (!ok) break;

            // 1b. 若仅有 BIP-371 PSBT_IN_TAP_BIP32_DERIVATION (0x16), 按 x-only 公钥白名单路径派生匹配
            if (!foundSingle && isSingleP2tr && in.hasTapBip32Deriv &&
                DStdLib::memcmp(in.tapBip32Deriv.masterFp, localCosigner.masterFp, 4) == 0)
            {
                if (!_IsAllowedBtcBip32Path(in.tapBip32Deriv.path, in.tapBip32Deriv.pathLen))
                {
                    if (errOut) *errOut = "Security block: PSBT Taproot requested non-Bitcoin BIP-32 derivation path";
                    ok = false;
                    break;
                }
                DByte curP[32], curC[32];
                DStdLib::memcpy(curP, mPriv, 32);
                DStdLib::memcpy(curC, mChain, 32);
                DBool pathOk = true;
                for (DInt32 step = 0; step < in.tapBip32Deriv.pathLen; ++step)
                {
                    DByte nxtP[32], nxtC[32];
                    if (!DBIP32::DeriveChildPriv(curP, curC, in.tapBip32Deriv.path[step], nxtP, nxtC))
                    {
                        pathOk = false;
                        break;
                    }
                    DStdLib::memcpy(curP, nxtP, 32);
                    DStdLib::memcpy(curC, nxtC, 32);
                    DSecureZero(nxtP, sizeof(nxtP));
                    DSecureZero(nxtC, sizeof(nxtC));
                }
                if (pathOk)
                {
                    DByte p64[DECP256K1_PUBKEY_SIZE], p33[33];
                    if (DECP256K1::DerivePublicKey(curP, p64))
                    {
                        DECP256K1::CompressPubKey(p64, p33);
                        DSecureZero(p64, sizeof(p64));
                        if (DStdLib::memcmp(p33 + 1, in.tapBip32Deriv.xonlyPubKey, 32) == 0 &&
                            derivedKeyMatchesInput(curP, p33))
                        {
                            DStdLib::memcpy(matchedPriv, curP, 32);
                            DStdLib::memcpy(matchedPub, p33, 33);
                            foundSingle = true;
                        }
                    }
                }
                DSecureZero(curP, sizeof(curP));
                DSecureZero(curC, sizeof(curC));
            }

            // 2. 兜底扫描标准单签派生路径 (BIP-86/84/49/44 0..1/0..29)
            if (!foundSingle)
            {
                const DUInt32 purpose = isSingleP2tr ? 86U : (isSingleNested ? 49U : (isSingleLegacy ? 44U : 84U));
                const DUInt32 coinIdx = testnet ? 1U : 0U;
                for (DUInt32 br = 0; br <= 1U && !foundSingle; ++br)
                {
                    for (DUInt32 idx = 0; idx < 30U && !foundSingle; ++idx)
                    {
                        DChar path[64];
                        DStdLib::snprintf(path, (DInt32)sizeof(path), "m/%u'/%u'/%u'/%u/%u", purpose, coinIdx,
                                          accountIndex, br, idx);
                        DByte cP[32], cC[32];
                        if (!DBIP32::DerivePrivByPath(mPriv, mChain, path, cP, cC)) continue;
                        DSecureZero(cC, sizeof(cC));
                        DByte h160[20], p33[33];
                        if (isSingleP2tr)
                        {
                            DByte twkSk[32], twkX[32];
                            if (DBtcTx::DeriveTaprootOutputKey(cP, twkSk, twkX, NULL) &&
                                DStdLib::memcmp(twkX, in.witnessUtxoScript + 2, 32) == 0)
                            {
                                DStdLib::memcpy(matchedPriv, cP, 32);
                                foundSingle = true;
                            }
                            DSecureZero(twkSk, sizeof(twkSk));
                        }
                        else if (DBtcAddress::PubKeyHashFromPrivateKey(cP, h160, p33))
                        {
                            const DByte* targetH160 =
                                isSingleP2wpkh ? (in.witnessUtxoScript + 2)
                                               : (isSingleNested ? (in.redeemScript + 2) : (in.witnessUtxoScript + 3));
                            if (DStdLib::memcmp(h160, targetH160, 20) == 0)
                            {
                                DStdLib::memcpy(matchedPriv, cP, 32);
                                DStdLib::memcpy(matchedPub, p33, 33);
                                foundSingle = true;
                            }
                        }
                        DSecureZero(cP, sizeof(cP));
                    }
                }
            }

            if (foundSingle)
            {
                if (isSingleP2tr)
                {
                    const DByte shByte = (in.hasSighashType && in.sighashType == 1U) ? 0x01u : 0x00u;
                    DByte twkSk[32], twkX[32], sighash[32];
                    if (!allSpksOk || !DBtcTx::DeriveTaprootOutputKey(matchedPriv, twkSk, twkX, NULL) ||
                        DStdLib::memcmp(twkX, in.witnessUtxoScript + 2, 32) != 0 ||
                        !DBtcTx::ComputeTaprootSighashMulti(doc.txVersion, doc.txInputs, allInSpks, allInSpkLens,
                                                            doc.inputCount, i, doc.txOutputs, doc.outputCount,
                                                            doc.lockTime, shByte, sighash) ||
                        !DBtcTx::SchnorrSign(twkSk, sighash, NULL, in.tapKeySig))
                    {
                        DSecureZero(twkSk, sizeof(twkSk));
                        DSecureZero(matchedPriv, sizeof(matchedPriv));
                        if (errOut) *errOut = "Taproot PSBT Schnorr signing failed";
                        ok = false;
                        break;
                    }
                    DSecureZero(twkSk, sizeof(twkSk));
                    if (shByte == 0x01u)
                    {
                        in.tapKeySig[64] = 0x01u;
                        in.tapKeySigLen = 65;
                    }
                    else
                    {
                        in.tapKeySigLen = 64;
                    }
                    ++outAddedSigs;
                }
                else if (!_HasPartialSigForPubKey(in, matchedPub, NULL))
                {
                    DByte sighash[32];
                    DBool shOk = false;
                    if (isSingleLegacy)
                    {
                        shOk = DBtcTx::ComputeLegacyP2PKHSigHash(doc.txVersion, doc.txInputs, doc.inputCount, i,
                                                                 in.witnessUtxoScript, 25, doc.txOutputs,
                                                                 doc.outputCount, doc.lockTime, 0x01u, sighash);
                    }
                    else
                    {
                        const DByte* prog20 = isSingleP2wpkh ? (in.witnessUtxoScript + 2) : (in.redeemScript + 2);
                        shOk = DBtcTx::ComputeBip143P2WPKHSigHash(doc.txVersion, doc.txInputs, doc.inputCount, i,
                                                                  prog20, doc.txOutputs, doc.outputCount, doc.lockTime,
                                                                  0x01u, sighash);
                    }
                    DByte derSig[73];
                    DInt32 derLen = 0;
                    if (!shOk || !DBtcMultisig::SignP2WSHInput(matchedPriv, sighash, derSig, derLen, NULL) ||
                        in.partialSigCount >= DBTC_MULTISIG_MAX_COSIGNERS)
                    {
                        DSecureZero(matchedPriv, sizeof(matchedPriv));
                        if (errOut) *errOut = "Single-sig PSBT ECDSA signing failed";
                        ok = false;
                        break;
                    }
                    DBtcPsbtPartialSig& ps = in.partialSigs[in.partialSigCount++];
                    DStdLib::memcpy(ps.pubKey, matchedPub, 33);
                    DStdLib::memcpy(ps.derSig, derSig, (DSizeT)derLen);
                    ps.derSigLen = derLen;
                    ++outAddedSigs;
                }
                DSecureZero(matchedPriv, sizeof(matchedPriv));
            }
            continue;
        }

        if (!_CheckInputWitnessScriptMatch(in))
        {
            if (errOut) *errOut = "PSBT input witnessScript does not match UTXO scriptPubKey; signing refused";
            ok = false;
            break;
        }
        DInt32 m = 0, n = 0;
        DByte wsPubs[DBTC_MULTISIG_MAX_COSIGNERS][33];
        if (!DBtcMultisig::ParseWitnessScript(in.witnessScript, in.witnessScriptLen, m, n, wsPubs))
        {
            if (errOut) *errOut = "PSBT input contains non-standard multisig witnessScript";
            ok = false;
            break;
        }
        if (in.hasSighashType && in.sighashType != 1U)
        {
            if (errOut) *errOut = "Security policy rejects non-SIGHASH_ALL PSBT signing request";
            ok = false;
            break;
        }

        DByte sighash[32];
        if (!DBtcMultisig::ComputeP2WSHSigHash(doc.txVersion, doc.txInputs, doc.inputCount, i, in.witnessScript,
                                               in.witnessScriptLen, doc.txOutputs, doc.outputCount, doc.lockTime, 0x01u,
                                               sighash))
        {
            if (errOut) *errOut = "Failed to compute input BIP-143 P2WSH sighash";
            ok = false;
            break;
        }

        // 1. 优先按 PSBT_IN_BIP32_DERIVATION 匹配本机主指纹与路径
        DByte matchedPriv[32];
        DByte matchedPub[33];
        DBool foundKey = false;
        DStdLib::memset(matchedPriv, 0, sizeof(matchedPriv));
        DStdLib::memset(matchedPub, 0, sizeof(matchedPub));

        for (DInt32 d = 0; d < in.bip32DerivCount && !foundKey; ++d)
        {
            if (DStdLib::memcmp(in.bip32Derivs[d].masterFp, localCosigner.masterFp, 4) != 0) continue;
            if (!_IsAllowedBtcBip32Path(in.bip32Derivs[d].path, in.bip32Derivs[d].pathLen))
            {
                if (errOut) *errOut = "Security block: multisig PSBT requested non-Bitcoin BIP-32 derivation path";
                ok = false;
                break;
            }
            // 确认该公钥确实在 witnessScript 中
            DBool inWs = false;
            for (DInt32 k = 0; k < n; ++k)
            {
                if (DStdLib::memcmp(in.bip32Derivs[d].pubKey, wsPubs[k], 33) == 0)
                {
                    inWs = true;
                    break;
                }
            }
            if (!inWs) continue;

            DByte curP[32], curC[32];
            DStdLib::memcpy(curP, mPriv, 32);
            DStdLib::memcpy(curC, mChain, 32);
            DBool pathOk = true;
            for (DInt32 step = 0; step < in.bip32Derivs[d].pathLen; ++step)
            {
                DByte nxtP[32], nxtC[32];
                if (!DBIP32::DeriveChildPriv(curP, curC, in.bip32Derivs[d].path[step], nxtP, nxtC))
                {
                    pathOk = false;
                    break;
                }
                DStdLib::memcpy(curP, nxtP, 32);
                DStdLib::memcpy(curC, nxtC, 32);
                DSecureZero(nxtP, sizeof(nxtP));
                DSecureZero(nxtC, sizeof(nxtC));
            }
            if (pathOk)
            {
                DByte p64[DECP256K1_PUBKEY_SIZE], p33[33];
                if (DECP256K1::DerivePublicKey(curP, p64))
                {
                    DECP256K1::CompressPubKey(p64, p33);
                    DSecureZero(p64, sizeof(p64));
                    if (DStdLib::memcmp(p33, in.bip32Derivs[d].pubKey, 33) == 0)
                    {
                        DStdLib::memcpy(matchedPriv, curP, 32);
                        DStdLib::memcpy(matchedPub, p33, 33);
                        foundKey = true;
                    }
                }
            }
            DSecureZero(curP, sizeof(curP));
            DSecureZero(curC, sizeof(curC));
        }

        if (!ok) break;
        // 2. 兜底扫描本地 BIP-48 账户的 0..49 收款/找零子公钥 (兼容省略 bip32Derivs 的第三方 PSBT)
        for (DUInt32 br = 0; br <= 1U && !foundKey; ++br)
        {
            DByte brPub[33], brChain[32];
            if (!DBIP32::DeriveChildPub(localCosigner.accountPub, localCosigner.chainCode, br, brPub, brChain))
                continue;
            for (DUInt32 idx = 0; idx < 50U && !foundKey; ++idx)
            {
                DByte cPub[33], cChain[32];
                if (!DBIP32::DeriveChildPub(brPub, brChain, idx, cPub, cChain)) continue;
                for (DInt32 k = 0; k < n; ++k)
                {
                    if (DStdLib::memcmp(cPub, wsPubs[k], 33) == 0)
                    {
                        if (DBtcMultisig::DeriveBip48ChildPrivFromSeed(seed64, accountIndex, testnet, br, idx,
                                                                       matchedPriv, matchedPub) &&
                            DStdLib::memcmp(matchedPub, wsPubs[k], 33) == 0)
                        {
                            foundKey = true;
                        }
                        break;
                    }
                }
            }
        }

        if (foundKey)
        {
            if (!_HasPartialSigForPubKey(in, matchedPub, NULL))
            {
                if (in.partialSigCount >= DBTC_MULTISIG_MAX_COSIGNERS)
                {
                    DSecureZero(matchedPriv, sizeof(matchedPriv));
                    if (errOut) *errOut = "Partial signature slots are full";
                    ok = false;
                    break;
                }
                DByte derSig[73];
                DInt32 derLen = 0;
                if (!DBtcMultisig::SignP2WSHInput(matchedPriv, sighash, derSig, derLen, NULL))
                {
                    DSecureZero(matchedPriv, sizeof(matchedPriv));
                    if (errOut) *errOut = "P2WSH ECDSA signing failed";
                    ok = false;
                    break;
                }
                DBtcPsbtPartialSig& ps = in.partialSigs[in.partialSigCount++];
                DStdLib::memcpy(ps.pubKey, matchedPub, 33);
                DStdLib::memcpy(ps.derSig, derSig, (DSizeT)derLen);
                ps.derSigLen = derLen;
                ++outAddedSigs;
            }
            DSecureZero(matchedPriv, sizeof(matchedPriv));
        }
    }

    DSecureZero(mPriv, sizeof(mPriv));
    DSecureZero(mChain, sizeof(mChain));
    return ok;
}

DBool DBtcPsbt::SignWithMnemonic(DBtcPsbtDoc& doc, DCStr mnemonic, DCStr passphrase, DUInt32 accountIndex,
                                 DBool testnet, DInt32& outAddedSigs, DStringA* errOut)
{
    outAddedSigs = 0;
    if (!mnemonic || !mnemonic[0] || !DBIP39::Validate(mnemonic))
    {
        if (errOut) *errOut = "Invalid BIP-39 mnemonic";
        return false;
    }
    DByte seed64[64];
    if (!DBIP39::MnemonicToSeed(mnemonic, passphrase ? passphrase : "", seed64))
    {
        DSecureZero(seed64, sizeof(seed64));
        if (errOut) *errOut = "Failed to derive seed from mnemonic";
        return false;
    }
    const DBool ok = SignWithSeed(doc, seed64, accountIndex, testnet, outAddedSigs, errOut);
    DSecureZero(seed64, sizeof(seed64));
    return ok;
}

DBool DBtcPsbt::Combine(const DBtcPsbtDoc& a, const DBtcPsbtDoc& b, DBtcPsbtDoc& outCombined, DStringA* errOut)
{
    outCombined.Reset();
    if (errOut) *errOut = DStringA();

    DBuffer txA, txB;
    if (!_SerializeUnsignedTx(a, txA) || !_SerializeUnsignedTx(b, txB))
    {
        if (errOut) *errOut = "PSBT to combine contains invalid unsigned transaction";
        return false;
    }
    if (txA.GetSize() != txB.GetSize() || DStdLib::memcmp(txA.GetBuf(), txB.GetBuf(), txA.GetSize()) != 0)
    {
        if (errOut) *errOut = "Unsigned transactions in the two PSBTs do not match; cannot combine";
        return false;
    }

    outCombined = a;
    for (DInt32 i = 0; i < outCombined.inputCount; ++i)
    {
        const DBtcPsbtInput& origA = a.inputs[i];
        DBtcPsbtInput& dst = outCombined.inputs[i];
        const DBtcPsbtInput& src = b.inputs[i];
        if (dst.nonWitnessUtxo.GetSize() != origA.nonWitnessUtxo.GetSize() ||
            dst.finalScriptSig.GetSize() != origA.finalScriptSig.GetSize() ||
            dst.finalScriptWitness.GetSize() != origA.finalScriptWitness.GetSize())
        {
            if (errOut) *errOut = "Failed to copy PSBT input buffers";
            return false;
        }
        for (DInt32 k = 0; k < origA.tapLeafScriptCount; ++k)
        {
            if (dst.tapLeafScripts[k].controlBlock.GetSize() != origA.tapLeafScripts[k].controlBlock.GetSize() ||
                dst.tapLeafScripts[k].script.GetSize() != origA.tapLeafScripts[k].script.GetSize())
            {
                if (errOut) *errOut = "Failed to copy PSBT Tapscript leaf buffers";
                return false;
            }
        }
        if ((dst.tapKeySigLen != 0 && !_IsValidSchnorrSigLenAndSighash(dst.tapKeySig, dst.tapKeySigLen)) ||
            (src.tapKeySigLen != 0 && !_IsValidSchnorrSigLenAndSighash(src.tapKeySig, src.tapKeySigLen)))
        {
            if (errOut) *errOut = "PSBT to combine contains invalid Taproot Schnorr signature (65-byte trailing 0x00 forbidden)";
            return false;
        }
        for (DInt32 ts = 0; ts < dst.tapScriptSigCount; ++ts)
        {
            if (!_IsValidSchnorrSigLenAndSighash(dst.tapScriptSigs[ts].sig, dst.tapScriptSigs[ts].sigLen))
            {
                if (errOut) *errOut = "PSBT to combine contains invalid Tapscript Schnorr signature";
                return false;
            }
        }
        for (DInt32 ts = 0; ts < src.tapScriptSigCount; ++ts)
        {
            if (!_IsValidSchnorrSigLenAndSighash(src.tapScriptSigs[ts].sig, src.tapScriptSigs[ts].sigLen))
            {
                if (errOut) *errOut = "PSBT to combine contains invalid Tapscript Schnorr signature";
                return false;
            }
        }
        // 严格拦截合并双方互相冲突的 UTXO / sighashType / 脚本元数据!
        if (dst.hasWitnessUtxo && src.hasWitnessUtxo)
        {
            if (dst.witnessUtxoAmount != src.witnessUtxoAmount ||
                dst.witnessUtxoScriptLen != src.witnessUtxoScriptLen ||
                DStdLib::memcmp(dst.witnessUtxoScript, src.witnessUtxoScript, (DSizeT)dst.witnessUtxoScriptLen) != 0)
            {
                if (errOut) *errOut = "Conflicting witnessUtxo metadata in PSBTs; combine refused";
                return false;
            }
        }
        if (dst.hasSighashType && src.hasSighashType && dst.sighashType != src.sighashType)
        {
            if (errOut) *errOut = "Conflicting sighashType in PSBTs; combine refused";
            return false;
        }
        if (dst.witnessScriptLen > 0 && src.witnessScriptLen > 0 &&
            (dst.witnessScriptLen != src.witnessScriptLen ||
             DStdLib::memcmp(dst.witnessScript, src.witnessScript, (DSizeT)dst.witnessScriptLen) != 0))
        {
            if (errOut) *errOut = "Conflicting witnessScript in PSBTs; combine refused";
            return false;
        }
        if (dst.redeemScriptLen > 0 && src.redeemScriptLen > 0 &&
            (dst.redeemScriptLen != src.redeemScriptLen ||
             DStdLib::memcmp(dst.redeemScript, src.redeemScript, (DSizeT)dst.redeemScriptLen) != 0))
        {
            if (errOut) *errOut = "Conflicting redeemScript in PSBTs; combine refused";
            return false;
        }
        if (dst.hasTapInternalKey && src.hasTapInternalKey &&
            DStdLib::memcmp(dst.tapInternalKey, src.tapInternalKey, 32) != 0)
        {
            if (errOut) *errOut = "Conflicting tapInternalKey in PSBTs; combine refused";
            return false;
        }
        if (dst.hasTapMerkleRoot && src.hasTapMerkleRoot &&
            DStdLib::memcmp(dst.tapMerkleRoot, src.tapMerkleRoot, 32) != 0)
        {
            if (errOut) *errOut = "Conflicting tapMerkleRoot in PSBTs; combine refused";
            return false;
        }
        if (dst.nonWitnessUtxo.GetSize() > 0 && src.nonWitnessUtxo.GetSize() > 0 &&
            (dst.nonWitnessUtxo.GetSize() != src.nonWitnessUtxo.GetSize() ||
             DStdLib::memcmp(dst.nonWitnessUtxo.GetBuf(), src.nonWitnessUtxo.GetBuf(), dst.nonWitnessUtxo.GetSize()) !=
                 0))
        {
            if (errOut) *errOut = "Conflicting nonWitnessUtxo in PSBTs; combine refused";
            return false;
        }

        if (dst.nonWitnessUtxo.GetSize() == 0 && src.nonWitnessUtxo.GetSize() > 0)
        {
            dst.nonWitnessUtxo = src.nonWitnessUtxo;
            if (dst.nonWitnessUtxo.GetSize() != src.nonWitnessUtxo.GetSize())
            {
                if (errOut) *errOut = "Out of memory copying nonWitnessUtxo";
                return false;
            }
        }
        if (!dst.hasTapBip32Deriv && src.hasTapBip32Deriv)
        {
            dst.hasTapBip32Deriv = true;
            dst.tapBip32Deriv = src.tapBip32Deriv;
        }
        if (!dst.hasWitnessUtxo && src.hasWitnessUtxo)
        {
            dst.hasWitnessUtxo = true;
            dst.witnessUtxoAmount = src.witnessUtxoAmount;
            DStdLib::memcpy(dst.witnessUtxoScript, src.witnessUtxoScript, (DSizeT)src.witnessUtxoScriptLen);
            dst.witnessUtxoScriptLen = src.witnessUtxoScriptLen;
            outCombined.txInputs[i].valueSats = src.witnessUtxoAmount;
        }
        if (dst.witnessScriptLen == 0 && src.witnessScriptLen > 0)
        {
            DStdLib::memcpy(dst.witnessScript, src.witnessScript, (DSizeT)src.witnessScriptLen);
            dst.witnessScriptLen = src.witnessScriptLen;
        }
        if (dst.redeemScriptLen == 0 && src.redeemScriptLen > 0)
        {
            DStdLib::memcpy(dst.redeemScript, src.redeemScript, (DSizeT)src.redeemScriptLen);
            dst.redeemScriptLen = src.redeemScriptLen;
        }
        if (!dst.hasTapInternalKey && src.hasTapInternalKey)
        {
            dst.hasTapInternalKey = true;
            DStdLib::memcpy(dst.tapInternalKey, src.tapInternalKey, 32);
        }
        if (!dst.hasTapMerkleRoot && src.hasTapMerkleRoot)
        {
            dst.hasTapMerkleRoot = true;
            DStdLib::memcpy(dst.tapMerkleRoot, src.tapMerkleRoot, 32);
        }
        for (DInt32 tl = 0; tl < src.tapLeafScriptCount; ++tl)
        {
            const DBtcPsbtTapLeafScript& sLf = src.tapLeafScripts[tl];
            DBool exists = false;
            for (DInt32 k = 0; k < dst.tapLeafScriptCount; ++k)
            {
                const DBtcPsbtTapLeafScript& dLf = dst.tapLeafScripts[k];
                if (dLf.controlBlock.GetSize() == sLf.controlBlock.GetSize() &&
                    DStdLib::memcmp(dLf.controlBlock.GetBuf(), sLf.controlBlock.GetBuf(), dLf.controlBlock.GetSize()) ==
                        0)
                {
                    if (dLf.leafVersion != sLf.leafVersion || dLf.script.GetSize() != sLf.script.GetSize() ||
                        DStdLib::memcmp(dLf.script.GetBuf(), sLf.script.GetBuf(), dLf.script.GetSize()) != 0)
                    {
                        if (errOut) *errOut = "Conflicting tapLeafScript in PSBTs; combine refused";
                        return false;
                    }
                    exists = true;
                    break;
                }
            }
            if (!exists)
            {
                if (dst.tapLeafScriptCount >= DBTC_PSBT_MAX_TAP_LEAVES)
                {
                    if (errOut) *errOut = "Combined Tapscript leaf count exceeds limit";
                    return false;
                }
                DBtcPsbtTapLeafScript& nLf = dst.tapLeafScripts[dst.tapLeafScriptCount];
                nLf.controlBlock = sLf.controlBlock;
                nLf.script = sLf.script;
                nLf.leafVersion = sLf.leafVersion;
                if (nLf.controlBlock.GetSize() != sLf.controlBlock.GetSize() ||
                    nLf.script.GetSize() != sLf.script.GetSize())
                {
                    if (errOut) *errOut = "Failed to copy Tapscript leaf buffers";
                    return false;
                }
                ++dst.tapLeafScriptCount;
            }
        }
        if (dst.finalScriptSig.GetSize() == 0 && src.finalScriptSig.GetSize() > 0)
        {
            dst.finalScriptSig = src.finalScriptSig;
            if (dst.finalScriptSig.GetSize() != src.finalScriptSig.GetSize())
            {
                if (errOut) *errOut = "Out of memory copying finalScriptSig";
                return false;
            }
        }
        if (dst.finalScriptWitness.GetSize() == 0 && src.finalScriptWitness.GetSize() > 0)
        {
            if (!_IsValidWitnessStackFraming(src.finalScriptWitness))
            {
                if (errOut) *errOut = "PSBT to combine contains malformed finalScriptWitness";
                return false;
            }
            dst.finalScriptWitness = src.finalScriptWitness;
            if (dst.finalScriptWitness.GetSize() != src.finalScriptWitness.GetSize())
            {
                if (errOut) *errOut = "Out of memory copying finalScriptWitness";
                return false;
            }
        }
        if (!dst.hasSighashType && src.hasSighashType)
        {
            dst.hasSighashType = true;
            dst.sighashType = src.sighashType;
        }
        for (DInt32 d = 0; d < src.bip32DerivCount; ++d)
        {
            DBool exists = false;
            for (DInt32 k = 0; k < dst.bip32DerivCount; ++k)
            {
                if (DStdLib::memcmp(dst.bip32Derivs[k].pubKey, src.bip32Derivs[d].pubKey, 33) == 0)
                {
                    exists = true;
                    break;
                }
            }
            if (!exists && dst.bip32DerivCount < DBTC_MULTISIG_MAX_COSIGNERS)
                dst.bip32Derivs[dst.bip32DerivCount++] = src.bip32Derivs[d];
        }
    }

    // 所有输入元数据已合齐后, 逐输入对全部脚本类型 (P2TR / P2WPKH / P2SH-P2WPKH / P2PKH / P2WSH) 校验并合并签名
    DByte combSpks[DBTC_MAX_INPUTS][DBTC_MAX_SCRIPT_SIZE];
    DInt32 combSpkLens[DBTC_MAX_INPUTS];
    const DBool combAllSpksOk = _BuildAllInputSpks(outCombined, combSpks, combSpkLens);

    for (DInt32 i = 0; i < outCombined.inputCount; ++i)
    {
        DBtcPsbtInput& dst = outCombined.inputs[i];
        const DBtcPsbtInput& src = b.inputs[i];

        if (dst.tapKeySigLen == 0 && src.tapKeySigLen > 0)
        {
            if (!dst.hasWitnessUtxo || !_IsP2trSpk(dst.witnessUtxoScript, dst.witnessUtxoScriptLen) || !combAllSpksOk)
            {
                if (errOut) *errOut = "PSBT to combine missing P2TR witnessUtxo or input script; refusing unverified Taproot signature";
                return false;
            }
            const DByte shType = (src.tapKeySigLen == 65) ? src.tapKeySig[64] : 0x00u;
            DByte tapSh[32];
            if (!DBtcTx::ComputeTaprootSighashMulti(outCombined.txVersion, outCombined.txInputs, combSpks, combSpkLens,
                                                    outCombined.inputCount, i, outCombined.txOutputs,
                                                    outCombined.outputCount, outCombined.lockTime, shType, tapSh) ||
                !DBtcTx::SchnorrVerify(dst.witnessUtxoScript + 2, tapSh, src.tapKeySig))
            {
                if (errOut) *errOut = "PSBT to combine contains Taproot signature that failed verification";
                return false;
            }
            DStdLib::memcpy(dst.tapKeySig, src.tapKeySig, (DSizeT)src.tapKeySigLen);
            dst.tapKeySigLen = src.tapKeySigLen;
        }

        // 合并 BIP-371 Tapscript 局部签名 (逐笔执行 BIP-342 Tapscript Sighash + BIP-340 Schnorr 验签)
        for (DInt32 ts = 0; ts < src.tapScriptSigCount; ++ts)
        {
            const DBtcPsbtTapScriptSig& sig = src.tapScriptSigs[ts];
            if (_HasTapScriptSig(dst, sig.xonlyPubKey, sig.leafHash, NULL)) continue;
            if (!_IsValidSchnorrSigLenAndSighash(sig.sig, sig.sigLen))
            {
                if (errOut) *errOut = "PSBT to combine contains Tapscript signature with invalid length or sighash";
                return false;
            }
            if (!dst.hasWitnessUtxo || !_IsP2trSpk(dst.witnessUtxoScript, dst.witnessUtxoScriptLen) || !combAllSpksOk)
            {
                if (errOut) *errOut = "PSBT to combine missing P2TR witnessUtxo or input script; refusing unverified Tapscript signature";
                return false;
            }
            const DByte shType = (sig.sigLen == 65) ? sig.sig[64] : 0x00u;
            DByte tapSh[32];
            if (!_ComputeTapscriptSighash(outCombined, combSpks, combSpkLens, i, sig.leafHash, shType, tapSh) ||
                !DBtcTx::SchnorrVerify(sig.xonlyPubKey, tapSh, sig.sig))
            {
                if (errOut) *errOut = "PSBT to combine contains Tapscript Schnorr signature that failed verification";
                return false;
            }
            if (dst.tapScriptSigCount >= DBTC_PSBT_MAX_TAP_SIGS)
            {
                if (errOut) *errOut = "Combined Tapscript signature count exceeds limit";
                return false;
            }
            dst.tapScriptSigs[dst.tapScriptSigCount++] = sig;
        }

        // 合并局部签名 (覆盖 P2WPKH / P2SH-P2WPKH / P2PKH / P2WSH 全脚本类型并严格验签)
        DByte sighash[32];
        const DBool isP2wpkhDst = (dst.hasWitnessUtxo && dst.witnessScriptLen == 0 &&
                                   _IsP2wpkhSpk(dst.witnessUtxoScript, dst.witnessUtxoScriptLen));
        const DBool isNestedDst =
            (dst.hasWitnessUtxo && dst.witnessScriptLen == 0 &&
             _IsP2shSpk(dst.witnessUtxoScript, dst.witnessUtxoScriptLen) && dst.redeemScriptLen == 22 &&
             dst.redeemScript[0] == 0x00u && dst.redeemScript[1] == 0x14u);
        const DBool isLegacyDst = (dst.hasWitnessUtxo && dst.witnessScriptLen == 0 &&
                                   _IsP2pkhSpk(dst.witnessUtxoScript, dst.witnessUtxoScriptLen));
        DBool canVerify = false;
        const DByte* expectedPubH160 = NULL;
        if (isP2wpkhDst)
        {
            expectedPubH160 = dst.witnessUtxoScript + 2;
            canVerify = DBtcTx::ComputeBip143P2WPKHSigHash(
                outCombined.txVersion, outCombined.txInputs, outCombined.inputCount, i, expectedPubH160,
                outCombined.txOutputs, outCombined.outputCount, outCombined.lockTime, 0x01u, sighash);
        }
        else if (isNestedDst)
        {
            DByte rsH160[20];
            DRIPEMD160::Hash160(dst.redeemScript, 22, rsH160);
            if (DStdLib::memcmp(rsH160, dst.witnessUtxoScript + 2, 20) == 0)
            {
                expectedPubH160 = dst.redeemScript + 2;
                canVerify = DBtcTx::ComputeBip143P2WPKHSigHash(
                    outCombined.txVersion, outCombined.txInputs, outCombined.inputCount, i, expectedPubH160,
                    outCombined.txOutputs, outCombined.outputCount, outCombined.lockTime, 0x01u, sighash);
            }
        }
        else if (isLegacyDst)
        {
            expectedPubH160 = dst.witnessUtxoScript + 3;
            canVerify = DBtcTx::ComputeLegacyP2PKHSigHash(
                outCombined.txVersion, outCombined.txInputs, outCombined.inputCount, i, dst.witnessUtxoScript, 25,
                outCombined.txOutputs, outCombined.outputCount, outCombined.lockTime, 0x01u, sighash);
        }
        else if (_CheckInputWitnessScriptMatch(dst))
        {
            canVerify =
                DBtcMultisig::ComputeP2WSHSigHash(outCombined.txVersion, outCombined.txInputs, outCombined.inputCount,
                                                  i, dst.witnessScript, dst.witnessScriptLen, outCombined.txOutputs,
                                                  outCombined.outputCount, outCombined.lockTime, 0x01u, sighash);
        }

        for (DInt32 s = 0; s < src.partialSigCount; ++s)
        {
            if (_HasPartialSigForPubKey(dst, src.partialSigs[s].pubKey, NULL)) continue;
            if (expectedPubH160 != NULL)
            {
                DByte pkH160[20];
                DRIPEMD160::Hash160(src.partialSigs[s].pubKey, 33, pkH160);
                if (DStdLib::memcmp(pkH160, expectedPubH160, 20) != 0)
                {
                    if (errOut) *errOut = "Partial signature public key in PSBT does not match input scriptPubKey";
                    return false;
                }
            }
            if (canVerify &&
                !DBtcMultisig::VerifyP2WSHInputSig(src.partialSigs[s].pubKey, sighash, src.partialSigs[s].derSig,
                                                   src.partialSigs[s].derSigLen))
            {
                if (errOut) *errOut = "PSBT to combine contains partial signature that failed verification";
                return false;
            }
            if (dst.partialSigCount >= DBTC_MULTISIG_MAX_COSIGNERS)
            {
                if (errOut) *errOut = "Combined partial signature count exceeds limit";
                return false;
            }
            dst.partialSigs[dst.partialSigCount++] = src.partialSigs[s];
        }
    }
    return true;
}

DBool DBtcPsbt::Finalize(const DBtcPsbtDoc& doc, DBtcSignedTx& outTx, DStringA* errOut)
{
    outTx = DBtcSignedTx();
    if (errOut) *errOut = DStringA();
    if (doc.inputCount <= 0 || doc.outputCount <= 0)
    {
        if (errOut) *errOut = "PSBT inputs or outputs are empty";
        return false;
    }

    DBuffer baseTx;
    if (!_SerializeUnsignedTx(doc, baseTx))
    {
        if (errOut) *errOut = "Failed to serialize base transaction";
        return false;
    }

    // 1. 为每个输入验证并生成 scriptSig (Nested/Legacy) 与 BIP-141 见证栈
    DBuffer* witnessStacks = ::new (DNewNothrow) DBuffer[doc.inputCount];
    DBuffer* finalScriptSigs = ::new (DNewNothrow) DBuffer[doc.inputCount];
    if (!witnessStacks || !finalScriptSigs)
    {
        delete[] witnessStacks;
        delete[] finalScriptSigs;
        if (errOut) *errOut = "Out of memory";
        return false;
    }

    DByte allInSpks[DBTC_MAX_INPUTS][DBTC_MAX_SCRIPT_SIZE];
    DInt32 allInSpkLens[DBTC_MAX_INPUTS];
    const DBool allSpksOk = _BuildAllInputSpks(doc, allInSpks, allInSpkLens);

    DUInt64 totalIn = 0;
    DUInt64 totalOut = 0;
    DBool anyWitness = false;
    DBool ok = true;

    for (DInt32 i = 0; i < doc.inputCount; ++i)
    {
        const DBtcPsbtInput& in = doc.inputs[i];
        if (!in.hasWitnessUtxo)
        {
            if (errOut) *errOut = "PSBT input missing valid witnessUtxo";
            ok = false;
            break;
        }
        if (totalIn > 0xFFFFFFFFFFFFFFFFULL - in.witnessUtxoAmount)
        {
            if (errOut) *errOut = "Total input amount overflow";
            ok = false;
            break;
        }
        totalIn += in.witnessUtxoAmount;

        // 0. BIP-174 / BIP-78 预完结输入 (如 PayJoin 收款方已签最终见证或外部冷钱包预完结输入)
        if (in.finalScriptWitness.GetSize() > 0u || in.finalScriptSig.GetSize() > 0u)
        {
            if (in.finalScriptSig.GetSize() > 0u) finalScriptSigs[i] = in.finalScriptSig;
            if (in.finalScriptWitness.GetSize() > 0u)
            {
                if (!_IsValidWitnessStackFraming(in.finalScriptWitness))
                {
                    if (errOut) *errOut = "Pre-finalized PSBT input has invalid finalScriptWitness CompactSize framing";
                    ok = false;
                    break;
                }
                anyWitness = true;
                witnessStacks[i] = in.finalScriptWitness;
            }
            else
            {
                if (!_BufAppendByte(witnessStacks[i], 0x00u))
                {
                    ok = false;
                    break;
                }
            }
            continue;
        }

        // A. Taproot P2TR 输入 (优先 Key-Path, 否则走 BIP-371 Tapscript 路径!)
        if (in.witnessScriptLen == 0 && _IsP2trSpk(in.witnessUtxoScript, in.witnessUtxoScriptLen))
        {
            anyWitness = true;
            if (in.tapKeySigLen != 0 && !_IsValidSchnorrSigLenAndSighash(in.tapKeySig, in.tapKeySigLen))
            {
                if (errOut) *errOut = "Taproot PSBT contains invalid 65-byte 0x00 Schnorr signature";
                ok = false;
                break;
            }
            for (DInt32 ts = 0; ts < in.tapScriptSigCount; ++ts)
            {
                if (!_IsValidSchnorrSigLenAndSighash(in.tapScriptSigs[ts].sig, in.tapScriptSigs[ts].sigLen))
                {
                    if (errOut) *errOut = "Tapscript PSBT contains invalid 65-byte 0x00 Schnorr signature";
                    ok = false;
                    break;
                }
            }
            if (!ok) break;
            if ((in.tapKeySigLen == 64 || in.tapKeySigLen == 65) && allSpksOk)
            {
                const DByte shType = (in.tapKeySigLen == 65) ? in.tapKeySig[64] : 0x00u;
                DByte sighash[32];
                if (!DBtcTx::ComputeTaprootSighashMulti(doc.txVersion, doc.txInputs, allInSpks, allInSpkLens,
                                                        doc.inputCount, i, doc.txOutputs, doc.outputCount, doc.lockTime,
                                                        shType, sighash) ||
                    !DBtcTx::SchnorrVerify(in.witnessUtxoScript + 2, sighash, in.tapKeySig))
                {
                    if (errOut) *errOut = "Taproot PSBT Schnorr signature verification failed";
                    ok = false;
                    break;
                }
                DBuffer& w = witnessStacks[i];
                if (!_BufAppendCompact(w, 1ULL) || !_BufAppendCompact(w, (DUInt64)in.tapKeySigLen) ||
                    !_BufAppend(w, in.tapKeySig, in.tapKeySigLen))
                {
                    ok = false;
                    break;
                }
                continue;
            }

            if (in.tapLeafScriptCount > 0 && in.tapScriptSigCount > 0 && allSpksOk)
            {
                DBool leafFinalized = false;
                for (DInt32 li = 0; li < in.tapLeafScriptCount; ++li)
                {
                    const DBtcPsbtTapLeafScript& lf = in.tapLeafScripts[li];
                    DByte leafHash[32];
                    if (!_VerifyTapLeafControlBlock(lf, in.witnessUtxoScript + 2, leafHash)) continue;
                    DByte pubs[DBTC_PSBT_MAX_TAP_SIGS][32];
                    DInt32 pubCnt = 0, thresh = 0;
                    DBool isMultiA = false;
                    if (!_ParseTapLeafPolicy(lf.script.GetBuf(), (DInt32)lf.script.GetSize(), pubs, pubCnt, thresh,
                                             isMultiA))
                        continue;

                    DInt32 matchedIdx[DBTC_PSBT_MAX_TAP_SIGS];
                    DInt32 validCount = 0;
                    for (DInt32 p = 0; p < pubCnt; ++p)
                    {
                        matchedIdx[p] = -1;
                        if (validCount >= thresh) continue;
                        DInt32 sigIdx = -1;
                        if (!_HasTapScriptSig(in, pubs[p], leafHash, &sigIdx)) continue;
                        const DBtcPsbtTapScriptSig& ts = in.tapScriptSigs[sigIdx];
                        const DByte shType = (ts.sigLen == 65) ? ts.sig[64] : 0x00u;
                        DByte sh[32];
                        if (_ComputeTapscriptSighash(doc, allInSpks, allInSpkLens, i, leafHash, shType, sh) &&
                            DBtcTx::SchnorrVerify(pubs[p], sh, ts.sig))
                        {
                            matchedIdx[p] = sigIdx;
                            ++validCount;
                        }
                    }
                    if (validCount < thresh) continue;

                    // BIP-342 见证栈顺序:
                    //   pk(X):            [sig, leafScript, controlBlock]
                    //   multi_a(k,X1..n): [sig_or_empty(Xn), ..., sig_or_empty(X1), leafScript, controlBlock]
                    DBuffer& w = witnessStacks[i];
                    const DUInt64 itemCount = (DUInt64)(isMultiA ? pubCnt : 1) + 2ULL;
                    if (!_BufAppendCompact(w, itemCount))
                    {
                        ok = false;
                        break;
                    }
                    if (isMultiA)
                    {
                        for (DInt32 p = pubCnt - 1; p >= 0; --p)
                        {
                            if (matchedIdx[p] >= 0)
                            {
                                const DBtcPsbtTapScriptSig& ts = in.tapScriptSigs[matchedIdx[p]];
                                if (!_BufAppendCompact(w, (DUInt64)ts.sigLen) || !_BufAppend(w, ts.sig, ts.sigLen))
                                {
                                    ok = false;
                                    break;
                                }
                            }
                            else
                            {
                                if (!_BufAppendCompact(w, 0ULL))
                                {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                    }
                    else
                    {
                        const DBtcPsbtTapScriptSig& ts = in.tapScriptSigs[matchedIdx[0]];
                        if (!_BufAppendCompact(w, (DUInt64)ts.sigLen) || !_BufAppend(w, ts.sig, ts.sigLen))
                        {
                            ok = false;
                            break;
                        }
                    }
                    if (!ok || !_BufAppendCompact(w, (DUInt64)lf.script.GetSize()) ||
                        !_BufAppend(w, lf.script.GetBuf(), (DInt32)lf.script.GetSize()) ||
                        !_BufAppendCompact(w, (DUInt64)lf.controlBlock.GetSize()) ||
                        !_BufAppend(w, lf.controlBlock.GetBuf(), (DInt32)lf.controlBlock.GetSize()))
                    {
                        ok = false;
                        break;
                    }
                    leafFinalized = true;
                    break;
                }
                if (!ok) break;
                if (leafFinalized) continue;
                if (errOut) *errOut = "Tapscript PSBT leaf has insufficient valid Schnorr signatures or control block verification failed";
                ok = false;
                break;
            }

            if (errOut) *errOut = "Taproot PSBT input missing valid Schnorr signature";
            ok = false;
            break;
        }

        // B. P2WPKH 单签 / CoinJoin 输入
        if (in.witnessScriptLen == 0 && _IsP2wpkhSpk(in.witnessUtxoScript, in.witnessUtxoScriptLen))
        {
            anyWitness = true;
            DByte sighash[32];
            if (!DBtcTx::ComputeBip143P2WPKHSigHash(doc.txVersion, doc.txInputs, doc.inputCount, i,
                                                    in.witnessUtxoScript + 2, doc.txOutputs, doc.outputCount,
                                                    doc.lockTime, 0x01u, sighash))
            {
                if (errOut) *errOut = "Failed to compute P2WPKH sighash";
                ok = false;
                break;
            }
            DInt32 hitIdx = -1;
            for (DInt32 s = 0; s < in.partialSigCount; ++s)
            {
                DByte h160[20];
                DRIPEMD160::Hash160(in.partialSigs[s].pubKey, 33, h160);
                if (DStdLib::memcmp(h160, in.witnessUtxoScript + 2, 20) == 0 &&
                    DBtcMultisig::VerifyP2WSHInputSig(in.partialSigs[s].pubKey, sighash, in.partialSigs[s].derSig,
                                                      in.partialSigs[s].derSigLen))
                {
                    hitIdx = s;
                    break;
                }
            }
            if (hitIdx < 0)
            {
                DChar msg[96];
                DStdLib::snprintf(msg, (DInt32)sizeof(msg), "P2WPKH input #%d has not received a valid signature", i);
                if (errOut) *errOut = msg;
                ok = false;
                break;
            }
            DBuffer& w = witnessStacks[i];
            const DBtcPsbtPartialSig& ps = in.partialSigs[hitIdx];
            if (!_BufAppendCompact(w, 2ULL) || !_BufAppendCompact(w, (DUInt64)ps.derSigLen) ||
                !_BufAppend(w, ps.derSig, ps.derSigLen) || !_BufAppendCompact(w, 33ULL) ||
                !_BufAppend(w, ps.pubKey, 33))
            {
                ok = false;
                break;
            }
            continue;
        }

        // C. Nested SegWit P2SH-P2WPKH 输入
        if (in.witnessScriptLen == 0 && _IsP2shSpk(in.witnessUtxoScript, in.witnessUtxoScriptLen) &&
            in.redeemScriptLen == 22 && in.redeemScript[0] == 0x00u && in.redeemScript[1] == 0x14u)
        {
            anyWitness = true;
            DByte shChk[20];
            DRIPEMD160::Hash160(in.redeemScript, 22, shChk);
            if (DStdLib::memcmp(shChk, in.witnessUtxoScript + 2, 20) != 0)
            {
                if (errOut) *errOut = "P2SH-P2WPKH redeemScript hash check failed";
                ok = false;
                break;
            }
            DByte sighash[32];
            if (!DBtcTx::ComputeBip143P2WPKHSigHash(doc.txVersion, doc.txInputs, doc.inputCount, i, in.redeemScript + 2,
                                                    doc.txOutputs, doc.outputCount, doc.lockTime, 0x01u, sighash))
            {
                ok = false;
                break;
            }
            DInt32 hitIdx = -1;
            for (DInt32 s = 0; s < in.partialSigCount; ++s)
            {
                DByte h160[20];
                DRIPEMD160::Hash160(in.partialSigs[s].pubKey, 33, h160);
                if (DStdLib::memcmp(h160, in.redeemScript + 2, 20) == 0 &&
                    DBtcMultisig::VerifyP2WSHInputSig(in.partialSigs[s].pubKey, sighash, in.partialSigs[s].derSig,
                                                      in.partialSigs[s].derSigLen))
                {
                    hitIdx = s;
                    break;
                }
            }
            if (hitIdx < 0)
            {
                if (errOut) *errOut = "Nested P2SH-P2WPKH input missing valid signature";
                ok = false;
                break;
            }
            // scriptSig = PUSH(22) || redeemScript(22)
            if (!_BufAppendByte(finalScriptSigs[i], 22u) || !_BufAppend(finalScriptSigs[i], in.redeemScript, 22))
            {
                ok = false;
                break;
            }
            DBuffer& w = witnessStacks[i];
            const DBtcPsbtPartialSig& ps = in.partialSigs[hitIdx];
            if (!_BufAppendCompact(w, 2ULL) || !_BufAppendCompact(w, (DUInt64)ps.derSigLen) ||
                !_BufAppend(w, ps.derSig, ps.derSigLen) || !_BufAppendCompact(w, 33ULL) ||
                !_BufAppend(w, ps.pubKey, 33))
            {
                ok = false;
                break;
            }
            continue;
        }

        // D. Legacy P2PKH 输入
        if (in.witnessScriptLen == 0 && _IsP2pkhSpk(in.witnessUtxoScript, in.witnessUtxoScriptLen))
        {
            DByte sighash[32];
            if (!DBtcTx::ComputeLegacyP2PKHSigHash(doc.txVersion, doc.txInputs, doc.inputCount, i, in.witnessUtxoScript,
                                                   25, doc.txOutputs, doc.outputCount, doc.lockTime, 0x01u, sighash))
            {
                ok = false;
                break;
            }
            DInt32 hitIdx = -1;
            for (DInt32 s = 0; s < in.partialSigCount; ++s)
            {
                DByte h160[20];
                DRIPEMD160::Hash160(in.partialSigs[s].pubKey, 33, h160);
                if (DStdLib::memcmp(h160, in.witnessUtxoScript + 3, 20) == 0 &&
                    DBtcMultisig::VerifyP2WSHInputSig(in.partialSigs[s].pubKey, sighash, in.partialSigs[s].derSig,
                                                      in.partialSigs[s].derSigLen))
                {
                    hitIdx = s;
                    break;
                }
            }
            if (hitIdx < 0)
            {
                if (errOut) *errOut = "Legacy P2PKH input missing valid signature";
                ok = false;
                break;
            }
            const DBtcPsbtPartialSig& ps = in.partialSigs[hitIdx];
            if (!_BufAppendByte(finalScriptSigs[i], (DByte)ps.derSigLen) ||
                !_BufAppend(finalScriptSigs[i], ps.derSig, ps.derSigLen) || !_BufAppendByte(finalScriptSigs[i], 33u) ||
                !_BufAppend(finalScriptSigs[i], ps.pubKey, 33) || !_BufAppendByte(witnessStacks[i], 0x00u))
            {
                ok = false;
                break;
            }
            continue;
        }

        // E. P2WSH 多签输入
        anyWitness = true;
        if (!_CheckInputWitnessScriptMatch(in))
        {
            if (errOut) *errOut = "PSBT input missing valid witnessScript or hash mismatch";
            ok = false;
            break;
        }

        DInt32 m = 0, n = 0;
        DByte wsPubs[DBTC_MULTISIG_MAX_COSIGNERS][33];
        if (!DBtcMultisig::ParseWitnessScript(in.witnessScript, in.witnessScriptLen, m, n, wsPubs))
        {
            if (errOut) *errOut = "Invalid P2WSH multisig witnessScript";
            ok = false;
            break;
        }
        DByte sighash[32];
        if (!DBtcMultisig::ComputeP2WSHSigHash(doc.txVersion, doc.txInputs, doc.inputCount, i, in.witnessScript,
                                               in.witnessScriptLen, doc.txOutputs, doc.outputCount, doc.lockTime, 0x01u,
                                               sighash))
        {
            if (errOut) *errOut = "Failed to compute P2WSH sighash";
            ok = false;
            break;
        }

        // 按 witnessScript 中的公钥顺序严格收集 M 个有效签名 (OP_CHECKMULTISIG 强制顺序一致)
        DInt32 pickedSigIdx[DBTC_MULTISIG_MAX_COSIGNERS];
        DInt32 pickedCount = 0;
        for (DInt32 k = 0; k < n && pickedCount < m; ++k)
        {
            DInt32 sigIdx = -1;
            if (!_HasPartialSigForPubKey(in, wsPubs[k], &sigIdx)) continue;
            if (DBtcMultisig::VerifyP2WSHInputSig(wsPubs[k], sighash, in.partialSigs[sigIdx].derSig,
                                                  in.partialSigs[sigIdx].derSigLen))
            {
                pickedSigIdx[pickedCount++] = sigIdx;
            }
        }
        if (pickedCount < m)
        {
            DChar msg[96];
            DStdLib::snprintf(msg, (DInt32)sizeof(msg), "Input #%d has insufficient valid signatures (%d / %d required)", i, pickedCount,
                              m);
            if (errOut) *errOut = msg;
            ok = false;
            break;
        }

        DBuffer& w = witnessStacks[i];
        // stackCount = 1 (OP_0 dummy) + M (signatures) + 1 (witnessScript)
        if (!_BufAppendCompact(w, (DUInt64)(m + 2)) || !_BufAppendByte(w, 0x00u))
        {
            ok = false;
            break;
        }
        for (DInt32 s = 0; s < m; ++s)
        {
            const DBtcPsbtPartialSig& ps = in.partialSigs[pickedSigIdx[s]];
            if (!_BufAppendCompact(w, (DUInt64)ps.derSigLen) || !_BufAppend(w, ps.derSig, ps.derSigLen))
            {
                ok = false;
                break;
            }
        }
        if (!ok || !_BufAppendCompact(w, (DUInt64)in.witnessScriptLen) ||
            !_BufAppend(w, in.witnessScript, in.witnessScriptLen))
        {
            ok = false;
            break;
        }
    }

    if (ok)
    {
        for (DInt32 i = 0; i < doc.outputCount; ++i)
        {
            if (totalOut > 0xFFFFFFFFFFFFFFFFULL - doc.txOutputs[i].valueSats)
            {
                if (errOut) *errOut = "Total output amount overflow";
                ok = false;
                break;
            }
            totalOut += doc.txOutputs[i].valueSats;
        }
        if (ok && totalIn < totalOut)
        {
            if (errOut) *errOut = "Total input amount is less than total output amount";
            ok = false;
        }
    }

    // 2. 重建包含各输入最终 scriptSig 的 Base Transaction (兼容 Nested/Legacy/SegWit/Taproot)
    if (ok)
    {
        DBuffer finalBase;
        DByte u32[4];
        _PutU32LE(u32, doc.txVersion);
        if (!_BufAppend(finalBase, u32, 4) || !_BufAppendCompact(finalBase, (DUInt64)doc.inputCount)) ok = false;
        for (DInt32 i = 0; ok && i < doc.inputCount; ++i)
        {
            DByte txidLE[32];
            for (DInt32 b = 0; b < 32; ++b)
                txidLE[b] = doc.txInputs[i].txid[31 - b];
            _PutU32LE(u32, doc.txInputs[i].vout);
            const DInt32 ssLen = (DInt32)finalScriptSigs[i].GetSize();
            if (!_BufAppend(finalBase, txidLE, 32) || !_BufAppend(finalBase, u32, 4) ||
                !_BufAppendCompact(finalBase, (DUInt64)ssLen) ||
                (ssLen > 0 && !_BufAppend(finalBase, finalScriptSigs[i].GetBuf(), ssLen)))
                ok = false;
            _PutU32LE(u32, doc.txInputs[i].sequence);
            if (ok && !_BufAppend(finalBase, u32, 4)) ok = false;
        }
        if (ok && !_BufAppendCompact(finalBase, (DUInt64)doc.outputCount)) ok = false;
        for (DInt32 i = 0; ok && i < doc.outputCount; ++i)
        {
            DByte spk[DBTC_MAX_SCRIPT_SIZE];
            DInt32 spkLen = 0;
            if (!_ResolveOutputScript(doc.txOutputs[i], spk, spkLen))
            {
                ok = false;
                break;
            }
            DByte u64[8];
            _PutU64LE(u64, doc.txOutputs[i].valueSats);
            if (!_BufAppend(finalBase, u64, 8) || !_BufAppendCompact(finalBase, (DUInt64)spkLen) ||
                !_BufAppend(finalBase, spk, spkLen))
                ok = false;
        }
        _PutU32LE(u32, doc.lockTime);
        if (ok && !_BufAppend(finalBase, u32, 4)) ok = false;

        DBuffer fullTx;
        const DInt32 baseLen = (DInt32)finalBase.GetSize();
        if (ok && !anyWitness)
        {
            fullTx = finalBase;
        }
        else if (ok)
        {
            if (baseLen < 10 || !_BufAppend(fullTx, finalBase.GetBuf(), 4) || !_BufAppendByte(fullTx, 0x00u) ||
                !_BufAppendByte(fullTx, 0x01u) || !_BufAppend(fullTx, finalBase.GetBuf() + 4, baseLen - 8))
            {
                ok = false;
            }
            for (DInt32 i = 0; ok && i < doc.inputCount; ++i)
            {
                if (!_BufAppend(fullTx, witnessStacks[i].GetBuf(), (DInt32)witnessStacks[i].GetSize())) ok = false;
            }
            if (ok && !_BufAppend(fullTx, finalBase.GetBuf() + baseLen - 4, 4)) ok = false;
        }

        if (ok && fullTx.GetSize() > sizeof(outTx.rawBytes))
        {
            if (errOut) *errOut = "Finalized transaction size exceeds 8KB buffer limit";
            ok = false;
        }
        if (ok)
        {
            DStdLib::memcpy(outTx.rawBytes, fullTx.GetBuf(), fullTx.GetSize());
            outTx.rawLen = (DInt32)fullTx.GetSize();
            outTx.baseLen = baseLen;
            outTx.vsize = anyWitness ? (DUInt32)((outTx.baseLen * 3 + outTx.rawLen + 3) / 4) : (DUInt32)baseLen;
            DByte h[32];
            DBtcTx::Hash256(finalBase.GetBuf(), baseLen, h);
            for (DInt32 b = 0; b < 32; ++b)
                outTx.txid[b] = h[31 - b];
            outTx.txidHex = DBtcTx::TxidToHex(outTx.txid);
            outTx.totalInSats = totalIn;
            outTx.totalOutSats = totalOut;
            outTx.feeSats = totalIn - totalOut;
            outTx.usedInputCount = doc.inputCount;
            outTx.finalOutputCount = doc.outputCount;
            outTx.ok = true;
        }
    }

    delete[] witnessStacks;
    delete[] finalScriptSigs;
    return ok;
}

DBtcCoinJoinParticipant::DBtcCoinJoinParticipant()
{
    DStdLib::memset(inputScriptPubKey, 0, sizeof(inputScriptPubKey));
}

DBool DBtcPsbt::CreateCoinJoin(const DBtcCoinJoinParticipant* participants, DInt32 participantCount,
                               DUInt64 equalDenomSats, DUInt64 feeRateSatVb, DBtcPsbtDoc& outDoc, DStringA* errOut)
{
    outDoc.Reset();
    if (!participants || participantCount < 2 || participantCount > 15 || equalDenomSats < DBTC_DUST_THRESHOLD_SATS)
    {
        if (errOut) *errOut = "Collaborative CoinJoin requires at least 2 participants and equal denomination >= 546 sats";
        return false;
    }
    if (feeRateSatVb == 0ULL) feeRateSatVb = 2ULL;
    if (feeRateSatVb > 1000000ULL)
    {
        if (errOut) *errOut = "CoinJoin fee rate exceeds safety limit (1000000 sat/vB)";
        return false;
    }

    const DUInt64 perUserFee = 138ULL * feeRateSatVb;
    if (perUserFee > ~0ULL - equalDenomSats)
    {
        if (errOut) *errOut = "CoinJoin denomination and fee sum overflow";
        return false;
    }

    outDoc.txVersion = 2u;
    outDoc.lockTime = 0u;
    outDoc.inputCount = 0;
    outDoc.outputCount = 0;

    for (DInt32 i = 0; i < participantCount; ++i)
    {
        const DBtcCoinJoinParticipant& pt = participants[i];
        if (pt.inputScriptPubKey[0] != 0x00u || pt.inputScriptPubKey[1] != 0x14u)
        {
            if (errOut) *errOut = "CoinJoin inputs must be Native SegWit P2WPKH addresses";
            return false;
        }
        if (pt.utxo.valueSats < equalDenomSats + perUserFee)
        {
            if (errOut) *errOut = "A participant UTXO is insufficient to cover equal CoinJoin denomination plus fee share";
            return false;
        }
        if (outDoc.inputCount >= DBTC_MAX_INPUTS || outDoc.outputCount + 2 > DBTC_MAX_OUTPUTS)
        {
            if (errOut) *errOut = "CoinJoin total input or output count exceeds per-transaction limit";
            return false;
        }

        const DInt32 inIdx = outDoc.inputCount++;
        outDoc.txInputs[inIdx] = pt.utxo;
        outDoc.txInputs[inIdx].sequence = DBTC_DEFAULT_SEQUENCE;
        outDoc.inputs[inIdx].hasWitnessUtxo = true;
        outDoc.inputs[inIdx].witnessUtxoAmount = pt.utxo.valueSats;
        DStdLib::memcpy(outDoc.inputs[inIdx].witnessUtxoScript, pt.inputScriptPubKey, 22);
        outDoc.inputs[inIdx].witnessUtxoScriptLen = 22;
        outDoc.inputs[inIdx].hasSighashType = true;
        outDoc.inputs[inIdx].sighashType = 0x01u;

        DBtcOutput eqOut;
        eqOut.address = pt.equalOutputAddress;
        eqOut.valueSats = equalDenomSats;
        if (!DBtcTx::AddressToScriptPubKey(eqOut.address.GetStr(), eqOut.scriptPubKey, &eqOut.scriptPubKeyLen))
        {
            if (errOut) *errOut = "Invalid CoinJoin equal-denomination output address";
            return false;
        }
        outDoc.txOutputs[outDoc.outputCount++] = eqOut;

        const DUInt64 chg = pt.utxo.valueSats - equalDenomSats - perUserFee;
        if (chg >= DBTC_DUST_THRESHOLD_SATS && !pt.changeAddress.IsEmpty())
        {
            DBtcOutput chgOut;
            chgOut.address = pt.changeAddress;
            chgOut.valueSats = chg;
            if (!DBtcTx::AddressToScriptPubKey(chgOut.address.GetStr(), chgOut.scriptPubKey, &chgOut.scriptPubKeyLen))
            {
                if (errOut) *errOut = "Invalid CoinJoin change address";
                return false;
            }
            outDoc.txOutputs[outDoc.outputCount++] = chgOut;
        }
    }

    // BIP-69 确定性字典序重排输出, 打破「输入 #i → 输出 #i」的链上关联
    for (DInt32 i = 0; i < outDoc.outputCount - 1; ++i)
    {
        for (DInt32 j = i + 1; j < outDoc.outputCount; ++j)
        {
            const DBtcOutput& a = outDoc.txOutputs[i];
            const DBtcOutput& b = outDoc.txOutputs[j];
            DBool swap = (b.valueSats < a.valueSats);
            if (b.valueSats == a.valueSats)
            {
                const DInt32 minL = (a.scriptPubKeyLen < b.scriptPubKeyLen) ? a.scriptPubKeyLen : b.scriptPubKeyLen;
                const DInt32 cmp = DStdLib::memcmp(b.scriptPubKey, a.scriptPubKey, (DSizeT)minL);
                swap = (cmp < 0) || (cmp == 0 && b.scriptPubKeyLen < a.scriptPubKeyLen);
            }
            if (swap)
            {
                DBtcOutput tmp = outDoc.txOutputs[i];
                outDoc.txOutputs[i] = outDoc.txOutputs[j];
                outDoc.txOutputs[j] = tmp;
                DBtcPsbtOutput tmpMeta = outDoc.outputs[i];
                outDoc.outputs[i] = outDoc.outputs[j];
                outDoc.outputs[j] = tmpMeta;
            }
        }
    }
    return true;
}

DBool DBtcPsbt::SignP2WPKHInputsWithKey(DBtcPsbtDoc& doc, const DByte sk32[32], DInt32& outAddedSigs, DStringA* errOut)
{
    outAddedSigs = 0;
    if (!sk32)
    {
        if (errOut) *errOut = "Private key is empty";
        return false;
    }
    DByte myH160[20], myPub33[33];
    if (!DBtcAddress::PubKeyHashFromPrivateKey(sk32, myH160, myPub33))
    {
        if (errOut) *errOut = "Invalid private key";
        return false;
    }

    for (DInt32 i = 0; i < doc.inputCount; ++i)
    {
        DBtcPsbtInput& in = doc.inputs[i];
        // 跳过已完结输入 (防止篡改 PayJoin 对手方或冷钱包预完结输入)
        if (in.finalScriptWitness.GetSize() > 0u || in.finalScriptSig.GetSize() > 0u) continue;
        if (!in.hasWitnessUtxo || in.witnessScriptLen != 0 || in.witnessUtxoScriptLen != 22 ||
            in.witnessUtxoScript[0] != 0x00u || in.witnessUtxoScript[1] != 0x14u)
            continue;
        if (DStdLib::memcmp(in.witnessUtxoScript + 2, myH160, 20) != 0) continue;
        if (in.hasSighashType && in.sighashType != 1U)
        {
            DSecureZero(myH160, sizeof(myH160));
            DSecureZero(myPub33, sizeof(myPub33));
            if (errOut) *errOut = "Security policy rejects non-SIGHASH_ALL P2WPKH PSBT signing request";
            return false;
        }
        if (_HasPartialSigForPubKey(in, myPub33, NULL)) continue;
        if (in.partialSigCount >= DBTC_MULTISIG_MAX_COSIGNERS) continue;

        DByte sighash[32], derSig[73];
        DInt32 derLen = 0;
        if (!DBtcTx::ComputeBip143P2WPKHSigHash(doc.txVersion, doc.txInputs, doc.inputCount, i, myH160, doc.txOutputs,
                                                doc.outputCount, doc.lockTime, 0x01u, sighash) ||
            !DBtcMultisig::SignP2WSHInput(sk32, sighash, derSig, derLen, NULL))
        {
            DSecureZero(sighash, sizeof(sighash));
            DSecureZero(myH160, sizeof(myH160));
            DSecureZero(myPub33, sizeof(myPub33));
            if (errOut) *errOut = "CoinJoin P2WPKH signing failed";
            return false;
        }
        DSecureZero(sighash, sizeof(sighash));

        DBtcPsbtPartialSig& ps = in.partialSigs[in.partialSigCount++];
        DStdLib::memcpy(ps.pubKey, myPub33, 33);
        DStdLib::memcpy(ps.derSig, derSig, (DSizeT)derLen);
        ps.derSigLen = derLen;
        ++outAddedSigs;
    }
    DSecureZero(myH160, sizeof(myH160));
    DSecureZero(myPub33, sizeof(myPub33));
    if (outAddedSigs == 0 && errOut)
    {
        *errOut = "No P2WPKH inputs in this CoinJoin PSBT match the local wallet";
    }
    return true;
}

DBool DBtcPsbt::CreateTapscriptPsbt(const DBtcTapscriptTree& tree, DInt32 leafIndex, const DBtcUtxo& utxo,
                                    DCStr toAddress, DUInt64 feeSats, DUInt32 nSequence, DUInt32 nLockTime,
                                    DBtcPsbtDoc& outDoc, DStringA* errOut)
{
    outDoc.Reset();
    if (errOut) errOut->Empty();
    if (!tree.ok || leafIndex < 0 || leafIndex >= tree.leafCount || !toAddress || !toAddress[0])
    {
        if (errOut) *errOut = "Invalid Tapscript PSBT parameters";
        return false;
    }
    if (feeSats >= utxo.valueSats || utxo.valueSats - feeSats <= DBTC_DUST_THRESHOLD_SATS)
    {
        if (errOut) *errOut = "UTXO value is insufficient to cover miner fee and dust limit";
        return false;
    }
    DBtcAddrInfo toInfo;
    if (!DBtcAddress::ParseAddress(toAddress, toInfo) || toInfo.scriptPubKeyLen <= 0 ||
        toInfo.scriptPubKeyLen > DBTC_MAX_SCRIPT_SIZE)
    {
        if (errOut) *errOut = "Invalid recipient address";
        return false;
    }
    const DBool treeIsTest = DBtcAddress::IsTestNetwork(tree.network);
    const DBool isBech32Addr = (toInfo.type == DBTC_ADDR_P2WPKH || toInfo.type == DBTC_ADDR_P2WSH ||
                                toInfo.type == DBTC_ADDR_P2TR || toInfo.type == DBTC_ADDR_P2A);
    if (toInfo.isTestnet != treeIsTest || (toInfo.isRegtest && tree.network != DBTC_NET_REGTEST) ||
        (tree.network == DBTC_NET_REGTEST && isBech32Addr && !toInfo.isRegtest))
    {
        if (errOut) *errOut = "Recipient address network does not match Tapscript policy tree network";
        return false;
    }
    DBtcOutput out0;
    out0.address = toAddress;
    out0.valueSats = utxo.valueSats - feeSats;
    DStdLib::memcpy(out0.scriptPubKey, toInfo.scriptPubKey, (DSizeT)toInfo.scriptPubKeyLen);
    out0.scriptPubKeyLen = toInfo.scriptPubKeyLen;

    outDoc.psbtVersion = 0u;
    outDoc.txVersion = 2u;
    outDoc.lockTime = nLockTime;
    outDoc.inputCount = 1;
    outDoc.outputCount = 1;

    outDoc.txInputs[0] = utxo;
    outDoc.txInputs[0].sequence = nSequence;
    outDoc.txOutputs[0] = out0;

    DBtcPsbtInput& in = outDoc.inputs[0];
    in.hasWitnessUtxo = true;
    in.witnessUtxoAmount = utxo.valueSats;
    in.witnessUtxoScript[0] = 0x51u;
    in.witnessUtxoScript[1] = 0x20u;
    DStdLib::memcpy(in.witnessUtxoScript + 2, tree.outputXOnly, 32);
    in.witnessUtxoScriptLen = 34;

    in.hasTapInternalKey = true;
    DStdLib::memcpy(in.tapInternalKey, tree.internalXOnly, 32);
    in.hasTapMerkleRoot = true;
    DStdLib::memcpy(in.tapMerkleRoot, tree.merkleRoot, 32);

    const DBtcTapscriptLeaf& srcLeaf = tree.leaves[leafIndex];
    in.tapLeafScriptCount = 1;
    in.tapLeafScripts[0].controlBlock = srcLeaf.controlBlock;
    in.tapLeafScripts[0].script = srcLeaf.scriptBytes;
    in.tapLeafScripts[0].leafVersion = 0xC0u;
    if (in.tapLeafScripts[0].controlBlock.GetSize() != srcLeaf.controlBlock.GetSize() ||
        in.tapLeafScripts[0].script.GetSize() != srcLeaf.scriptBytes.GetSize() ||
        in.tapLeafScripts[0].controlBlock.GetSize() < 33u || in.tapLeafScripts[0].script.GetSize() == 0u)
    {
        outDoc.Reset();
        if (errOut) *errOut = "Failed to copy Tapscript leaf control block or script";
        return false;
    }
    return true;
}

DBool DBtcPsbt::SignTapscriptInputWithKey(DBtcPsbtDoc& doc, DInt32 inputIdx, DInt32 leafScriptIdx, const DByte sk32[32],
                                          DStringA* errOut)
{
    if (errOut) errOut->Empty();
    if (!sk32 || inputIdx < 0 || inputIdx >= doc.inputCount)
    {
        if (errOut) *errOut = "Invalid Tapscript signing input index or private key";
        return false;
    }
    DBtcPsbtInput& in = doc.inputs[inputIdx];
    if (!in.hasWitnessUtxo || !_IsP2trSpk(in.witnessUtxoScript, in.witnessUtxoScriptLen) || in.tapLeafScriptCount <= 0)
    {
        if (errOut) *errOut = "PSBT input does not contain BIP-371 Tapscript leaf info";
        return false;
    }
    if (in.hasSighashType && in.sighashType != 0U && in.sighashType != 1U)
    {
        if (errOut) *errOut = "Security policy rejects non-SIGHASH_DEFAULT / SIGHASH_ALL Tapscript signing request";
        return false;
    }
    const DByte shByte = (in.hasSighashType && in.sighashType == 1U) ? 0x01u : 0x00u;

    DByte xonly[32];
    if (!DECP256K1::SchnorrXOnlyPubKey(sk32, xonly))
    {
        if (errOut) *errOut = "Invalid secp256k1 private key";
        return false;
    }

    DByte allInSpks[DBTC_MAX_INPUTS][DBTC_MAX_SCRIPT_SIZE];
    DInt32 allInSpkLens[DBTC_MAX_INPUTS];
    if (!_BuildAllInputSpks(doc, allInSpks, allInSpkLens))
    {
        if (errOut) *errOut = "PSBT has input(s) missing witnessUtxo; cannot compute BIP-342 sighash";
        return false;
    }

    const DInt32 lo = (leafScriptIdx >= 0) ? leafScriptIdx : 0;
    const DInt32 hi = (leafScriptIdx >= 0) ? (leafScriptIdx + 1) : in.tapLeafScriptCount;
    if (lo < 0 || hi > in.tapLeafScriptCount)
    {
        if (errOut) *errOut = "Tapscript leaf index out of bounds";
        return false;
    }

    DInt32 signedCount = 0;
    for (DInt32 li = lo; li < hi; ++li)
    {
        const DBtcPsbtTapLeafScript& lf = in.tapLeafScripts[li];
        DByte leafHash[32];
        if (!_VerifyTapLeafControlBlock(lf, in.witnessUtxoScript + 2, leafHash)) continue;

        if (leafScriptIdx < 0)
        {
            DByte pubs[DBTC_PSBT_MAX_TAP_SIGS][32];
            DInt32 pubCnt = 0, thresh = 0;
            DBool isMultiA = false;
            DBool matched = false;
            if (_ParseTapLeafPolicy(lf.script.GetBuf(), (DInt32)lf.script.GetSize(), pubs, pubCnt, thresh, isMultiA))
            {
                for (DInt32 p = 0; p < pubCnt; ++p)
                {
                    if (DStdLib::memcmp(pubs[p], xonly, 32) == 0)
                    {
                        matched = true;
                        break;
                    }
                }
            }
            if (!matched) continue;
        }
        if (_HasTapScriptSig(in, xonly, leafHash, NULL))
        {
            ++signedCount;
            continue;
        }
        if (in.tapScriptSigCount >= DBTC_PSBT_MAX_TAP_SIGS)
        {
            if (errOut) *errOut = "Tapscript partial signature slots are full";
            return false;
        }

        DByte sighash[32], aux[32], sig64[64];
        if (!_ComputeTapscriptSighash(doc, allInSpks, allInSpkLens, inputIdx, leafHash, shByte, sighash))
        {
            if (errOut) *errOut = "Failed to compute BIP-342 Tapscript sighash";
            return false;
        }
        if (!DCSPRNG::GetBytes(aux, 32)) DStdLib::memset(aux, 0, sizeof(aux));
        const DBool sOk = DECP256K1::SchnorrSign(sk32, sighash, aux, sig64);
        DSecureZero(aux, sizeof(aux));
        if (!sOk || !DBtcTx::SchnorrVerify(xonly, sighash, sig64))
        {
            DSecureZero(sighash, sizeof(sighash));
            DSecureZero(sig64, sizeof(sig64));
            if (errOut) *errOut = "BIP-340 Schnorr signing or self-verification failed";
            return false;
        }
        DSecureZero(sighash, sizeof(sighash));

        DBtcPsbtTapScriptSig& ts = in.tapScriptSigs[in.tapScriptSigCount++];
        DStdLib::memcpy(ts.xonlyPubKey, xonly, 32);
        DStdLib::memcpy(ts.leafHash, leafHash, 32);
        DStdLib::memcpy(ts.sig, sig64, 64);
        if (shByte == 0x01u)
        {
            ts.sig[64] = 0x01u;
            ts.sigLen = 65;
        }
        else
        {
            ts.sigLen = 64;
        }
        DSecureZero(sig64, sizeof(sig64));
        ++signedCount;
    }

    if (signedCount == 0)
    {
        if (errOut) *errOut = "Private key x-only public key did not match any valid Tapscript leaf";
        return false;
    }
    return true;
}
