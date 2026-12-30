//
//  DBtcTx.cpp
//  Created by BTCWit Contributors.
//

#include "DBtcTx.h"
#include "Base/DStdLib.h"
#include "Crypt/ECC/DECP256K1.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Hash/DRIPEMD160.h"

static const char kHexLower[] = "0123456789abcdef";

static DInt32 hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

DBtcUtxo::DBtcUtxo() : vout(0), valueSats(0), sequence(DBTC_DEFAULT_SEQUENCE)
{
    DStdLib::memset(txid, 0, sizeof(txid));
}

DBtcOutput::DBtcOutput() : valueSats(0), scriptPubKeyLen(0)
{
    DStdLib::memset(scriptPubKey, 0, sizeof(scriptPubKey));
}

DBtcCoinSelectResult::DBtcCoinSelectResult()
    : ok(false), selectedCount(0), totalInputSats(0), feeSats(0), changeSats(0), hasChangeOutput(false)
{
    DStdLib::memset(selectedIndices, 0, sizeof(selectedIndices));
}

DBtcSignedTx::DBtcSignedTx()
    : ok(false),
      rawLen(0),
      baseLen(0),
      vsize(0),
      totalInSats(0),
      totalOutSats(0),
      feeSats(0),
      changeSats(0),
      usedInputCount(0),
      finalOutputCount(0)
{
    DStdLib::memset(txid, 0, sizeof(txid));
    DStdLib::memset(rawBytes, 0, sizeof(rawBytes));
}

DBtcBuildOptions::DBtcBuildOptions()
    : spendKind(DBTC_SPEND_P2WPKH),
      txVersion(2u),
      lockTime(0u),
      enableRbf(true),
      useExactInputs(false),
      hasOpReturn(false),
      opReturnScriptLen(0),
      appendP2AAnchor(false)
{
    DStdLib::memset(opReturnScript, 0, sizeof(opReturnScript));
}

static DBool _IsZeroSatAllowedScript(const DByte* sc, DInt32 scLen)
{
    if (!sc || scLen <= 0) return false;
    if (sc[0] == 0x6Au) return true;                                                                      // OP_RETURN
    if (scLen == 4 && sc[0] == 0x51u && sc[1] == 0x02u && sc[2] == 0x4Eu && sc[3] == 0x73u) return true;  // P2A
    return false;
}

DVoid DBtcTx::Hash256(const DByte* data, DInt32 len, DByte out32[32])
{
    if (out32 == NULL || len < 0 || (data == NULL && len > 0)) return;
    DUInt32 h1[SHA256_RESULT_SIZE];
    DUInt32 h2[SHA256_RESULT_SIZE];
    DByte empty = 0;
    const DByte* src = (data != NULL) ? data : &empty;
    DDigest::sha256_hash((DByte*)src, len, h1);
    DDigest::sha256_hash((DByte*)h1, 32, h2);
    DStdLib::memcpy(out32, (const DByte*)h2, 32);
}

static DVoid put_u16_le(DByte* p, DUInt16 v)
{
    p[0] = (DByte)(v & 0xFF);
    p[1] = (DByte)((v >> 8) & 0xFF);
}

static DVoid put_u32_le(DByte* p, DUInt32 v)
{
    p[0] = (DByte)(v & 0xFF);
    p[1] = (DByte)((v >> 8) & 0xFF);
    p[2] = (DByte)((v >> 16) & 0xFF);
    p[3] = (DByte)((v >> 24) & 0xFF);
}

static DVoid put_u64_le(DByte* p, DUInt64 v)
{
    for (DInt32 i = 0; i < 8; i++)
        p[i] = (DByte)((v >> (i * 8)) & 0xFF);
}

static DUInt16 get_u16_le(const DByte* p)
{
    return (DUInt16)((DUInt16)p[0] | ((DUInt16)p[1] << 8));
}

static DUInt32 get_u32_le(const DByte* p)
{
    return (DUInt32)p[0] | ((DUInt32)p[1] << 8) | ((DUInt32)p[2] << 16) | ((DUInt32)p[3] << 24);
}

static DUInt64 get_u64_le(const DByte* p)
{
    DUInt64 v = 0;
    for (DInt32 i = 0; i < 8; i++)
        v |= ((DUInt64)p[i] << (i * 8));
    return v;
}

DInt32 DBtcTx::EncodeCompactSize(DUInt64 v, DByte* out, DInt32 cap)
{
    if (out == NULL || cap <= 0) return -1;
    if (v < 0xFDULL)
    {
        out[0] = (DByte)v;
        return 1;
    }
    if (v <= 0xFFFFULL)
    {
        if (cap < 3) return -1;
        out[0] = 0xFD;
        put_u16_le(out + 1, (DUInt16)v);
        return 3;
    }
    if (v <= 0xFFFFFFFFULL)
    {
        if (cap < 5) return -1;
        out[0] = 0xFE;
        put_u32_le(out + 1, (DUInt32)v);
        return 5;
    }
    if (cap < 9) return -1;
    out[0] = 0xFF;
    put_u64_le(out + 1, v);
    return 9;
}

DBool DBtcTx::DecodeCompactSize(const DByte* in, DInt32 len, DUInt64& out, DInt32* consumedOut)
{
    if (in == NULL || len <= 0) return false;
    DByte b0 = in[0];
    if (b0 < 0xFD)
    {
        out = b0;
        if (consumedOut != NULL) *consumedOut = 1;
        return true;
    }
    if (b0 == 0xFD)
    {
        if (len < 3) return false;
        DUInt16 v = get_u16_le(in + 1);
        if (v < 0xFD) return false;  // 拒绝非规范编码
        out = v;
        if (consumedOut != NULL) *consumedOut = 3;
        return true;
    }
    if (b0 == 0xFE)
    {
        if (len < 5) return false;
        DUInt32 v = get_u32_le(in + 1);
        if (v <= 0xFFFFU) return false;
        out = v;
        if (consumedOut != NULL) *consumedOut = 5;
        return true;
    }
    if (len < 9) return false;
    DUInt64 v = get_u64_le(in + 1);
    if (v <= 0xFFFFFFFFULL) return false;
    out = v;
    if (consumedOut != NULL) *consumedOut = 9;
    return true;
}

DBool DBtcTx::TxidFromHex(DCStr hex64, DByte txidOut[DBTC_TXID_SIZE])
{
    if (hex64 == NULL || txidOut == NULL) return false;
    if (hex64[0] == '0' && (hex64[1] == 'x' || hex64[1] == 'X')) hex64 += 2;
    if (DStdLib::strlen(hex64) != 64) return false;
    for (DInt32 i = 0; i < 32; i++)
    {
        DInt32 hi = hex_val(hex64[2 * i]);
        DInt32 lo = hex_val(hex64[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        txidOut[i] = (DByte)((hi << 4) | lo);
    }
    return true;
}

DStringA DBtcTx::TxidToHex(const DByte txid[DBTC_TXID_SIZE])
{
    if (txid == NULL) return DStringA();
    char s[65];
    for (DInt32 i = 0; i < 32; i++)
    {
        s[2 * i] = kHexLower[txid[i] >> 4];
        s[2 * i + 1] = kHexLower[txid[i] & 0x0F];
    }
    s[64] = 0;
    return DStringA(s);
}

static DInt32 encode_der_int32(const DByte be32[32], DByte out[35])
{
    DInt32 start = 0;
    while (start < 31 && be32[start] == 0)
        start++;
    DInt32 len = 32 - start;
    DBool padZero = (be32[start] & 0x80) != 0;
    out[0] = 0x02;
    out[1] = (DByte)(len + (padZero ? 1 : 0));
    DInt32 pos = 2;
    if (padZero) out[pos++] = 0x00;
    DStdLib::memcpy(out + pos, be32 + start, (DSizeT)len);
    return pos + len;
}

DInt32 DBtcTx::EncodeDerSigWithHashType(const DByte sig64[64], DByte sighashType, DByte out[73])
{
    if (sig64 == NULL || out == NULL) return -1;
    DByte rDer[35];
    DByte sDer[35];
    DInt32 rLen = encode_der_int32(sig64, rDer);
    DInt32 sLen = encode_der_int32(sig64 + 32, sDer);
    DInt32 seqLen = rLen + sLen;
    out[0] = 0x30;
    out[1] = (DByte)seqLen;
    DStdLib::memcpy(out + 2, rDer, (DSizeT)rLen);
    DStdLib::memcpy(out + 2 + rLen, sDer, (DSizeT)sLen);
    out[2 + seqLen] = sighashType;
    return 3 + seqLen;
}

static DBool decode_der_int32(const DByte* p, DInt32 rem, DByte be32Out[32], DInt32& consumedOut)
{
    if (rem < 3 || p[0] != 0x02) return false;
    DInt32 ilen = p[1];
    if (ilen <= 0 || ilen > 33 || 2 + ilen > rem) return false;
    const DByte* val = p + 2;
    if ((val[0] & 0x80) != 0) return false;                                // BIP-66: 负数非法
    if (ilen > 1 && val[0] == 0x00 && (val[1] & 0x80) == 0) return false;  // BIP-66: 冗余前导 0 非法
    if (ilen == 33)
    {
        if (val[0] != 0x00) return false;
        val++;
        ilen = 32;
    }
    DStdLib::memset(be32Out, 0, 32);
    DStdLib::memcpy(be32Out + (32 - ilen), val, (DSizeT)ilen);
    consumedOut = 2 + (DInt32)p[1];
    return true;
}

static const DByte kBtcSecp256k1N[32] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                          0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48,
                                          0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41 };

static const DByte kBtcSecp256k1HalfN[32] = { 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                              0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4,
                                              0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0 };

static DInt32 cmp_be32_btc(const DByte a[32], const DByte b[32])
{
    for (DInt32 i = 0; i < 32; i++)
    {
        if (a[i] != b[i]) return (a[i] < b[i]) ? -1 : 1;
    }
    return 0;
}

static DBool is_valid_btc_sig64(const DByte sig64[64])
{
    if (sig64 == NULL) return false;
    DByte rAcc = 0, sAcc = 0;
    for (DInt32 i = 0; i < 32; i++)
    {
        rAcc |= sig64[i];
        sAcc |= sig64[32 + i];
    }
    if (rAcc == 0 || sAcc == 0) return false;
    if (cmp_be32_btc(sig64, kBtcSecp256k1N) >= 0) return false;
    if (cmp_be32_btc(sig64 + 32, kBtcSecp256k1HalfN) > 0) return false;  // BIP-62 / BIP-146 low-S
    return true;
}

static DBool is_valid_btc_sighash_type(DByte ht)
{
    DByte base = (DByte)(ht & 0x1Fu);
    return (base >= 0x01u && base <= 0x03u) && ((ht & 0x7Cu) == 0);
}

DBool DBtcTx::DecodeDerSigWithHashType(const DByte* der, DInt32 derLen, DByte sig64Out[64], DByte* sighashTypeOut)
{
    if (der == NULL || sig64Out == NULL || derLen < 9 || derLen > 73) return false;
    if (der[0] != 0x30) return false;
    DInt32 seqLen = der[1];
    if (seqLen + 3 != derLen) return false;
    DByte ht = der[derLen - 1];
    if (!is_valid_btc_sighash_type(ht)) return false;
    DInt32 c1 = 0, c2 = 0;
    if (!decode_der_int32(der + 2, seqLen, sig64Out, c1)) return false;
    if (!decode_der_int32(der + 2 + c1, seqLen - c1, sig64Out + 32, c2)) return false;
    if (c1 + c2 != seqLen) return false;
    if (!is_valid_btc_sig64(sig64Out)) return false;
    if (sighashTypeOut != NULL) *sighashTypeOut = ht;
    return true;
}

static DBool resolve_output_script(const DBtcOutput& outItem, DByte scriptOut[DBTC_MAX_SCRIPT_SIZE], DInt32& lenOut)
{
    if (outItem.scriptPubKeyLen > 0 && outItem.scriptPubKeyLen <= DBTC_MAX_SCRIPT_SIZE)
    {
        DStdLib::memcpy(scriptOut, outItem.scriptPubKey, (DSizeT)outItem.scriptPubKeyLen);
        lenOut = outItem.scriptPubKeyLen;
        return true;
    }
    DBtcAddrInfo info;
    if (!DBtcAddress::ParseAddress(outItem.address.GetStr(), info)) return false;
    DStdLib::memcpy(scriptOut, info.scriptPubKey, (DSizeT)info.scriptPubKeyLen);
    lenOut = info.scriptPubKeyLen;
    return true;
}

DBool DBtcTx::ComputeBip143P2WPKHSigHash(DUInt32 version, const DBtcUtxo* inputs, DInt32 inputCount, DInt32 inputIdx,
                                         const DByte signerHash160[DBTC_HASH160_SIZE], const DBtcOutput* outputs,
                                         DInt32 outputCount, DUInt32 lockTime, DByte sighashType, DByte sighashOut[32])
{
    if (inputs == NULL || outputs == NULL || signerHash160 == NULL || sighashOut == NULL) return false;
    if (inputCount <= 0 || inputCount > DBTC_MAX_INPUTS || inputIdx < 0 || inputIdx >= inputCount) return false;
    if (outputCount <= 0 || outputCount > DBTC_MAX_OUTPUTS) return false;
    if (!is_valid_btc_sighash_type(sighashType)) return false;

    DByte baseType = (DByte)(sighashType & 0x1Fu);
    DBool anyoneCanPay = (sighashType & 0x80u) != 0;

    // 1. hashPrevouts: 非 ANYONECANPAY 时 HASH256(所有 prev_txid_le(32) || vout_le(4)), 否则 32 字节 0
    DByte hashPrevouts[32];
    if (!anyoneCanPay)
    {
        DByte prevoutsBuf[DBTC_MAX_INPUTS * 36] = {};
        for (DInt32 i = 0; i < inputCount; i++)
        {
            DByte* p = prevoutsBuf + i * 36;
            for (DInt32 b = 0; b < 32; b++)
                p[b] = inputs[i].txid[31 - b];  // 反转为小端 wire 序
            put_u32_le(p + 32, inputs[i].vout);
        }
        Hash256(prevoutsBuf, inputCount * 36, hashPrevouts);
    }
    else
    {
        DStdLib::memset(hashPrevouts, 0, 32);
    }

    // 2. hashSequence: 仅当 !ANYONECANPAY && base != NONE && base != SINGLE 时 HASH256(所有 sequence_le(4))
    DByte hashSequence[32];
    if (!anyoneCanPay && baseType != 0x02u && baseType != 0x03u)
    {
        DByte seqBuf[DBTC_MAX_INPUTS * 4] = {};
        for (DInt32 i = 0; i < inputCount; i++)
        {
            put_u32_le(seqBuf + i * 4, inputs[i].sequence);
        }
        Hash256(seqBuf, inputCount * 4, hashSequence);
    }
    else
    {
        DStdLib::memset(hashSequence, 0, 32);
    }

    // 3. hashOutputs: ALL(0x01) 哈希全部输出; SINGLE(0x03) 且 inputIdx < outputCount 哈希对应单个输出; 其余 32 字节 0
    DByte outputsBuf[DBTC_MAX_OUTPUTS * (8 + 9 + DBTC_MAX_SCRIPT_SIZE)] = {};
    DInt32 outputsPos = 0;
    DByte singleBuf[8 + 9 + DBTC_MAX_SCRIPT_SIZE] = {};
    DInt32 singleLen = 0;
    for (DInt32 i = 0; i < outputCount; i++)
    {
        DByte script[DBTC_MAX_SCRIPT_SIZE];
        DInt32 scriptLen = 0;
        if (!resolve_output_script(outputs[i], script, scriptLen)) return false;
        if (outputs[i].valueSats == 0 && !_IsZeroSatAllowedScript(script, scriptLen)) return false;
        DByte cs[9];
        DInt32 csN = EncodeCompactSize((DUInt64)scriptLen, cs, 9);
        if (csN <= 0 || outputsPos + 8 + csN + scriptLen > (DInt32)sizeof(outputsBuf)) return false;
        put_u64_le(outputsBuf + outputsPos, outputs[i].valueSats);
        outputsPos += 8;
        DStdLib::memcpy(outputsBuf + outputsPos, cs, (DSizeT)csN);
        outputsPos += csN;
        DStdLib::memcpy(outputsBuf + outputsPos, script, (DSizeT)scriptLen);
        outputsPos += scriptLen;
        if (i == inputIdx)
        {
            put_u64_le(singleBuf, outputs[i].valueSats);
            DStdLib::memcpy(singleBuf + 8, cs, (DSizeT)csN);
            DStdLib::memcpy(singleBuf + 8 + csN, script, (DSizeT)scriptLen);
            singleLen = 8 + csN + scriptLen;
        }
    }
    DByte hashOutputs[32];
    if (baseType != 0x02u && baseType != 0x03u)
    {
        Hash256(outputsBuf, outputsPos, hashOutputs);
    }
    else if (baseType == 0x03u && inputIdx < outputCount)
    {
        Hash256(singleBuf, singleLen, hashOutputs);
    }
    else
    {
        DStdLib::memset(hashOutputs, 0, 32);
    }

    // 4. 组装 182 字节 BIP-143 P2WPKH 原像
    DByte preimage[182] = {};
    DInt32 pos = 0;
    put_u32_le(preimage + pos, version);
    pos += 4;
    DStdLib::memcpy(preimage + pos, hashPrevouts, 32);
    pos += 32;
    DStdLib::memcpy(preimage + pos, hashSequence, 32);
    pos += 32;
    // outpoint (36B)
    for (DInt32 b = 0; b < 32; b++)
        preimage[pos + b] = inputs[inputIdx].txid[31 - b];
    pos += 32;
    put_u32_le(preimage + pos, inputs[inputIdx].vout);
    pos += 4;
    // scriptCode for P2WPKH: 0x19 0x76 0xA9 0x14 <20B-hash160> 0x88 0xAC (26B)
    preimage[pos++] = 0x19;
    preimage[pos++] = 0x76;
    preimage[pos++] = 0xA9;
    preimage[pos++] = 0x14;
    DStdLib::memcpy(preimage + pos, signerHash160, 20);
    pos += 20;
    preimage[pos++] = 0x88;
    preimage[pos++] = 0xAC;
    // value (8B LE) + sequence (4B LE) + hashOutputs (32B) + lockTime (4B LE) + sighashType (4B LE)
    put_u64_le(preimage + pos, inputs[inputIdx].valueSats);
    pos += 8;
    put_u32_le(preimage + pos, inputs[inputIdx].sequence);
    pos += 4;
    DStdLib::memcpy(preimage + pos, hashOutputs, 32);
    pos += 32;
    put_u32_le(preimage + pos, lockTime);
    pos += 4;
    put_u32_le(preimage + pos, (DUInt32)sighashType);
    pos += 4;

    Hash256(preimage, pos, sighashOut);
    return true;
}

struct ByteWriter
{
    DByte* buf;
    DInt32 cap;
    DInt32 pos;
    DBool overflow;

    ByteWriter(DByte* b, DInt32 c) : buf(b), cap(c), pos(0), overflow(false) {}

    DVoid PutByte(DByte v)
    {
        if (pos + 1 > cap)
        {
            overflow = true;
            return;
        }
        buf[pos++] = v;
    }

    DVoid PutBytes(const DByte* p, DInt32 n)
    {
        if (n < 0 || pos + n > cap)
        {
            overflow = true;
            return;
        }
        if (n > 0) DStdLib::memcpy(buf + pos, p, (DSizeT)n);
        pos += n;
    }

    DVoid PutU32LE(DUInt32 v)
    {
        DByte b[4];
        put_u32_le(b, v);
        PutBytes(b, 4);
    }

    DVoid PutU64LE(DUInt64 v)
    {
        DByte b[8];
        put_u64_le(b, v);
        PutBytes(b, 8);
    }

    DVoid PutCompactSize(DUInt64 v)
    {
        DByte b[9];
        DInt32 n = DBtcTx::EncodeCompactSize(v, b, 9);
        if (n <= 0)
        {
            overflow = true;
            return;
        }
        PutBytes(b, n);
    }
};

DBool DBtcTx::BuildAndSignP2WPKH(const DByte sk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* inputs, DInt32 inputCount,
                                 const DBtcOutput* outputs, DInt32 outputCount, DBtcSignedTx& out, DUInt32 lockTime)
{
    return BuildAndSignP2WPKHEx(sk, inputs, inputCount, outputs, outputCount, 2u, lockTime, out);
}

DBool DBtcTx::BuildAndSignP2WPKHEx(const DByte sk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* inputs, DInt32 inputCount,
                                   const DBtcOutput* outputs, DInt32 outputCount, DUInt32 txVersion, DUInt32 lockTime,
                                   DBtcSignedTx& out)
{
    out = DBtcSignedTx();
    if (txVersion == 0u) txVersion = 2u;
    if (sk == NULL || inputs == NULL || outputs == NULL)
    {
        out.message = "invalid null arguments";
        return false;
    }
    if (inputCount <= 0 || inputCount > DBTC_MAX_INPUTS || outputCount <= 0 || outputCount > DBTC_MAX_OUTPUTS)
    {
        out.message = "input or output count out of range";
        return false;
    }

    DByte signerHash160[DBTC_HASH160_SIZE];
    DByte pubKey33[DBTC_COMP_PUBKEY_SIZE];
    if (!DBtcAddress::PubKeyHashFromPrivateKey(sk, signerHash160, pubKey33))
    {
        out.message = "invalid secp256k1 private key";
        return false;
    }

    const DUInt64 kMaxBtcSats = 21000000ULL * 100000000ULL;
    DUInt64 totalIn = 0;
    for (DInt32 i = 0; i < inputCount; i++)
    {
        for (DInt32 j = 0; j < i; j++)
        {
            if (inputs[i].vout == inputs[j].vout &&
                DStdLib::memcmp(inputs[i].txid, inputs[j].txid, DBTC_TXID_SIZE) == 0)
            {
                DSecureZero(signerHash160, sizeof(signerHash160));
                DSecureZero(pubKey33, sizeof(pubKey33));
                out.message = "duplicate input outpoint (txid, vout)";
                return false;
            }
        }
        if (inputs[i].valueSats == 0 || inputs[i].valueSats > kMaxBtcSats - totalIn)
        {
            DSecureZero(signerHash160, sizeof(signerHash160));
            DSecureZero(pubKey33, sizeof(pubKey33));
            out.message = "input UTXO value invalid or overflow";
            return false;
        }
        totalIn += inputs[i].valueSats;
    }

    DByte resolvedScripts[DBTC_MAX_OUTPUTS][DBTC_MAX_SCRIPT_SIZE];
    DInt32 resolvedScriptLens[DBTC_MAX_OUTPUTS];
    DUInt64 totalOut = 0;
    for (DInt32 i = 0; i < outputCount; i++)
    {
        if (!resolve_output_script(outputs[i], resolvedScripts[i], resolvedScriptLens[i]))
        {
            DSecureZero(signerHash160, sizeof(signerHash160));
            DSecureZero(pubKey33, sizeof(pubKey33));
            out.message = "invalid recipient Bitcoin address";
            return false;
        }
        if ((outputs[i].valueSats == 0 && !_IsZeroSatAllowedScript(resolvedScripts[i], resolvedScriptLens[i])) ||
            outputs[i].valueSats > kMaxBtcSats - totalOut)
        {
            DSecureZero(signerHash160, sizeof(signerHash160));
            DSecureZero(pubKey33, sizeof(pubKey33));
            out.message = "output value invalid or overflow";
            return false;
        }
        totalOut += outputs[i].valueSats;
    }

    if (totalIn < totalOut)
    {
        DSecureZero(signerHash160, sizeof(signerHash160));
        DSecureZero(pubKey33, sizeof(pubKey33));
        out.message = "insufficient UTXO input balance";
        return false;
    }

    // 为每个输入计算 BIP-143 签名
    DByte derSigs[DBTC_MAX_INPUTS][73];
    DInt32 derSigLens[DBTC_MAX_INPUTS];
    for (DInt32 i = 0; i < inputCount; i++)
    {
        DByte sighash[32];
        if (!ComputeBip143P2WPKHSigHash(txVersion, inputs, inputCount, i, signerHash160, outputs, outputCount, lockTime,
                                        0x01, sighash))
        {
            DSecureZero(sighash, sizeof(sighash));
            DSecureZero(signerHash160, sizeof(signerHash160));
            DSecureZero(pubKey33, sizeof(pubKey33));
            out.message = "failed to compute BIP-143 sighash";
            return false;
        }
        DByte sig64[64];
        if (!DECP256K1::ECDSA_Sign(sk, sighash, sig64))
        {
            DSecureZero(sighash, sizeof(sighash));
            DSecureZero(sig64, sizeof(sig64));
            DSecureZero(signerHash160, sizeof(signerHash160));
            DSecureZero(pubKey33, sizeof(pubKey33));
            out.message = "ECDSA_Sign failed";
            return false;
        }
        derSigLens[i] = EncodeDerSigWithHashType(sig64, 0x01, derSigs[i]);
        DSecureZero(sighash, sizeof(sighash));
        DSecureZero(sig64, sizeof(sig64));
        if (derSigLens[i] <= 0)
        {
            DSecureZero(signerHash160, sizeof(signerHash160));
            DSecureZero(pubKey33, sizeof(pubKey33));
            out.message = "DER signature encoding failed";
            return false;
        }
    }

    // 1. 组装不含 Witness 的 Base Transaction (用于计算规范 txid 与 base_size)
    DByte baseBuf[8192];
    ByteWriter bw(baseBuf, (DInt32)sizeof(baseBuf));
    bw.PutU32LE(txVersion);
    bw.PutCompactSize((DUInt64)inputCount);
    for (DInt32 i = 0; i < inputCount; i++)
    {
        for (DInt32 b = 0; b < 32; b++)
            bw.PutByte(inputs[i].txid[31 - b]);
        bw.PutU32LE(inputs[i].vout);
        bw.PutByte(0x00);  // SegWit P2WPKH 的 scriptSig 为空
        bw.PutU32LE(inputs[i].sequence);
    }
    bw.PutCompactSize((DUInt64)outputCount);
    for (DInt32 i = 0; i < outputCount; i++)
    {
        bw.PutU64LE(outputs[i].valueSats);
        bw.PutCompactSize((DUInt64)resolvedScriptLens[i]);
        bw.PutBytes(resolvedScripts[i], resolvedScriptLens[i]);
    }
    bw.PutU32LE(lockTime);
    if (bw.overflow)
    {
        out.message = "base transaction buffer overflow";
        return false;
    }

    DByte txidLe[32];
    Hash256(baseBuf, bw.pos, txidLe);
    for (DInt32 b = 0; b < 32; b++)
        out.txid[b] = txidLe[31 - b];  // 反转为显示序 (大端)
    out.txidHex = TxidToHex(out.txid);
    out.baseLen = bw.pos;

    // 2. 组装完整 SegWit Wire Transaction
    ByteWriter ww(out.rawBytes, (DInt32)sizeof(out.rawBytes));
    ww.PutU32LE(txVersion);
    ww.PutByte(0x00);  // SegWit marker
    ww.PutByte(0x01);  // SegWit flag
    ww.PutCompactSize((DUInt64)inputCount);
    for (DInt32 i = 0; i < inputCount; i++)
    {
        for (DInt32 b = 0; b < 32; b++)
            ww.PutByte(inputs[i].txid[31 - b]);
        ww.PutU32LE(inputs[i].vout);
        ww.PutByte(0x00);  // scriptSig 长度 = 0
        ww.PutU32LE(inputs[i].sequence);
    }
    ww.PutCompactSize((DUInt64)outputCount);
    for (DInt32 i = 0; i < outputCount; i++)
    {
        ww.PutU64LE(outputs[i].valueSats);
        ww.PutCompactSize((DUInt64)resolvedScriptLens[i]);
        ww.PutBytes(resolvedScripts[i], resolvedScriptLens[i]);
    }
    // Witness 数据: 每个输入 2 项 [derSigWithHashType, compressedPubKey33]
    for (DInt32 i = 0; i < inputCount; i++)
    {
        ww.PutByte(0x02);  // stack items = 2
        ww.PutCompactSize((DUInt64)derSigLens[i]);
        ww.PutBytes(derSigs[i], derSigLens[i]);
        ww.PutCompactSize(DBTC_COMP_PUBKEY_SIZE);
        ww.PutBytes(pubKey33, DBTC_COMP_PUBKEY_SIZE);
    }
    ww.PutU32LE(lockTime);
    if (ww.overflow)
    {
        DSecureZero(signerHash160, sizeof(signerHash160));
        DSecureZero(pubKey33, sizeof(pubKey33));
        out.message = "witness transaction buffer overflow";
        return false;
    }
    DSecureZero(signerHash160, sizeof(signerHash160));
    DSecureZero(pubKey33, sizeof(pubKey33));

    out.rawLen = ww.pos;
    out.vsize = (DUInt32)((out.baseLen * 3 + out.rawLen + 3) / 4);
    out.totalInSats = totalIn;
    out.totalOutSats = totalOut;
    out.feeSats = totalIn - totalOut;
    out.usedInputCount = inputCount;
    out.finalOutputCount = outputCount;
    out.ok = true;
    return true;
}

DUInt32 DBtcTx::EstimateP2WPKHVSize(DInt32 inputCount, DInt32 outputCount)
{
    if (inputCount <= 0) inputCount = 1;
    if (outputCount <= 0) outputCount = 1;
    return (DUInt32)(11 + 68 * inputCount + 31 * outputCount);
}

DUInt32 DBtcTx::EstimateTaprootVSize(DInt32 inputCount, DInt32 outputCount)
{
    if (inputCount <= 0) inputCount = 1;
    if (outputCount <= 0) outputCount = 1;
    return (DUInt32)(11 + 58 * inputCount + 43 * outputCount);
}

struct _DBtcIndexedUtxo
{
    DBtcUtxo utxo;
    DInt32 origIdx;
};

struct _DBtcBnbCtx
{
    const _DBtcIndexedUtxo* items;
    DInt32 nItems;
    DUInt64 targetSats;
    DUInt64 feeRate;
    DInt32 recipientCount;
    DBool isTaproot;
    DInt32 curIndices[64];
    DInt32 bestIndices[64];
    DInt32 bestCount;
    DUInt64 bestSum;
    DUInt64 bestWaste;
    DBool found;
    DInt32 iters;
};

static DUInt32 _EstimateVSizeForMode(DInt32 inCount, DInt32 outCount, DBool isTaproot)
{
    return isTaproot ? DBtcTx::EstimateTaprootVSize(inCount, outCount) : DBtcTx::EstimateP2WPKHVSize(inCount, outCount);
}

static DVoid _BnbSearch(_DBtcBnbCtx& ctx, DInt32 depth, DInt32 curCount, DUInt64 curSum, const DUInt64* suffixSum)
{
    if (ctx.iters >= 4096) return;
    ctx.iters++;

    if (curCount > 0)
    {
        DUInt32 vsizeNoChange = _EstimateVSizeForMode(curCount, ctx.recipientCount, ctx.isTaproot);
        DUInt64 feeNoChange = (DUInt64)vsizeNoChange * ctx.feeRate;
        DUInt64 minReq = ctx.targetSats + feeNoChange;
        DUInt64 maxReq = minReq + DBTC_DUST_THRESHOLD_SATS;
        if (curSum >= minReq && curSum <= maxReq)
        {
            DUInt64 waste = curSum - minReq;
            if (!ctx.found || waste < ctx.bestWaste || (waste == ctx.bestWaste && curCount < ctx.bestCount))
            {
                ctx.found = true;
                ctx.bestCount = curCount;
                ctx.bestSum = curSum;
                ctx.bestWaste = waste;
                for (DInt32 i = 0; i < curCount; ++i)
                    ctx.bestIndices[i] = ctx.curIndices[i];
            }
            return;
        }
        if (curSum > maxReq) return;
    }

    if (depth >= ctx.nItems || curCount >= DBTC_MAX_INPUTS) return;

    // 剪枝: 即便加上剩余所有 UTXO 仍连 1 个额外输入的无找零最低目标都达不到
    DUInt32 minNextVsize = _EstimateVSizeForMode(curCount + 1, ctx.recipientCount, ctx.isTaproot);
    DUInt64 minNextFee = (DUInt64)minNextVsize * ctx.feeRate;
    if (curSum + suffixSum[depth] < ctx.targetSats + minNextFee) return;

    // 分支 1: 选入当前 UTXO
    ctx.curIndices[curCount] = ctx.items[depth].origIdx;
    _BnbSearch(ctx, depth + 1, curCount + 1, curSum + ctx.items[depth].utxo.valueSats, suffixSum);

    // 分支 2: 跳过当前 UTXO
    _BnbSearch(ctx, depth + 1, curCount, curSum, suffixSum);
}

static DBool _SelectCoinsInternal(const DBtcUtxo* utxos, DInt32 utxoCount, DUInt64 targetAmountSats,
                                  DInt32 recipientCount, DUInt64 feeRateSatVb, DBool isTaproot, DBool* outSelectedMask,
                                  DBtcCoinSelectResult* outResult)
{
    if (outResult != NULL) *outResult = DBtcCoinSelectResult();
    if (utxos == NULL || utxoCount <= 0 || recipientCount <= 0 || recipientCount >= DBTC_MAX_OUTPUTS) return false;
    if (outSelectedMask != NULL)
    {
        for (DInt32 i = 0; i < utxoCount; ++i)
            outSelectedMask[i] = false;
    }
    if (feeRateSatVb == 0) feeRateSatVb = 2;
    if (feeRateSatVb > 1000000ULL) return false;

    const DUInt64 kMaxBtcSats = 21000000ULL * 100000000ULL;
    if (targetAmountSats < DBTC_DUST_THRESHOLD_SATS || targetAmountSats > kMaxBtcSats) return false;

    DInt32 nPool = (utxoCount > 64) ? 64 : utxoCount;
    for (DInt32 i = 0; i < nPool; i++)
    {
        for (DInt32 j = 0; j < i; j++)
        {
            if (utxos[i].vout == utxos[j].vout && DStdLib::memcmp(utxos[i].txid, utxos[j].txid, DBTC_TXID_SIZE) == 0)
            {
                return false;
            }
        }
    }

    _DBtcIndexedUtxo sorted[64];
    DInt32 nValid = 0;
    for (DInt32 i = 0; i < nPool; ++i)
    {
        if (utxos[i].valueSats == 0 || utxos[i].valueSats > kMaxBtcSats) continue;
        sorted[nValid].utxo = utxos[i];
        sorted[nValid].origIdx = i;
        nValid++;
    }
    if (nValid == 0) return false;

    for (DInt32 i = 0; i < nValid - 1; i++)
    {
        for (DInt32 j = i + 1; j < nValid; j++)
        {
            if (sorted[j].utxo.valueSats > sorted[i].utxo.valueSats)
            {
                _DBtcIndexedUtxo tmp = sorted[i];
                sorted[i] = sorted[j];
                sorted[j] = tmp;
            }
        }
    }

    DUInt64 suffixSum[65];
    suffixSum[nValid] = 0;
    for (DInt32 i = nValid - 1; i >= 0; --i)
    {
        if (sorted[i].utxo.valueSats > kMaxBtcSats - suffixSum[i + 1])
            suffixSum[i] = kMaxBtcSats;
        else
            suffixSum[i] = suffixSum[i + 1] + sorted[i].utxo.valueSats;
    }

    // 1. 尝试 Branch-and-Bound (BnB) 精确无找零匹配
    _DBtcBnbCtx bnb;
    DStdLib::memset(&bnb, 0, sizeof(bnb));
    bnb.items = sorted;
    bnb.nItems = nValid;
    bnb.targetSats = targetAmountSats;
    bnb.feeRate = feeRateSatVb;
    bnb.recipientCount = recipientCount;
    bnb.isTaproot = isTaproot;
    _BnbSearch(bnb, 0, 0, 0, suffixSum);

    if (bnb.found)
    {
        if (outSelectedMask != NULL)
        {
            for (DInt32 i = 0; i < bnb.bestCount; ++i)
                outSelectedMask[bnb.bestIndices[i]] = true;
        }
        if (outResult != NULL)
        {
            outResult->ok = true;
            outResult->selectedCount = bnb.bestCount;
            for (DInt32 i = 0; i < bnb.bestCount; ++i)
                outResult->selectedIndices[i] = bnb.bestIndices[i];
            outResult->totalInputSats = bnb.bestSum;
            outResult->feeSats = bnb.bestSum - targetAmountSats;
            outResult->changeSats = 0;
            outResult->hasChangeOutput = false;
        }
        return true;
    }

    // 2. 回退到 Largest-First 贪心累加选币
    DUInt64 accumIn = 0;
    DInt32 chosenCount = 0;
    DInt32 chosenPos[DBTC_MAX_INPUTS];
    DUInt64 chosenFee = 0;
    DUInt64 chosenChange = 0;
    DBool hasChange = false;
    DBool foundEnough = false;
    DInt32 maxTake = (nValid > DBTC_MAX_INPUTS) ? DBTC_MAX_INPUTS : nValid;

    for (DInt32 i = 0; i < maxTake; i++)
    {
        if (sorted[i].utxo.valueSats > kMaxBtcSats - accumIn) continue;
        accumIn += sorted[i].utxo.valueSats;
        chosenPos[chosenCount++] = i;

        DUInt32 vsizeWithChange = _EstimateVSizeForMode(chosenCount, recipientCount + 1, isTaproot);
        DUInt64 feeWithChange = (DUInt64)vsizeWithChange * feeRateSatVb;
        if (targetAmountSats <= kMaxBtcSats - feeWithChange - DBTC_DUST_THRESHOLD_SATS &&
            accumIn >= targetAmountSats + feeWithChange + DBTC_DUST_THRESHOLD_SATS)
        {
            chosenFee = feeWithChange;
            chosenChange = accumIn - targetAmountSats - feeWithChange;
            hasChange = true;
            foundEnough = true;
            break;
        }

        DUInt32 vsizeNoChange = _EstimateVSizeForMode(chosenCount, recipientCount, isTaproot);
        DUInt64 feeNoChange = (DUInt64)vsizeNoChange * feeRateSatVb;
        if (targetAmountSats <= kMaxBtcSats - feeNoChange && accumIn >= targetAmountSats + feeNoChange)
        {
            chosenFee = accumIn - targetAmountSats;
            chosenChange = 0;
            hasChange = false;
            foundEnough = true;
            break;
        }
    }

    if (!foundEnough) return false;

    if (outSelectedMask != NULL)
    {
        for (DInt32 i = 0; i < chosenCount; ++i)
            outSelectedMask[sorted[chosenPos[i]].origIdx] = true;
    }
    if (outResult != NULL)
    {
        outResult->ok = true;
        outResult->selectedCount = chosenCount;
        for (DInt32 i = 0; i < chosenCount; ++i)
            outResult->selectedIndices[i] = sorted[chosenPos[i]].origIdx;
        outResult->totalInputSats = accumIn;
        outResult->feeSats = chosenFee;
        outResult->changeSats = chosenChange;
        outResult->hasChangeOutput = hasChange;
    }
    return true;
}

DBool DBtcTx::SelectCoins(const DBtcTxIn* utxos, DInt32 utxoCount, DUInt64 targetAmountSats, DUInt64 feeRateSatVb,
                          DBool isTaproot, DBool* outSelectedMask, DBtcCoinSelectResult* outResult)
{
    return _SelectCoinsInternal(utxos, utxoCount, targetAmountSats, 1, feeRateSatVb, isTaproot, outSelectedMask,
                                outResult);
}

DBool DBtcTx::SelectCoinsAndBuildP2WPKH(const DByte sk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* availableUtxos,
                                        DInt32 utxoCount, const DBtcOutput* recipients, DInt32 recipientCount,
                                        DUInt64 feeRateSatVb, DCStr changeAddress, DBtcSignedTx& out)
{
    out = DBtcSignedTx();
    if (sk == NULL || availableUtxos == NULL || utxoCount <= 0 || recipients == NULL || recipientCount <= 0 ||
        recipientCount >= DBTC_MAX_OUTPUTS)
    {
        out.message = "no available UTXOs or invalid recipients";
        return false;
    }
    if (feeRateSatVb == 0) feeRateSatVb = 2;
    if (feeRateSatVb > 1000000ULL)
    {
        out.message = "fee rate exceeds safety cap (1000000 sat/vB)";
        return false;
    }

    const DUInt64 kMaxBtcSats = 21000000ULL * 100000000ULL;
    DUInt64 targetSendSats = 0;
    for (DInt32 i = 0; i < recipientCount; i++)
    {
        if (recipients[i].valueSats < DBTC_DUST_THRESHOLD_SATS ||
            recipients[i].valueSats > kMaxBtcSats - targetSendSats)
        {
            out.message = "recipient amount below Bitcoin dust threshold (546 sats) or overflow";
            return false;
        }
        targetSendSats += recipients[i].valueSats;
    }

    // 复制并按金额从大到小排序 UTXO, 优先用最少的输入覆盖转账额以降低矿工费
    DInt32 nPool = (utxoCount > DBTC_MAX_INPUTS) ? DBTC_MAX_INPUTS : utxoCount;
    for (DInt32 i = 0; i < nPool; i++)
    {
        for (DInt32 j = 0; j < i; j++)
        {
            if (availableUtxos[i].vout == availableUtxos[j].vout &&
                DStdLib::memcmp(availableUtxos[i].txid, availableUtxos[j].txid, DBTC_TXID_SIZE) == 0)
            {
                out.message = "duplicate UTXO outpoint (txid, vout)";
                return false;
            }
        }
    }
    DBtcUtxo sorted[DBTC_MAX_INPUTS];
    for (DInt32 i = 0; i < nPool; i++)
        sorted[i] = availableUtxos[i];
    for (DInt32 i = 0; i < nPool - 1; i++)
    {
        for (DInt32 j = i + 1; j < nPool; j++)
        {
            if (sorted[j].valueSats > sorted[i].valueSats)
            {
                DBtcUtxo tmp = sorted[i];
                sorted[i] = sorted[j];
                sorted[j] = tmp;
            }
        }
    }

    // 校验所有收款人与找零地址属于同一 BTC 网络 (mainnet vs testnet)，防止跨网发币烧毁资金
    DBool hasNet = false;
    DBool expectedTestnet = false;
    for (DInt32 i = 0; i < recipientCount; i++)
    {
        if (recipients[i].scriptPubKeyLen == 0)
        {
            DBool rTestnet = false;
            if (!DBtcAddress::Validate(recipients[i].address.GetStr(), NULL, &rTestnet))
            {
                out.message = "invalid Bitcoin recipient address";
                return false;
            }
            if (!hasNet)
            {
                expectedTestnet = rTestnet;
                hasNet = true;
            }
            else if (rTestnet != expectedTestnet)
            {
                out.message = "recipient addresses mix Bitcoin mainnet and testnet";
                return false;
            }
        }
    }

    // 若未传找零地址, 自动用私钥派生对应的 P2WPKH 地址 (根据收款人网络判断主网/测试网)
    DStringA changeAddrStr = (changeAddress != NULL && changeAddress[0] != 0) ? DStringA(changeAddress) : DStringA();
    if (changeAddrStr.IsEmpty())
    {
        changeAddrStr = DBtcAddress::FromPrivateKey(sk, expectedTestnet, false);
    }
    else
    {
        DBool chgTestnet = false;
        if (!DBtcAddress::Validate(changeAddrStr.GetStr(), NULL, &chgTestnet))
        {
            out.message = "invalid Bitcoin change address";
            return false;
        }
        if (hasNet && chgTestnet != expectedTestnet)
        {
            out.message = "change address network mismatch (mainnet vs testnet)";
            return false;
        }
    }

    DUInt64 accumIn = 0;
    DInt32 chosenCount = 0;
    DBtcUtxo chosenUtxos[DBTC_MAX_INPUTS];
    DUInt64 chosenFee = 0;
    DUInt64 chosenChange = 0;
    DBool foundEnough = false;

    for (DInt32 i = 0; i < nPool; i++)
    {
        if (sorted[i].valueSats == 0 || sorted[i].valueSats > kMaxBtcSats - accumIn) continue;
        accumIn += sorted[i].valueSats;
        chosenUtxos[chosenCount++] = sorted[i];

        // 先按含找零输出 (recipientCount + 1) 估算费率
        DUInt32 vsizeWithChange = EstimateP2WPKHVSize(chosenCount, recipientCount + 1);
        DUInt64 feeWithChange = (DUInt64)vsizeWithChange * feeRateSatVb;
        if (targetSendSats <= kMaxBtcSats - feeWithChange - DBTC_DUST_THRESHOLD_SATS &&
            accumIn >= targetSendSats + feeWithChange + DBTC_DUST_THRESHOLD_SATS)
        {
            chosenFee = feeWithChange;
            chosenChange = accumIn - targetSendSats - feeWithChange;
            foundEnough = true;
            break;
        }

        // 再看是否恰好够不找零 (余数低于粉尘阈值则直接并入矿工费)
        DUInt32 vsizeNoChange = EstimateP2WPKHVSize(chosenCount, recipientCount);
        DUInt64 feeNoChange = (DUInt64)vsizeNoChange * feeRateSatVb;
        if (targetSendSats <= kMaxBtcSats - feeNoChange && accumIn >= targetSendSats + feeNoChange)
        {
            chosenFee = accumIn - targetSendSats;
            chosenChange = 0;
            foundEnough = true;
            break;
        }
    }

    if (!foundEnough)
    {
        out.message = "insufficient UTXO balance to cover transfer amount plus miner fee";
        return false;
    }

    DBtcOutput finalOutputs[DBTC_MAX_OUTPUTS];
    DInt32 finalOutCount = 0;
    for (DInt32 i = 0; i < recipientCount; i++)
    {
        finalOutputs[finalOutCount++] = recipients[i];
    }
    if (chosenChange >= DBTC_DUST_THRESHOLD_SATS)
    {
        DBtcOutput changeOut;
        changeOut.address = changeAddrStr;
        changeOut.valueSats = chosenChange;
        finalOutputs[finalOutCount++] = changeOut;
    }

    if (!BuildAndSignP2WPKH(sk, chosenUtxos, chosenCount, finalOutputs, finalOutCount, out, 0))
    {
        return false;
    }
    out.changeSats = (chosenChange >= DBTC_DUST_THRESHOLD_SATS) ? chosenChange : 0;
    (void)chosenFee;
    return true;
}

DBool DBtcTx::InspectSignedP2WPKH(const DByte* rawTx, DInt32 rawLen, DBtcUtxo* inputsOut, DInt32 maxInputs,
                                  DInt32& inputCountOut, DBtcOutput* outputsOut, DInt32 maxOutputs,
                                  DInt32& outputCountOut, DByte signerHash160Out[DBTC_HASH160_SIZE],
                                  DByte txidOut[DBTC_TXID_SIZE], DUInt32* vsizeOut, const DUInt64* prevValuesSats)
{
    inputCountOut = 0;
    outputCountOut = 0;
    if (rawTx == NULL || rawLen < 85) return false;

    DInt32 pos = 0;
    DUInt32 version = get_u32_le(rawTx + pos);
    pos += 4;
    if (rawTx[pos] != 0x00 || rawTx[pos + 1] != 0x01) return false;
    pos += 2;

    DUInt64 nIn64 = 0;
    DInt32 csLen = 0;
    if (!DecodeCompactSize(rawTx + pos, rawLen - pos, nIn64, &csLen)) return false;
    pos += csLen;
    if (nIn64 == 0 || nIn64 > (DUInt64)DBTC_MAX_INPUTS || (inputsOut != NULL && (DInt32)nIn64 > maxInputs))
        return false;
    DInt32 nIn = (DInt32)nIn64;

    const DUInt64 kMaxBtcSats = 21000000ULL * 100000000ULL;
    DUInt64 totalIn = 0;
    DInt32 txinsStart = pos - csLen;
    DBtcUtxo localInputs[DBTC_MAX_INPUTS];
    for (DInt32 i = 0; i < nIn; i++)
    {
        if (pos + 36 + 1 + 4 > rawLen) return false;
        for (DInt32 b = 0; b < 32; b++)
            localInputs[i].txid[b] = rawTx[pos + 31 - b];
        pos += 32;
        localInputs[i].vout = get_u32_le(rawTx + pos);
        pos += 4;
        if (rawTx[pos] != 0x00) return false;  // P2WPKH scriptSig 必须为空
        pos += 1;
        localInputs[i].sequence = get_u32_le(rawTx + pos);
        pos += 4;
        for (DInt32 j = 0; j < i; j++)
        {
            if (localInputs[i].vout == localInputs[j].vout &&
                DStdLib::memcmp(localInputs[i].txid, localInputs[j].txid, DBTC_TXID_SIZE) == 0)
            {
                return false;
            }
        }
        if (prevValuesSats != NULL)
        {
            if (prevValuesSats[i] == 0 || prevValuesSats[i] > kMaxBtcSats - totalIn) return false;
            localInputs[i].valueSats = prevValuesSats[i];
            totalIn += prevValuesSats[i];
        }
        if (inputsOut != NULL) inputsOut[i] = localInputs[i];
    }

    DUInt64 nOut64 = 0;
    if (!DecodeCompactSize(rawTx + pos, rawLen - pos, nOut64, &csLen)) return false;
    pos += csLen;
    if (nOut64 == 0 || nOut64 > (DUInt64)DBTC_MAX_OUTPUTS || (outputsOut != NULL && (DInt32)nOut64 > maxOutputs))
        return false;
    DInt32 nOut = (DInt32)nOut64;

    DUInt64 totalOut = 0;
    DBtcOutput localOutputs[DBTC_MAX_OUTPUTS];
    for (DInt32 i = 0; i < nOut; i++)
    {
        if (pos + 8 + 1 > rawLen) return false;
        localOutputs[i].valueSats = get_u64_le(rawTx + pos);
        pos += 8;
        if (localOutputs[i].valueSats > kMaxBtcSats - totalOut) return false;
        totalOut += localOutputs[i].valueSats;
        DUInt64 scriptLen64 = 0;
        if (!DecodeCompactSize(rawTx + pos, rawLen - pos, scriptLen64, &csLen)) return false;
        pos += csLen;
        if (scriptLen64 == 0 || scriptLen64 > (DUInt64)DBTC_MAX_SCRIPT_SIZE || pos + (DInt32)scriptLen64 > rawLen)
            return false;
        localOutputs[i].scriptPubKeyLen = (DInt32)scriptLen64;
        DStdLib::memcpy(localOutputs[i].scriptPubKey, rawTx + pos, (DSizeT)scriptLen64);
        if (localOutputs[i].valueSats == 0 &&
            !_IsZeroSatAllowedScript(localOutputs[i].scriptPubKey, localOutputs[i].scriptPubKeyLen))
            return false;
        localOutputs[i].address = DBtcAddress::ScriptPubKeyToAddress(rawTx + pos, (DInt32)scriptLen64, false);
        pos += (DInt32)scriptLen64;
        if (outputsOut != NULL) outputsOut[i] = localOutputs[i];
    }
    if (prevValuesSats != NULL && totalIn < totalOut) return false;
    DInt32 txoutsEnd = pos;

    // 解析 Witness 并校验签名与公钥
    DByte firstHash160[DBTC_HASH160_SIZE] = { 0 };
    for (DInt32 i = 0; i < nIn; i++)
    {
        if (pos + 1 > rawLen || rawTx[pos] != 0x02) return false;
        pos += 1;

        DUInt64 sigLen64 = 0;
        if (!DecodeCompactSize(rawTx + pos, rawLen - pos, sigLen64, &csLen)) return false;
        pos += csLen;
        if (sigLen64 < 9 || sigLen64 > 73 || pos + (DInt32)sigLen64 > rawLen) return false;
        DByte sig64[64];
        DByte sighashType = 0;
        if (!DecodeDerSigWithHashType(rawTx + pos, (DInt32)sigLen64, sig64, &sighashType)) return false;
        pos += (DInt32)sigLen64;

        DUInt64 pubLen64 = 0;
        if (!DecodeCompactSize(rawTx + pos, rawLen - pos, pubLen64, &csLen)) return false;
        pos += csLen;
        if (pubLen64 != DBTC_COMP_PUBKEY_SIZE || pos + DBTC_COMP_PUBKEY_SIZE > rawLen) return false;
        const DByte* pub33 = rawTx + pos;
        pos += DBTC_COMP_PUBKEY_SIZE;

        DByte pk64[DECP256K1_PUBKEY_SIZE];
        if (!DECP256K1::DecompressPubKey(pub33, pk64)) return false;

        DByte h160[DBTC_HASH160_SIZE];
        DRIPEMD160::Hash160(pub33, DBTC_COMP_PUBKEY_SIZE, h160);
        if (i == 0)
        {
            DStdLib::memcpy(firstHash160, h160, DBTC_HASH160_SIZE);
        }

        if (prevValuesSats != NULL)
        {
            DByte sighash[32];
            DUInt32 lockTimePreview = (pos + 4 <= rawLen) ? get_u32_le(rawTx + rawLen - 4) : 0;
            if (!ComputeBip143P2WPKHSigHash(version, localInputs, nIn, i, h160, localOutputs, nOut, lockTimePreview,
                                            sighashType, sighash))
            {
                return false;
            }
            if (!DECP256K1::ECDSA_Verify(pk64, sighash, sig64)) return false;
        }
    }

    if (pos + 4 != rawLen) return false;
    DUInt32 lockTime = get_u32_le(rawTx + pos);

    // 重算 Base Transaction 哈希得到 txid
    DByte baseBuf[8192];
    DInt32 midLen = txoutsEnd - txinsStart;
    if (4 + midLen + 4 > (DInt32)sizeof(baseBuf)) return false;
    put_u32_le(baseBuf, version);
    DStdLib::memcpy(baseBuf + 4, rawTx + txinsStart, (DSizeT)midLen);
    put_u32_le(baseBuf + 4 + midLen, lockTime);
    DInt32 baseLen = 4 + midLen + 4;

    if (txidOut != NULL)
    {
        DByte txidLe[32];
        Hash256(baseBuf, baseLen, txidLe);
        for (DInt32 b = 0; b < 32; b++)
            txidOut[b] = txidLe[31 - b];
    }
    if (vsizeOut != NULL)
    {
        *vsizeOut = (DUInt32)((baseLen * 3 + rawLen + 3) / 4);
    }
    if (signerHash160Out != NULL)
    {
        DStdLib::memcpy(signerHash160Out, firstHash160, DBTC_HASH160_SIZE);
    }
    inputCountOut = nIn;
    outputCountOut = nOut;
    return true;
}

static DVoid _Sha256Single(const DByte* data, DInt32 len, DByte out32[32])
{
    if (out32 == NULL || len < 0 || (data == NULL && len > 0)) return;
    DUInt32 h[SHA256_RESULT_SIZE];
    DByte empty = 0;
    const DByte* src = (data != NULL) ? data : &empty;
    DDigest::sha256_hash((DByte*)src, len, h);
    DStdLib::memcpy(out32, (const DByte*)h, 32);
}

static DVoid _ScalarNegModN(const DByte a[32], DByte out[32])
{
    DUInt32 borrow = 0;
    for (DInt32 i = 31; i >= 0; --i)
    {
        DInt32 diff = (DInt32)kBtcSecp256k1N[i] - (DInt32)a[i] - (DInt32)borrow;
        if (diff < 0)
        {
            diff += 256;
            borrow = 1;
        }
        else
        {
            borrow = 0;
        }
        out[i] = (DByte)diff;
    }
}

static DVoid _ScalarAddModN(const DByte a[32], const DByte b[32], DByte out[32])
{
    DByte sum[32];
    DUInt32 carry = 0;
    for (DInt32 i = 31; i >= 0; --i)
    {
        DUInt32 s = (DUInt32)a[i] + (DUInt32)b[i] + carry;
        sum[i] = (DByte)(s & 0xFFu);
        carry = s >> 8;
    }
    if (carry != 0 || cmp_be32_btc(sum, kBtcSecp256k1N) >= 0)
    {
        DUInt32 borrow = 0;
        for (DInt32 i = 31; i >= 0; --i)
        {
            DInt32 diff = (DInt32)sum[i] - (DInt32)kBtcSecp256k1N[i] - (DInt32)borrow;
            if (diff < 0)
            {
                diff += 256;
                borrow = 1;
            }
            else
            {
                borrow = 0;
            }
            out[i] = (DByte)diff;
        }
    }
    else
    {
        DStdLib::memcpy(out, sum, 32);
    }
    DSecureZero(sum, sizeof(sum));
}

DVoid DBtcTx::TaggedHash(DCStr tag, const DByte* msg, DInt32 msgLen, DByte out32[32])
{
    if (tag == NULL || out32 == NULL || msgLen < 0 || (msg == NULL && msgLen > 0)) return;
    DECP256K1::TaggedHash(tag, msg, (DSizeT)msgLen, out32);
}

DBool DBtcTx::SchnorrSign(const DByte seckey32[32], const DByte msg32[32], const DByte auxRand32[32],
                          DByte outSig64[64])
{
    if (seckey32 == NULL || msg32 == NULL || outSig64 == NULL) return false;
    DByte zeroAux[32] = { 0 };
    return DECP256K1::SchnorrSign(seckey32, msg32, (auxRand32 != NULL) ? auxRand32 : zeroAux, outSig64);
}

DBool DBtcTx::SchnorrVerify(const DByte pubkeyX32[32], const DByte msg32[32], const DByte sig64[64])
{
    if (pubkeyX32 == NULL || msg32 == NULL || sig64 == NULL) return false;
    return DECP256K1::SchnorrVerify(pubkeyX32, msg32, sig64);
}

DBool DBtcTx::DeriveTaprootOutputKey(const DByte internalPrivKey32[32], DByte outTweakedPrivKey32[32],
                                     DByte outTweakedPubKeyX32[32], DInt32* outParity)
{
    if (internalPrivKey32 == NULL) return false;
    DByte pub64[DECP256K1_PUBKEY_SIZE];
    if (!DECP256K1::DerivePublicKey(internalPrivKey32, pub64)) return false;

    DByte dEven[32];
    if ((pub64[63] & 1u) != 0)
        _ScalarNegModN(internalPrivKey32, dEven);
    else
        DStdLib::memcpy(dEven, internalPrivKey32, 32);

    DByte tweak[32];
    TaggedHash("TapTweak", pub64, 32, tweak);
    if (cmp_be32_btc(tweak, kBtcSecp256k1N) >= 0)
    {
        DSecureZero(dEven, sizeof(dEven));
        return false;
    }

    DByte tweakedSk[32];
    _ScalarAddModN(dEven, tweak, tweakedSk);
    DSecureZero(dEven, sizeof(dEven));

    DByte qPub64[DECP256K1_PUBKEY_SIZE];
    if (!DECP256K1::DerivePublicKey(tweakedSk, qPub64))
    {
        DSecureZero(tweakedSk, sizeof(tweakedSk));
        return false;
    }

    if (outTweakedPrivKey32 != NULL) DStdLib::memcpy(outTweakedPrivKey32, tweakedSk, 32);
    if (outTweakedPubKeyX32 != NULL) DStdLib::memcpy(outTweakedPubKeyX32, qPub64, 32);
    if (outParity != NULL) *outParity = (DInt32)(qPub64[63] & 1u);

    DSecureZero(tweakedSk, sizeof(tweakedSk));
    return true;
}

DStringA DBtcTx::PrivKeyToTaprootAddress(const DByte privKey32[32], DBool testnet)
{
    if (privKey32 == NULL) return DStringA();
    DByte tweakedPubX[32];
    if (!DeriveTaprootOutputKey(privKey32, NULL, tweakedPubX, NULL)) return DStringA();
    return DBtcAddress::ToBech32mP2TR(tweakedPubX, testnet);
}

DBool DBtcTx::AddressToScriptPubKey(DCStr address, DByte scriptOut[DBTC_MAX_SCRIPT_SIZE], DInt32* scriptLenOut)
{
    if (address == NULL || scriptOut == NULL) return false;
    DBtcAddrInfo info;
    if (!DBtcAddress::ParseAddress(address, info)) return false;
    if (info.scriptPubKeyLen <= 0 || info.scriptPubKeyLen > DBTC_MAX_SCRIPT_SIZE) return false;
    DStdLib::memcpy(scriptOut, info.scriptPubKey, (DSizeT)info.scriptPubKeyLen);
    if (scriptLenOut != NULL) *scriptLenOut = info.scriptPubKeyLen;
    return true;
}

static DBool _IsValidTaprootSighashType(DByte ht)
{
    if (ht == 0x00u) return true;  // SIGHASH_DEFAULT
    return is_valid_btc_sighash_type(ht);
}

DBool DBtcTx::ComputeTaprootSighash(DUInt32 version, const DBtcUtxo* inputs, DInt32 inputCount, DInt32 inputIdx,
                                    const DByte spentOutputKeyX32[32], const DBtcOutput* outputs, DInt32 outputCount,
                                    DUInt32 lockTime, DByte sighashType, DByte sighashOut[32])
{
    if (inputs == NULL || outputs == NULL || spentOutputKeyX32 == NULL || sighashOut == NULL) return false;
    if (inputCount <= 0 || inputCount > DBTC_MAX_INPUTS || inputIdx < 0 || inputIdx >= inputCount) return false;
    if (outputCount <= 0 || outputCount > DBTC_MAX_OUTPUTS) return false;
    if (!_IsValidTaprootSighashType(sighashType)) return false;

    DByte baseType = (sighashType == 0x00u) ? 0x01u : (DByte)(sighashType & 0x1Fu);
    DBool anyoneCanPay = (sighashType & 0x80u) != 0;

    // 单个 P2TR scriptPubKey = OP_1(0x51) + PUSH32(0x20) + xOnlyPubKey(32), 带 CompactSize 前缀 0x22 共 35 字节
    DByte spkWithLen[35];
    spkWithLen[0] = 0x22;
    spkWithLen[1] = 0x51;
    spkWithLen[2] = 0x20;
    DStdLib::memcpy(spkWithLen + 3, spentOutputKeyX32, 32);

    DByte shaPrevouts[32];
    DByte shaAmounts[32];
    DByte shaScriptPubKeys[32];
    DByte shaSequences[32];
    if (!anyoneCanPay)
    {
        DByte prevoutsBuf[DBTC_MAX_INPUTS * 36] = {};
        DByte amountsBuf[DBTC_MAX_INPUTS * 8] = {};
        DByte spksBuf[DBTC_MAX_INPUTS * 35] = {};
        DByte seqsBuf[DBTC_MAX_INPUTS * 4] = {};
        for (DInt32 i = 0; i < inputCount; ++i)
        {
            DByte* p = prevoutsBuf + i * 36;
            for (DInt32 b = 0; b < 32; ++b)
                p[b] = inputs[i].txid[31 - b];
            put_u32_le(p + 32, inputs[i].vout);
            put_u64_le(amountsBuf + i * 8, inputs[i].valueSats);
            DStdLib::memcpy(spksBuf + i * 35, spkWithLen, 35);
            put_u32_le(seqsBuf + i * 4, inputs[i].sequence);
        }
        _Sha256Single(prevoutsBuf, inputCount * 36, shaPrevouts);
        _Sha256Single(amountsBuf, inputCount * 8, shaAmounts);
        _Sha256Single(spksBuf, inputCount * 35, shaScriptPubKeys);
        _Sha256Single(seqsBuf, inputCount * 4, shaSequences);
    }

    DByte outputsBuf[DBTC_MAX_OUTPUTS * (8 + 9 + DBTC_MAX_SCRIPT_SIZE)] = {};
    DInt32 outputsPos = 0;
    DByte singleBuf[8 + 9 + DBTC_MAX_SCRIPT_SIZE] = {};
    DInt32 singleLen = 0;
    for (DInt32 i = 0; i < outputCount; ++i)
    {
        DByte script[DBTC_MAX_SCRIPT_SIZE];
        DInt32 scriptLen = 0;
        if (!resolve_output_script(outputs[i], script, scriptLen)) return false;
        if (outputs[i].valueSats == 0 && !_IsZeroSatAllowedScript(script, scriptLen)) return false;
        DByte cs[9];
        DInt32 csN = EncodeCompactSize((DUInt64)scriptLen, cs, 9);
        if (csN <= 0 || outputsPos + 8 + csN + scriptLen > (DInt32)sizeof(outputsBuf)) return false;
        put_u64_le(outputsBuf + outputsPos, outputs[i].valueSats);
        outputsPos += 8;
        DStdLib::memcpy(outputsBuf + outputsPos, cs, (DSizeT)csN);
        outputsPos += csN;
        DStdLib::memcpy(outputsBuf + outputsPos, script, (DSizeT)scriptLen);
        outputsPos += scriptLen;
        if (i == inputIdx)
        {
            put_u64_le(singleBuf, outputs[i].valueSats);
            DStdLib::memcpy(singleBuf + 8, cs, (DSizeT)csN);
            DStdLib::memcpy(singleBuf + 8 + csN, script, (DSizeT)scriptLen);
            singleLen = 8 + csN + scriptLen;
        }
    }

    DByte shaOutputs[32];
    if (baseType != 0x02u && baseType != 0x03u)
    {
        _Sha256Single(outputsBuf, outputsPos, shaOutputs);
    }
    else if (baseType == 0x03u)
    {
        if (inputIdx >= outputCount) return false;
        _Sha256Single(singleBuf, singleLen, shaOutputs);
    }

    // BIP-341 TapSighash 原像组装 (epoch 0x00 + SigMsg)
    DByte preimage[256] = {};
    DInt32 pos = 0;
    preimage[pos++] = 0x00;  // epoch 0
    preimage[pos++] = sighashType;
    put_u32_le(preimage + pos, version);
    pos += 4;
    put_u32_le(preimage + pos, lockTime);
    pos += 4;
    if (!anyoneCanPay)
    {
        DStdLib::memcpy(preimage + pos, shaPrevouts, 32);
        pos += 32;
        DStdLib::memcpy(preimage + pos, shaAmounts, 32);
        pos += 32;
        DStdLib::memcpy(preimage + pos, shaScriptPubKeys, 32);
        pos += 32;
        DStdLib::memcpy(preimage + pos, shaSequences, 32);
        pos += 32;
    }
    if (baseType != 0x02u && baseType != 0x03u)
    {
        DStdLib::memcpy(preimage + pos, shaOutputs, 32);
        pos += 32;
    }
    preimage[pos++] = 0x00;  // spend_type = 0 (key-path, no annex)
    if (anyoneCanPay)
    {
        for (DInt32 b = 0; b < 32; ++b)
            preimage[pos + b] = inputs[inputIdx].txid[31 - b];
        pos += 32;
        put_u32_le(preimage + pos, inputs[inputIdx].vout);
        pos += 4;
        put_u64_le(preimage + pos, inputs[inputIdx].valueSats);
        pos += 8;
        DStdLib::memcpy(preimage + pos, spkWithLen, 35);
        pos += 35;
        put_u32_le(preimage + pos, inputs[inputIdx].sequence);
        pos += 4;
    }
    else
    {
        put_u32_le(preimage + pos, (DUInt32)inputIdx);
        pos += 4;
    }
    if (baseType == 0x03u)
    {
        DStdLib::memcpy(preimage + pos, shaOutputs, 32);
        pos += 32;
    }

    TaggedHash("TapSighash", preimage, pos, sighashOut);
    return true;
}

DBool DBtcTx::BuildAndSignTaproot(const DByte internalSk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* inputs, DInt32 inputCount,
                                  const DBtcOutput* outputs, DInt32 outputCount, DBtcSignedTx& out, DUInt32 lockTime)
{
    return BuildAndSignTaprootEx(internalSk, inputs, inputCount, outputs, outputCount, 2u, lockTime, out);
}

DBool DBtcTx::BuildAndSignTaprootEx(const DByte internalSk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* inputs,
                                    DInt32 inputCount, const DBtcOutput* outputs, DInt32 outputCount, DUInt32 txVersion,
                                    DUInt32 lockTime, DBtcSignedTx& out)
{
    out = DBtcSignedTx();
    if (txVersion == 0u) txVersion = 2u;
    if (internalSk == NULL || inputs == NULL || outputs == NULL)
    {
        out.message = "invalid null arguments";
        return false;
    }
    if (inputCount <= 0 || inputCount > DBTC_MAX_INPUTS || outputCount <= 0 || outputCount > DBTC_MAX_OUTPUTS)
    {
        out.message = "input or output count out of range";
        return false;
    }

    DByte tweakedSk[32];
    DByte tweakedPubX[32];
    if (!DeriveTaprootOutputKey(internalSk, tweakedSk, tweakedPubX, NULL))
    {
        out.message = "invalid secp256k1 private key for Taproot tweaking";
        return false;
    }

    const DUInt64 kMaxBtcSats = 21000000ULL * 100000000ULL;
    DUInt64 totalIn = 0;
    for (DInt32 i = 0; i < inputCount; i++)
    {
        for (DInt32 j = 0; j < i; j++)
        {
            if (inputs[i].vout == inputs[j].vout &&
                DStdLib::memcmp(inputs[i].txid, inputs[j].txid, DBTC_TXID_SIZE) == 0)
            {
                DSecureZero(tweakedSk, sizeof(tweakedSk));
                out.message = "duplicate input outpoint (txid, vout)";
                return false;
            }
        }
        if (inputs[i].valueSats == 0 || inputs[i].valueSats > kMaxBtcSats - totalIn)
        {
            DSecureZero(tweakedSk, sizeof(tweakedSk));
            out.message = "input UTXO value invalid or overflow";
            return false;
        }
        totalIn += inputs[i].valueSats;
    }

    DByte resolvedScripts[DBTC_MAX_OUTPUTS][DBTC_MAX_SCRIPT_SIZE];
    DInt32 resolvedScriptLens[DBTC_MAX_OUTPUTS];
    DUInt64 totalOut = 0;
    for (DInt32 i = 0; i < outputCount; i++)
    {
        if (!resolve_output_script(outputs[i], resolvedScripts[i], resolvedScriptLens[i]))
        {
            DSecureZero(tweakedSk, sizeof(tweakedSk));
            out.message = "invalid recipient Bitcoin address";
            return false;
        }
        if ((outputs[i].valueSats == 0 && !_IsZeroSatAllowedScript(resolvedScripts[i], resolvedScriptLens[i])) ||
            outputs[i].valueSats > kMaxBtcSats - totalOut)
        {
            DSecureZero(tweakedSk, sizeof(tweakedSk));
            out.message = "output value invalid or overflow";
            return false;
        }
        totalOut += outputs[i].valueSats;
    }

    if (totalIn < totalOut)
    {
        DSecureZero(tweakedSk, sizeof(tweakedSk));
        out.message = "insufficient UTXO input balance";
        return false;
    }

    DByte schnorrSigs[DBTC_MAX_INPUTS][64];
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        DByte sighash[32];
        if (!ComputeTaprootSighash(txVersion, inputs, inputCount, i, tweakedPubX, outputs, outputCount, lockTime, 0x00,
                                   sighash))
        {
            DSecureZero(tweakedSk, sizeof(tweakedSk));
            out.message = "failed to compute BIP-341 Taproot sighash";
            return false;
        }
        if (!SchnorrSign(tweakedSk, sighash, NULL, schnorrSigs[i]))
        {
            DSecureZero(tweakedSk, sizeof(tweakedSk));
            out.message = "BIP-340 SchnorrSign failed";
            return false;
        }
    }
    DSecureZero(tweakedSk, sizeof(tweakedSk));

    // 1. Base Transaction (无 witness)
    DByte baseBuf[8192];
    ByteWriter bw(baseBuf, (DInt32)sizeof(baseBuf));
    bw.PutU32LE(txVersion);
    bw.PutCompactSize((DUInt64)inputCount);
    for (DInt32 i = 0; i < inputCount; i++)
    {
        for (DInt32 b = 0; b < 32; b++)
            bw.PutByte(inputs[i].txid[31 - b]);
        bw.PutU32LE(inputs[i].vout);
        bw.PutByte(0x00);
        bw.PutU32LE(inputs[i].sequence);
    }
    bw.PutCompactSize((DUInt64)outputCount);
    for (DInt32 i = 0; i < outputCount; i++)
    {
        bw.PutU64LE(outputs[i].valueSats);
        bw.PutCompactSize((DUInt64)resolvedScriptLens[i]);
        bw.PutBytes(resolvedScripts[i], resolvedScriptLens[i]);
    }
    bw.PutU32LE(lockTime);
    if (bw.overflow)
    {
        out.message = "base transaction buffer overflow";
        return false;
    }

    DByte txidLe[32];
    Hash256(baseBuf, bw.pos, txidLe);
    for (DInt32 b = 0; b < 32; b++)
        out.txid[b] = txidLe[31 - b];
    out.txidHex = TxidToHex(out.txid);
    out.baseLen = bw.pos;

    // 2. SegWit v1 (Taproot) Witness Transaction: 每个输入 1 个 witness 栈元素 (64 字节 Schnorr 签名)
    ByteWriter ww(out.rawBytes, (DInt32)sizeof(out.rawBytes));
    ww.PutU32LE(txVersion);
    ww.PutByte(0x00);
    ww.PutByte(0x01);
    ww.PutCompactSize((DUInt64)inputCount);
    for (DInt32 i = 0; i < inputCount; i++)
    {
        for (DInt32 b = 0; b < 32; b++)
            ww.PutByte(inputs[i].txid[31 - b]);
        ww.PutU32LE(inputs[i].vout);
        ww.PutByte(0x00);
        ww.PutU32LE(inputs[i].sequence);
    }
    ww.PutCompactSize((DUInt64)outputCount);
    for (DInt32 i = 0; i < outputCount; i++)
    {
        ww.PutU64LE(outputs[i].valueSats);
        ww.PutCompactSize((DUInt64)resolvedScriptLens[i]);
        ww.PutBytes(resolvedScripts[i], resolvedScriptLens[i]);
    }
    for (DInt32 i = 0; i < inputCount; i++)
    {
        ww.PutByte(0x01);          // stack items = 1
        ww.PutCompactSize(64ULL);  // 64B Schnorr signature (SIGHASH_DEFAULT)
        ww.PutBytes(schnorrSigs[i], 64);
    }
    ww.PutU32LE(lockTime);
    if (ww.overflow)
    {
        out.message = "witness transaction buffer overflow";
        return false;
    }

    out.rawLen = ww.pos;
    out.vsize = (DUInt32)((out.baseLen * 3 + out.rawLen + 3) / 4);
    out.totalInSats = totalIn;
    out.totalOutSats = totalOut;
    out.feeSats = totalIn - totalOut;
    out.usedInputCount = inputCount;
    out.finalOutputCount = outputCount;
    out.ok = true;
    return true;
}

DBool DBtcTx::SelectCoinsAndBuildTaproot(const DByte internalSk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* availableUtxos,
                                         DInt32 utxoCount, const DBtcOutput* recipients, DInt32 recipientCount,
                                         DUInt64 feeRateSatVb, DCStr changeAddress, DBtcSignedTx& out)
{
    out = DBtcSignedTx();
    if (internalSk == NULL || availableUtxos == NULL || utxoCount <= 0 || recipients == NULL || recipientCount <= 0 ||
        recipientCount >= DBTC_MAX_OUTPUTS)
    {
        out.message = "no available UTXOs or invalid recipients";
        return false;
    }

    const DUInt64 kMaxBtcSats = 21000000ULL * 100000000ULL;
    DUInt64 targetSendSats = 0;
    for (DInt32 i = 0; i < recipientCount; i++)
    {
        if (recipients[i].valueSats < DBTC_DUST_THRESHOLD_SATS ||
            recipients[i].valueSats > kMaxBtcSats - targetSendSats)
        {
            out.message = "recipient amount below Bitcoin dust threshold (546 sats) or overflow";
            return false;
        }
        targetSendSats += recipients[i].valueSats;
    }

    DBtcCoinSelectResult sel;
    if (!_SelectCoinsInternal(availableUtxos, utxoCount, targetSendSats, recipientCount, feeRateSatVb, true, NULL,
                              &sel) ||
        !sel.ok || sel.selectedCount <= 0)
    {
        out.message = "insufficient UTXO balance to cover transfer amount plus miner fee";
        return false;
    }

    DBtcUtxo chosenInputs[DBTC_MAX_INPUTS];
    for (DInt32 i = 0; i < sel.selectedCount; ++i)
        chosenInputs[i] = availableUtxos[sel.selectedIndices[i]];

    // 校验所有收款人与找零地址属于同一 BTC 网络 (mainnet vs testnet)，防止跨网发币烧毁资金
    DBool hasNet = false;
    DBool expectedTestnet = false;
    for (DInt32 i = 0; i < recipientCount; i++)
    {
        if (recipients[i].scriptPubKeyLen == 0)
        {
            DBool rTestnet = false;
            if (!DBtcAddress::Validate(recipients[i].address.GetStr(), NULL, &rTestnet))
            {
                out.message = "invalid Bitcoin recipient address";
                return false;
            }
            if (!hasNet)
            {
                expectedTestnet = rTestnet;
                hasNet = true;
            }
            else if (rTestnet != expectedTestnet)
            {
                out.message = "recipient addresses mix Bitcoin mainnet and testnet";
                return false;
            }
        }
    }

    DStringA changeAddrStr = (changeAddress != NULL && changeAddress[0] != 0) ? DStringA(changeAddress) : DStringA();
    if (changeAddrStr.IsEmpty())
    {
        changeAddrStr = PrivKeyToTaprootAddress(internalSk, expectedTestnet);
    }
    else
    {
        DBool chgTestnet = false;
        if (!DBtcAddress::Validate(changeAddrStr.GetStr(), NULL, &chgTestnet))
        {
            out.message = "invalid Bitcoin change address";
            return false;
        }
        if (hasNet && chgTestnet != expectedTestnet)
        {
            out.message = "change address network mismatch (mainnet vs testnet)";
            return false;
        }
    }

    DBtcOutput finalOutputs[DBTC_MAX_OUTPUTS];
    DInt32 finalOutCount = 0;
    for (DInt32 i = 0; i < recipientCount; i++)
        finalOutputs[finalOutCount++] = recipients[i];
    if (sel.hasChangeOutput && sel.changeSats >= DBTC_DUST_THRESHOLD_SATS)
    {
        DBtcOutput changeOut;
        changeOut.address = changeAddrStr;
        changeOut.valueSats = sel.changeSats;
        finalOutputs[finalOutCount++] = changeOut;
    }

    if (!BuildAndSignTaproot(internalSk, chosenInputs, sel.selectedCount, finalOutputs, finalOutCount, out, 0))
        return false;
    out.changeSats = (sel.hasChangeOutput && sel.changeSats >= DBTC_DUST_THRESHOLD_SATS) ? sel.changeSats : 0;
    return true;
}

DBool DBtcTx::InspectSignedTaproot(const DByte* rawTx, DInt32 rawLen, const DByte spentOutputKeyX32[32],
                                   DBtcUtxo* inputsOut, DInt32 maxInputs, DInt32& inputCountOut, DBtcOutput* outputsOut,
                                   DInt32 maxOutputs, DInt32& outputCountOut, DByte txidOut[DBTC_TXID_SIZE],
                                   DUInt32* vsizeOut, const DUInt64* prevValuesSats)
{
    inputCountOut = 0;
    outputCountOut = 0;
    if (rawTx == NULL || rawLen < 85 || (prevValuesSats != NULL && spentOutputKeyX32 == NULL)) return false;

    DInt32 pos = 0;
    DUInt32 version = get_u32_le(rawTx + pos);
    pos += 4;
    if (rawTx[pos] != 0x00 || rawTx[pos + 1] != 0x01) return false;
    pos += 2;

    DUInt64 nIn64 = 0;
    DInt32 csLen = 0;
    if (!DecodeCompactSize(rawTx + pos, rawLen - pos, nIn64, &csLen)) return false;
    pos += csLen;
    if (nIn64 == 0 || nIn64 > (DUInt64)DBTC_MAX_INPUTS || (inputsOut != NULL && (DInt32)nIn64 > maxInputs))
        return false;
    DInt32 nIn = (DInt32)nIn64;

    const DUInt64 kMaxBtcSats = 21000000ULL * 100000000ULL;
    DUInt64 totalIn = 0;
    DInt32 txinsStart = pos - csLen;
    DBtcUtxo localInputs[DBTC_MAX_INPUTS];
    for (DInt32 i = 0; i < nIn; i++)
    {
        if (pos + 36 + 1 + 4 > rawLen) return false;
        for (DInt32 b = 0; b < 32; b++)
            localInputs[i].txid[b] = rawTx[pos + 31 - b];
        pos += 32;
        localInputs[i].vout = get_u32_le(rawTx + pos);
        pos += 4;
        if (rawTx[pos] != 0x00) return false;
        pos += 1;
        localInputs[i].sequence = get_u32_le(rawTx + pos);
        pos += 4;
        for (DInt32 j = 0; j < i; j++)
        {
            if (localInputs[i].vout == localInputs[j].vout &&
                DStdLib::memcmp(localInputs[i].txid, localInputs[j].txid, DBTC_TXID_SIZE) == 0)
            {
                return false;
            }
        }
        if (prevValuesSats != NULL)
        {
            if (prevValuesSats[i] == 0 || prevValuesSats[i] > kMaxBtcSats - totalIn) return false;
            localInputs[i].valueSats = prevValuesSats[i];
            totalIn += prevValuesSats[i];
        }
        if (inputsOut != NULL) inputsOut[i] = localInputs[i];
    }

    DUInt64 nOut64 = 0;
    if (!DecodeCompactSize(rawTx + pos, rawLen - pos, nOut64, &csLen)) return false;
    pos += csLen;
    if (nOut64 == 0 || nOut64 > (DUInt64)DBTC_MAX_OUTPUTS || (outputsOut != NULL && (DInt32)nOut64 > maxOutputs))
        return false;
    DInt32 nOut = (DInt32)nOut64;

    DUInt64 totalOut = 0;
    DBtcOutput localOutputs[DBTC_MAX_OUTPUTS];
    for (DInt32 i = 0; i < nOut; i++)
    {
        if (pos + 8 + 1 > rawLen) return false;
        localOutputs[i].valueSats = get_u64_le(rawTx + pos);
        pos += 8;
        if (localOutputs[i].valueSats > kMaxBtcSats - totalOut) return false;
        totalOut += localOutputs[i].valueSats;
        DUInt64 scriptLen64 = 0;
        if (!DecodeCompactSize(rawTx + pos, rawLen - pos, scriptLen64, &csLen)) return false;
        pos += csLen;
        if (scriptLen64 == 0 || scriptLen64 > (DUInt64)DBTC_MAX_SCRIPT_SIZE || pos + (DInt32)scriptLen64 > rawLen)
            return false;
        localOutputs[i].scriptPubKeyLen = (DInt32)scriptLen64;
        DStdLib::memcpy(localOutputs[i].scriptPubKey, rawTx + pos, (DSizeT)scriptLen64);
        if (localOutputs[i].valueSats == 0 &&
            !_IsZeroSatAllowedScript(localOutputs[i].scriptPubKey, localOutputs[i].scriptPubKeyLen))
            return false;
        localOutputs[i].address = DBtcAddress::ScriptPubKeyToAddress(rawTx + pos, (DInt32)scriptLen64, false);
        pos += (DInt32)scriptLen64;
        if (outputsOut != NULL) outputsOut[i] = localOutputs[i];
    }
    if (prevValuesSats != NULL && totalIn < totalOut) return false;
    DInt32 txoutsEnd = pos;

    for (DInt32 i = 0; i < nIn; i++)
    {
        if (pos + 1 > rawLen || rawTx[pos] != 0x01) return false;
        pos += 1;

        DUInt64 sigLen64 = 0;
        if (!DecodeCompactSize(rawTx + pos, rawLen - pos, sigLen64, &csLen)) return false;
        pos += csLen;
        if ((sigLen64 != 64 && sigLen64 != 65) || pos + (DInt32)sigLen64 > rawLen) return false;
        const DByte* sig64 = rawTx + pos;
        DByte sighashType = (sigLen64 == 65) ? rawTx[pos + 64] : 0x00;
        if (sigLen64 == 65 && sighashType == 0x00) return false;  // BIP-341: 65 字节签名不得使用 0x00
        pos += (DInt32)sigLen64;

        if (prevValuesSats != NULL)
        {
            DByte sighash[32];
            DUInt32 lockTimePreview = (pos + 4 <= rawLen) ? get_u32_le(rawTx + rawLen - 4) : 0;
            if (!ComputeTaprootSighash(version, localInputs, nIn, i, spentOutputKeyX32, localOutputs, nOut,
                                       lockTimePreview, sighashType, sighash))
            {
                return false;
            }
            if (!SchnorrVerify(spentOutputKeyX32, sighash, sig64)) return false;
        }
    }

    if (pos + 4 != rawLen) return false;
    DUInt32 lockTime = get_u32_le(rawTx + pos);

    DByte baseBuf[8192];
    DInt32 midLen = txoutsEnd - txinsStart;
    if (4 + midLen + 4 > (DInt32)sizeof(baseBuf)) return false;
    put_u32_le(baseBuf, version);
    DStdLib::memcpy(baseBuf + 4, rawTx + txinsStart, (DSizeT)midLen);
    put_u32_le(baseBuf + 4 + midLen, lockTime);
    DInt32 baseLen = 4 + midLen + 4;

    if (txidOut != NULL)
    {
        DByte txidLe[32];
        Hash256(baseBuf, baseLen, txidLe);
        for (DInt32 b = 0; b < 32; b++)
            txidOut[b] = txidLe[31 - b];
    }
    if (vsizeOut != NULL)
    {
        *vsizeOut = (DUInt32)((baseLen * 3 + rawLen + 3) / 4);
    }
    inputCountOut = nIn;
    outputCountOut = nOut;
    return true;
}

DUInt32 DBtcTx::EstimateLegacyP2PKHVSize(DInt32 inputCount, DInt32 outputCount)
{
    if (inputCount < 1) inputCount = 1;
    if (outputCount < 1) outputCount = 1;
    return (DUInt32)(10 + 148 * inputCount + 34 * outputCount);
}

DUInt32 DBtcTx::EstimateNestedP2WPKHVSize(DInt32 inputCount, DInt32 outputCount)
{
    if (inputCount < 1) inputCount = 1;
    if (outputCount < 1) outputCount = 1;
    return (DUInt32)(11 + 91 * inputCount + 32 * outputCount);
}

DBool DBtcTx::ComputeLegacyP2PKHSigHash(DUInt32 version, const DBtcUtxo* inputs, DInt32 inputCount, DInt32 inputIdx,
                                        const DByte* scriptCode, DInt32 scriptCodeLen, const DBtcOutput* outputs,
                                        DInt32 outputCount, DUInt32 lockTime, DByte sighashType, DByte sighashOut[32])
{
    if (!inputs || !outputs || !scriptCode || scriptCodeLen <= 0 || !sighashOut || inputCount <= 0 ||
        inputCount > DBTC_MAX_INPUTS || outputCount <= 0 || outputCount > DBTC_MAX_OUTPUTS || inputIdx < 0 ||
        inputIdx >= inputCount || sighashType != 0x01u)
        return false;

    DByte buf[8192];
    ByteWriter w(buf, (DInt32)sizeof(buf));
    w.PutU32LE(version);
    w.PutCompactSize((DUInt64)inputCount);
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        for (DInt32 b = 0; b < 32; ++b)
            w.PutByte(inputs[i].txid[31 - b]);
        w.PutU32LE(inputs[i].vout);
        if (i == inputIdx)
        {
            w.PutCompactSize((DUInt64)scriptCodeLen);
            w.PutBytes(scriptCode, scriptCodeLen);
        }
        else
        {
            w.PutByte(0x00u);
        }
        w.PutU32LE(inputs[i].sequence);
    }
    w.PutCompactSize((DUInt64)outputCount);
    for (DInt32 i = 0; i < outputCount; ++i)
    {
        DByte spk[DBTC_MAX_SCRIPT_SIZE];
        DInt32 spkLen = 0;
        if (!resolve_output_script(outputs[i], spk, spkLen)) return false;
        w.PutU64LE(outputs[i].valueSats);
        w.PutCompactSize((DUInt64)spkLen);
        w.PutBytes(spk, spkLen);
    }
    w.PutU32LE(lockTime);
    w.PutU32LE((DUInt32)sighashType);
    if (w.overflow) return false;
    Hash256(buf, w.pos, sighashOut);
    return true;
}

DBool DBtcTx::BuildAndSignLegacyP2PKH(const DByte sk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* inputs, DInt32 inputCount,
                                      const DBtcOutput* outputs, DInt32 outputCount, DUInt32 txVersion,
                                      DUInt32 lockTime, DBtcSignedTx& out)
{
    out = DBtcSignedTx();
    if (txVersion == 0u) txVersion = 2u;
    if (!sk || !inputs || !outputs || inputCount <= 0 || inputCount > DBTC_MAX_INPUTS || outputCount <= 0 ||
        outputCount > DBTC_MAX_OUTPUTS)
    {
        out.message = "Invalid Legacy P2PKH parameters";
        return false;
    }
    DByte h160[DBTC_HASH160_SIZE], pub33[DBTC_COMP_PUBKEY_SIZE];
    if (!DBtcAddress::PubKeyHashFromPrivateKey(sk, h160, pub33))
    {
        out.message = "Invalid private key";
        return false;
    }
    DByte scriptCode[25];
    scriptCode[0] = 0x76u;
    scriptCode[1] = 0xA9u;
    scriptCode[2] = 0x14u;
    DStdLib::memcpy(scriptCode + 3, h160, 20);
    scriptCode[23] = 0x88u;
    scriptCode[24] = 0xACu;

    const DUInt64 kMaxBtcSats = 21000000ULL * 100000000ULL;
    DUInt64 totalIn = 0, totalOut = 0;
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        for (DInt32 j = 0; j < i; ++j)
        {
            if (inputs[i].vout == inputs[j].vout &&
                DStdLib::memcmp(inputs[i].txid, inputs[j].txid, DBTC_TXID_SIZE) == 0)
            {
                DSecureZero(h160, sizeof(h160));
                DSecureZero(pub33, sizeof(pub33));
                out.message = "Duplicate input UTXO";
                return false;
            }
        }
        if (inputs[i].valueSats == 0 || inputs[i].valueSats > kMaxBtcSats - totalIn)
        {
            DSecureZero(h160, sizeof(h160));
            DSecureZero(pub33, sizeof(pub33));
            out.message = "Input amount is invalid or overflows";
            return false;
        }
        totalIn += inputs[i].valueSats;
    }

    DByte spks[DBTC_MAX_OUTPUTS][DBTC_MAX_SCRIPT_SIZE];
    DInt32 spkLens[DBTC_MAX_OUTPUTS];
    for (DInt32 i = 0; i < outputCount; ++i)
    {
        if (!resolve_output_script(outputs[i], spks[i], spkLens[i]))
        {
            DSecureZero(h160, sizeof(h160));
            DSecureZero(pub33, sizeof(pub33));
            out.message = "Invalid recipient address";
            return false;
        }
        if ((outputs[i].valueSats == 0 && !_IsZeroSatAllowedScript(spks[i], spkLens[i])) ||
            outputs[i].valueSats > kMaxBtcSats - totalOut)
        {
            DSecureZero(h160, sizeof(h160));
            DSecureZero(pub33, sizeof(pub33));
            out.message = "Output amount is invalid or overflows";
            return false;
        }
        totalOut += outputs[i].valueSats;
    }
    if (totalIn < totalOut)
    {
        DSecureZero(h160, sizeof(h160));
        DSecureZero(pub33, sizeof(pub33));
        out.message = "Total input balance is insufficient to cover outputs";
        return false;
    }

    DByte derSigs[DBTC_MAX_INPUTS][73];
    DInt32 derLens[DBTC_MAX_INPUTS];
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        DByte sighash[32], sig64[64];
        if (!ComputeLegacyP2PKHSigHash(txVersion, inputs, inputCount, i, scriptCode, 25, outputs, outputCount, lockTime,
                                       0x01u, sighash) ||
            !DECP256K1::ECDSA_Sign(sk, sighash, sig64))
        {
            DSecureZero(sighash, sizeof(sighash));
            DSecureZero(sig64, sizeof(sig64));
            DSecureZero(h160, sizeof(h160));
            DSecureZero(pub33, sizeof(pub33));
            out.message = "Legacy P2PKH signing failed";
            return false;
        }
        derLens[i] = EncodeDerSigWithHashType(sig64, 0x01u, derSigs[i]);
        DSecureZero(sighash, sizeof(sighash));
        DSecureZero(sig64, sizeof(sig64));
        if (derLens[i] <= 0) return false;
    }

    ByteWriter w(out.rawBytes, (DInt32)sizeof(out.rawBytes));
    w.PutU32LE(txVersion);
    w.PutCompactSize((DUInt64)inputCount);
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        for (DInt32 b = 0; b < 32; ++b)
            w.PutByte(inputs[i].txid[31 - b]);
        w.PutU32LE(inputs[i].vout);
        const DInt32 ssLen = 1 + derLens[i] + 1 + 33;
        w.PutCompactSize((DUInt64)ssLen);
        w.PutByte((DByte)derLens[i]);
        w.PutBytes(derSigs[i], derLens[i]);
        w.PutByte(33u);
        w.PutBytes(pub33, 33);
        w.PutU32LE(inputs[i].sequence);
    }
    w.PutCompactSize((DUInt64)outputCount);
    for (DInt32 i = 0; i < outputCount; ++i)
    {
        w.PutU64LE(outputs[i].valueSats);
        w.PutCompactSize((DUInt64)spkLens[i]);
        w.PutBytes(spks[i], spkLens[i]);
    }
    w.PutU32LE(lockTime);
    DSecureZero(h160, sizeof(h160));
    DSecureZero(pub33, sizeof(pub33));
    if (w.overflow)
    {
        out.message = "Legacy transaction buffer overflow";
        return false;
    }

    DByte txidLE[32];
    Hash256(out.rawBytes, w.pos, txidLE);
    for (DInt32 b = 0; b < 32; ++b)
        out.txid[b] = txidLE[31 - b];
    out.txidHex = TxidToHex(out.txid);
    out.rawLen = w.pos;
    out.baseLen = w.pos;
    out.vsize = (DUInt32)w.pos;
    out.totalInSats = totalIn;
    out.totalOutSats = totalOut;
    out.feeSats = totalIn - totalOut;
    out.usedInputCount = inputCount;
    out.finalOutputCount = outputCount;
    out.ok = true;
    return true;
}

DBool DBtcTx::BuildAndSignNestedP2WPKH(const DByte sk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* inputs, DInt32 inputCount,
                                       const DBtcOutput* outputs, DInt32 outputCount, DUInt32 txVersion,
                                       DUInt32 lockTime, DBtcSignedTx& out)
{
    out = DBtcSignedTx();
    if (txVersion == 0u) txVersion = 2u;
    if (!sk || !inputs || !outputs || inputCount <= 0 || inputCount > DBTC_MAX_INPUTS || outputCount <= 0 ||
        outputCount > DBTC_MAX_OUTPUTS)
    {
        out.message = "Invalid Nested P2SH-P2WPKH parameters";
        return false;
    }
    DByte h160[DBTC_HASH160_SIZE], pub33[DBTC_COMP_PUBKEY_SIZE];
    if (!DBtcAddress::PubKeyHashFromPrivateKey(sk, h160, pub33))
    {
        out.message = "Invalid private key";
        return false;
    }
    // BIP-49 scriptSig = PUSH22 (0x16) || OP_0 (0x00) || PUSH20 (0x14) || hash160(20) (共 23 字节)
    DByte nestedScriptSig[23];
    nestedScriptSig[0] = 0x16u;
    nestedScriptSig[1] = 0x00u;
    nestedScriptSig[2] = 0x14u;
    DStdLib::memcpy(nestedScriptSig + 3, h160, 20);

    const DUInt64 kMaxBtcSats = 21000000ULL * 100000000ULL;
    DUInt64 totalIn = 0, totalOut = 0;
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        for (DInt32 j = 0; j < i; ++j)
        {
            if (inputs[i].vout == inputs[j].vout &&
                DStdLib::memcmp(inputs[i].txid, inputs[j].txid, DBTC_TXID_SIZE) == 0)
            {
                DSecureZero(h160, sizeof(h160));
                DSecureZero(pub33, sizeof(pub33));
                out.message = "Duplicate input";
                return false;
            }
        }
        if (inputs[i].valueSats == 0 || inputs[i].valueSats > kMaxBtcSats - totalIn) return false;
        totalIn += inputs[i].valueSats;
    }
    DByte spks[DBTC_MAX_OUTPUTS][DBTC_MAX_SCRIPT_SIZE];
    DInt32 spkLens[DBTC_MAX_OUTPUTS];
    for (DInt32 i = 0; i < outputCount; ++i)
    {
        if (!resolve_output_script(outputs[i], spks[i], spkLens[i])) return false;
        if ((outputs[i].valueSats == 0 && !_IsZeroSatAllowedScript(spks[i], spkLens[i])) ||
            outputs[i].valueSats > kMaxBtcSats - totalOut)
            return false;
        totalOut += outputs[i].valueSats;
    }
    if (totalIn < totalOut)
    {
        out.message = "Insufficient input balance";
        return false;
    }

    DByte derSigs[DBTC_MAX_INPUTS][73];
    DInt32 derLens[DBTC_MAX_INPUTS];
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        DByte sighash[32], sig64[64];
        // BIP-143: P2SH-P2WPKH 使用与原生 P2WPKH 完全相同的 sighash 规则!
        if (!ComputeBip143P2WPKHSigHash(txVersion, inputs, inputCount, i, h160, outputs, outputCount, lockTime, 0x01u,
                                        sighash) ||
            !DECP256K1::ECDSA_Sign(sk, sighash, sig64))
        {
            DSecureZero(sighash, sizeof(sighash));
            DSecureZero(sig64, sizeof(sig64));
            DSecureZero(h160, sizeof(h160));
            DSecureZero(pub33, sizeof(pub33));
            out.message = "Nested P2SH-P2WPKH signing failed";
            return false;
        }
        derLens[i] = EncodeDerSigWithHashType(sig64, 0x01u, derSigs[i]);
        DSecureZero(sighash, sizeof(sighash));
        DSecureZero(sig64, sizeof(sig64));
        if (derLens[i] <= 0) return false;
    }

    DByte baseBuf[8192];
    ByteWriter bw(baseBuf, (DInt32)sizeof(baseBuf));
    bw.PutU32LE(txVersion);
    bw.PutCompactSize((DUInt64)inputCount);
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        for (DInt32 b = 0; b < 32; ++b)
            bw.PutByte(inputs[i].txid[31 - b]);
        bw.PutU32LE(inputs[i].vout);
        bw.PutCompactSize(23ULL);
        bw.PutBytes(nestedScriptSig, 23);
        bw.PutU32LE(inputs[i].sequence);
    }
    bw.PutCompactSize((DUInt64)outputCount);
    for (DInt32 i = 0; i < outputCount; ++i)
    {
        bw.PutU64LE(outputs[i].valueSats);
        bw.PutCompactSize((DUInt64)spkLens[i]);
        bw.PutBytes(spks[i], spkLens[i]);
    }
    bw.PutU32LE(lockTime);
    if (bw.overflow) return false;

    DByte txidLE[32];
    Hash256(baseBuf, bw.pos, txidLE);
    for (DInt32 b = 0; b < 32; ++b)
        out.txid[b] = txidLE[31 - b];
    out.txidHex = TxidToHex(out.txid);
    out.baseLen = bw.pos;

    ByteWriter ww(out.rawBytes, (DInt32)sizeof(out.rawBytes));
    ww.PutU32LE(txVersion);
    ww.PutByte(0x00u);
    ww.PutByte(0x01u);
    ww.PutCompactSize((DUInt64)inputCount);
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        for (DInt32 b = 0; b < 32; ++b)
            ww.PutByte(inputs[i].txid[31 - b]);
        ww.PutU32LE(inputs[i].vout);
        ww.PutCompactSize(23ULL);
        ww.PutBytes(nestedScriptSig, 23);
        ww.PutU32LE(inputs[i].sequence);
    }
    ww.PutCompactSize((DUInt64)outputCount);
    for (DInt32 i = 0; i < outputCount; ++i)
    {
        ww.PutU64LE(outputs[i].valueSats);
        ww.PutCompactSize((DUInt64)spkLens[i]);
        ww.PutBytes(spks[i], spkLens[i]);
    }
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        ww.PutByte(0x02u);
        ww.PutCompactSize((DUInt64)derLens[i]);
        ww.PutBytes(derSigs[i], derLens[i]);
        ww.PutCompactSize(33ULL);
        ww.PutBytes(pub33, 33);
    }
    ww.PutU32LE(lockTime);
    DSecureZero(h160, sizeof(h160));
    DSecureZero(pub33, sizeof(pub33));
    if (ww.overflow) return false;

    out.rawLen = ww.pos;
    out.vsize = (DUInt32)((out.baseLen * 3 + out.rawLen + 3) / 4);
    out.totalInSats = totalIn;
    out.totalOutSats = totalOut;
    out.feeSats = totalIn - totalOut;
    out.usedInputCount = inputCount;
    out.finalOutputCount = outputCount;
    out.ok = true;
    return true;
}

static DUInt32 _EstimateVSizeByKind(DBtcInputSpendKind kind, DInt32 inCount, DInt32 outCount, DInt32 extraBytes)
{
    DUInt32 base = 0;
    if (kind == DBTC_SPEND_P2TR)
        base = DBtcTx::EstimateTaprootVSize(inCount, outCount);
    else if (kind == DBTC_SPEND_P2PKH_LEGACY)
        base = DBtcTx::EstimateLegacyP2PKHVSize(inCount, outCount);
    else if (kind == DBTC_SPEND_P2SH_P2WPKH)
        base = DBtcTx::EstimateNestedP2WPKHVSize(inCount, outCount);
    else
        base = DBtcTx::EstimateP2WPKHVSize(inCount, outCount);
    return base + (DUInt32)(extraBytes > 0 ? extraBytes : 0);
}

static DBool _SignByKind(const DByte sk[DBTC_PRIVKEY_SIZE], DBtcInputSpendKind kind, const DBtcUtxo* inputs,
                         DInt32 inputCount, const DBtcOutput* outputs, DInt32 outputCount, DUInt32 txVersion,
                         DUInt32 lockTime, DBtcSignedTx& out)
{
    if (kind == DBTC_SPEND_P2TR)
        return DBtcTx::BuildAndSignTaprootEx(sk, inputs, inputCount, outputs, outputCount, txVersion, lockTime, out);
    if (kind == DBTC_SPEND_P2PKH_LEGACY)
        return DBtcTx::BuildAndSignLegacyP2PKH(sk, inputs, inputCount, outputs, outputCount, txVersion, lockTime, out);
    if (kind == DBTC_SPEND_P2SH_P2WPKH)
        return DBtcTx::BuildAndSignNestedP2WPKH(sk, inputs, inputCount, outputs, outputCount, txVersion, lockTime, out);
    return DBtcTx::BuildAndSignP2WPKHEx(sk, inputs, inputCount, outputs, outputCount, txVersion, lockTime, out);
}

DBool DBtcTx::SelectCoinsAndBuildEx(const DByte sk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* availableUtxos, DInt32 utxoCount,
                                    const DBtcOutput* recipients, DInt32 recipientCount, DUInt64 feeRateSatVb,
                                    DCStr changeAddress, const DBtcBuildOptions& opts, DBtcSignedTx& out)
{
    out = DBtcSignedTx();
    if (!sk || !availableUtxos || utxoCount <= 0)
    {
        out.message = "Missing spendable UTXOs or private key";
        return false;
    }
    if (recipientCount < 0 || recipientCount > DBTC_MAX_OUTPUTS - 3)
    {
        out.message = "Recipient output count out of range";
        return false;
    }
    if (recipientCount == 0 && !opts.hasOpReturn && !opts.appendP2AAnchor)
    {
        out.message = "Specify at least one recipient output or OP_RETURN data";
        return false;
    }
    if (feeRateSatVb == 0) feeRateSatVb = 2ULL;
    if (feeRateSatVb > 1000000ULL)
    {
        out.message = "Fee rate exceeds safety limit (1000000 sat/vB)";
        return false;
    }
    if (opts.hasOpReturn && (opts.opReturnScriptLen < 0 || opts.opReturnScriptLen > DBTC_MAX_SCRIPT_SIZE))
    {
        out.message = "OP_RETURN script length is invalid or exceeds limit";
        return false;
    }

    const DUInt64 kMaxBtcSats = 21000000ULL * 100000000ULL;
    DUInt64 targetSendSats = 0;
    DInt32 extraOutBytes = 0;
    for (DInt32 i = 0; i < recipientCount; ++i)
    {
        const DBool isZeroDataOut =
            (recipients[i].valueSats == 0ULL && recipients[i].scriptPubKeyLen > 0 &&
             (recipients[i].scriptPubKey[0] == 0x6Au ||
              (recipients[i].scriptPubKeyLen == 4 && recipients[i].scriptPubKey[0] == 0x51u &&
               recipients[i].scriptPubKey[1] == 0x02u && recipients[i].scriptPubKey[2] == 0x4Eu &&
               recipients[i].scriptPubKey[3] == 0x73u)));
        if (isZeroDataOut)
        {
            if (recipients[i].scriptPubKeyLen > 21) extraOutBytes += (recipients[i].scriptPubKeyLen - 21);
            continue;
        }
        if (recipients[i].valueSats < DBTC_DUST_THRESHOLD_SATS ||
            recipients[i].valueSats > kMaxBtcSats - targetSendSats)
        {
            out.message = "Recipient amount is below BTC dust threshold (546 sats) or overflows";
            return false;
        }
        targetSendSats += recipients[i].valueSats;
    }

    if (opts.hasOpReturn && opts.opReturnScriptLen > 0) extraOutBytes += 10 + opts.opReturnScriptLen;
    if (opts.appendP2AAnchor) extraOutBytes += 13;

    // 选币 (手动币控 useExactInputs 时全量使用传入 UTXO; 否则按金额从大到小凑齐)
    DBtcUtxo chosen[DBTC_MAX_INPUTS];
    DInt32 chosenCount = 0;
    DUInt64 totalIn = 0;
    const DUInt32 seqVal = opts.enableRbf ? DBTC_DEFAULT_SEQUENCE : 0xFFFFFFFFu;

    if (opts.useExactInputs)
    {
        if (utxoCount > DBTC_MAX_INPUTS)
        {
            out.message = "Selected UTXO count exceeds per-transaction limit (32)";
            return false;
        }
        for (DInt32 i = 0; i < utxoCount; ++i)
        {
            chosen[chosenCount] = availableUtxos[i];
            if (chosen[chosenCount].sequence == DBTC_DEFAULT_SEQUENCE || chosen[chosenCount].sequence == 0xFFFFFFFFu)
                chosen[chosenCount].sequence = seqVal;
            if (availableUtxos[i].valueSats > kMaxBtcSats - totalIn)
            {
                out.message = "Total input amount overflow";
                return false;
            }
            totalIn += availableUtxos[i].valueSats;
            ++chosenCount;
        }
    }
    else
    {
        // 降序拷贝索引后贪心凑足 (兼容所有 4 种输入体积模型与 OP_RETURN/P2A)
        DInt32 order[64];
        DInt32 nPool = (utxoCount > 64) ? 64 : utxoCount;
        for (DInt32 i = 0; i < nPool; ++i)
            order[i] = i;
        for (DInt32 i = 0; i < nPool - 1; ++i)
        {
            for (DInt32 j = i + 1; j < nPool; ++j)
            {
                if (availableUtxos[order[j]].valueSats > availableUtxos[order[i]].valueSats)
                {
                    DInt32 tmp = order[i];
                    order[i] = order[j];
                    order[j] = tmp;
                }
            }
        }
        DInt32 maxTake = (nPool > DBTC_MAX_INPUTS) ? DBTC_MAX_INPUTS : nPool;
        for (DInt32 i = 0; i < maxTake; ++i)
        {
            const DBtcUtxo& u = availableUtxos[order[i]];
            if (u.valueSats == 0 || u.valueSats > kMaxBtcSats - totalIn) continue;
            chosen[chosenCount] = u;
            chosen[chosenCount].sequence = seqVal;
            totalIn += u.valueSats;
            ++chosenCount;

            const DInt32 baseOutCnt = (recipientCount > 0) ? recipientCount : 0;
            const DUInt32 vsNoChg = _EstimateVSizeByKind(opts.spendKind, chosenCount, baseOutCnt, extraOutBytes);
            const DUInt64 feeNoChg = (DUInt64)vsNoChg * feeRateSatVb;
            const DUInt32 vsWithChg = _EstimateVSizeByKind(opts.spendKind, chosenCount, baseOutCnt + 1, extraOutBytes);
            const DUInt64 feeWithChg = (DUInt64)vsWithChg * feeRateSatVb;
            if (totalIn >= targetSendSats + feeWithChg || (recipientCount > 0 && totalIn >= targetSendSats + feeNoChg))
                break;
        }
    }

    if (chosenCount <= 0)
    {
        out.message = "No spendable UTXOs available";
        return false;
    }

    const DInt32 baseOutCnt = recipientCount;
    const DUInt32 vsNoChg = _EstimateVSizeByKind(opts.spendKind, chosenCount, baseOutCnt, extraOutBytes);
    const DUInt32 vsWithChg = _EstimateVSizeByKind(opts.spendKind, chosenCount, baseOutCnt + 1, extraOutBytes);
    if ((DUInt64)vsNoChg > ~0ULL / feeRateSatVb || (DUInt64)vsWithChg > ~0ULL / feeRateSatVb)
    {
        out.message = "Miner fee calculation overflow";
        return false;
    }
    const DUInt64 feeNoChg = (DUInt64)vsNoChg * feeRateSatVb;
    const DUInt64 feeWithChg = (DUInt64)vsWithChg * feeRateSatVb;

    if (feeNoChg > ~0ULL - targetSendSats || totalIn < targetSendSats + feeNoChg)
    {
        out.message = "Selected UTXO balance is insufficient to cover amount and miner fee";
        return false;
    }

    DBtcOutput finalOuts[DBTC_MAX_OUTPUTS];
    DInt32 finalOutCount = 0;
    for (DInt32 i = 0; i < recipientCount; ++i)
        finalOuts[finalOutCount++] = recipients[i];

    DUInt64 changeSats = 0;
    if (changeAddress && changeAddress[0] && feeWithChg <= ~0ULL - targetSendSats &&
        targetSendSats + feeWithChg <= ~0ULL - DBTC_DUST_THRESHOLD_SATS &&
        totalIn >= targetSendSats + feeWithChg + DBTC_DUST_THRESHOLD_SATS && finalOutCount < DBTC_MAX_OUTPUTS)
    {
        changeSats = totalIn - targetSendSats - feeWithChg;
        DBtcOutput chg;
        chg.address = changeAddress;
        chg.valueSats = changeSats;
        finalOuts[finalOutCount++] = chg;
    }
    if (opts.hasOpReturn && opts.opReturnScriptLen > 0)
    {
        if (finalOutCount >= DBTC_MAX_OUTPUTS)
        {
            out.message = "Transaction output count exceeds limit";
            return false;
        }
        DBtcOutput opo;
        opo.valueSats = 0ULL;
        DStdLib::memcpy(opo.scriptPubKey, opts.opReturnScript, (DSizeT)opts.opReturnScriptLen);
        opo.scriptPubKeyLen = opts.opReturnScriptLen;
        finalOuts[finalOutCount++] = opo;
    }
    if (opts.appendP2AAnchor)
    {
        if (finalOutCount >= DBTC_MAX_OUTPUTS)
        {
            out.message = "Transaction output count exceeds limit";
            return false;
        }
        DBtcOutput p2a;
        p2a.valueSats = 0ULL;
        DBtcAddress::BuildP2AScript(p2a.scriptPubKey, &p2a.scriptPubKeyLen);
        finalOuts[finalOutCount++] = p2a;
    }
    if (finalOutCount == 0)
    {
        out.message = "Balance is insufficient to create a valid output (below dust threshold after fee)";
        return false;
    }

    const DUInt32 useVer = opts.txVersion > 0 ? opts.txVersion : (opts.appendP2AAnchor ? 3u : 2u);
    if (!_SignByKind(sk, opts.spendKind, chosen, chosenCount, finalOuts, finalOutCount, useVer, opts.lockTime, out))
        return false;
    out.changeSats = changeSats;
    return true;
}

DBool DBtcTx::BuildRbfReplacement(const DByte sk[DBTC_PRIVKEY_SIZE], DBtcInputSpendKind spendKind,
                                  const DBtcUtxo* origInputs, DInt32 origInputCount, const DBtcOutput* recipients,
                                  DInt32 recipientCount, DUInt64 newFeeRateSatVb, DUInt64 prevFeeSats,
                                  DCStr changeAddress, DBool cancelToSelf, DBtcSignedTx& out, DUInt32 lockTime)
{
    out = DBtcSignedTx();
    if (!sk || !origInputs || origInputCount <= 0 || origInputCount > DBTC_MAX_INPUTS || !changeAddress ||
        !changeAddress[0])
    {
        out.message = "Incomplete RBF parameters";
        return false;
    }
    if (newFeeRateSatVb > 1000000ULL)
    {
        out.message = "RBF fee rate exceeds safety limit (1000000 sat/vB)";
        return false;
    }
    if (!cancelToSelf && (!recipients || recipientCount <= 0 || recipientCount >= DBTC_MAX_OUTPUTS))
    {
        out.message = "Missing original RBF recipient list or output count out of range";
        return false;
    }

    DUInt64 totalIn = 0;
    DBtcUtxo rbfInputs[DBTC_MAX_INPUTS];
    for (DInt32 i = 0; i < origInputCount; ++i)
    {
        if (origInputs[i].valueSats > ~0ULL - totalIn)
        {
            out.message = "RBF total input amount overflow";
            return false;
        }
        rbfInputs[i] = origInputs[i];
        rbfInputs[i].sequence = DBTC_DEFAULT_SEQUENCE;  // 保持支持后续再次 RBF
        totalIn += origInputs[i].valueSats;
    }

    const DInt32 targetOutCount = cancelToSelf ? 1 : (recipientCount + 1);
    const DUInt32 estVSize = _EstimateVSizeByKind(spendKind, origInputCount, targetOutCount, 0);
    // BIP-125 Rule 4: 新矿工费须严格高于旧矿工费 + 至少 1 sat/vB 增量中继费
    if ((DUInt64)estVSize > ~0ULL - prevFeeSats)
    {
        out.message = "RBF minimum fee calculation overflow";
        return false;
    }
    const DUInt64 minBip125Fee = prevFeeSats + (DUInt64)estVSize;
    const DUInt64 effRate = (newFeeRateSatVb > 0ULL) ? newFeeRateSatVb : 2ULL;
    if ((DUInt64)estVSize > ~0ULL / effRate)
    {
        out.message = "RBF target fee calculation overflow";
        return false;
    }
    DUInt64 targetFee = (DUInt64)estVSize * effRate;
    if (targetFee < minBip125Fee) targetFee = minBip125Fee;

    DBtcOutput finalOuts[DBTC_MAX_OUTPUTS];
    DInt32 finalOutCount = 0;
    DUInt64 changeSats = 0;
    if (cancelToSelf)
    {
        if (targetFee > ~0ULL - DBTC_DUST_THRESHOLD_SATS || totalIn <= targetFee + DBTC_DUST_THRESHOLD_SATS)
        {
            out.message = "Original input balance is insufficient to pay the new fee for RBF cancellation";
            return false;
        }
        changeSats = totalIn - targetFee;
        DBtcOutput selfOut;
        selfOut.address = changeAddress;
        selfOut.valueSats = changeSats;
        finalOuts[finalOutCount++] = selfOut;
    }
    else
    {
        DUInt64 sumRecip = 0;
        for (DInt32 i = 0; i < recipientCount; ++i)
        {
            if (recipients[i].valueSats > ~0ULL - sumRecip)
            {
                out.message = "RBF total recipient amount overflow";
                return false;
            }
            sumRecip += recipients[i].valueSats;
            finalOuts[finalOutCount++] = recipients[i];
        }
        if (targetFee > ~0ULL - sumRecip || totalIn < sumRecip + targetFee)
        {
            out.message = "Change is insufficient to cover the RBF fee bump (use RBF cancel-to-self or wait for confirmation)";
            return false;
        }
        const DUInt64 rem = totalIn - sumRecip - targetFee;
        if (rem >= DBTC_DUST_THRESHOLD_SATS)
        {
            changeSats = rem;
            DBtcOutput chg;
            chg.address = changeAddress;
            chg.valueSats = changeSats;
            finalOuts[finalOutCount++] = chg;
        }
    }

    if (!_SignByKind(sk, spendKind, rbfInputs, origInputCount, finalOuts, finalOutCount, 2u, lockTime, out))
        return false;
    out.changeSats = changeSats;
    return true;
}

DBool DBtcTx::BuildCpfpChild(const DByte sk[DBTC_PRIVKEY_SIZE], DBtcInputSpendKind spendKind,
                             const DBtcUtxo& unconfirmedParentOut, DUInt32 parentVSize, DUInt64 parentFeeSats,
                             DUInt64 targetPackageFeeRateSatVb, DCStr sweepToAddress, DBtcSignedTx& out)
{
    out = DBtcSignedTx();
    if (!sk || !sweepToAddress || !sweepToAddress[0] || unconfirmedParentOut.valueSats < DBTC_DUST_THRESHOLD_SATS ||
        targetPackageFeeRateSatVb == 0ULL || targetPackageFeeRateSatVb > 1000000ULL)
    {
        out.message = "Invalid CPFP acceleration parameters or fee rate exceeds safety limit (1000000 sat/vB)";
        return false;
    }
    const DUInt32 childVSize = _EstimateVSizeByKind(spendKind, 1, 1, 0);
    const DUInt64 pkgVSize = (DUInt64)parentVSize + (DUInt64)childVSize;
    if (pkgVSize > ~0ULL / targetPackageFeeRateSatVb)
    {
        out.message = "CPFP package fee calculation overflow";
        return false;
    }
    const DUInt64 neededTotalFee = pkgVSize * targetPackageFeeRateSatVb;
    DUInt64 childFee = (neededTotalFee > parentFeeSats) ? (neededTotalFee - parentFeeSats) : 0ULL;
    const DUInt64 minChildFee = (DUInt64)childVSize * targetPackageFeeRateSatVb;
    if (childFee < minChildFee) childFee = minChildFee;

    if (childFee > ~0ULL - DBTC_DUST_THRESHOLD_SATS ||
        unconfirmedParentOut.valueSats <= childFee + DBTC_DUST_THRESHOLD_SATS)
    {
        out.message = "Unconfirmed parent output value is insufficient to cover the CPFP package fee";
        return false;
    }

    DBtcUtxo inp = unconfirmedParentOut;
    inp.sequence = DBTC_DEFAULT_SEQUENCE;
    DBtcOutput sweep;
    sweep.address = sweepToAddress;
    sweep.valueSats = unconfirmedParentOut.valueSats - childFee;

    if (!_SignByKind(sk, spendKind, &inp, 1, &sweep, 1, 2u, 0u, out)) return false;
    out.changeSats = sweep.valueSats;
    return true;
}

DBool DBtcTx::ComputeTaprootSighashMulti(DUInt32 version, const DBtcUtxo* inputs,
                                         const DByte (*inputSpks)[DBTC_MAX_SCRIPT_SIZE], const DInt32* inputSpkLens,
                                         DInt32 inputCount, DInt32 inputIdx, const DBtcOutput* outputs,
                                         DInt32 outputCount, DUInt32 lockTime, DByte sighashType, DByte sighashOut[32])
{
    if (!inputs || !inputSpks || !inputSpkLens || !outputs || !sighashOut) return false;
    if (inputCount <= 0 || inputCount > DBTC_MAX_INPUTS || inputIdx < 0 || inputIdx >= inputCount) return false;
    if (outputCount <= 0 || outputCount > DBTC_MAX_OUTPUTS) return false;

    const DByte baseType = (DByte)(sighashType & 0x03u);
    const DBool anyoneCanPay = (sighashType & 0x80u) != 0;
    if ((sighashType & 0x7Cu) != 0) return false;
    if (sighashType != 0x00 && baseType == 0x00) return false;

    DByte shaPrevouts[32] = {};
    DByte shaAmounts[32] = {};
    DByte shaScriptPubKeys[32] = {};
    DByte shaSequences[32] = {};

    if (!anyoneCanPay)
    {
        DByte prevoutsBuf[DBTC_MAX_INPUTS * 36] = {};
        DByte amountsBuf[DBTC_MAX_INPUTS * 8] = {};
        DByte spksBuf[DBTC_MAX_INPUTS * (9 + DBTC_MAX_SCRIPT_SIZE)] = {};
        DInt32 spksPos = 0;
        DByte seqBuf[DBTC_MAX_INPUTS * 4] = {};

        for (DInt32 i = 0; i < inputCount; ++i)
        {
            if (inputSpkLens[i] <= 0 || inputSpkLens[i] > DBTC_MAX_SCRIPT_SIZE) return false;
            DByte* p = prevoutsBuf + i * 36;
            for (DInt32 b = 0; b < 32; ++b)
                p[b] = inputs[i].txid[31 - b];
            put_u32_le(p + 32, inputs[i].vout);
            put_u64_le(amountsBuf + i * 8, inputs[i].valueSats);

            DByte cs[9];
            const DInt32 csN = EncodeCompactSize((DUInt64)inputSpkLens[i], cs, 9);
            if (csN <= 0 || spksPos + csN + inputSpkLens[i] > (DInt32)sizeof(spksBuf)) return false;
            DStdLib::memcpy(spksBuf + spksPos, cs, (DSizeT)csN);
            spksPos += csN;
            DStdLib::memcpy(spksBuf + spksPos, inputSpks[i], (DSizeT)inputSpkLens[i]);
            spksPos += inputSpkLens[i];

            put_u32_le(seqBuf + i * 4, inputs[i].sequence);
        }
        DDigest::SHA256Span(prevoutsBuf, (DSizeT)(inputCount * 36), shaPrevouts);
        DDigest::SHA256Span(amountsBuf, (DSizeT)(inputCount * 8), shaAmounts);
        DDigest::SHA256Span(spksBuf, (DSizeT)spksPos, shaScriptPubKeys);
        DDigest::SHA256Span(seqBuf, (DSizeT)(inputCount * 4), shaSequences);
    }

    DByte outputsBuf[DBTC_MAX_OUTPUTS * (8 + 9 + DBTC_MAX_SCRIPT_SIZE)] = {};
    DInt32 outputsPos = 0;
    DByte singleBuf[8 + 9 + DBTC_MAX_SCRIPT_SIZE] = {};
    DInt32 singleLen = 0;
    for (DInt32 i = 0; i < outputCount; ++i)
    {
        DByte script[DBTC_MAX_SCRIPT_SIZE];
        DInt32 scriptLen = 0;
        if (!resolve_output_script(outputs[i], script, scriptLen)) return false;
        if (outputs[i].valueSats == 0 && !_IsZeroSatAllowedScript(script, scriptLen)) return false;
        DByte cs[9];
        const DInt32 csN = EncodeCompactSize((DUInt64)scriptLen, cs, 9);
        if (csN <= 0 || outputsPos + 8 + csN + scriptLen > (DInt32)sizeof(outputsBuf)) return false;
        put_u64_le(outputsBuf + outputsPos, outputs[i].valueSats);
        outputsPos += 8;
        DStdLib::memcpy(outputsBuf + outputsPos, cs, (DSizeT)csN);
        outputsPos += csN;
        DStdLib::memcpy(outputsBuf + outputsPos, script, (DSizeT)scriptLen);
        outputsPos += scriptLen;
        if (i == inputIdx)
        {
            put_u64_le(singleBuf, outputs[i].valueSats);
            DStdLib::memcpy(singleBuf + 8, cs, (DSizeT)csN);
            DStdLib::memcpy(singleBuf + 8 + csN, script, (DSizeT)scriptLen);
            singleLen = 8 + csN + scriptLen;
        }
    }

    DByte shaOutputs[32] = {};
    if (baseType != 0x02u && baseType != 0x03u)
    {
        DDigest::SHA256Span(outputsBuf, (DSizeT)outputsPos, shaOutputs);
    }
    else if (baseType == 0x03u)
    {
        if (inputIdx >= outputCount) return false;
        DDigest::SHA256Span(singleBuf, (DSizeT)singleLen, shaOutputs);
    }

    DByte preimage[320] = {};
    DInt32 pos = 0;
    preimage[pos++] = 0x00;  // epoch 0
    preimage[pos++] = sighashType;
    put_u32_le(preimage + pos, version);
    pos += 4;
    put_u32_le(preimage + pos, lockTime);
    pos += 4;
    if (!anyoneCanPay)
    {
        DStdLib::memcpy(preimage + pos, shaPrevouts, 32);
        pos += 32;
        DStdLib::memcpy(preimage + pos, shaAmounts, 32);
        pos += 32;
        DStdLib::memcpy(preimage + pos, shaScriptPubKeys, 32);
        pos += 32;
        DStdLib::memcpy(preimage + pos, shaSequences, 32);
        pos += 32;
    }
    if (baseType != 0x02u && baseType != 0x03u)
    {
        DStdLib::memcpy(preimage + pos, shaOutputs, 32);
        pos += 32;
    }
    preimage[pos++] = 0x00;  // spend_type = 0 (key-path, no annex)
    if (anyoneCanPay)
    {
        if (inputSpkLens[inputIdx] <= 0 || inputSpkLens[inputIdx] > DBTC_MAX_SCRIPT_SIZE) return false;
        for (DInt32 b = 0; b < 32; ++b)
            preimage[pos + b] = inputs[inputIdx].txid[31 - b];
        pos += 32;
        put_u32_le(preimage + pos, inputs[inputIdx].vout);
        pos += 4;
        put_u64_le(preimage + pos, inputs[inputIdx].valueSats);
        pos += 8;
        DByte cs[9];
        const DInt32 csN = EncodeCompactSize((DUInt64)inputSpkLens[inputIdx], cs, 9);
        if (csN <= 0 || pos + csN + inputSpkLens[inputIdx] + 4 > (DInt32)sizeof(preimage)) return false;
        DStdLib::memcpy(preimage + pos, cs, (DSizeT)csN);
        pos += csN;
        DStdLib::memcpy(preimage + pos, inputSpks[inputIdx], (DSizeT)inputSpkLens[inputIdx]);
        pos += inputSpkLens[inputIdx];
        put_u32_le(preimage + pos, inputs[inputIdx].sequence);
        pos += 4;
    }
    else
    {
        put_u32_le(preimage + pos, (DUInt32)inputIdx);
        pos += 4;
    }
    if (baseType == 0x03u)
    {
        DStdLib::memcpy(preimage + pos, shaOutputs, 32);
        pos += 32;
    }

    TaggedHash("TapSighash", preimage, pos, sighashOut);
    return true;
}

static DUInt32 _PerInputVBytes(DBtcInputSpendKind kind)
{
    if (kind == DBTC_SPEND_P2TR) return 58U;
    if (kind == DBTC_SPEND_P2SH_P2WPKH) return 91U;
    if (kind == DBTC_SPEND_P2PKH_LEGACY) return 148U;
    return 68U;
}

DBool DBtcTx::BuildAndSignMultiKey(const DBtcUtxo* inputs, const DBtcInputSpendKind* inputKinds,
                                   const DByte (*inputPrivKeys)[DBTC_PRIVKEY_SIZE], DInt32 inputCount,
                                   const DBtcOutput* outputs, DInt32 outputCount, DUInt32 txVersion, DUInt32 lockTime,
                                   DBtcSignedTx& out)
{
    out = DBtcSignedTx();
    if (txVersion == 0u) txVersion = 2u;
    if (!inputs || !inputKinds || !inputPrivKeys || !outputs || inputCount <= 0 || inputCount > DBTC_MAX_INPUTS ||
        outputCount <= 0 || outputCount > DBTC_MAX_OUTPUTS)
    {
        out.message = "Invalid multi-key transaction parameters";
        return false;
    }

    const DUInt64 kMaxBtcSats = 21000000ULL * 100000000ULL;
    DUInt64 totalIn = 0;
    DBool hasAnySegwit = false;

    DByte inputSpks[DBTC_MAX_INPUTS][DBTC_MAX_SCRIPT_SIZE];
    DInt32 inputSpkLens[DBTC_MAX_INPUTS];
    DByte inputH160[DBTC_MAX_INPUTS][20];
    DByte inputPub33[DBTC_MAX_INPUTS][33];
    DByte inputPub65[DBTC_MAX_INPUTS][65];
    DByte inputTweakedSk[DBTC_MAX_INPUTS][32];
    DStdLib::memset(inputSpks, 0, sizeof(inputSpks));
    DStdLib::memset(inputSpkLens, 0, sizeof(inputSpkLens));
    DStdLib::memset(inputH160, 0, sizeof(inputH160));
    DStdLib::memset(inputPub33, 0, sizeof(inputPub33));
    DStdLib::memset(inputPub65, 0, sizeof(inputPub65));
    DStdLib::memset(inputTweakedSk, 0, sizeof(inputTweakedSk));

    DBool prepOk = true;
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        for (DInt32 j = 0; j < i; ++j)
        {
            if (inputs[i].vout == inputs[j].vout &&
                DStdLib::memcmp(inputs[i].txid, inputs[j].txid, DBTC_TXID_SIZE) == 0)
            {
                out.message = "Duplicate input UTXO";
                prepOk = false;
                break;
            }
        }
        if (!prepOk) break;
        if (inputs[i].valueSats == 0 || inputs[i].valueSats > kMaxBtcSats - totalIn)
        {
            out.message = "Input amount is invalid or overflows";
            prepOk = false;
            break;
        }
        totalIn += inputs[i].valueSats;

        if (inputKinds[i] == DBTC_SPEND_P2PKH_UNCOMPRESSED)
        {
            DByte pub64[DECP256K1_PUBKEY_SIZE];
            if (!DECP256K1::DerivePublicKey(inputPrivKeys[i], pub64) ||
                !DECP256K1::EncodeSEC1Uncompressed(pub64, inputPub65[i]))
            {
                DSecureZero(pub64, sizeof(pub64));
                out.message = "Invalid uncompressed input private key";
                prepOk = false;
                break;
            }
            DSecureZero(pub64, sizeof(pub64));
            DRIPEMD160::Hash160(inputPub65[i], 65, inputH160[i]);
            inputSpks[i][0] = 0x76u;
            inputSpks[i][1] = 0xA9u;
            inputSpks[i][2] = 0x14u;
            DStdLib::memcpy(inputSpks[i] + 3, inputH160[i], 20);
            inputSpks[i][23] = 0x88u;
            inputSpks[i][24] = 0xACu;
            inputSpkLens[i] = 25;
            continue;
        }

        if (!DBtcAddress::PubKeyHashFromPrivateKey(inputPrivKeys[i], inputH160[i], inputPub33[i]))
        {
            out.message = "Invalid input private key";
            prepOk = false;
            break;
        }

        if (inputKinds[i] == DBTC_SPEND_P2TR)
        {
            hasAnySegwit = true;
            DByte twkX[32];
            if (!DeriveTaprootOutputKey(inputPrivKeys[i], inputTweakedSk[i], twkX, NULL))
            {
                out.message = "Taproot input private key tweak failed";
                prepOk = false;
                break;
            }
            inputSpks[i][0] = 0x51u;
            inputSpks[i][1] = 0x20u;
            DStdLib::memcpy(inputSpks[i] + 2, twkX, 32);
            inputSpkLens[i] = 34;
        }
        else if (inputKinds[i] == DBTC_SPEND_P2SH_P2WPKH)
        {
            hasAnySegwit = true;
            DByte redeem[22];
            redeem[0] = 0x00u;
            redeem[1] = 0x14u;
            DStdLib::memcpy(redeem + 2, inputH160[i], 20);
            DByte sh[20];
            DRIPEMD160::Hash160(redeem, 22, sh);
            inputSpks[i][0] = 0xA9u;
            inputSpks[i][1] = 0x14u;
            DStdLib::memcpy(inputSpks[i] + 2, sh, 20);
            inputSpks[i][22] = 0x87u;
            inputSpkLens[i] = 23;
        }
        else if (inputKinds[i] == DBTC_SPEND_P2PKH_LEGACY)
        {
            inputSpks[i][0] = 0x76u;
            inputSpks[i][1] = 0xA9u;
            inputSpks[i][2] = 0x14u;
            DStdLib::memcpy(inputSpks[i] + 3, inputH160[i], 20);
            inputSpks[i][23] = 0x88u;
            inputSpks[i][24] = 0xACu;
            inputSpkLens[i] = 25;
        }
        else
        {
            hasAnySegwit = true;
            inputSpks[i][0] = 0x00u;
            inputSpks[i][1] = 0x14u;
            DStdLib::memcpy(inputSpks[i] + 2, inputH160[i], 20);
            inputSpkLens[i] = 22;
        }
    }

    DByte outSpks[DBTC_MAX_OUTPUTS][DBTC_MAX_SCRIPT_SIZE];
    DInt32 outSpkLens[DBTC_MAX_OUTPUTS];
    DUInt64 totalOut = 0;
    if (prepOk)
    {
        for (DInt32 i = 0; i < outputCount; ++i)
        {
            if (!resolve_output_script(outputs[i], outSpks[i], outSpkLens[i]))
            {
                out.message = "Invalid recipient address";
                prepOk = false;
                break;
            }
            if ((outputs[i].valueSats == 0 && !_IsZeroSatAllowedScript(outSpks[i], outSpkLens[i])) ||
                outputs[i].valueSats > kMaxBtcSats - totalOut)
            {
                out.message = "Output amount is invalid or overflows";
                prepOk = false;
                break;
            }
            totalOut += outputs[i].valueSats;
        }
        if (prepOk && totalIn < totalOut)
        {
            out.message = "Total input balance is insufficient to cover outputs";
            prepOk = false;
        }
    }

    DByte derSigs[DBTC_MAX_INPUTS][73];
    DInt32 derLens[DBTC_MAX_INPUTS];
    DByte schnorrSigs[DBTC_MAX_INPUTS][64];
    DStdLib::memset(derSigs, 0, sizeof(derSigs));
    DStdLib::memset(derLens, 0, sizeof(derLens));
    DStdLib::memset(schnorrSigs, 0, sizeof(schnorrSigs));

    if (prepOk)
    {
        for (DInt32 i = 0; i < inputCount; ++i)
        {
            DByte sighash[32];
            if (inputKinds[i] == DBTC_SPEND_P2TR)
            {
                if (!ComputeTaprootSighashMulti(txVersion, inputs, inputSpks, inputSpkLens, inputCount, i, outputs,
                                                outputCount, lockTime, 0x00, sighash) ||
                    !SchnorrSign(inputTweakedSk[i], sighash, NULL, schnorrSigs[i]))
                {
                    DSecureZero(sighash, sizeof(sighash));
                    out.message = "Multi-address Taproot input signing failed";
                    prepOk = false;
                    break;
                }
            }
            else if (inputKinds[i] == DBTC_SPEND_P2PKH_LEGACY || inputKinds[i] == DBTC_SPEND_P2PKH_UNCOMPRESSED)
            {
                DByte sig64[64];
                if (!ComputeLegacyP2PKHSigHash(txVersion, inputs, inputCount, i, inputSpks[i], 25, outputs, outputCount,
                                               lockTime, 0x01u, sighash) ||
                    !DECP256K1::ECDSA_Sign(inputPrivKeys[i], sighash, sig64))
                {
                    DSecureZero(sighash, sizeof(sighash));
                    DSecureZero(sig64, sizeof(sig64));
                    out.message = "Multi-address Legacy input signing failed";
                    prepOk = false;
                    break;
                }
                derLens[i] = EncodeDerSigWithHashType(sig64, 0x01u, derSigs[i]);
                DSecureZero(sig64, sizeof(sig64));
                if (derLens[i] <= 0)
                {
                    DSecureZero(sighash, sizeof(sighash));
                    prepOk = false;
                    break;
                }
            }
            else
            {
                DByte sig64[64];
                if (!ComputeBip143P2WPKHSigHash(txVersion, inputs, inputCount, i, inputH160[i], outputs, outputCount,
                                                lockTime, 0x01u, sighash) ||
                    !DECP256K1::ECDSA_Sign(inputPrivKeys[i], sighash, sig64))
                {
                    DSecureZero(sighash, sizeof(sighash));
                    DSecureZero(sig64, sizeof(sig64));
                    out.message = "Multi-address SegWit input signing failed";
                    prepOk = false;
                    break;
                }
                derLens[i] = EncodeDerSigWithHashType(sig64, 0x01u, derSigs[i]);
                DSecureZero(sig64, sizeof(sig64));
                if (derLens[i] <= 0)
                {
                    DSecureZero(sighash, sizeof(sighash));
                    prepOk = false;
                    break;
                }
            }
            DSecureZero(sighash, sizeof(sighash));
        }
    }

    DSecureZero(inputTweakedSk, sizeof(inputTweakedSk));
    if (!prepOk)
    {
        DSecureZero(inputH160, sizeof(inputH160));
        DSecureZero(inputPub33, sizeof(inputPub33));
        DSecureZero(inputPub65, sizeof(inputPub65));
        return false;
    }

    // 1. 构造不含 Witness 的 Base Transaction (用于计算规范 txid 与 baseLen)
    DByte baseBuf[8192];
    ByteWriter bw(baseBuf, (DInt32)sizeof(baseBuf));
    bw.PutU32LE(txVersion);
    bw.PutCompactSize((DUInt64)inputCount);
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        for (DInt32 b = 0; b < 32; ++b)
            bw.PutByte(inputs[i].txid[31 - b]);
        bw.PutU32LE(inputs[i].vout);
        if (inputKinds[i] == DBTC_SPEND_P2PKH_LEGACY)
        {
            const DInt32 ssLen = 1 + derLens[i] + 1 + 33;
            bw.PutCompactSize((DUInt64)ssLen);
            bw.PutByte((DByte)derLens[i]);
            bw.PutBytes(derSigs[i], derLens[i]);
            bw.PutByte(33u);
            bw.PutBytes(inputPub33[i], 33);
        }
        else if (inputKinds[i] == DBTC_SPEND_P2PKH_UNCOMPRESSED)
        {
            const DInt32 ssLen = 1 + derLens[i] + 1 + 65;
            bw.PutCompactSize((DUInt64)ssLen);
            bw.PutByte((DByte)derLens[i]);
            bw.PutBytes(derSigs[i], derLens[i]);
            bw.PutByte(65u);
            bw.PutBytes(inputPub65[i], 65);
        }
        else if (inputKinds[i] == DBTC_SPEND_P2SH_P2WPKH)
        {
            DByte nestedSS[23];
            nestedSS[0] = 0x16u;
            nestedSS[1] = 0x00u;
            nestedSS[2] = 0x14u;
            DStdLib::memcpy(nestedSS + 3, inputH160[i], 20);
            bw.PutCompactSize(23ULL);
            bw.PutBytes(nestedSS, 23);
        }
        else
        {
            bw.PutByte(0x00u);
        }
        bw.PutU32LE(inputs[i].sequence);
    }
    bw.PutCompactSize((DUInt64)outputCount);
    for (DInt32 i = 0; i < outputCount; ++i)
    {
        bw.PutU64LE(outputs[i].valueSats);
        bw.PutCompactSize((DUInt64)outSpkLens[i]);
        bw.PutBytes(outSpks[i], outSpkLens[i]);
    }
    bw.PutU32LE(lockTime);
    if (bw.overflow)
    {
        DSecureZero(inputH160, sizeof(inputH160));
        DSecureZero(inputPub33, sizeof(inputPub33));
        DSecureZero(inputPub65, sizeof(inputPub65));
        out.message = "Base transaction serialization buffer overflow";
        return false;
    }

    DByte txidLE[32];
    Hash256(baseBuf, bw.pos, txidLE);
    for (DInt32 b = 0; b < 32; ++b)
        out.txid[b] = txidLE[31 - b];
    out.txidHex = TxidToHex(out.txid);
    out.baseLen = bw.pos;

    if (!hasAnySegwit)
    {
        if (bw.pos > (DInt32)sizeof(out.rawBytes))
        {
            DSecureZero(inputH160, sizeof(inputH160));
            DSecureZero(inputPub33, sizeof(inputPub33));
            DSecureZero(inputPub65, sizeof(inputPub65));
            return false;
        }
        DStdLib::memcpy(out.rawBytes, baseBuf, (DSizeT)bw.pos);
        out.rawLen = bw.pos;
        out.vsize = (DUInt32)bw.pos;
    }
    else
    {
        ByteWriter ww(out.rawBytes, (DInt32)sizeof(out.rawBytes));
        ww.PutU32LE(txVersion);
        ww.PutByte(0x00u);
        ww.PutByte(0x01u);
        ww.PutCompactSize((DUInt64)inputCount);
        for (DInt32 i = 0; i < inputCount; ++i)
        {
            for (DInt32 b = 0; b < 32; ++b)
                ww.PutByte(inputs[i].txid[31 - b]);
            ww.PutU32LE(inputs[i].vout);
            if (inputKinds[i] == DBTC_SPEND_P2PKH_LEGACY)
            {
                const DInt32 ssLen = 1 + derLens[i] + 1 + 33;
                ww.PutCompactSize((DUInt64)ssLen);
                ww.PutByte((DByte)derLens[i]);
                ww.PutBytes(derSigs[i], derLens[i]);
                ww.PutByte(33u);
                ww.PutBytes(inputPub33[i], 33);
            }
            else if (inputKinds[i] == DBTC_SPEND_P2PKH_UNCOMPRESSED)
            {
                const DInt32 ssLen = 1 + derLens[i] + 1 + 65;
                ww.PutCompactSize((DUInt64)ssLen);
                ww.PutByte((DByte)derLens[i]);
                ww.PutBytes(derSigs[i], derLens[i]);
                ww.PutByte(65u);
                ww.PutBytes(inputPub65[i], 65);
            }
            else if (inputKinds[i] == DBTC_SPEND_P2SH_P2WPKH)
            {
                DByte nestedSS[23];
                nestedSS[0] = 0x16u;
                nestedSS[1] = 0x00u;
                nestedSS[2] = 0x14u;
                DStdLib::memcpy(nestedSS + 3, inputH160[i], 20);
                ww.PutCompactSize(23ULL);
                ww.PutBytes(nestedSS, 23);
            }
            else
            {
                ww.PutByte(0x00u);
            }
            ww.PutU32LE(inputs[i].sequence);
        }
        ww.PutCompactSize((DUInt64)outputCount);
        for (DInt32 i = 0; i < outputCount; ++i)
        {
            ww.PutU64LE(outputs[i].valueSats);
            ww.PutCompactSize((DUInt64)outSpkLens[i]);
            ww.PutBytes(outSpks[i], outSpkLens[i]);
        }
        for (DInt32 i = 0; i < inputCount; ++i)
        {
            if (inputKinds[i] == DBTC_SPEND_P2TR)
            {
                ww.PutByte(0x01u);
                ww.PutCompactSize(64ULL);
                ww.PutBytes(schnorrSigs[i], 64);
            }
            else if (inputKinds[i] == DBTC_SPEND_P2PKH_LEGACY || inputKinds[i] == DBTC_SPEND_P2PKH_UNCOMPRESSED)
            {
                ww.PutByte(0x00u);  // BIP-141: Legacy 输入在混合见证交易中 witness 栈为 0 项
            }
            else
            {
                ww.PutByte(0x02u);
                ww.PutCompactSize((DUInt64)derLens[i]);
                ww.PutBytes(derSigs[i], derLens[i]);
                ww.PutCompactSize(33ULL);
                ww.PutBytes(inputPub33[i], 33);
            }
        }
        ww.PutU32LE(lockTime);
        if (ww.overflow)
        {
            DSecureZero(inputH160, sizeof(inputH160));
            DSecureZero(inputPub33, sizeof(inputPub33));
            DSecureZero(inputPub65, sizeof(inputPub65));
            out.message = "Witness transaction buffer overflow";
            return false;
        }
        out.rawLen = ww.pos;
        out.vsize = (DUInt32)((out.baseLen * 3 + out.rawLen + 3) / 4);
    }

    DSecureZero(inputH160, sizeof(inputH160));
    DSecureZero(inputPub33, sizeof(inputPub33));
    DSecureZero(inputPub65, sizeof(inputPub65));
    out.totalInSats = totalIn;
    out.totalOutSats = totalOut;
    out.feeSats = totalIn - totalOut;
    out.usedInputCount = inputCount;
    out.finalOutputCount = outputCount;
    out.ok = true;
    return true;
}

DBool DBtcTx::SelectCoinsAndBuildMultiKey(const DBtcUtxo* availableUtxos, const DBtcInputSpendKind* availableKinds,
                                          const DByte (*availablePrivKeys)[DBTC_PRIVKEY_SIZE], DInt32 utxoCount,
                                          const DBtcOutput* recipients, DInt32 recipientCount, DUInt64 feeRateSatVb,
                                          DCStr changeAddress, const DBtcBuildOptions& opts, DBtcSignedTx& out)
{
    out = DBtcSignedTx();
    if (!availableUtxos || !availableKinds || !availablePrivKeys || utxoCount <= 0)
    {
        out.message = "Missing spendable multi-address UTXOs or child private keys";
        return false;
    }
    if (recipientCount < 0 || recipientCount > DBTC_MAX_OUTPUTS - 3)
    {
        out.message = "Recipient output count out of range";
        return false;
    }
    if (recipientCount == 0 && !opts.hasOpReturn && !opts.appendP2AAnchor)
    {
        out.message = "Specify at least one recipient output or OP_RETURN data";
        return false;
    }
    if (feeRateSatVb == 0) feeRateSatVb = 2ULL;
    if (feeRateSatVb > 1000000ULL)
    {
        out.message = "Fee rate exceeds safety limit (1000000 sat/vB)";
        return false;
    }
    if (opts.hasOpReturn && (opts.opReturnScriptLen < 0 || opts.opReturnScriptLen > DBTC_MAX_SCRIPT_SIZE))
    {
        out.message = "OP_RETURN script length is invalid or exceeds limit";
        return false;
    }

    const DUInt64 kMaxBtcSats = 21000000ULL * 100000000ULL;
    DUInt64 targetSendSats = 0;
    DInt32 extraOutBytes = 0;
    for (DInt32 i = 0; i < recipientCount; ++i)
    {
        const DBool isZeroDataOut =
            (recipients[i].valueSats == 0ULL && recipients[i].scriptPubKeyLen > 0 &&
             _IsZeroSatAllowedScript(recipients[i].scriptPubKey, recipients[i].scriptPubKeyLen));
        if (isZeroDataOut)
        {
            if (recipients[i].scriptPubKeyLen > 21) extraOutBytes += (recipients[i].scriptPubKeyLen - 21);
            continue;
        }
        if (recipients[i].valueSats < DBTC_DUST_THRESHOLD_SATS ||
            recipients[i].valueSats > kMaxBtcSats - targetSendSats)
        {
            out.message = "Recipient amount is below BTC dust threshold (546 sats) or overflows";
            return false;
        }
        targetSendSats += recipients[i].valueSats;
    }
    if (opts.hasOpReturn && opts.opReturnScriptLen > 0) extraOutBytes += 10 + opts.opReturnScriptLen;
    if (opts.appendP2AAnchor) extraOutBytes += 13;

    DBtcUtxo chosenUtxos[DBTC_MAX_INPUTS];
    DBtcInputSpendKind chosenKinds[DBTC_MAX_INPUTS];
    DByte chosenKeys[DBTC_MAX_INPUTS][DBTC_PRIVKEY_SIZE];
    DStdLib::memset(chosenKeys, 0, sizeof(chosenKeys));
    DInt32 chosenCount = 0;
    DUInt64 totalIn = 0;
    DUInt32 chosenInVBytes = 11U;
    const DUInt32 seqVal = opts.enableRbf ? DBTC_DEFAULT_SEQUENCE : 0xFFFFFFFFu;

    if (opts.useExactInputs)
    {
        if (utxoCount > DBTC_MAX_INPUTS)
        {
            out.message = "Selected UTXO count exceeds limit (32)";
            return false;
        }
        for (DInt32 i = 0; i < utxoCount; ++i)
        {
            chosenUtxos[chosenCount] = availableUtxos[i];
            if (chosenUtxos[chosenCount].sequence == DBTC_DEFAULT_SEQUENCE ||
                chosenUtxos[chosenCount].sequence == 0xFFFFFFFFu)
                chosenUtxos[chosenCount].sequence = seqVal;
            chosenKinds[chosenCount] = availableKinds[i];
            DStdLib::memcpy(chosenKeys[chosenCount], availablePrivKeys[i], DBTC_PRIVKEY_SIZE);
            if (availableUtxos[i].valueSats > kMaxBtcSats - totalIn)
            {
                DSecureZero(chosenKeys, sizeof(chosenKeys));
                out.message = "Total input amount overflow";
                return false;
            }
            totalIn += availableUtxos[i].valueSats;
            chosenInVBytes += _PerInputVBytes(availableKinds[i]);
            ++chosenCount;
        }
    }
    else
    {
        DInt32 order[64];
        const DInt32 nPool = (utxoCount > 64) ? 64 : utxoCount;
        for (DInt32 i = 0; i < nPool; ++i)
            order[i] = i;
        for (DInt32 i = 0; i < nPool - 1; ++i)
        {
            for (DInt32 j = i + 1; j < nPool; ++j)
            {
                if (availableUtxos[order[j]].valueSats > availableUtxos[order[i]].valueSats)
                {
                    DInt32 tmp = order[i];
                    order[i] = order[j];
                    order[j] = tmp;
                }
            }
        }
        const DInt32 maxTake = (nPool > DBTC_MAX_INPUTS) ? DBTC_MAX_INPUTS : nPool;
        for (DInt32 i = 0; i < maxTake; ++i)
        {
            const DInt32 idx = order[i];
            const DBtcUtxo& u = availableUtxos[idx];
            if (u.valueSats == 0 || u.valueSats > kMaxBtcSats - totalIn) continue;
            chosenUtxos[chosenCount] = u;
            chosenUtxos[chosenCount].sequence = seqVal;
            chosenKinds[chosenCount] = availableKinds[idx];
            DStdLib::memcpy(chosenKeys[chosenCount], availablePrivKeys[idx], DBTC_PRIVKEY_SIZE);
            totalIn += u.valueSats;
            chosenInVBytes += _PerInputVBytes(availableKinds[idx]);
            ++chosenCount;

            const DUInt32 vsNoChg = chosenInVBytes + (DUInt32)(recipientCount * 34 + extraOutBytes);
            const DUInt32 vsWithChg = chosenInVBytes + (DUInt32)((recipientCount + 1) * 34 + extraOutBytes);
            if (totalIn >= targetSendSats + (DUInt64)vsWithChg * feeRateSatVb ||
                (recipientCount > 0 && totalIn >= targetSendSats + (DUInt64)vsNoChg * feeRateSatVb))
                break;
        }
    }

    if (chosenCount <= 0)
    {
        DSecureZero(chosenKeys, sizeof(chosenKeys));
        out.message = "No spendable UTXOs available";
        return false;
    }

    const DUInt32 vsNoChg = chosenInVBytes + (DUInt32)(recipientCount * 34 + extraOutBytes);
    const DUInt32 vsWithChg = chosenInVBytes + (DUInt32)((recipientCount + 1) * 34 + extraOutBytes);
    if ((DUInt64)vsNoChg > ~0ULL / feeRateSatVb || (DUInt64)vsWithChg > ~0ULL / feeRateSatVb)
    {
        DSecureZero(chosenKeys, sizeof(chosenKeys));
        out.message = "Miner fee calculation overflow";
        return false;
    }
    const DUInt64 feeNoChg = (DUInt64)vsNoChg * feeRateSatVb;
    const DUInt64 feeWithChg = (DUInt64)vsWithChg * feeRateSatVb;

    if (feeNoChg > ~0ULL - targetSendSats || totalIn < targetSendSats + feeNoChg)
    {
        DSecureZero(chosenKeys, sizeof(chosenKeys));
        out.message = "Selected UTXO balance is insufficient to cover amount and miner fee";
        return false;
    }

    DBtcOutput finalOuts[DBTC_MAX_OUTPUTS];
    DInt32 finalOutCount = 0;
    for (DInt32 i = 0; i < recipientCount; ++i)
        finalOuts[finalOutCount++] = recipients[i];

    DUInt64 changeSats = 0;
    if (changeAddress && changeAddress[0] && feeWithChg <= ~0ULL - targetSendSats &&
        targetSendSats + feeWithChg <= ~0ULL - DBTC_DUST_THRESHOLD_SATS &&
        totalIn >= targetSendSats + feeWithChg + DBTC_DUST_THRESHOLD_SATS && finalOutCount < DBTC_MAX_OUTPUTS)
    {
        changeSats = totalIn - targetSendSats - feeWithChg;
        DBtcOutput chg;
        chg.address = changeAddress;
        chg.valueSats = changeSats;
        finalOuts[finalOutCount++] = chg;
    }
    if (opts.hasOpReturn && opts.opReturnScriptLen > 0)
    {
        if (finalOutCount >= DBTC_MAX_OUTPUTS)
        {
            DSecureZero(chosenKeys, sizeof(chosenKeys));
            out.message = "Transaction output count exceeds limit";
            return false;
        }
        DBtcOutput opo;
        opo.valueSats = 0ULL;
        DStdLib::memcpy(opo.scriptPubKey, opts.opReturnScript, (DSizeT)opts.opReturnScriptLen);
        opo.scriptPubKeyLen = opts.opReturnScriptLen;
        finalOuts[finalOutCount++] = opo;
    }
    if (opts.appendP2AAnchor)
    {
        if (finalOutCount >= DBTC_MAX_OUTPUTS)
        {
            DSecureZero(chosenKeys, sizeof(chosenKeys));
            out.message = "Transaction output count exceeds limit";
            return false;
        }
        DBtcOutput p2a;
        p2a.valueSats = 0ULL;
        DBtcAddress::BuildP2AScript(p2a.scriptPubKey, &p2a.scriptPubKeyLen);
        finalOuts[finalOutCount++] = p2a;
    }
    if (finalOutCount == 0)
    {
        DSecureZero(chosenKeys, sizeof(chosenKeys));
        out.message = "Balance is insufficient to create a valid output";
        return false;
    }

    const DUInt32 useVer = opts.txVersion > 0 ? opts.txVersion : (opts.appendP2AAnchor ? 3u : 2u);
    const DBool ok = BuildAndSignMultiKey(chosenUtxos, chosenKinds, chosenKeys, chosenCount, finalOuts, finalOutCount,
                                          useVer, opts.lockTime, out);
    DSecureZero(chosenKeys, sizeof(chosenKeys));
    if (ok) out.changeSats = changeSats;
    return ok;
}
