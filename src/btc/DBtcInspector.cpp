//
//  DBtcInspector.cpp —— 比特币全类型交易解剖器、脚本反编译器与本地 SPV Merkle Proof 验真器
//  Created by BTCWit Contributors.
//

#include "DBtcInspector.h"
#include "Base/DBuffer.h"
#include "Base/DNew.h"
#include "Base/DStdLib.h"
#include "btc/DBtcMultisig.h"

namespace
{
static const char kHexLower[] = "0123456789abcdef";

static DInt32 _HexNibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static DStringA _BytesToHex(const DByte* p, DInt32 n, DInt32 maxBytes = 0)
{
    if (!p || n <= 0) return DStringA();
    DInt32 take = (maxBytes > 0 && n > maxBytes) ? maxBytes : n;
    DStringA out;
    out.Reserve((DUInt32)(take * 2 + 8));
    for (DInt32 i = 0; i < take; ++i)
    {
        char pair[3];
        pair[0] = kHexLower[p[i] >> 4];
        pair[1] = kHexLower[p[i] & 0x0Fu];
        pair[2] = 0;
        out.Append(pair);
    }
    if (take < n) out.Append("...");
    return out;
}

static DBool _HexToBytes(DCStr hex, DBuffer& out, DInt32 maxBytes)
{
    out = DBuffer();
    if (!hex || !hex[0]) return false;
    DInt32 slen = (DInt32)DStdLib::strlen(hex);
    if (slen >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X'))
    {
        hex += 2;
        slen -= 2;
    }
    // 跳过空白与换行
    DInt32 nibCount = 0;
    for (DInt32 i = 0; i < slen; ++i)
    {
        char c = hex[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (_HexNibble(c) < 0) return false;
        ++nibCount;
    }
    if (nibCount <= 0 || (nibCount & 1) != 0) return false;
    const DInt32 byteLen = nibCount / 2;
    if (byteLen > maxBytes) return false;

    DBuffer buf((DUInt32)byteLen);
    if ((DInt32)buf.GetSize() != byteLen) return false;
    DByte* dst = buf.GetBuf();
    DInt32 outIdx = 0;
    DInt32 hi = -1;
    for (DInt32 i = 0; i < slen; ++i)
    {
        char c = hex[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        DInt32 nib = _HexNibble(c);
        if (hi < 0)
            hi = nib;
        else
        {
            dst[outIdx++] = (DByte)((hi << 4) | nib);
            hi = -1;
        }
    }
    out = buf;
    return outIdx == byteLen;
}

static DUInt32 _GetU32LE(const DByte* p)
{
    return (DUInt32)p[0] | ((DUInt32)p[1] << 8) | ((DUInt32)p[2] << 16) | ((DUInt32)p[3] << 24);
}

static DUInt64 _GetU64LE(const DByte* p)
{
    return (DUInt64)p[0] | ((DUInt64)p[1] << 8) | ((DUInt64)p[2] << 16) | ((DUInt64)p[3] << 24) |
           ((DUInt64)p[4] << 32) | ((DUInt64)p[5] << 40) | ((DUInt64)p[6] << 48) | ((DUInt64)p[7] << 56);
}

static DVoid _AddSeg(DBtcDecodedTx& out, DInt32 off, DInt32 len, DCStr kind, DCStr label)
{
    if (len <= 0 || out.segmentCount >= DBTC_INSPECT_MAX_SEGMENTS) return;
    DBtcByteSegment& s = out.segments[out.segmentCount++];
    s.byteOffset = off;
    s.byteLen = len;
    s.kind = kind ? kind : "";
    s.label = label ? label : "";
}

static DBool _IsPrintableUtf8(const DByte* p, DInt32 n)
{
    if (!p || n <= 0) return false;
    for (DInt32 i = 0; i < n; ++i)
    {
        DByte c = p[i];
        if (c == 0x09u || c == 0x0Au || c == 0x0Du) continue;
        if (c < 0x20u || c == 0x7Fu) return false;
        if (c >= 0x80u)
        {
            // 基础 UTF-8 多字节完整性检查
            if ((c & 0xE0u) == 0xC0u)
            {
                if (i + 1 >= n || (p[i + 1] & 0xC0u) != 0x80u) return false;
                i += 1;
            }
            else if ((c & 0xF0u) == 0xE0u)
            {
                if (i + 2 >= n || (p[i + 1] & 0xC0u) != 0x80u || (p[i + 2] & 0xC0u) != 0x80u) return false;
                i += 2;
            }
            else if ((c & 0xF8u) == 0xF0u)
            {
                if (i + 3 >= n || (p[i + 1] & 0xC0u) != 0x80u || (p[i + 2] & 0xC0u) != 0x80u ||
                    (p[i + 3] & 0xC0u) != 0x80u)
                    return false;
                i += 3;
            }
            else
            {
                return false;
            }
        }
    }
    return true;
}

static DCStr _SigHashName(DByte sh)
{
    switch (sh)
    {
        case 0x00u:
            return "SIGHASH_DEFAULT";
        case 0x01u:
            return "SIGHASH_ALL";
        case 0x02u:
            return "SIGHASH_NONE";
        case 0x03u:
            return "SIGHASH_SINGLE";
        case 0x81u:
            return "SIGHASH_ALL|ANYONECANPAY";
        case 0x82u:
            return "SIGHASH_NONE|ANYONECANPAY";
        case 0x83u:
            return "SIGHASH_SINGLE|ANYONECANPAY";
        default:
            return "SIGHASH_CUSTOM";
    }
}

static DCStr _OpCodeName(DByte op)
{
    if (op == 0x00u) return "OP_0";
    if (op == 0x4Fu) return "OP_1NEGATE";
    if (op >= 0x51u && op <= 0x60u)
    {
        static const char* kOpNums[16] = { "OP_1", "OP_2",  "OP_3",  "OP_4",  "OP_5",  "OP_6",  "OP_7",  "OP_8",
                                           "OP_9", "OP_10", "OP_11", "OP_12", "OP_13", "OP_14", "OP_15", "OP_16" };
        return kOpNums[op - 0x51u];
    }
    switch (op)
    {
        case 0x61u:
            return "OP_NOP";
        case 0x63u:
            return "OP_IF";
        case 0x64u:
            return "OP_NOTIF";
        case 0x67u:
            return "OP_ELSE";
        case 0x68u:
            return "OP_ENDIF";
        case 0x69u:
            return "OP_VERIFY";
        case 0x6Au:
            return "OP_RETURN";
        case 0x75u:
            return "OP_DROP";
        case 0x76u:
            return "OP_DUP";
        case 0x82u:
            return "OP_SIZE";
        case 0x87u:
            return "OP_EQUAL";
        case 0x88u:
            return "OP_EQUALVERIFY";
        case 0xA6u:
            return "OP_RIPEMD160";
        case 0xA7u:
            return "OP_SHA1";
        case 0xA8u:
            return "OP_SHA256";
        case 0xA9u:
            return "OP_HASH160";
        case 0xAAu:
            return "OP_HASH256";
        case 0xACu:
            return "OP_CHECKSIG";
        case 0xADu:
            return "OP_CHECKSIGVERIFY";
        case 0xAEu:
            return "OP_CHECKMULTISIG";
        case 0xAFu:
            return "OP_CHECKMULTISIGVERIFY";
        case 0xB1u:
            return "OP_CHECKLOCKTIMEVERIFY";
        case 0xB2u:
            return "OP_CHECKSEQUENCEVERIFY";
        case 0xBAu:
            return "OP_CHECKSIGADD";
        default:
            return NULL;
    }
}

static DBool _DetectOrdinalsEnvelope(const DByte* sc, DInt32 scLen, DStringA& mimeOut, DInt32& bodyBytesOut)
{
    mimeOut = DStringA();
    bodyBytesOut = 0;
    if (!sc || scLen < 8) return false;
    // 查找 OP_FALSE(0x00) OP_IF(0x63) PUSH3(0x03) "ord"(0x6f 0x72 0x64)
    for (DInt32 i = 0; i + 6 <= scLen; ++i)
    {
        if (sc[i] == 0x00u && sc[i + 1] == 0x63u && sc[i + 2] == 0x03u && sc[i + 3] == 'o' && sc[i + 4] == 'r' &&
            sc[i + 5] == 'd')
        {
            DInt32 p = i + 6;
            DBool inBody = false;
            DInt32 bodyTotal = 0;
            while (p < scLen && sc[p] != 0x68u)
            {
                DByte op = sc[p++];
                if (op == 0x00u)
                {
                    inBody = true;
                    continue;
                }
                DInt32 pushLen = -1;
                if (op >= 0x01u && op <= 0x4Bu)
                    pushLen = (DInt32)op;
                else if (op == 0x4Cu && p < scLen)
                    pushLen = (DInt32)sc[p++];
                else if (op == 0x4Du && p + 2 <= scLen)
                {
                    pushLen = (DInt32)sc[p] | ((DInt32)sc[p + 1] << 8);
                    p += 2;
                }
                else
                    break;

                if (pushLen < 0 || p + pushLen > scLen) break;
                if (inBody)
                {
                    bodyTotal += pushLen;
                    p += pushLen;
                }
                else
                {
                    // tag = 1 (单字节 0x01) 后紧跟 MIME 类型 push
                    const DBool isMimeTag = (pushLen == 1 && sc[p] == 0x01u);
                    p += pushLen;
                    if (isMimeTag && p < scLen)
                    {
                        DByte mop = sc[p++];
                        DInt32 mlen = -1;
                        if (mop >= 0x01u && mop <= 0x4Bu)
                            mlen = (DInt32)mop;
                        else if (mop == 0x4Cu && p < scLen)
                            mlen = (DInt32)sc[p++];
                        if (mlen > 0 && p + mlen <= scLen)
                        {
                            if (_IsPrintableUtf8(sc + p, mlen)) mimeOut = DStringA((DCStr)(sc + p), mlen);
                            p += mlen;
                        }
                    }
                }
            }
            bodyBytesOut = bodyTotal;
            if (mimeOut.IsEmpty()) mimeOut = "application/octet-stream";
            return true;
        }
    }
    return false;
}

static DBool _ReadLeb128U64(const DByte* p, DInt32 len, DInt32& pos, DUInt64& out)
{
    out = 0;
    DInt32 shift = 0;
    while (pos < len)
    {
        DByte b = p[pos++];
        if (shift >= 64) return false;
        out |= (DUInt64)(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0) return true;
        shift += 7;
    }
    return false;
}

static DStringA _SummarizeRunestonePayload(const DByte* payload, DInt32 payloadLen)
{
    if (!payload || payloadLen <= 0) return DStringA("Runes Runestone (empty payload)");
    DInt32 pos = 0;
    DInt32 edictCount = 0;
    DBool hasEtch = false;
    DBool hasMint = false;
    DUInt64 pointerVal = 0;
    DBool hasPointer = false;
    DInt32 guard = 0;
    while (pos < payloadLen && guard++ < 64)
    {
        DUInt64 tag = 0;
        if (!_ReadLeb128U64(payload, payloadLen, pos, tag)) break;
        if (tag == 0ULL)
        {
            // Edicts body: tuples of 4 LEB128 ints (blockDelta, txDelta, amount, output)
            while (pos < payloadLen && edictCount < 32)
            {
                DUInt64 a = 0, b = 0, c = 0, d = 0;
                if (!_ReadLeb128U64(payload, payloadLen, pos, a) || !_ReadLeb128U64(payload, payloadLen, pos, b) ||
                    !_ReadLeb128U64(payload, payloadLen, pos, c) || !_ReadLeb128U64(payload, payloadLen, pos, d))
                    break;
                ++edictCount;
            }
            break;
        }
        DUInt64 val = 0;
        if (!_ReadLeb128U64(payload, payloadLen, pos, val)) break;
        if (tag == 2ULL) hasEtch = true;
        if (tag == 20ULL) hasMint = true;
        if (tag == 22ULL)
        {
            hasPointer = true;
            pointerVal = val;
        }
    }
    DChar buf[160];
    DStdLib::snprintf(buf, (DInt32)sizeof(buf), "Runes protocol (%d B%s%s%s)", payloadLen,
                      hasEtch ? " | Etch" : "", hasMint ? " | Mint" : "",
                      edictCount > 0 ? " | Edict" : (hasPointer ? " | Pointer" : ""));
    (DVoid) pointerVal;
    return DStringA(buf);
}

static DStringA _FormatLockTime(DUInt32 lt)
{
    if (lt == 0u) return DStringA("0 (immediately valid, no absolute timelock)");
    DChar buf[96];
    if (lt < 500000000u)
    {
        DStdLib::snprintf(buf, (DInt32)sizeof(buf), "Block height #%u (minable at or after height)", (unsigned)lt);
    }
    else
    {
        DStdLib::snprintf(buf, (DInt32)sizeof(buf), "Unix timestamp %u (absolute timelock)", (unsigned)lt);
    }
    return DStringA(buf);
}
}  // namespace

DBtcByteSegment::DBtcByteSegment() : byteOffset(0), byteLen(0) {}

DBtcDecodedWitnessItem::DBtcDecodedWitnessItem() : byteLen(0) {}

DBtcDecodedInput::DBtcDecodedInput()
    : prevVout(0),
      sequence(0),
      isCoinbase(false),
      rbfSignaled(false),
      hasRelativeTimelock(false),
      scriptSigLen(0),
      hasOrdinalEnvelope(false),
      ordinalBodyBytes(0),
      witnessCount(0)
{
}

DBtcDecodedOutput::DBtcDecodedOutput() : index(0), valueSats(0), scriptLen(0), isRunesRunestone(false) {}

DBtcDecodedTx::DBtcDecodedTx()
    : ok(false),
      version(0),
      isSegwit(false),
      isCoinbase(false),
      isTrucV3(false),
      rbfSignaled(false),
      lockTime(0),
      totalBytes(0),
      baseBytes(0),
      witnessBytes(0),
      weightUnits(0),
      vsize(0),
      segwitDiscountPct(0),
      totalOutSats(0),
      inputCount(0),
      outputCount(0),
      segmentCount(0)
{
}

DVoid DBtcDecodedTx::Reset()
{
    ok = false;
    txidHex.Empty();
    wtxidHex.Empty();
    version = 0;
    isSegwit = false;
    isCoinbase = false;
    isTrucV3 = false;
    rbfSignaled = false;
    lockTime = 0;
    lockTimeDesc.Empty();
    totalBytes = 0;
    baseBytes = 0;
    witnessBytes = 0;
    weightUnits = 0;
    vsize = 0;
    segwitDiscountPct = 0;
    totalOutSats = 0;
    txCategory.Empty();
    for (DInt32 i = 0; i < inputCount && i < DBTC_INSPECT_MAX_INPUTS; ++i)
        inputs[i] = DBtcDecodedInput();
    inputCount = 0;
    for (DInt32 i = 0; i < outputCount && i < DBTC_INSPECT_MAX_OUTPUTS; ++i)
        outputs[i] = DBtcDecodedOutput();
    outputCount = 0;
    for (DInt32 i = 0; i < segmentCount && i < DBTC_INSPECT_MAX_SEGMENTS; ++i)
        segments[i] = DBtcByteSegment();
    segmentCount = 0;
    rawHex.Empty();
    message.Empty();
}

DBtcMerkleStep::DBtcMerkleStep() : level(0), siblingOnRight(true) {}

DStringA DBtcInspector::DisassembleScript(const DByte* script, DInt32 scriptLen)
{
    if (!script || scriptLen <= 0) return DStringA("(empty)");
    DStringA out;
    out.Reserve((DUInt32)(scriptLen * 4 + 32));
    DInt32 pos = 0;
    DInt32 tokenCount = 0;
    while (pos < scriptLen && tokenCount < 160)
    {
        if (tokenCount > 0) out.Append(" ");
        ++tokenCount;
        DByte op = script[pos++];
        if (op >= 0x01u && op <= 0x4Bu)
        {
            const DInt32 n = (DInt32)op;
            if (pos + n > scriptLen)
            {
                out.Append("<truncated PUSH>");
                break;
            }
            out.Append("<");
            out.Append(_BytesToHex(script + pos, n, 36));
            out.Append(">");
            pos += n;
        }
        else if (op == 0x4Cu || op == 0x4Du || op == 0x4Eu)
        {
            DInt32 n = 0;
            if (op == 0x4Cu && pos + 1 <= scriptLen)
            {
                n = (DInt32)script[pos++];
            }
            else if (op == 0x4Du && pos + 2 <= scriptLen)
            {
                n = (DInt32)script[pos] | ((DInt32)script[pos + 1] << 8);
                pos += 2;
            }
            else if (op == 0x4Eu && pos + 4 <= scriptLen)
            {
                DUInt32 u = _GetU32LE(script + pos);
                pos += 4;
                n = (u > 0x7FFFFFFFu) ? -1 : (DInt32)u;
            }
            else
            {
                out.Append("<truncated PUSHDATA>");
                break;
            }
            if (n < 0 || pos + n > scriptLen)
            {
                out.Append("<out-of-bounds PUSHDATA>");
                break;
            }
            out.Append("<");
            out.Append(_BytesToHex(script + pos, n, 36));
            out.Append(">");
            pos += n;
        }
        else
        {
            DCStr name = _OpCodeName(op);
            if (name != NULL)
            {
                out.Append(name);
            }
            else
            {
                DChar buf[16];
                DStdLib::snprintf(buf, (DInt32)sizeof(buf), "OP_0x%02x", (unsigned)op);
                out.Append(buf);
            }
        }
    }
    if (pos < scriptLen) out.Append(" ...");
    return out;
}

DVoid DBtcInspector::ClassifyScriptPubKey(const DByte* script, DInt32 scriptLen, DBool testnet, DStringA& typeOut,
                                          DStringA* addressOut, DStringA* opReturnTextOut, DStringA* opReturnHexOut,
                                          DBool* isRunesOut)
{
    typeOut = "NONSTANDARD";
    if (addressOut) *addressOut = DStringA();
    if (opReturnTextOut) *opReturnTextOut = DStringA();
    if (opReturnHexOut) *opReturnHexOut = DStringA();
    if (isRunesOut) *isRunesOut = false;
    if (!script || scriptLen <= 0) return;

    // 1. P2WPKH: OP_0 <20B>
    if (scriptLen == 22 && script[0] == 0x00u && script[1] == 0x14u)
    {
        typeOut = "P2WPKH";
        if (addressOut) *addressOut = DBtcAddress::ToBech32P2WPKH(script + 2, testnet);
        return;
    }
    // 2. P2WSH: OP_0 <32B>
    if (scriptLen == 34 && script[0] == 0x00u && script[1] == 0x20u)
    {
        typeOut = "P2WSH";
        if (addressOut) *addressOut = DBtcAddress::ToBech32P2WSH(script + 2, testnet);
        return;
    }
    // 3. P2TR: OP_1 <32B>
    if (scriptLen == 34 && script[0] == 0x51u && script[1] == 0x20u)
    {
        typeOut = "P2TR";
        if (addressOut) *addressOut = DBtcAddress::ToBech32mP2TR(script + 2, testnet);
        return;
    }
    // 4. P2A (Pay-to-Anchor): OP_1 0x02 0x4e 0x73
    if (scriptLen == 4 && script[0] == 0x51u && script[1] == 0x02u && script[2] == 0x4Eu && script[3] == 0x73u)
    {
        typeOut = "P2A";
        if (addressOut) *addressOut = DBtcAddress::ToBech32mP2A(testnet);
        return;
    }
    // 5. P2PKH: OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG
    if (scriptLen == 25 && script[0] == 0x76u && script[1] == 0xA9u && script[2] == 0x14u && script[23] == 0x88u &&
        script[24] == 0xACu)
    {
        typeOut = "P2PKH";
        if (addressOut) *addressOut = DBtcAddress::ToBase58P2PKH(script + 3, testnet);
        return;
    }
    // 6. P2SH: OP_HASH160 <20B> OP_EQUAL
    if (scriptLen == 23 && script[0] == 0xA9u && script[1] == 0x14u && script[22] == 0x87u)
    {
        typeOut = "P2SH";
        if (addressOut) *addressOut = DBtcAddress::ToBase58P2SH(script + 2, testnet);
        return;
    }
    // 7. OP_RETURN (NullData / Runes Runestone)
    if (script[0] == 0x6Au)
    {
        typeOut = "OP_RETURN";
        DInt32 pos = 1;
        if (pos < scriptLen && script[pos] == 0x5Du)
        {
            if (isRunesOut) *isRunesOut = true;
            ++pos;
        }
        // 提取后续合并数据载荷
        DBuffer payload;
        while (pos < scriptLen)
        {
            DByte op = script[pos++];
            DInt32 n = -1;
            if (op >= 0x01u && op <= 0x4Bu)
                n = (DInt32)op;
            else if (op == 0x4Cu && pos < scriptLen)
                n = (DInt32)script[pos++];
            else if (op == 0x4Du && pos + 2 <= scriptLen)
            {
                n = (DInt32)script[pos] | ((DInt32)script[pos + 1] << 8);
                pos += 2;
            }
            else
                break;
            if (n < 0 || pos + n > scriptLen) break;
            payload.Append(script + pos, n);
            pos += n;
        }
        if (opReturnHexOut && payload.GetSize() > 0)
            *opReturnHexOut = _BytesToHex(payload.GetBuf(), (DInt32)payload.GetSize());
        if (opReturnTextOut && payload.GetSize() > 0 && !(isRunesOut && *isRunesOut) &&
            _IsPrintableUtf8(payload.GetBuf(), (DInt32)payload.GetSize()))
        {
            *opReturnTextOut = DStringA((DCStr)payload.GetBuf(), (DInt32)payload.GetSize());
        }
        return;
    }
    // 8. P2PK (历史早期挖矿): <33B or 65B pubkey> OP_CHECKSIG
    if ((scriptLen == 35 && script[0] == 0x21u && script[34] == 0xACu) ||
        (scriptLen == 67 && script[0] == 0x41u && script[66] == 0xACu))
    {
        typeOut = "P2PK";
        return;
    }
    // 9. P2MS (Bare Multisig): OP_M <pk...> OP_N OP_CHECKMULTISIG
    if (scriptLen >= 37 && script[0] >= 0x51u && script[0] <= 0x60u && script[scriptLen - 1] == 0xAEu &&
        script[scriptLen - 2] >= 0x51u && script[scriptLen - 2] <= 0x60u)
    {
        typeOut = "P2MS";
        return;
    }
}

DBool DBtcInspector::DecodeRawTx(const DByte* rawTx, DInt32 rawLen, DBool testnet, DBtcDecodedTx& out, DStringA* errOut)
{
    out.Reset();
    if (errOut) *errOut = DStringA();
    if (!rawTx || rawLen < 10 || rawLen > 200000)
    {
        if (errOut) *errOut = "Invalid raw transaction length (must be 10..200000 bytes)";
        out.message = errOut ? *errOut : DStringA("Invalid raw transaction length");
        return false;
    }

    DInt32 pos = 0;
    out.version = _GetU32LE(rawTx + pos);
    out.isTrucV3 = (out.version == 3u);
    {
        DChar vlbl[48];
        DStdLib::snprintf(vlbl, (DInt32)sizeof(vlbl), "Tx version v%u%s", (unsigned)out.version,
                          out.isTrucV3 ? " (TRUC)" : "");
        _AddSeg(out, 0, 4, "version", vlbl);
    }
    pos += 4;

    // 检测 BIP-141 SegWit Marker(0x00) + Flag(0x01)
    if (pos + 2 <= rawLen && rawTx[pos] == 0x00u && rawTx[pos + 1] == 0x01u)
    {
        out.isSegwit = true;
        _AddSeg(out, pos, 2, "marker", "SegWit marker (00 01)");
        pos += 2;
    }

    // 同步收集无见证 Base Transaction 字节用于计算 txid 与 baseBytes
    DBuffer baseBuf;
    if (!baseBuf.Append(rawTx, 4)) return false;

    const DInt32 inCountOff = pos;
    DUInt64 inCountU64 = 0;
    DInt32 cLen = 0;
    if (!DBtcTx::DecodeCompactSize(rawTx + pos, rawLen - pos, inCountU64, &cLen) || inCountU64 == 0ULL ||
        inCountU64 > (DUInt64)DBTC_INSPECT_MAX_INPUTS)
    {
        if (errOut) *errOut = "Invalid input count or exceeds inspection limit (64)";
        out.message = errOut ? *errOut : DStringA("Invalid input count");
        return false;
    }
    {
        DChar lbl[48];
        DStdLib::snprintf(lbl, (DInt32)sizeof(lbl), "Input count (%u)", (unsigned)inCountU64);
        _AddSeg(out, inCountOff, cLen, "incount", lbl);
    }
    if (!baseBuf.Append(rawTx + pos, cLen)) return false;
    pos += cLen;
    out.inputCount = (DInt32)inCountU64;

    for (DInt32 i = 0; i < out.inputCount; ++i)
    {
        const DInt32 inpStart = pos;
        if (pos + 36 > rawLen)
        {
            if (errOut) *errOut = "Transaction input truncated";
            return false;
        }
        DBtcDecodedInput& in = out.inputs[i];
        DByte txidBE[32];
        DByte orAll = 0;
        for (DInt32 b = 0; b < 32; ++b)
        {
            txidBE[b] = rawTx[pos + 31 - b];
            orAll |= txidBE[b];
        }
        in.prevTxidHex = DBtcTx::TxidToHex(txidBE);
        in.prevVout = _GetU32LE(rawTx + pos + 32);
        in.isCoinbase = (orAll == 0 && in.prevVout == 0xFFFFFFFFu);
        if (in.isCoinbase && i == 0) out.isCoinbase = true;
        pos += 36;

        DUInt64 scLenU64 = 0;
        if (!DBtcTx::DecodeCompactSize(rawTx + pos, rawLen - pos, scLenU64, &cLen) || scLenU64 > 10000ULL ||
            pos + cLen + (DInt32)scLenU64 + 4 > rawLen)
        {
            if (errOut) *errOut = "Input scriptSig out of bounds";
            return false;
        }
        pos += cLen;
        in.scriptSigLen = (DInt32)scLenU64;
        if (in.scriptSigLen > 0)
        {
            in.scriptSigHex = _BytesToHex(rawTx + pos, in.scriptSigLen, 96);
            if (in.isCoinbase)
                in.scriptSigAsm = DStringA("Coinbase block height and miner extranonce data");
            else
                in.scriptSigAsm = DisassembleScript(rawTx + pos, in.scriptSigLen);
        }
        else
        {
            in.scriptSigAsm = "(empty | Native SegWit)";
        }
        pos += in.scriptSigLen;

        in.sequence = _GetU32LE(rawTx + pos);
        pos += 4;

        in.rbfSignaled = (!in.isCoinbase && in.sequence < 0xFFFFFFFEu);
        if (in.rbfSignaled) out.rbfSignaled = true;
        if (!in.isCoinbase && out.version >= 2u && (in.sequence & 0x80000000u) == 0u)
        {
            in.hasRelativeTimelock = true;
            const DUInt32 masked = in.sequence & 0x0000FFFFu;
            DChar rbuf[64];
            if ((in.sequence & (1u << 22)) != 0u)
                DStdLib::snprintf(rbuf, (DInt32)sizeof(rbuf), "CSV relative timelock %u s", (unsigned)(masked * 512u));
            else
                DStdLib::snprintf(rbuf, (DInt32)sizeof(rbuf), "CSV relative timelock %u blocks", (unsigned)masked);
            in.relativeLockDesc = rbuf;
        }

        if (!baseBuf.Append(rawTx + inpStart, pos - inpStart)) return false;
        DChar ilbl[48];
        DStdLib::snprintf(ilbl, (DInt32)sizeof(ilbl), "Input #%d (%d B)", i, pos - inpStart);
        _AddSeg(out, inpStart, pos - inpStart, "input", ilbl);
    }

    const DInt32 outCountOff = pos;
    DUInt64 outCountU64 = 0;
    if (!DBtcTx::DecodeCompactSize(rawTx + pos, rawLen - pos, outCountU64, &cLen) || outCountU64 == 0ULL ||
        outCountU64 > (DUInt64)DBTC_INSPECT_MAX_OUTPUTS)
    {
        if (errOut) *errOut = "Invalid output count or exceeds inspection limit (64)";
        return false;
    }
    {
        DChar lbl[48];
        DStdLib::snprintf(lbl, (DInt32)sizeof(lbl), "Output count (%u)", (unsigned)outCountU64);
        _AddSeg(out, outCountOff, cLen, "outcount", lbl);
    }
    if (!baseBuf.Append(rawTx + pos, cLen)) return false;
    pos += cLen;
    out.outputCount = (DInt32)outCountU64;

    DUInt64 sumOut = 0;
    for (DInt32 i = 0; i < out.outputCount; ++i)
    {
        const DInt32 outStart = pos;
        if (pos + 8 > rawLen)
        {
            if (errOut) *errOut = "Transaction output amount truncated";
            return false;
        }
        DBtcDecodedOutput& o = out.outputs[i];
        o.index = i;
        o.valueSats = _GetU64LE(rawTx + pos);
        if (sumOut <= 0xFFFFFFFFFFFFFFFFULL - o.valueSats) sumOut += o.valueSats;
        pos += 8;

        DUInt64 scLenU64 = 0;
        if (!DBtcTx::DecodeCompactSize(rawTx + pos, rawLen - pos, scLenU64, &cLen) || scLenU64 > 10000ULL ||
            pos + cLen + (DInt32)scLenU64 > rawLen)
        {
            if (errOut) *errOut = "Transaction output script out of bounds";
            return false;
        }
        pos += cLen;
        o.scriptLen = (DInt32)scLenU64;
        const DByte* spk = rawTx + pos;
        o.scriptHex = _BytesToHex(spk, o.scriptLen, 128);
        o.scriptAsm = DisassembleScript(spk, o.scriptLen);
        ClassifyScriptPubKey(spk, o.scriptLen, testnet, o.scriptType, &o.address, &o.opReturnText, &o.opReturnHex,
                             &o.isRunesRunestone);
        if (o.isRunesRunestone && !o.opReturnHex.IsEmpty())
        {
            DBuffer rBuf;
            if (_HexToBytes(o.opReturnHex.GetStr(), rBuf, 2048))
            {
                o.runesSummary = _SummarizeRunestonePayload(rBuf.GetBuf(), (DInt32)rBuf.GetSize());
            }
        }
        pos += o.scriptLen;

        if (!baseBuf.Append(rawTx + outStart, pos - outStart)) return false;
        DChar olbl[64];
        DStdLib::snprintf(olbl, (DInt32)sizeof(olbl), "Output #%d | %s (%d B)", i, o.scriptType.GetStr(), pos - outStart);
        _AddSeg(out, outStart, pos - outStart, "output", olbl);
    }
    out.totalOutSats = sumOut;

    const DInt32 witnessStart = pos;
    if (out.isSegwit)
    {
        for (DInt32 i = 0; i < out.inputCount; ++i)
        {
            const DInt32 wInStart = pos;
            DUInt64 nItems = 0;
            if (!DBtcTx::DecodeCompactSize(rawTx + pos, rawLen - pos, nItems, &cLen) || nItems > 100ULL)
            {
                if (errOut) *errOut = "Invalid witness stack item count";
                return false;
            }
            pos += cLen;
            DBtcDecodedInput& in = out.inputs[i];
            in.witnessCount = 0;
            for (DUInt64 k = 0; k < nItems; ++k)
            {
                DUInt64 itemLen = 0;
                if (!DBtcTx::DecodeCompactSize(rawTx + pos, rawLen - pos, itemLen, &cLen) || itemLen > 100000ULL ||
                    pos + cLen + (DInt32)itemLen > rawLen)
                {
                    if (errOut) *errOut = "Witness stack data out of bounds";
                    return false;
                }
                pos += cLen;
                const DByte* wp = rawTx + pos;
                const DInt32 wlen = (DInt32)itemLen;
                if (in.witnessCount < DBTC_INSPECT_MAX_WITNESS_ITEMS)
                {
                    DBtcDecodedWitnessItem& wi = in.witnessItems[in.witnessCount++];
                    wi.byteLen = wlen;
                    wi.hexPreview = wlen > 0 ? _BytesToHex(wp, wlen, 96) : DStringA("(empty 0x00)");

                    DByte sig64[64];
                    DByte shType = 0;
                    if (wlen == 0 && k == 0 && nItems >= 3)
                    {
                        wi.role = "OP_CHECKMULTISIG dummy empty element";
                    }
                    else if (wlen >= 68 && wlen <= 73 && wp[0] == 0x30u &&
                             DBtcTx::DecodeDerSigWithHashType(wp, wlen, sig64, &shType))
                    {
                        DChar rbuf[64];
                        DStdLib::snprintf(rbuf, (DInt32)sizeof(rbuf), "ECDSA DER signature (%s)", _SigHashName(shType));
                        wi.role = rbuf;
                    }
                    else if (wlen == 64 && nItems == 1)
                    {
                        wi.role = "Taproot Schnorr signature (SIGHASH_DEFAULT)";
                    }
                    else if (wlen == 65 && nItems == 1)
                    {
                        DChar rbuf[64];
                        DStdLib::snprintf(rbuf, (DInt32)sizeof(rbuf), "Taproot Schnorr signature (%s)",
                                          _SigHashName(wp[64]));
                        wi.role = rbuf;
                    }
                    else if (wlen == 33 && (wp[0] == 0x02u || wp[0] == 0x03u))
                    {
                        wi.role = "secp256k1 compressed pubkey (33 B)";
                    }
                    else if (wlen == 32 && in.isCoinbase)
                    {
                        wi.role = "Coinbase Witness Nonce (32 B)";
                    }
                    else if (k + 1 == nItems && wlen >= 33 && (wp[0] & 0xFEu) == 0xC0u && ((wlen - 33) % 32 == 0))
                    {
                        wi.role = "Taproot Control Block (script-path proof)";
                    }
                    else if (k + 1 == nItems && nItems >= 2 && wlen >= 10)
                    {
                        DInt32 m = 0, n = 0;
                        DByte pks[DBTC_MULTISIG_MAX_COSIGNERS][33];
                        if (DBtcMultisig::ParseWitnessScript(wp, wlen, m, n, pks))
                        {
                            DChar rbuf[64];
                            DStdLib::snprintf(rbuf, (DInt32)sizeof(rbuf), "P2WSH %d-of-%d multisig witnessScript", m, n);
                            wi.role = rbuf;
                        }
                        else
                        {
                            wi.role = "WitnessScript (custom P2WSH script)";
                        }
                        wi.asmText = DisassembleScript(wp, wlen);
                    }
                    else if (nItems >= 2 && k + 2 == nItems && wlen >= 8)
                    {
                        DStringA ordMime;
                        DInt32 ordBytes = 0;
                        if (_DetectOrdinalsEnvelope(wp, wlen, ordMime, ordBytes))
                        {
                            in.hasOrdinalEnvelope = true;
                            in.ordinalMime = ordMime;
                            in.ordinalBodyBytes = ordBytes;
                            DChar rbuf[96];
                            DStdLib::snprintf(rbuf, (DInt32)sizeof(rbuf), "Tapscript | Ordinals inscription (%s, %d B)",
                                              ordMime.GetStr(), ordBytes);
                            wi.role = rbuf;
                        }
                        else
                        {
                            wi.role = "Tapscript / script stack argument";
                        }
                        wi.asmText = DisassembleScript(wp, wlen);
                    }
                    else
                    {
                        wi.role = "Witness stack item";
                    }
                }
                pos += wlen;
            }
            DChar wlbl[48];
            DStdLib::snprintf(wlbl, (DInt32)sizeof(wlbl), "Input #%d witness (%d items, %d B)", i, (DInt32)nItems,
                              pos - wInStart);
            _AddSeg(out, wInStart, pos - wInStart, "witness", wlbl);
        }
    }
    const DInt32 witnessEnd = pos;

    if (pos + 4 != rawLen)
    {
        if (errOut) *errOut = "Transaction trailing nLockTime truncated or extra bytes present";
        return false;
    }
    out.lockTime = _GetU32LE(rawTx + pos);
    out.lockTimeDesc = _FormatLockTime(out.lockTime);
    _AddSeg(out, pos, 4, "locktime", out.lockTimeDesc.GetStr());
    if (!baseBuf.Append(rawTx + pos, 4)) return false;

    // 推断每个输入的脚本花费类型
    for (DInt32 i = 0; i < out.inputCount; ++i)
    {
        DBtcDecodedInput& in = out.inputs[i];
        if (in.isCoinbase)
        {
            in.detectedType = "COINBASE";
        }
        else if (in.scriptSigLen == 23 && in.witnessCount == 2)
        {
            in.detectedType = "P2SH-P2WPKH";
        }
        else if (in.scriptSigLen == 0 && in.witnessCount == 2 && in.witnessItems[1].byteLen == 33)
        {
            in.detectedType = "P2WPKH";
        }
        else if (in.scriptSigLen == 0 && in.witnessCount == 1 &&
                 (in.witnessItems[0].byteLen == 64 || in.witnessItems[0].byteLen == 65))
        {
            in.detectedType = "P2TR (Key-Path)";
        }
        else if (in.scriptSigLen == 0 && in.witnessCount >= 2 &&
                 DStdLib::strstr(in.witnessItems[in.witnessCount - 1].role.GetStr(), "Control Block") != NULL)
        {
            in.detectedType = in.hasOrdinalEnvelope ? "P2TR (Tapscript · Ordinals)" : "P2TR (Script-Path)";
        }
        else if (in.scriptSigLen == 0 && in.witnessCount >= 2)
        {
            in.detectedType = (DStdLib::strstr(in.witnessItems[in.witnessCount - 1].role.GetStr(), "multisig") != NULL)
                                  ? "P2WSH Multisig"
                                  : "P2WSH Script";
        }
        else if (in.scriptSigLen > 0 && in.witnessCount == 0)
        {
            in.detectedType = "Legacy (P2PKH / P2SH)";
        }
        else
        {
            in.detectedType = "Unsigned / Custom";
        }
    }

    // 计算 txid / wtxid / weight / vsize / SegWit 省费占比
    DByte txidLE[32], txidBE[32];
    DBtcTx::Hash256(baseBuf.GetBuf(), (DInt32)baseBuf.GetSize(), txidLE);
    for (DInt32 b = 0; b < 32; ++b)
        txidBE[b] = txidLE[31 - b];
    out.txidHex = DBtcTx::TxidToHex(txidBE);

    if (out.isSegwit)
    {
        DByte wtxLE[32], wtxBE[32];
        DBtcTx::Hash256(rawTx, rawLen, wtxLE);
        for (DInt32 b = 0; b < 32; ++b)
            wtxBE[b] = wtxLE[31 - b];
        out.wtxidHex = DBtcTx::TxidToHex(wtxBE);
    }
    else
    {
        out.wtxidHex = out.txidHex;
    }

    out.totalBytes = rawLen;
    out.baseBytes = (DInt32)baseBuf.GetSize();
    out.witnessBytes = out.isSegwit ? (2 + (witnessEnd - witnessStart)) : 0;
    out.weightUnits = (DUInt32)(out.baseBytes * 3 + out.totalBytes);
    out.vsize = (out.weightUnits + 3u) / 4u;
    if (out.totalBytes > 0 && (DInt32)out.vsize < out.totalBytes)
    {
        out.segwitDiscountPct = ((out.totalBytes - (DInt32)out.vsize) * 100) / out.totalBytes;
    }

    // 综合判定交易大类标签
    DBool hasOpRet = false, hasRunes = false, hasP2A = false, hasOrd = false;
    for (DInt32 i = 0; i < out.outputCount; ++i)
    {
        if (out.outputs[i].scriptType == "OP_RETURN") hasOpRet = true;
        if (out.outputs[i].isRunesRunestone) hasRunes = true;
        if (out.outputs[i].scriptType == "P2A") hasP2A = true;
    }
    for (DInt32 i = 0; i < out.inputCount; ++i)
    {
        if (out.inputs[i].hasOrdinalEnvelope) hasOrd = true;
    }
    if (out.isCoinbase)
        out.txCategory = "Coinbase Block Reward Transaction";
    else if (hasRunes)
        out.txCategory = "Runes Protocol Transaction (OP_RETURN OP_13)";
    else if (hasOrd)
        out.txCategory = "Ordinals Inscription Transaction (Tapscript)";
    else if (out.isTrucV3 && hasP2A)
        out.txCategory = "v3 TRUC + P2A Anchor Transaction";
    else if (hasOpRet)
        out.txCategory = "OP_RETURN Data Transaction";
    else if (out.inputCount > 0 && out.inputs[0].detectedType == "P2WSH Multisig")
        out.txCategory = "P2WSH Native Multisig Transaction";
    else if (out.inputCount > 0 && out.inputs[0].detectedType == "P2WSH Script")
        out.txCategory = "P2WSH Smart Script / Timelock Transaction";
    else if (out.inputCount > 0 && out.inputs[0].detectedType == "P2TR (Key-Path)")
        out.txCategory = "Taproot (P2TR Schnorr) Transaction";
    else if (out.inputCount > 0 && out.inputs[0].detectedType == "P2SH-P2WPKH")
        out.txCategory = "Nested SegWit (P2SH-P2WPKH) Transaction";
    else if (!out.isSegwit)
        out.txCategory = "Legacy Bitcoin Transaction";
    else if (out.outputCount >= 3)
        out.txCategory = "SegWit Batch / CoinJoin Transaction";
    else
        out.txCategory = "Native SegWit (P2WPKH) Transaction";

    out.rawHex = _BytesToHex(rawTx, rawLen, 4096);
    out.ok = true;
    return true;
}

DBool DBtcInspector::DecodeRawTxHex(DCStr rawHex, DBool testnet, DBtcDecodedTx& out, DStringA* errOut)
{
    DBuffer raw;
    if (!_HexToBytes(rawHex, raw, 200000))
    {
        if (errOut) *errOut = "Invalid raw transaction hex format (must be even-length hex string)";
        out.message = errOut ? *errOut : DStringA("Invalid raw transaction hex format");
        return false;
    }
    return DecodeRawTx(raw.GetBuf(), (DInt32)raw.GetSize(), testnet, out, errOut);
}

DBool DBtcInspector::VerifyMerkleProof(DCStr txidHex, DUInt32 posInBlock, const DStringA* siblingsHex,
                                       DInt32 siblingCount, DCStr expectedMerkleRootHex, DBtcMerkleStep* stepsOut,
                                       DInt32 maxSteps, DInt32* stepCountOut, DStringA* computedRootOut)
{
    if (stepCountOut) *stepCountOut = 0;
    if (computedRootOut) *computedRootOut = DStringA();
    if (!txidHex || !expectedMerkleRootHex || siblingCount < 0 || siblingCount > DBTC_INSPECT_MAX_MERKLE_DEPTH)
        return false;
    if (siblingCount > 0 && !siblingsHex) return false;

    DByte txidBE[32], expBE[32];
    if (!DBtcTx::TxidFromHex(txidHex, txidBE) || !DBtcTx::TxidFromHex(expectedMerkleRootHex, expBE)) return false;

    DByte curLE[32];
    for (DInt32 b = 0; b < 32; ++b)
        curLE[b] = txidBE[31 - b];

    DUInt32 idx = posInBlock;
    DInt32 outSteps = 0;
    for (DInt32 lvl = 0; lvl < siblingCount; ++lvl)
    {
        DByte sibBE[32], sibLE[32];
        if (!DBtcTx::TxidFromHex(siblingsHex[lvl].GetStr(), sibBE)) return false;
        for (DInt32 b = 0; b < 32; ++b)
            sibLE[b] = sibBE[31 - b];

        DByte pair[64];
        const DBool sibRight = ((idx & 1u) == 0u);
        if (sibRight)
        {
            DStdLib::memcpy(pair, curLE, 32);
            DStdLib::memcpy(pair + 32, sibLE, 32);
        }
        else
        {
            DStdLib::memcpy(pair, sibLE, 32);
            DStdLib::memcpy(pair + 32, curLE, 32);
        }
        DByte nextLE[32];
        DBtcTx::Hash256(pair, 64, nextLE);
        DStdLib::memcpy(curLE, nextLE, 32);

        if (stepsOut && outSteps < maxSteps)
        {
            DByte nextBE[32];
            for (DInt32 b = 0; b < 32; ++b)
                nextBE[b] = curLE[31 - b];
            stepsOut[outSteps].level = lvl;
            stepsOut[outSteps].siblingHex = DBtcTx::TxidToHex(sibBE);
            stepsOut[outSteps].siblingOnRight = sibRight;
            stepsOut[outSteps].combinedHex = DBtcTx::TxidToHex(nextBE);
            ++outSteps;
        }
        idx >>= 1;
    }

    DByte rootBE[32];
    for (DInt32 b = 0; b < 32; ++b)
        rootBE[b] = curLE[31 - b];
    const DStringA computed = DBtcTx::TxidToHex(rootBE);
    if (computedRootOut) *computedRootOut = computed;
    if (stepCountOut) *stepCountOut = outSteps;
    return DStdLib::memcmp(rootBE, expBE, 32) == 0;
}

DBool DBtcInspector::ValidateForBroadcast(const DByte* rawTx, DInt32 rawLen, DByte txidOut[DBTC_TXID_SIZE],
                                          DInt32* inputCountOut, DInt32* outputCountOut, DStringA* errOut)
{
    if (!rawTx || rawLen < 60 || rawLen > 100000)
    {
        if (errOut) *errOut = "Raw transaction byte length outside standard broadcast limits";
        return false;
    }
    DBtcDecodedTx* dec = ::new (DNewNothrow) DBtcDecodedTx();
    if (!dec)
    {
        if (errOut) *errOut = "Out of memory";
        return false;
    }
    DStringA derr;
    const DBool parsed = DecodeRawTx(rawTx, rawLen, false, *dec, &derr);
    if (!parsed)
    {
        if (errOut) *errOut = derr;
        delete dec;
        return false;
    }
    if (dec->isCoinbase)
    {
        if (errOut) *errOut = "Refusing to broadcast coinbase transaction";
        delete dec;
        return false;
    }
    // 每个输入必须有非空 scriptSig 或非空 witness (防止广播未签名交易)
    for (DInt32 i = 0; i < dec->inputCount; ++i)
    {
        if (dec->inputs[i].scriptSigLen <= 0 && dec->inputs[i].witnessCount <= 0)
        {
            if (errOut) *errOut = "Unsigned input detected; refusing to broadcast";
            delete dec;
            return false;
        }
    }
    // 最多允许 1 个 OP_RETURN 输出且金额必须为 0
    DInt32 opRetCount = 0;
    for (DInt32 i = 0; i < dec->outputCount; ++i)
    {
        if (dec->outputs[i].scriptType == "OP_RETURN")
        {
            ++opRetCount;
            if (dec->outputs[i].valueSats != 0ULL)
            {
                if (errOut) *errOut = "OP_RETURN output value must be 0 satoshis";
                delete dec;
                return false;
            }
        }
    }
    if (opRetCount > 1)
    {
        if (errOut) *errOut = "Standardness policy allows at most 1 OP_RETURN output";
        delete dec;
        return false;
    }

    if (txidOut) DBtcTx::TxidFromHex(dec->txidHex.GetStr(), txidOut);
    if (inputCountOut) *inputCountOut = dec->inputCount;
    if (outputCountOut) *outputCountOut = dec->outputCount;
    delete dec;
    return true;
}
