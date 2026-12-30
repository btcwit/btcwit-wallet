//
//  DBtcAssets.cpp —— 比特币 Runes 符文与 Ordinals 铭文保护/编解码引擎
//  Created by BTCWit Contributors.
//

#include "DBtcAssets.h"
#include "Base/DBuffer.h"
#include "Base/DStdLib.h"

namespace
{
static DBool _AppendLeb(DBuffer& b, DUInt64 v)
{
    DByte tmp[10];
    const DInt32 n = DBtcAssets::EncodeLeb128(v, tmp);
    return b.Append(tmp, n);
}

static DBool _WrapRunestoneScript(const DByte* payload, DInt32 payloadLen, DByte scriptOut[DBTC_MAX_SCRIPT_SIZE],
                                  DInt32& scriptLenOut, DStringA* errOut)
{
    scriptLenOut = 0;
    if (!payload || payloadLen <= 0 || payloadLen > 80 || !scriptOut)
    {
        if (errOut) *errOut = "Runestone payload length must be 1..80 bytes";
        return false;
    }
    DInt32 pos = 0;
    scriptOut[pos++] = 0x6Au;  // OP_RETURN
    scriptOut[pos++] = 0x5Du;  // OP_13 (Runes 协议魔数)
    if (payloadLen <= 75)
    {
        scriptOut[pos++] = (DByte)payloadLen;
    }
    else
    {
        scriptOut[pos++] = 0x4Cu;  // OP_PUSHDATA1
        scriptOut[pos++] = (DByte)payloadLen;
    }
    if (pos + payloadLen > DBTC_MAX_SCRIPT_SIZE)
    {
        if (errOut) *errOut = "Runestone script exceeds buffer size";
        return false;
    }
    DStdLib::memcpy(scriptOut + pos, payload, (DSizeT)payloadLen);
    pos += payloadLen;
    scriptLenOut = pos;
    return true;
}

static DUInt32 _DecodeFirstUtf8CodePoint(DCStr s)
{
    if (!s || !s[0]) return 0u;
    const DByte c0 = (DByte)s[0];
    if (c0 < 0x80u) return (DUInt32)c0;
    if ((c0 & 0xE0u) == 0xC0u && s[1]) return (((DUInt32)(c0 & 0x1Fu)) << 6) | (DUInt32)((DByte)s[1] & 0x3Fu);
    if ((c0 & 0xF0u) == 0xE0u && s[1] && s[2])
        return (((DUInt32)(c0 & 0x0Fu)) << 12) | (((DUInt32)((DByte)s[1] & 0x3Fu)) << 6) |
               (DUInt32)((DByte)s[2] & 0x3Fu);
    if ((c0 & 0xF8u) == 0xF0u && s[1] && s[2] && s[3])
        return (((DUInt32)(c0 & 0x07u)) << 18) | (((DUInt32)((DByte)s[1] & 0x3Fu)) << 12) |
               (((DUInt32)((DByte)s[2] & 0x3Fu)) << 6) | (DUInt32)((DByte)s[3] & 0x3Fu);
    return 0u;
}

static DStringA _EncodeUtf8CodePoint(DUInt32 cp)
{
    char buf[5];
    DInt32 n = 0;
    if (cp == 0u || cp > 0x10FFFFu) return DStringA();
    if (cp < 0x80u)
    {
        buf[n++] = (char)cp;
    }
    else if (cp < 0x800u)
    {
        buf[n++] = (char)(0xC0u | (cp >> 6));
        buf[n++] = (char)(0x80u | (cp & 0x3Fu));
    }
    else if (cp < 0x10000u)
    {
        buf[n++] = (char)(0xE0u | (cp >> 12));
        buf[n++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        buf[n++] = (char)(0x80u | (cp & 0x3Fu));
    }
    else
    {
        buf[n++] = (char)(0xF0u | (cp >> 18));
        buf[n++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        buf[n++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        buf[n++] = (char)(0x80u | (cp & 0x3Fu));
    }
    buf[n] = 0;
    return DStringA(buf, n);
}
}  // namespace

DBtcRuneEdict::DBtcRuneEdict() : blockHeight(0), txIndex(0), amount(0), outputIndex(0) {}

DBtcRunestoneInfo::DBtcRunestoneInfo()
    : ok(false),
      hasEtch(false),
      hasMint(false),
      hasPointer(false),
      pointerOutput(0),
      divisibility(0),
      premine(0),
      mintBlock(0),
      mintTxIndex(0),
      edictCount(0)
{
}

DInt32 DBtcAssets::EncodeLeb128(DUInt64 v, DByte out[10])
{
    DInt32 n = 0;
    do
    {
        DByte b = (DByte)(v & 0x7Fu);
        v >>= 7;
        if (v != 0ULL) b |= 0x80u;
        out[n++] = b;
    } while (v != 0ULL && n < 10);
    return n;
}

DBool DBtcAssets::DecodeLeb128(const DByte* in, DInt32 len, DInt32& pos, DUInt64& out)
{
    out = 0ULL;
    DInt32 shift = 0;
    while (pos < len)
    {
        DByte b = in[pos++];
        if (shift >= 64) return false;
        out |= (DUInt64)(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0u) return true;
        shift += 7;
    }
    return false;
}

DBool DBtcAssets::EncodeRuneName(DCStr name, DUInt64& outVal)
{
    outVal = 0ULL;
    if (!name || !name[0]) return false;
    DInt32 letters = 0;
    DUInt64 acc = 0ULL;
    for (DCStr p = name; *p != 0; ++p)
    {
        unsigned char c = (unsigned char)*p;
        if (c == '.' || c == '-' || c == ' ') continue;
        // 跳过 UTF-8 分隔点 '•' (0xE2 0x80 0xA2)
        if (c == 0xE2u && (unsigned char)p[1] == 0x80u && (unsigned char)p[2] == 0xA2u)
        {
            p += 2;
            continue;
        }
        if (c >= 'a' && c <= 'z') c = (unsigned char)(c - 'a' + 'A');
        if (c < 'A' || c > 'Z') return false;
        if (letters >= 13) return false;  // 26^13 < 2^64
        const DUInt64 d = (DUInt64)(c - 'A');
        if (letters > 0)
        {
            if (acc > (0xFFFFFFFFFFFFFFFFULL - 1ULL) / 26ULL) return false;
            acc = (acc + 1ULL) * 26ULL;
        }
        if (acc > 0xFFFFFFFFFFFFFFFFULL - d) return false;
        acc += d;
        ++letters;
    }
    if (letters <= 0) return false;
    outVal = acc;
    return true;
}

DStringA DBtcAssets::DecodeRuneName(DUInt64 val)
{
    char rev[20];
    DInt32 n = 0;
    DUInt64 x = val;
    while (n < 16)
    {
        rev[n++] = (char)('A' + (x % 26ULL));
        if (x < 26ULL) break;
        x = (x / 26ULL) - 1ULL;
    }
    char out[20];
    for (DInt32 i = 0; i < n; ++i)
        out[i] = rev[n - 1 - i];
    out[n] = 0;
    return DStringA(out, n);
}

DBool DBtcAssets::BuildRunestoneTransfer(DUInt64 runeBlock, DUInt32 runeTxIndex, DUInt64 amount,
                                         DUInt32 targetOutputIdx, DInt32 pointerOutputIdx,
                                         DByte scriptOut[DBTC_MAX_SCRIPT_SIZE], DInt32& scriptLenOut, DStringA* errOut)
{
    if (runeBlock == 0ULL || amount == 0ULL)
    {
        if (errOut) *errOut = "Rune ID (block height:tx index) and transfer amount must be greater than 0";
        return false;
    }
    DBuffer payload;
    if (pointerOutputIdx >= 0)
    {
        // Tag 22 = Pointer (剩余符文自动路由到的输出索引, 避免意外销毁)
        if (!_AppendLeb(payload, 22ULL) || !_AppendLeb(payload, (DUInt64)pointerOutputIdx)) return false;
    }
    // Tag 0 = Body (Edicts 起始标记), 紧跟 4 元组 (block, tx, amount, output)
    if (!_AppendLeb(payload, 0ULL) || !_AppendLeb(payload, runeBlock) || !_AppendLeb(payload, (DUInt64)runeTxIndex) ||
        !_AppendLeb(payload, amount) || !_AppendLeb(payload, (DUInt64)targetOutputIdx))
        return false;
    return _WrapRunestoneScript(payload.GetBuf(), (DInt32)payload.GetSize(), scriptOut, scriptLenOut, errOut);
}

DBool DBtcAssets::BuildRunestoneEtch(DCStr runeName, DCStr symbolUtf8, DUInt32 divisibility, DUInt64 premine,
                                     DByte scriptOut[DBTC_MAX_SCRIPT_SIZE], DInt32& scriptLenOut, DStringA* errOut)
{
    DUInt64 encodedName = 0ULL;
    if (!EncodeRuneName(runeName, encodedName))
    {
        if (errOut) *errOut = "Rune name must be 1..13 letters (A-Z, optional '.' or bullet separators)";
        return false;
    }
    if (divisibility > 38u)
    {
        if (errOut) *errOut = "Rune divisibility must be between 0 and 38";
        return false;
    }
    DBuffer payload;
    // Tag 2 = Flags (bit 0 = Etching = 1)
    if (!_AppendLeb(payload, 2ULL) || !_AppendLeb(payload, 1ULL)) return false;
    // Tag 4 = Rune name integer
    if (!_AppendLeb(payload, 4ULL) || !_AppendLeb(payload, encodedName)) return false;
    if (divisibility > 0u)
    {
        // Tag 1 = Divisibility
        if (!_AppendLeb(payload, 1ULL) || !_AppendLeb(payload, (DUInt64)divisibility)) return false;
    }
    const DUInt32 cp = _DecodeFirstUtf8CodePoint(symbolUtf8);
    if (cp > 0u)
    {
        // Tag 5 = Symbol (Unicode code point)
        if (!_AppendLeb(payload, 5ULL) || !_AppendLeb(payload, (DUInt64)cp)) return false;
    }
    if (premine > 0ULL)
    {
        // Tag 6 = Premine
        if (!_AppendLeb(payload, 6ULL) || !_AppendLeb(payload, premine)) return false;
    }
    return _WrapRunestoneScript(payload.GetBuf(), (DInt32)payload.GetSize(), scriptOut, scriptLenOut, errOut);
}

DBool DBtcAssets::DecodeRunestone(const DByte* script, DInt32 scriptLen, DBtcRunestoneInfo& out)
{
    out = DBtcRunestoneInfo();
    if (!script || scriptLen < 4 || script[0] != 0x6Au || script[1] != 0x5Du) return false;

    DInt32 pos = 2;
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
            return false;
        if (n < 0 || pos + n > scriptLen) return false;
        if (!payload.Append(script + pos, n)) return false;
        pos += n;
    }
    if (payload.GetSize() == 0) return false;

    const DByte* p = payload.GetBuf();
    const DInt32 plen = (DInt32)payload.GetSize();
    DInt32 ppos = 0;
    while (ppos < plen)
    {
        DUInt64 tag = 0;
        if (!DecodeLeb128(p, plen, ppos, tag)) return false;
        if (tag == 0ULL)
        {
            // 解析 Edicts (增量编码: block += dBlock, 若 dBlock==0 则 tx += dTx, 否则 tx = dTx)
            DUInt64 curBlock = 0ULL;
            DUInt32 curTx = 0u;
            while (ppos < plen && out.edictCount < DBTC_RUNES_MAX_EDICTS)
            {
                DUInt64 dBlock = 0, dTx = 0, amt = 0, outIdx = 0;
                if (!DecodeLeb128(p, plen, ppos, dBlock) || !DecodeLeb128(p, plen, ppos, dTx) ||
                    !DecodeLeb128(p, plen, ppos, amt) || !DecodeLeb128(p, plen, ppos, outIdx))
                    return false;
                curBlock += dBlock;
                curTx = (dBlock == 0ULL) ? (curTx + (DUInt32)dTx) : (DUInt32)dTx;
                DBtcRuneEdict& e = out.edicts[out.edictCount++];
                e.blockHeight = curBlock;
                e.txIndex = curTx;
                e.amount = amt;
                e.outputIndex = (DUInt32)outIdx;
            }
            break;
        }
        DUInt64 val = 0;
        if (!DecodeLeb128(p, plen, ppos, val)) return false;
        if (tag == 2ULL && (val & 1ULL) != 0ULL)
            out.hasEtch = true;
        else if (tag == 4ULL)
            out.etchName = DecodeRuneName(val);
        else if (tag == 1ULL)
            out.divisibility = (DUInt32)val;
        else if (tag == 5ULL)
            out.etchSymbol = _EncodeUtf8CodePoint((DUInt32)val);
        else if (tag == 6ULL)
            out.premine = val;
        else if (tag == 20ULL)
        {
            if (!out.hasMint)
            {
                out.hasMint = true;
                out.mintBlock = val;
            }
            else
            {
                out.mintTxIndex = (DUInt32)val;
            }
        }
        else if (tag == 22ULL)
        {
            out.hasPointer = true;
            out.pointerOutput = (DUInt32)val;
        }
    }

    DChar sbuf[160];
    if (out.hasEtch && !out.etchName.IsEmpty())
    {
        DStdLib::snprintf(sbuf, (DInt32)sizeof(sbuf), "Runes etch %s (%s, divisibility %u)", out.etchName.GetStr(),
                          out.etchSymbol.IsEmpty() ? "¤" : out.etchSymbol.GetStr(), (unsigned)out.divisibility);
    }
    else if (out.edictCount > 0)
    {
        DStdLib::snprintf(sbuf, (DInt32)sizeof(sbuf), "Runes transfer (%d edicts, rune %llu:%u -> output #%u)", out.edictCount,
                          (unsigned long long)out.edicts[0].blockHeight, (unsigned)out.edicts[0].txIndex,
                          (unsigned)out.edicts[0].outputIndex);
    }
    else
    {
        DStdLib::snprintf(sbuf, (DInt32)sizeof(sbuf), "Runes Runestone (%d B)", plen);
    }
    out.summary = sbuf;
    out.ok = true;
    return true;
}

DBool DBtcAssets::BuildOrdinalsEnvelopeScript(DCStr mimeType, const DByte* body, DInt32 bodyLen, DByte* outScript,
                                              DInt32 outCap, DInt32& outLen)
{
    outLen = 0;
    if (!mimeType || !mimeType[0] || !outScript || bodyLen < 0 || (bodyLen > 0 && !body)) return false;
    const DInt32 mlen = (DInt32)DStdLib::strlen(mimeType);
    if (mlen > 75) return false;
    DInt32 pos = 0;
    auto putB = [&](DByte b) -> DBool
    {
        if (pos >= outCap) return false;
        outScript[pos++] = b;
        return true;
    };
    auto putPush = [&](const DByte* d, DInt32 n) -> DBool
    {
        if (n <= 75)
        {
            if (!putB((DByte)n)) return false;
        }
        else if (n <= 255)
        {
            if (!putB(0x4Cu) || !putB((DByte)n)) return false;
        }
        else if (n <= 520)
        {
            if (!putB(0x4Du) || !putB((DByte)(n & 0xFF)) || !putB((DByte)((n >> 8) & 0xFF))) return false;
        }
        else
            return false;
        if (pos + n > outCap) return false;
        if (n > 0) DStdLib::memcpy(outScript + pos, d, (DSizeT)n);
        pos += n;
        return true;
    };

    // OP_FALSE(0x00) OP_IF(0x63) PUSH3 "ord" PUSH1 0x01 <mime> OP_0 <chunks <= 520B> OP_ENDIF(0x68)
    if (!putB(0x00u) || !putB(0x63u)) return false;
    static const DByte kOrd[3] = { 'o', 'r', 'd' };
    static const DByte kTag1[1] = { 0x01u };
    if (!putPush(kOrd, 3) || !putPush(kTag1, 1) || !putPush((const DByte*)mimeType, mlen) || !putB(0x00u)) return false;
    DInt32 off = 0;
    while (off < bodyLen)
    {
        DInt32 chunk = (bodyLen - off > 520) ? 520 : (bodyLen - off);
        if (!putPush(body + off, chunk)) return false;
        off += chunk;
    }
    if (!putB(0x68u)) return false;
    outLen = pos;
    return true;
}

DBool DBtcAssets::IsLikelyAssetPostageUtxo(DUInt64 valueSats)
{
    return valueSats > 0ULL && valueSats <= 10000ULL;
}
