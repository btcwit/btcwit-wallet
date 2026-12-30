//
//  DBtcMiniscript.cpp —— 通用比特币 Miniscript 策略编译器 & BIP-341/342 多叶 Tapscript 树实现 (零 CRT)
//  Created by BTCWit Contributors.
//

#include "DBtcMiniscript.h"
#include "Base/DNew.h"
#include "Base/DStdLib.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/ECC/DECP256K1.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Hash/DRIPEMD160.h"
#include "btc/DBtcInspector.h"
#include "btc/DBtcMultisig.h"

namespace
{
static const DInt32 kMaxRecursionDepth = 32;
static const DInt32 kMaxScriptBytes = 3600;
static const char kHexLower[] = "0123456789abcdef";

static DStringA _ToHex(const DByte* b, DInt32 n)
{
    DStringA out;
    if (!b || n <= 0) return out;
    out.Reserve((DUInt32)(n * 2 + 1));
    for (DInt32 i = 0; i < n; ++i)
    {
        char p[3] = { kHexLower[(b[i] >> 4) & 0x0Fu], kHexLower[b[i] & 0x0Fu], 0 };
        out.Append(p);
    }
    return out;
}

static DBool _FromHexStrict(DCStr s, DInt32 hexLen, DByte* out, DInt32 expectedBytes)
{
    if (!s || !out || expectedBytes <= 0 || hexLen != expectedBytes * 2) return false;
    for (DInt32 i = 0; i < expectedBytes; ++i)
    {
        auto hv = [](char c) -> DInt32
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        const DInt32 hi = hv(s[i * 2]);
        const DInt32 lo = hv(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (DByte)((hi << 4) | lo);
    }
    return true;
}

static DBool _PushOp(DBuffer& sc, DByte op)
{
    if ((DInt32)sc.GetSize() + 1 > kMaxScriptBytes) return false;
    return sc.Append(&op, 1u);
}

static DBool _PushData(DBuffer& sc, const DByte* data, DInt32 len)
{
    if (len < 0 || (DInt32)sc.GetSize() + len + 4 > kMaxScriptBytes) return false;
    if (len == 0) return _PushOp(sc, 0x00u);
    if (len == 1 && data[0] >= 1 && data[0] <= 16) return _PushOp(sc, (DByte)(0x50u + data[0]));
    if (len < 0x4C)
    {
        const DByte l = (DByte)len;
        if (!sc.Append(&l, 1u)) return false;
    }
    else if (len <= 0xFF)
    {
        const DByte h[2] = { 0x4Cu, (DByte)len };
        if (!sc.Append(h, 2u)) return false;
    }
    else
    {
        const DByte h[3] = { 0x4Du, (DByte)(len & 0xFFu), (DByte)((len >> 8) & 0xFFu) };
        if (!sc.Append(h, 3u)) return false;
    }
    return sc.Append(data, (DUInt32)len);
}

static DBool _PushScriptInt(DBuffer& sc, DInt64 v)
{
    if (v == 0) return _PushOp(sc, 0x00u);
    if (v >= 1 && v <= 16) return _PushOp(sc, (DByte)(0x50u + (DByte)v));
    if (v == -1) return _PushOp(sc, 0x4Fu);
    DBool neg = (v < 0);
    DUInt64 av = neg ? (DUInt64)(-v) : (DUInt64)v;
    DByte tmp[9];
    DInt32 n = 0;
    while (av > 0ULL && n < 8)
    {
        tmp[n++] = (DByte)(av & 0xFFu);
        av >>= 8;
    }
    if (n > 0 && (tmp[n - 1] & 0x80u) != 0u)
    {
        tmp[n++] = neg ? 0x80u : 0x00u;
    }
    else if (neg && n > 0)
    {
        tmp[n - 1] |= 0x80u;
    }
    return _PushData(sc, tmp, n);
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
    DByte b[5] = { 0xFEu, (DByte)(v & 0xFFu), (DByte)((v >> 8) & 0xFFu), (DByte)((v >> 16) & 0xFFu),
                   (DByte)((v >> 24) & 0xFFu) };
    return out.Append(b, 5u);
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

static DVoid _ComputeTapLeafHash(const DByte* script, DInt32 scriptLen, DByte out32[32])
{
    DBuffer pre;
    const DByte leafVer = 0xC0u;
    pre.Append(&leafVer, 1u);
    _AppendCompactSize(pre, (DUInt64)scriptLen);
    if (script && scriptLen > 0) pre.Append(script, (DUInt32)scriptLen);
    DECP256K1::TaggedHash("TapLeaf", pre.GetBuf(), (DInt32)pre.GetSize(), out32);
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

struct _MsCompiler
{
    DBool isTapscript;
    DInt32 keyCount;
    DInt32 branchCount;
    DBool hasRelLock;
    DUInt32 maxRelLock;
    DBool hasAbsLock;
    DUInt32 maxAbsLock;
    DBool hasHashlock;
    DStringA err;

    _MsCompiler(DBool tap)
        : isTapscript(tap),
          keyCount(0),
          branchCount(1),
          hasRelLock(false),
          maxRelLock(0),
          hasAbsLock(false),
          maxAbsLock(0),
          hasHashlock(false)
    {
    }

    static DStringA TrimSlice(DCStr s, DInt32 len)
    {
        DInt32 a = 0, b = len;
        while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n'))
            ++a;
        while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n'))
            --b;
        return DStringA(s + a, b - a);
    }

    // 按顶层逗号分割参数列表 (忽略嵌套括号内逗号)
    static DInt32 SplitArgs(const DStringA& inner, DStringA* outArgs, DInt32 maxArgs)
    {
        DInt32 cnt = 0, depth = 0, start = 0;
        const DInt32 len = inner.GetDataLength();
        DCStr s = inner.GetStr();
        for (DInt32 i = 0; i <= len; ++i)
        {
            const char c = (i < len) ? s[i] : ',';
            if (c == '(')
                ++depth;
            else if (c == ')')
            {
                if (--depth < 0) return -1;
            }
            else if (c == ',' && depth == 0)
            {
                if (cnt >= maxArgs) return -1;
                outArgs[cnt++] = TrimSlice(s + start, i - start);
                start = i + 1;
            }
        }
        return (depth == 0) ? cnt : -1;
    }

    static DBool ParseU32Strict(const DStringA& s, DUInt32& outVal)
    {
        outVal = 0;
        if (s.IsEmpty() || s.GetDataLength() > 10) return false;
        DUInt64 v = 0;
        for (DInt32 i = 0; i < s.GetDataLength(); ++i)
        {
            const char c = s.GetStr()[i];
            if (c < '0' || c > '9') return false;
            v = v * 10ULL + (DUInt64)(c - '0');
            if (v > 0x7FFFFFFFULL) return false;
        }
        outVal = (DUInt32)v;
        return true;
    }

    DBool ParsePubKeyBytes(const DStringA& keyStr, DBuffer& outKeyBytes)
    {
        outKeyBytes = DBuffer();
        const DInt32 len = keyStr.GetDataLength();
        if (isTapscript)
        {
            if (len == 64)
            {
                DByte k32[32], k33[33], pk64[64];
                if (!_FromHexStrict(keyStr.GetStr(), 64, k32, 32))
                {
                    err = "Tapscript public key must be 64-character x-only hex";
                    return false;
                }
                k33[0] = 0x02u;
                DStdLib::memcpy(k33 + 1, k32, 32);
                if (!DECP256K1::DecompressPubKey(k33, pk64))
                {
                    err = "Tapscript x-only public key is not on the secp256k1 curve";
                    return false;
                }
                return outKeyBytes.Append(k32, 32u);
            }
            if (len == 66)
            {
                // 兼容自动将 33B 压缩公钥截为 32B X-only, 并严格校验曲线点合法性
                DByte k33[33], pk64[64];
                if (!_FromHexStrict(keyStr.GetStr(), 66, k33, 33) || (k33[0] != 0x02u && k33[0] != 0x03u) ||
                    !DECP256K1::DecompressPubKey(k33, pk64))
                {
                    err = "Invalid 33-byte compressed public key or not on the secp256k1 curve";
                    return false;
                }
                return outKeyBytes.Append(k33 + 1, 32u);
            }
            err = "Tapscript public key must be 32 bytes (64 hex) or 33 bytes (66 hex)";
            return false;
        }
        if (len == 66)
        {
            DByte k33[33], pk64[64];
            if (!_FromHexStrict(keyStr.GetStr(), 66, k33, 33) || (k33[0] != 0x02u && k33[0] != 0x03u) ||
                !DECP256K1::DecompressPubKey(k33, pk64))
            {
                err = "P2WSH public key must be a valid 33-byte compressed secp256k1 key (66 hex starting with 02/03)";
                return false;
            }
            return outKeyBytes.Append(k33, 33u);
        }
        err = "P2WSH public key must be a 33-byte compressed public key (66 hex)";
        return false;
    }

    // 融合 v: 包装符 (OP_EQUAL -> OP_EQUALVERIFY, OP_CHECKSIG -> OP_CHECKSIGVERIFY 等)
    // 严格要求末尾字节确为真实操作码而非推送的数据负载末尾字节 (防篡改公钥字节!)
    static DBool ApplyVerifyWrapper(DBuffer& sc, DBool lastWasOpcode)
    {
        if (lastWasOpcode && sc.GetSize() > 0u)
        {
            DByte& last = sc.GetBuf()[sc.GetSize() - 1];
            if (last == 0x87u)
            {
                last = 0x88u;  // OP_EQUAL -> OP_EQUALVERIFY
                return true;
            }
            if (last == 0x9Cu)
            {
                last = 0x9Du;  // OP_NUMEQUAL -> OP_NUMEQUALVERIFY
                return true;
            }
            if (last == 0xACu)
            {
                last = 0xADu;  // OP_CHECKSIG -> OP_CHECKSIGVERIFY
                return true;
            }
            if (last == 0xAEu)
            {
                last = 0xAFu;  // OP_CHECKMULTISIG -> OP_CHECKMULTISIGVERIFY
                return true;
            }
        }
        return _PushOp(sc, 0x69u);  // OP_VERIFY
    }

    DBool CompileNode(const DStringA& rawExpr, DBuffer& outScript, DInt32 depth, DBool& outLastWasOpcode)
    {
        outLastWasOpcode = false;
        if (depth > kMaxRecursionDepth)
        {
            err = "Miniscript nesting depth exceeds safety limit (32)";
            return false;
        }
        DStringA expr = TrimSlice(rawExpr.GetStr(), rawExpr.GetDataLength());
        if (expr.IsEmpty())
        {
            err = "Miniscript sub-expression is empty";
            return false;
        }

        // 1. 剥离前缀包装符 (如 a:, s:, c:, d:, v:, j:, n:, t:, l:, u: 或组合 av:, dv:)
        const DInt32 colonPos = expr.Find(':');
        const DInt32 lparenPos = expr.Find('(');
        if (colonPos > 0 && (lparenPos < 0 || colonPos < lparenPos))
        {
            const char w = expr.GetStr()[0];
            DStringA rest = (colonPos == 1) ? DStringA(expr.GetStr() + 2, expr.GetDataLength() - 2)
                                            : DStringA(expr.GetStr() + 1, expr.GetDataLength() - 1);
            DBuffer inner;
            DBool innerLastOp = false;
            if (!CompileNode(rest, inner, depth + 1, innerLastOp)) return false;

            if (w == 'a')
            {
                outLastWasOpcode = true;
                return _PushOp(outScript, 0x6Bu) && outScript.Append(inner.GetBuf(), inner.GetSize()) &&
                       _PushOp(outScript, 0x6Cu);
            }
            if (w == 's')
            {
                outLastWasOpcode = innerLastOp;
                return _PushOp(outScript, 0x7Cu) && outScript.Append(inner.GetBuf(), inner.GetSize());
            }
            if (w == 'c')
            {
                outLastWasOpcode = true;
                return outScript.Append(inner.GetBuf(), inner.GetSize()) && _PushOp(outScript, 0xACu);
            }
            if (w == 'd')
            {
                outLastWasOpcode = true;
                return _PushOp(outScript, 0x76u) && _PushOp(outScript, 0x63u) &&
                       outScript.Append(inner.GetBuf(), inner.GetSize()) && _PushOp(outScript, 0x68u);
            }
            if (w == 'v')
            {
                outLastWasOpcode = true;
                return ApplyVerifyWrapper(inner, innerLastOp) && outScript.Append(inner.GetBuf(), inner.GetSize());
            }
            if (w == 'j')
            {
                outLastWasOpcode = true;
                return _PushOp(outScript, 0x82u) && _PushOp(outScript, 0x92u) && _PushOp(outScript, 0x63u) &&
                       outScript.Append(inner.GetBuf(), inner.GetSize()) && _PushOp(outScript, 0x68u);
            }
            if (w == 'n')
            {
                outLastWasOpcode = true;
                return outScript.Append(inner.GetBuf(), inner.GetSize()) && _PushOp(outScript, 0x92u);
            }
            if (w == 't')
            {
                outLastWasOpcode = true;
                return outScript.Append(inner.GetBuf(), inner.GetSize()) && _PushOp(outScript, 0x51u);
            }
            if (w == 'l')
            {
                outLastWasOpcode = true;
                return _PushOp(outScript, 0x63u) && _PushOp(outScript, 0x00u) && _PushOp(outScript, 0x67u) &&
                       outScript.Append(inner.GetBuf(), inner.GetSize()) && _PushOp(outScript, 0x68u);
            }
            if (w == 'u')
            {
                outLastWasOpcode = true;
                return _PushOp(outScript, 0x63u) && outScript.Append(inner.GetBuf(), inner.GetSize()) &&
                       _PushOp(outScript, 0x67u) && _PushOp(outScript, 0x00u) && _PushOp(outScript, 0x68u);
            }
            err = "Unknown Miniscript wrapper";
            return false;
        }

        // 2. 常量片段 0 / 1
        if (expr == "0")
        {
            outLastWasOpcode = true;
            return _PushOp(outScript, 0x00u);
        }
        if (expr == "1")
        {
            outLastWasOpcode = true;
            return _PushOp(outScript, 0x51u);
        }

        // 3. 函数片段 name(arg1, arg2, ...)
        if (lparenPos <= 0 || expr.GetStr()[expr.GetDataLength() - 1] != ')')
        {
            err = "Miniscript syntax error: missing valid function parentheses";
            return false;
        }
        const DStringA fn(expr.GetStr(), lparenPos);
        const DStringA argBody(expr.GetStr() + lparenPos + 1, expr.GetDataLength() - lparenPos - 2);
        DStringA args[24];
        const DInt32 nArgs = SplitArgs(argBody, args, 24);
        if (nArgs <= 0)
        {
            err = "Miniscript function arguments are empty or parentheses mismatched";
            return false;
        }

        if (fn == "pk" && nArgs == 1)
        {
            DBuffer kb;
            if (!ParsePubKeyBytes(args[0], kb)) return false;
            ++keyCount;
            outLastWasOpcode = true;
            return _PushData(outScript, kb.GetBuf(), (DInt32)kb.GetSize()) && _PushOp(outScript, 0xACu);
        }
        if (fn == "pk_k" && nArgs == 1)
        {
            DBuffer kb;
            if (!ParsePubKeyBytes(args[0], kb)) return false;
            ++keyCount;
            outLastWasOpcode = false;  // 末尾是公钥数据推送, 非操作码!
            return _PushData(outScript, kb.GetBuf(), (DInt32)kb.GetSize());
        }
        if ((fn == "pkh" || fn == "pk_h") && nArgs == 1)
        {
            DByte h20[20];
            if (args[0].GetDataLength() == 40)
            {
                if (!_FromHexStrict(args[0].GetStr(), 40, h20, 20))
                {
                    err = "pkh hash must be 20 bytes in hex";
                    return false;
                }
            }
            else
            {
                DBuffer kb;
                if (!ParsePubKeyBytes(args[0], kb)) return false;
                DRIPEMD160::Hash160(kb.GetBuf(), (DInt32)kb.GetSize(), h20);
            }
            ++keyCount;
            if (!_PushOp(outScript, 0x76u) || !_PushOp(outScript, 0xA9u) || !_PushData(outScript, h20, 20) ||
                !_PushOp(outScript, 0x88u))
                return false;
            outLastWasOpcode = true;
            return (fn == "pkh") ? _PushOp(outScript, 0xACu) : true;
        }
        if (fn == "older" && nArgs == 1)
        {
            DUInt32 n = 0;
            if (!ParseU32Strict(args[0], n) || (n & ~0x0040FFFFu) != 0u || (n & 0xFFFFu) == 0u)
            {
                err = "older(n) relative timelock value violates BIP-68/112 bitmask rules";
                return false;
            }
            hasRelLock = true;
            if (n > maxRelLock) maxRelLock = n;
            outLastWasOpcode = true;
            return _PushScriptInt(outScript, (DInt64)n) && _PushOp(outScript, 0xB2u);  // OP_CHECKSEQUENCEVERIFY
        }
        if (fn == "after" && nArgs == 1)
        {
            DUInt32 n = 0;
            if (!ParseU32Strict(args[0], n) || n == 0u)
            {
                err = "after(n) absolute timelock value must be a positive integer";
                return false;
            }
            hasAbsLock = true;
            if (n > maxAbsLock) maxAbsLock = n;
            outLastWasOpcode = true;
            return _PushScriptInt(outScript, (DInt64)n) && _PushOp(outScript, 0xB1u);  // OP_CHECKLOCKTIMEVERIFY
        }
        if ((fn == "sha256" || fn == "hash256" || fn == "ripemd160" || fn == "hash160") && nArgs == 1)
        {
            const DInt32 need = (fn == "sha256" || fn == "hash256") ? 32 : 20;
            DByte h[32];
            if (!_FromHexStrict(args[0].GetStr(), args[0].GetDataLength(), h, need))
            {
                err = "Invalid hashlock digest hex length";
                return false;
            }
            const DByte hop = (fn == "sha256")      ? 0xA8u
                              : (fn == "hash256")   ? 0xAAu
                              : (fn == "ripemd160") ? 0xA6u
                                                    : 0xA9u;
            hasHashlock = true;
            outLastWasOpcode = true;
            return _PushOp(outScript, 0x82u) && _PushScriptInt(outScript, 32) && _PushOp(outScript, 0x88u) &&
                   _PushOp(outScript, hop) && _PushData(outScript, h, need) && _PushOp(outScript, 0x87u);
        }
        if (fn == "and_v" && nArgs == 2)
        {
            DBool dummy0 = false;
            return CompileNode(args[0], outScript, depth + 1, dummy0) &&
                   CompileNode(args[1], outScript, depth + 1, outLastWasOpcode);
        }
        if (fn == "and_b" && nArgs == 2)
        {
            DBool d0 = false, d1 = false;
            outLastWasOpcode = true;
            return CompileNode(args[0], outScript, depth + 1, d0) && CompileNode(args[1], outScript, depth + 1, d1) &&
                   _PushOp(outScript, 0x9Au);  // OP_BOOLAND
        }
        if (fn == "and_n" && nArgs == 2)
        {
            DBool d0 = false, d1 = false;
            outLastWasOpcode = true;
            return CompileNode(args[0], outScript, depth + 1, d0) && _PushOp(outScript, 0x64u) &&
                   _PushOp(outScript, 0x00u) && _PushOp(outScript, 0x67u) &&
                   CompileNode(args[1], outScript, depth + 1, d1) && _PushOp(outScript, 0x68u);
        }
        if (fn == "andor" && nArgs == 3)
        {
            ++branchCount;
            DBool d0 = false, d1 = false, d2 = false;
            outLastWasOpcode = true;
            return CompileNode(args[0], outScript, depth + 1, d0) && _PushOp(outScript, 0x64u) &&
                   CompileNode(args[2], outScript, depth + 1, d2) && _PushOp(outScript, 0x67u) &&
                   CompileNode(args[1], outScript, depth + 1, d1) && _PushOp(outScript, 0x68u);
        }
        if (fn == "or_b" && nArgs == 2)
        {
            ++branchCount;
            DBool d0 = false, d1 = false;
            outLastWasOpcode = true;
            return CompileNode(args[0], outScript, depth + 1, d0) && CompileNode(args[1], outScript, depth + 1, d1) &&
                   _PushOp(outScript, 0x9Bu);  // OP_BOOLOR
        }
        if (fn == "or_c" && nArgs == 2)
        {
            ++branchCount;
            DBool d0 = false, d1 = false;
            outLastWasOpcode = true;
            return CompileNode(args[0], outScript, depth + 1, d0) && _PushOp(outScript, 0x64u) &&
                   CompileNode(args[1], outScript, depth + 1, d1) && _PushOp(outScript, 0x68u);
        }
        if (fn == "or_d" && nArgs == 2)
        {
            ++branchCount;
            DBool d0 = false, d1 = false;
            outLastWasOpcode = true;
            return CompileNode(args[0], outScript, depth + 1, d0) && _PushOp(outScript, 0x73u) &&
                   _PushOp(outScript, 0x64u) && CompileNode(args[1], outScript, depth + 1, d1) &&
                   _PushOp(outScript, 0x68u);
        }
        if (fn == "or_i" && nArgs == 2)
        {
            ++branchCount;
            DBool d0 = false, d1 = false;
            outLastWasOpcode = true;
            return _PushOp(outScript, 0x63u) && CompileNode(args[0], outScript, depth + 1, d0) &&
                   _PushOp(outScript, 0x67u) && CompileNode(args[1], outScript, depth + 1, d1) &&
                   _PushOp(outScript, 0x68u);
        }
        if (fn == "thresh" && nArgs >= 2)
        {
            DUInt32 k = 0;
            if (!ParseU32Strict(args[0], k) || k == 0u || (DInt32)k > nArgs - 1)
            {
                err = "thresh(k, ...) threshold out of range";
                return false;
            }
            for (DInt32 i = 1; i < nArgs; ++i)
            {
                DBool di = false;
                if (!CompileNode(args[i], outScript, depth + 1, di)) return false;
                if (i > 1 && !_PushOp(outScript, 0x93u)) return false;  // OP_ADD
            }
            outLastWasOpcode = true;
            return _PushScriptInt(outScript, (DInt64)k) && _PushOp(outScript, 0x87u);
        }
        if (fn == "multi" && nArgs >= 2)
        {
            if (isTapscript)
            {
                err = "Legacy multi() is forbidden in Tapscript; use BIP-342 multi_a() instead";
                return false;
            }
            DUInt32 k = 0;
            const DInt32 n = nArgs - 1;
            if (!ParseU32Strict(args[0], k) || k == 0u || (DInt32)k > n || n > 20)
            {
                err = "Invalid multi(k, ...) threshold or public key count";
                return false;
            }
            if (!_PushScriptInt(outScript, (DInt64)k)) return false;
            for (DInt32 i = 1; i < nArgs; ++i)
            {
                DBuffer kb;
                if (!ParsePubKeyBytes(args[i], kb)) return false;
                ++keyCount;
                if (!_PushData(outScript, kb.GetBuf(), (DInt32)kb.GetSize())) return false;
            }
            outLastWasOpcode = true;
            return _PushScriptInt(outScript, (DInt64)n) && _PushOp(outScript, 0xAEu);  // OP_CHECKMULTISIG
        }
        if (fn == "multi_a" && nArgs >= 2)
        {
            if (!isTapscript)
            {
                err = "multi_a() is only valid in BIP-342 Tapscript; use multi() for P2WSH";
                return false;
            }
            DUInt32 k = 0;
            const DInt32 n = nArgs - 1;
            if (!ParseU32Strict(args[0], k) || k == 0u || (DInt32)k > n || n > 20)
            {
                err = "Invalid multi_a(k, ...) threshold or public key count";
                return false;
            }
            for (DInt32 i = 1; i < nArgs; ++i)
            {
                DBuffer kb;
                if (!ParsePubKeyBytes(args[i], kb)) return false;
                ++keyCount;
                if (!_PushData(outScript, kb.GetBuf(), (DInt32)kb.GetSize())) return false;
                // 首把钥匙 OP_CHECKSIG (0xAC), 后续钥匙 BIP-342 OP_CHECKSIGADD (0xBA)
                if (!_PushOp(outScript, (i == 1) ? 0xACu : 0xBAu)) return false;
            }
            outLastWasOpcode = true;
            return _PushScriptInt(outScript, (DInt64)k) && _PushOp(outScript, 0x9Cu);  // OP_NUMEQUAL
        }

        err = DStringA("Unsupported or malformed Miniscript fragment: ") + fn;
        return false;
    }
};
}  // namespace

DBtcMiniscriptResult::DBtcMiniscriptResult()
    : ok(false),
      isTapscript(false),
      keyCount(0),
      branchCount(0),
      hasRelativeTimelock(false),
      maxRelativeTimelock(0),
      hasAbsoluteTimelock(false),
      maxAbsoluteTimelock(0),
      hasHashlock(false)
{
    DStdLib::memset(tapLeafHash, 0, sizeof(tapLeafHash));
}

DBtcTapscriptLeaf::DBtcTapscriptLeaf()
{
    DStdLib::memset(leafHash, 0, sizeof(leafHash));
}

DBtcTapscriptTree::DBtcTapscriptTree() : ok(false), network(DBTC_NET_MAINNET), outputParity(0), leafCount(0)
{
    DStdLib::memset(internalXOnly, 0, sizeof(internalXOnly));
    DStdLib::memset(outputXOnly, 0, sizeof(outputXOnly));
    DStdLib::memset(merkleRoot, 0, sizeof(merkleRoot));
}

DBool DBtcMiniscript::Compile(DCStr expr, DBool isTapscript, DBtcNetwork net, DBtcMiniscriptResult& out,
                              DStringA* errOut)
{
    out = DBtcMiniscriptResult();
    if (errOut) errOut->Empty();
    if (!expr || !expr[0])
    {
        if (errOut) *errOut = "Miniscript expression is empty";
        out.message = "Miniscript expression is empty";
        return false;
    }

    DStringA s(expr);
    s.Trim();
    // 若存在 BIP-380 #checksum, 必须严格校验 (fail-closed, 绝不静默丢弃损坏校验和)
    const DInt32 hashPos = s.Find('#');
    if (hashPos >= 0)
    {
        if (hashPos == 0)
        {
            out.message = "Miniscript expression body is empty";
            if (errOut) *errOut = out.message;
            return false;
        }
        DStringA body(s.GetStr(), hashPos);
        DStringA provided(s.GetStr() + hashPos + 1, s.GetDataLength() - hashPos - 1);
        DStringA expected = DBtcMultisig::DescriptorChecksum(body.GetStr());
        if (expected.IsEmpty() || provided != expected)
        {
            out.message = "BIP-380 checksum mismatch; verify the policy expression";
            if (errOut) *errOut = out.message;
            return false;
        }
        s = body;
    }
    s.Trim();
    // 兼容自动剥离外层 wsh(...)
    if (s.GetDataLength() > 5 && DStdLib::strncmp(s.GetStr(), "wsh(", 4) == 0 &&
        s.GetStr()[s.GetDataLength() - 1] == ')')
    {
        s = DStringA(s.GetStr() + 4, s.GetDataLength() - 5);
        s.Trim();
    }

    _MsCompiler comp(isTapscript);
    DBool rootLastOp = false;
    if (!comp.CompileNode(s, out.scriptBytes, 0, rootLastOp) || out.scriptBytes.GetSize() == 0u)
    {
        out.message = comp.err.IsEmpty() ? DStringA("Miniscript compilation failed") : comp.err;
        if (errOut) *errOut = out.message;
        return false;
    }

    out.ok = true;
    out.isTapscript = isTapscript;
    out.normalizedExpr = s;
    out.scriptHex = _ToHex(out.scriptBytes.GetBuf(), (DInt32)out.scriptBytes.GetSize());
    out.scriptAsm = DBtcInspector::DisassembleScript(out.scriptBytes.GetBuf(), (DInt32)out.scriptBytes.GetSize());
    out.keyCount = comp.keyCount;
    out.branchCount = comp.branchCount;
    out.hasRelativeTimelock = comp.hasRelLock;
    out.maxRelativeTimelock = comp.maxRelLock;
    out.hasAbsoluteTimelock = comp.hasAbsLock;
    out.maxAbsoluteTimelock = comp.maxAbsLock;
    out.hasHashlock = comp.hasHashlock;

    if (isTapscript)
    {
        _ComputeTapLeafHash(out.scriptBytes.GetBuf(), (DInt32)out.scriptBytes.GetSize(), out.tapLeafHash);
        out.tapLeafHashHex = _ToHex(out.tapLeafHash, 32);
    }
    else
    {
        DByte wsh32[32];
        DDigest::SHA256Span(out.scriptBytes.GetBuf(), out.scriptBytes.GetSize(), wsh32);
        DByte spk[34];
        spk[0] = 0x00u;
        spk[1] = 0x20u;
        DStdLib::memcpy(spk + 2, wsh32, 32);
        out.p2wshAddress = DBtcAddress::ScriptPubKeyToAddressNet(spk, 34, net);
    }

    DChar sb[256];
    DStdLib::snprintf(sb, (DInt32)sizeof(sb), "%s policy compiled: %u bytes | %d keys | %d spend branches%s%s%s",
                      isTapscript ? "BIP-342 Tapscript" : "P2WSH Miniscript", (unsigned)out.scriptBytes.GetSize(),
                      out.keyCount, out.branchCount, out.hasRelativeTimelock ? " | CSV relative timelock" : "",
                      out.hasAbsoluteTimelock ? " | CLTV absolute timelock" : "", out.hasHashlock ? " | hashlock" : "");
    out.policySummary = sb;
    out.message = out.policySummary;
    return true;
}

DStringA DBtcMiniscript::BuildInheritancePolicy(DCStr ownerPubHex, DCStr heirPubHex, DUInt32 delayBlocks)
{
    if (!ownerPubHex || !heirPubHex || delayBlocks == 0u) return DStringA();
    DChar buf[320];
    DStdLib::snprintf(buf, (DInt32)sizeof(buf), "or_d(pk(%s),and_v(v:pk(%s),older(%u)))", ownerPubHex, heirPubHex,
                      (unsigned)delayBlocks);
    return DStringA(buf);
}

DStringA DBtcMiniscript::BuildDegradingMultisigPolicy(DCStr pub1Hex, DCStr pub2Hex, DCStr pub3Hex, DUInt32 delayBlocks,
                                                      DBool isTapscript)
{
    if (!pub1Hex || !pub2Hex || !pub3Hex || delayBlocks == 0u) return DStringA();
    DCStr mfn = isTapscript ? "multi_a" : "multi";
    DChar buf[640];
    DStdLib::snprintf(buf, (DInt32)sizeof(buf), "or_i(%s(2,%s,%s,%s),and_v(v:%s(1,%s,%s,%s),older(%u)))", mfn, pub1Hex,
                      pub2Hex, pub3Hex, mfn, pub1Hex, pub2Hex, pub3Hex, (unsigned)delayBlocks);
    return DStringA(buf);
}

DBool DBtcMiniscript::BuildTapscriptTree(const DByte internalXOnly32[32], const DStringA* leafExprs,
                                         const DStringA* leafLabels, DInt32 leafCount, DBtcNetwork net,
                                         DBtcTapscriptTree& outTree, DStringA* errOut)
{
    outTree = DBtcTapscriptTree();
    if (errOut) errOut->Empty();
    if (!internalXOnly32 || !leafExprs || leafCount <= 0 || leafCount > DBTC_TAPSCRIPT_MAX_LEAVES)
    {
        if (errOut) *errOut = "Tapscript tree leaf count must be between 1 and 8";
        return false;
    }

    DByte intPub33[33], intPub64[64];
    intPub33[0] = 0x02u;
    DStdLib::memcpy(intPub33 + 1, internalXOnly32, 32);
    if (!DECP256K1::DecompressPubKey(intPub33, intPub64))
    {
        if (errOut) *errOut = "Internal Taproot x-only public key is not on the secp256k1 curve";
        return false;
    }

    // 1. 逐片编译 Tapscript 叶子并计算 TapLeaf 哈希
    DByte leafHashes[DBTC_TAPSCRIPT_MAX_LEAVES][32];
    for (DInt32 i = 0; i < leafCount; ++i)
    {
        DBtcMiniscriptResult mr;
        if (!Compile(leafExprs[i].GetStr(), true, net, mr, errOut)) return false;
        outTree.leaves[i].label = (leafLabels && !leafLabels[i].IsEmpty()) ? leafLabels[i] : DStringA("TapLeaf");
        outTree.leaves[i].miniscriptExpr = mr.normalizedExpr;
        outTree.leaves[i].scriptBytes = mr.scriptBytes;
        outTree.leaves[i].scriptHex = mr.scriptHex;
        outTree.leaves[i].scriptAsm = mr.scriptAsm;
        DStdLib::memcpy(outTree.leaves[i].leafHash, mr.tapLeafHash, 32);
        DStdLib::memcpy(leafHashes[i], mr.tapLeafHash, 32);
    }

    // 2. 递归平衡划分 [lo, hi) 构造 BIP-341 TapBranch Merkle 树并记录每片叶子的 Control Block 兄弟路径
    DByte paths[DBTC_TAPSCRIPT_MAX_LEAVES][4][32];
    DInt32 pathLens[DBTC_TAPSCRIPT_MAX_LEAVES];
    DStdLib::memset(pathLens, 0, sizeof(pathLens));

    struct _TreeBuilder
    {
        const DByte (*lh)[32];
        DByte (*paths)[4][32];
        DInt32* pLens;

        DVoid Build(DInt32 lo, DInt32 hi, DByte outHash[32])
        {
            if (hi - lo == 1)
            {
                DStdLib::memcpy(outHash, lh[lo], 32);
                return;
            }
            const DInt32 mid = lo + (hi - lo) / 2;
            DByte hL[32], hR[32];
            Build(lo, mid, hL);
            Build(mid, hi, hR);
            for (DInt32 i = lo; i < mid; ++i)
            {
                if (pLens[i] < 4) DStdLib::memcpy(paths[i][pLens[i]++], hR, 32);
            }
            for (DInt32 i = mid; i < hi; ++i)
            {
                if (pLens[i] < 4) DStdLib::memcpy(paths[i][pLens[i]++], hL, 32);
            }
            _ComputeTapBranchHash(hL, hR, outHash);
        }
    };

    _TreeBuilder tb = { leafHashes, paths, pathLens };
    tb.Build(0, leafCount, outTree.merkleRoot);

    // 3. BIP-341 TapTweak: t = TaggedHash("TapTweak", internalXOnly[32] || merkleRoot[32]), Q = P + t*G
    DByte tweakIn[64], tweak[32], outPub64[64];
    DStdLib::memcpy(tweakIn, internalXOnly32, 32);
    DStdLib::memcpy(tweakIn + 32, outTree.merkleRoot, 32);
    DECP256K1::TaggedHash("TapTweak", tweakIn, 64, tweak);
    if (!DECP256K1::PointAddScalarG(tweak, intPub64, outPub64))
    {
        if (errOut) *errOut = "BIP-341 TapTweak output key derivation failed";
        return false;
    }

    DStdLib::memcpy(outTree.internalXOnly, internalXOnly32, 32);
    DStdLib::memcpy(outTree.outputXOnly, outPub64, 32);
    outTree.outputParity = (DByte)(outPub64[63] & 1u);
    outTree.merkleRootHex = _ToHex(outTree.merkleRoot, 32);
    outTree.network = net;
    outTree.taprootAddress = DBtcAddress::ToBech32mP2TRNet(outTree.outputXOnly, net);
    outTree.leafCount = leafCount;

    // 4. 为每片叶子拼装 BIP-341 Control Block: (0xC0 | outputParity) || internalXOnly[32] || siblings...
    for (DInt32 i = 0; i < leafCount; ++i)
    {
        DBuffer cb;
        const DByte first = (DByte)(0xC0u | (outTree.outputParity & 1u));
        cb.Append(&first, 1u);
        cb.Append(outTree.internalXOnly, 32u);
        for (DInt32 s = 0; s < pathLens[i]; ++s)
            cb.Append(paths[i][s], 32u);
        outTree.leaves[i].controlBlock = cb;
        outTree.leaves[i].controlBlockHex = _ToHex(cb.GetBuf(), (DInt32)cb.GetSize());
    }

    outTree.ok = !outTree.taprootAddress.IsEmpty();
    outTree.message = "BIP-341 multi-leaf Tapscript tree constructed";
    return outTree.ok;
}

DBool DBtcMiniscript::BuildAndSignTapscriptSpend(const DBtcTapscriptTree& tree, DInt32 leafIndex, const DBtcUtxo& utxo,
                                                 DCStr toAddress, DUInt64 feeSats, DUInt32 nSequence, DUInt32 nLockTime,
                                                 const DByte (*leafSignerPrivKeys)[32], DInt32 signerCount,
                                                 const DBuffer* extraWitnessBottom, DInt32 extraWitnessCount,
                                                 DBtcSignedTx& outTx, DStringA* errOut)
{
    outTx = DBtcSignedTx();
    if (errOut) errOut->Empty();
    if (!tree.ok || leafIndex < 0 || leafIndex >= tree.leafCount || !toAddress || !leafSignerPrivKeys ||
        signerCount <= 0 || signerCount > 8)
    {
        if (errOut) *errOut = "Invalid Tapscript spend parameters";
        return false;
    }
    if (feeSats > ~0ULL - 546ULL || utxo.valueSats <= feeSats + 546ULL)
    {
        if (errOut) *errOut = "UTXO value is insufficient to cover miner fee and dust limit";
        return false;
    }
    DBtcAddrInfo toInfo;
    if (!DBtcAddress::ParseAddress(toAddress, toInfo) || toInfo.scriptPubKeyLen <= 0)
    {
        if (errOut) *errOut = "Invalid recipient address";
        return false;
    }
    const DByte* toSpk = toInfo.scriptPubKey;
    const DInt32 toSpkLen = toInfo.scriptPubKeyLen;

    const DUInt64 outVal = utxo.valueSats - feeSats;
    const DBtcTapscriptLeaf& leaf = tree.leaves[leafIndex];

    // 1. 按 BIP-341/342 规范计算 Tapscript Sighash (epoch=0x00, hash_type=0x00 SIGHASH_DEFAULT, ext_flag=1)
    DByte prevSpk[34];
    prevSpk[0] = 0x51u;
    prevSpk[1] = 0x20u;
    DStdLib::memcpy(prevSpk + 2, tree.outputXOnly, 32);

    // sha_prevouts
    DByte prevoutSer[36];
    for (DInt32 b = 0; b < 32; ++b)
        prevoutSer[b] = utxo.txid[31 - b];
    _PutU32LE(prevoutSer + 32, utxo.vout);
    DByte shaPrevouts[32];
    DDigest::SHA256Span(prevoutSer, 36u, shaPrevouts);

    // sha_amounts
    DByte amtSer[8];
    _PutU64LE(amtSer, utxo.valueSats);
    DByte shaAmounts[32];
    DDigest::SHA256Span(amtSer, 8u, shaAmounts);

    // sha_scriptpubkeys
    DByte spkSer[35];
    spkSer[0] = 34u;
    DStdLib::memcpy(spkSer + 1, prevSpk, 34);
    DByte shaSpks[32];
    DDigest::SHA256Span(spkSer, 35u, shaSpks);

    // sha_sequences
    DByte seqSer[4];
    _PutU32LE(seqSer, nSequence);
    DByte shaSeqs[32];
    DDigest::SHA256Span(seqSer, 4u, shaSeqs);

    // sha_outputs
    DBuffer outSer;
    DByte ovLe[8];
    _PutU64LE(ovLe, outVal);
    if (!outSer.Append(ovLe, 8u) || !_AppendCompactSize(outSer, (DUInt64)toSpkLen) ||
        !outSer.Append(toSpk, (DUInt32)toSpkLen))
    {
        if (errOut) *errOut = "Out of memory serializing Tapscript outputs";
        return false;
    }
    DByte shaOutputs[32];
    DDigest::SHA256Span(outSer.GetBuf(), outSer.GetSize(), shaOutputs);

    // sigmsg: epoch(0x00) || hash_type(0x00) || nVersion(2 LE) || nLockTime(LE) || sha_prevouts || sha_amounts ||
    //         sha_scriptpubkeys || sha_sequences || sha_outputs || spend_type(0x02: ext_flag=1, no annex) ||
    //         input_index(0 LE) || tapleaf_hash[32] || key_version(0x00) || codesep_pos(0xFFFFFFFF LE)
    DBuffer sigMsg;
    const DByte hdr2[2] = { 0x00u, 0x00u };
    DByte vLe[4], ltLe[4];
    _PutU32LE(vLe, 2u);
    _PutU32LE(ltLe, nLockTime);
    const DByte spendType = 0x02u;  // ext_flag = 1 (Tapscript!)
    const DByte inIdx0[4] = { 0, 0, 0, 0 };
    const DByte kvAndCodeSep[5] = { 0x00u, 0xFFu, 0xFFu, 0xFFu, 0xFFu };
    if (!sigMsg.Append(hdr2, 2u) || !sigMsg.Append(vLe, 4u) || !sigMsg.Append(ltLe, 4u) ||
        !sigMsg.Append(shaPrevouts, 32u) || !sigMsg.Append(shaAmounts, 32u) || !sigMsg.Append(shaSpks, 32u) ||
        !sigMsg.Append(shaSeqs, 32u) || !sigMsg.Append(shaOutputs, 32u) || !sigMsg.Append(&spendType, 1u) ||
        !sigMsg.Append(inIdx0, 4u) || !sigMsg.Append(leaf.leafHash, 32u) || !sigMsg.Append(kvAndCodeSep, 5u))
    {
        if (errOut) *errOut = "Failed to allocate Tapscript sighash buffer";
        return false;
    }

    DByte sighash[32];
    DECP256K1::TaggedHash("TapSighash", sigMsg.GetBuf(), (DInt32)sigMsg.GetSize(), sighash);

    // 2. 用每把叶子私钥生成 64B BIP-340 Schnorr 签名
    DByte sigs[8][64];
    for (DInt32 i = 0; i < signerCount; ++i)
    {
        DByte aux[32];
        if (!DCSPRNG::GetBytes(aux, 32)) DStdLib::memset(aux, 0, sizeof(aux));
        if (!DECP256K1::SchnorrSign(leafSignerPrivKeys[i], sighash, aux, sigs[i]))
        {
            DSecureZero(aux, sizeof(aux));
            DSecureZero(sigs, sizeof(sigs));
            if (errOut) *errOut = "Tapscript BIP-340 Schnorr signing failed";
            return false;
        }
        DSecureZero(aux, sizeof(aux));
    }

    // 3. 序列化完整 SegWit v1 Tapscript 交易 (含 witness = [sigs..., extra..., leafScript, controlBlock])
    DBuffer baseTx;
    const DByte one = 1u;
    const DByte zero = 0u;
    if (!baseTx.Append(vLe, 4u) || !baseTx.Append(&one, 1u) || !baseTx.Append(prevoutSer, 36u) ||
        !baseTx.Append(&zero, 1u) || !baseTx.Append(seqSer, 4u) || !baseTx.Append(&one, 1u) ||
        !baseTx.Append(outSer.GetBuf(), outSer.GetSize()) || !baseTx.Append(ltLe, 4u) || baseTx.GetSize() < 8u)
    {
        DSecureZero(sigs, sizeof(sigs));
        if (errOut) *errOut = "Failed to serialize Tapscript base transaction";
        return false;
    }

    // 计算无见证 TXID
    DByte h1[32], txidLe[32], txidBe[32];
    DDigest::SHA256Span(baseTx.GetBuf(), baseTx.GetSize(), h1);
    DDigest::SHA256Span(h1, 32u, txidLe);
    for (DInt32 b = 0; b < 32; ++b)
        txidBe[b] = txidLe[31 - b];

    // 拼装完整 BIP-141 见证交易
    DBuffer fullTx;
    const DByte swFlag[2] = { 0x00u, 0x01u };
    DBool serOk = fullTx.Append(vLe, 4u) && fullTx.Append(swFlag, 2u) &&
                  fullTx.Append(baseTx.GetBuf() + 4, baseTx.GetSize() - 8u);

    const DInt32 exCnt = (extraWitnessBottom && extraWitnessCount > 0) ? extraWitnessCount : 0;
    const DInt32 totalWitItems = signerCount + exCnt + 2;
    serOk = serOk && _AppendCompactSize(fullTx, (DUInt64)totalWitItems);
    for (DInt32 i = 0; serOk && i < signerCount; ++i)
    {
        serOk = _AppendCompactSize(fullTx, 64ULL) && fullTx.Append(sigs[i], 64u);
    }
    DSecureZero(sigs, sizeof(sigs));
    for (DInt32 i = 0; serOk && i < exCnt; ++i)
    {
        serOk = _AppendCompactSize(fullTx, (DUInt64)extraWitnessBottom[i].GetSize());
        if (serOk && extraWitnessBottom[i].GetSize() > 0u)
            serOk = fullTx.Append(extraWitnessBottom[i].GetBuf(), extraWitnessBottom[i].GetSize());
    }
    serOk = serOk && _AppendCompactSize(fullTx, (DUInt64)leaf.scriptBytes.GetSize()) &&
            fullTx.Append(leaf.scriptBytes.GetBuf(), leaf.scriptBytes.GetSize()) &&
            _AppendCompactSize(fullTx, (DUInt64)leaf.controlBlock.GetSize()) &&
            fullTx.Append(leaf.controlBlock.GetBuf(), leaf.controlBlock.GetSize()) && fullTx.Append(ltLe, 4u);
    if (!serOk)
    {
        if (errOut) *errOut = "Out of memory serializing Tapscript witness transaction";
        return false;
    }

    if ((DInt32)fullTx.GetSize() > (DInt32)sizeof(outTx.rawBytes))
    {
        if (errOut) *errOut = "Tapscript transaction size exceeds limit";
        return false;
    }

    DStdLib::memcpy(outTx.rawBytes, fullTx.GetBuf(), fullTx.GetSize());
    outTx.rawLen = (DInt32)fullTx.GetSize();
    outTx.baseLen = (DInt32)baseTx.GetSize();
    DStdLib::memcpy(outTx.txid, txidBe, 32);
    outTx.txidHex = _ToHex(txidBe, 32);
    const DUInt32 baseBytes = baseTx.GetSize();
    const DUInt32 witBytes = fullTx.GetSize() - baseBytes;
    const DUInt32 weight = baseBytes * 4u + witBytes;
    outTx.vsize = (weight + 3u) / 4u;
    outTx.totalInSats = utxo.valueSats;
    outTx.totalOutSats = outVal;
    outTx.feeSats = feeSats;
    outTx.changeSats = 0;
    outTx.usedInputCount = 1;
    outTx.finalOutputCount = 1;
    outTx.ok = true;
    outTx.message = "BIP-342 Tapscript spend transaction signed";
    return true;
}

namespace
{
static const DInt32 kP2wshMaxWitItems = 64;

struct _P2wshWit
{
    DBool ok;
    DInt32 count;
    DBuffer items[kP2wshMaxWitItems];
    DInt32 totalBytes;

    _P2wshWit() : ok(false), count(0), totalBytes(0) {}

    DBool PushItem(const DByte* data, DInt32 len)
    {
        if (count >= kP2wshMaxWitItems || len < 0) return false;
        DBuffer b;
        if (len > 0 && !b.Append(data, (DUInt32)len)) return false;
        items[count++] = b;
        totalBytes += 1 + len;
        return true;
    }

    DBool PushEmpty()
    {
        return PushItem(NULL, 0);
    }

    DBool PushOne()
    {
        const DByte one = 0x01u;
        return PushItem(&one, 1);
    }

    DBool AppendFrom(const _P2wshWit& other)
    {
        if (!other.ok || count + other.count > kP2wshMaxWitItems) return false;
        for (DInt32 i = 0; i < other.count; ++i)
        {
            items[count++] = other.items[i];
        }
        totalBytes += other.totalBytes;
        return true;
    }
};

struct _P2wshSatPair
{
    _P2wshWit sat;
    _P2wshWit dissat;
};

struct _P2wshSignerEntry
{
    DByte pub33[33];
    DByte hash160[20];
    DByte derSig[73];
    DInt32 derLen;
};

struct _MsP2wshSatisfier
{
    const _P2wshSignerEntry* signers;
    DInt32 signerCount;
    const DByte (*preimages)[32];
    DInt32 preimageCount;
    DUInt32 nSequence;
    DUInt32 nLockTime;

    static _P2wshWit Combine(const _P2wshWit& bottom, const _P2wshWit& top)
    {
        _P2wshWit r;
        if (!bottom.ok || !top.ok) return r;
        r.ok = true;
        if (!r.AppendFrom(bottom) || !r.AppendFrom(top)) r.ok = false;
        return r;
    }

    static _P2wshWit Better(const _P2wshWit& a, const _P2wshWit& b)
    {
        if (!a.ok) return b;
        if (!b.ok) return a;
        return (a.totalBytes <= b.totalBytes) ? a : b;
    }

    DInt32 FindSignerByPub33(const DByte pub33[33]) const
    {
        for (DInt32 i = 0; i < signerCount; ++i)
        {
            if (DStdLib::memcmp(signers[i].pub33, pub33, 33) == 0) return i;
        }
        return -1;
    }

    DInt32 FindSignerByHash160(const DByte h20[20]) const
    {
        for (DInt32 i = 0; i < signerCount; ++i)
        {
            if (DStdLib::memcmp(signers[i].hash160, h20, 20) == 0) return i;
        }
        return -1;
    }

    DInt32 FindPreimage(const DStringA& hashFn, const DByte* expectedHash, DInt32 expectedLen) const
    {
        if (!preimages || preimageCount <= 0) return -1;
        for (DInt32 i = 0; i < preimageCount; ++i)
        {
            DByte h[32];
            DStdLib::memset(h, 0, sizeof(h));
            if (hashFn == "sha256")
            {
                DDigest::SHA256Span(preimages[i], 32u, h);
            }
            else if (hashFn == "hash256")
            {
                DByte h1[32];
                DDigest::SHA256Span(preimages[i], 32u, h1);
                DDigest::SHA256Span(h1, 32u, h);
            }
            else if (hashFn == "ripemd160")
            {
                DRIPEMD160::Hash(preimages[i], 32, h);
            }
            else if (hashFn == "hash160")
            {
                DRIPEMD160::Hash160(preimages[i], 32, h);
            }
            else
            {
                continue;
            }
            if (DStdLib::memcmp(h, expectedHash, (DSizeT)expectedLen) == 0) return i;
        }
        return -1;
    }

    _P2wshSatPair Solve(const DStringA& rawExpr, DInt32 depth) const
    {
        _P2wshSatPair res;
        if (depth > kMaxRecursionDepth) return res;
        DStringA expr = _MsCompiler::TrimSlice(rawExpr.GetStr(), rawExpr.GetDataLength());
        if (expr.IsEmpty()) return res;

        // 1. 剥离前缀包装符 a:/s:/c:/d:/v:/j:/n:/t:/l:/u:
        const DInt32 colonPos = expr.Find(':');
        const DInt32 lparenPos = expr.Find('(');
        if (colonPos > 0 && (lparenPos < 0 || colonPos < lparenPos))
        {
            const char w = expr.GetStr()[0];
            DStringA rest = (colonPos == 1) ? DStringA(expr.GetStr() + 2, expr.GetDataLength() - 2)
                                            : DStringA(expr.GetStr() + 1, expr.GetDataLength() - 1);
            _P2wshSatPair sub = Solve(rest, depth + 1);
            if (w == 'a' || w == 's' || w == 'c' || w == 'n') return sub;
            if (w == 'v' || w == 't')
            {
                res.sat = sub.sat;
                return res;
            }
            if (w == 'd' || w == 'u')
            {
                if (sub.sat.ok)
                {
                    res.sat = sub.sat;
                    if (!res.sat.PushOne()) res.sat.ok = false;
                }
                res.dissat.ok = true;
                if (!res.dissat.PushEmpty()) res.dissat.ok = false;
                return res;
            }
            if (w == 'j')
            {
                res.sat = sub.sat;
                res.dissat.ok = true;
                if (!res.dissat.PushEmpty()) res.dissat.ok = false;
                return res;
            }
            if (w == 'l')
            {
                if (sub.sat.ok)
                {
                    res.sat = sub.sat;
                    if (!res.sat.PushEmpty()) res.sat.ok = false;
                }
                res.dissat.ok = true;
                if (!res.dissat.PushOne()) res.dissat.ok = false;
                return res;
            }
            return res;
        }

        if (expr == "1")
        {
            res.sat.ok = true;
            return res;
        }
        if (expr == "0")
        {
            res.dissat.ok = true;
            return res;
        }
        if (lparenPos <= 0 || expr.GetStr()[expr.GetDataLength() - 1] != ')') return res;

        const DStringA fn(expr.GetStr(), lparenPos);
        const DStringA argBody(expr.GetStr() + lparenPos + 1, expr.GetDataLength() - lparenPos - 2);
        DStringA args[24];
        const DInt32 nArgs = _MsCompiler::SplitArgs(argBody, args, 24);
        if (nArgs <= 0) return res;

        if ((fn == "pk" || fn == "pk_k") && nArgs == 1)
        {
            DByte pub33[33];
            if (_FromHexStrict(args[0].GetStr(), args[0].GetDataLength(), pub33, 33))
            {
                const DInt32 si = FindSignerByPub33(pub33);
                if (si >= 0)
                {
                    res.sat.ok = true;
                    if (!res.sat.PushItem(signers[si].derSig, signers[si].derLen)) res.sat.ok = false;
                }
                res.dissat.ok = true;
                if (!res.dissat.PushEmpty()) res.dissat.ok = false;
            }
            return res;
        }

        if ((fn == "pkh" || fn == "pk_h") && nArgs == 1)
        {
            DByte h20[20];
            DByte knownPub33[33];
            DBool havePub = false;
            if (args[0].GetDataLength() == 40)
            {
                if (!_FromHexStrict(args[0].GetStr(), 40, h20, 20)) return res;
            }
            else if (args[0].GetDataLength() == 66 && _FromHexStrict(args[0].GetStr(), 66, knownPub33, 33))
            {
                DRIPEMD160::Hash160(knownPub33, 33, h20);
                havePub = true;
            }
            else
            {
                return res;
            }
            const DInt32 si = FindSignerByHash160(h20);
            if (si >= 0)
            {
                res.sat.ok = true;
                if (!res.sat.PushItem(signers[si].derSig, signers[si].derLen) ||
                    !res.sat.PushItem(signers[si].pub33, 33))
                    res.sat.ok = false;
                DStdLib::memcpy(knownPub33, signers[si].pub33, 33);
                havePub = true;
            }
            if (havePub)
            {
                res.dissat.ok = true;
                if (!res.dissat.PushEmpty() || !res.dissat.PushItem(knownPub33, 33)) res.dissat.ok = false;
            }
            return res;
        }

        if (fn == "older" && nArgs == 1)
        {
            DUInt32 req = 0;
            if (_MsCompiler::ParseU32Strict(args[0], req) && (nSequence & 0x80000000u) == 0u &&
                (nSequence & 0x00400000u) == (req & 0x00400000u) && (nSequence & 0xFFFFu) >= (req & 0xFFFFu))
            {
                res.sat.ok = true;
            }
            return res;
        }

        if (fn == "after" && nArgs == 1)
        {
            DUInt32 req = 0;
            if (_MsCompiler::ParseU32Strict(args[0], req) && nSequence != 0xFFFFFFFFu && nLockTime >= req &&
                ((req < 500000000u) == (nLockTime < 500000000u)))
            {
                res.sat.ok = true;
            }
            return res;
        }

        if ((fn == "sha256" || fn == "hash256" || fn == "ripemd160" || fn == "hash160") && nArgs == 1)
        {
            const DInt32 need = (fn == "sha256" || fn == "hash256") ? 32 : 20;
            DByte expectedH[32];
            if (!_FromHexStrict(args[0].GetStr(), args[0].GetDataLength(), expectedH, need)) return res;
            const DInt32 pi = FindPreimage(fn, expectedH, need);
            if (pi >= 0)
            {
                res.sat.ok = true;
                if (!res.sat.PushItem(preimages[pi], 32)) res.sat.ok = false;
            }
            DByte dummy32[32];
            DStdLib::memset(dummy32, 0, sizeof(dummy32));
            DByte checkH[32];
            DStdLib::memset(checkH, 0, sizeof(checkH));
            if (fn == "sha256")
                DDigest::SHA256Span(dummy32, 32u, checkH);
            else if (fn == "hash256")
            {
                DByte t1[32];
                DDigest::SHA256Span(dummy32, 32u, t1);
                DDigest::SHA256Span(t1, 32u, checkH);
            }
            else if (fn == "ripemd160")
                DRIPEMD160::Hash(dummy32, 32, checkH);
            else
                DRIPEMD160::Hash160(dummy32, 32, checkH);
            if (DStdLib::memcmp(checkH, expectedH, (DSizeT)need) == 0) dummy32[0] = 1u;
            res.dissat.ok = true;
            if (!res.dissat.PushItem(dummy32, 32)) res.dissat.ok = false;
            return res;
        }

        if (fn == "multi" && nArgs >= 2)
        {
            DUInt32 k = 0;
            const DInt32 n = nArgs - 1;
            if (!_MsCompiler::ParseU32Strict(args[0], k) || k == 0u || (DInt32)k > n || n > 20) return res;
            DInt32 matched[20];
            DInt32 mCnt = 0;
            for (DInt32 i = 0; i < n; ++i)
            {
                DByte pub33[33];
                if (!_FromHexStrict(args[1 + i].GetStr(), args[1 + i].GetDataLength(), pub33, 33)) return res;
                const DInt32 si = FindSignerByPub33(pub33);
                if (si >= 0 && mCnt < (DInt32)k) matched[mCnt++] = si;
            }
            if (mCnt == (DInt32)k)
            {
                res.sat.ok = true;
                if (!res.sat.PushEmpty()) res.sat.ok = false;  // BIP-147 OP_CHECKMULTISIG dummy 0
                for (DInt32 i = 0; res.sat.ok && i < mCnt; ++i)
                {
                    if (!res.sat.PushItem(signers[matched[i]].derSig, signers[matched[i]].derLen)) res.sat.ok = false;
                }
            }
            res.dissat.ok = true;
            for (DUInt32 i = 0; res.dissat.ok && i < k + 1u; ++i)
            {
                if (!res.dissat.PushEmpty()) res.dissat.ok = false;
            }
            return res;
        }

        if (fn == "and_v" && nArgs == 2)
        {
            const _P2wshSatPair x = Solve(args[0], depth + 1);
            const _P2wshSatPair y = Solve(args[1], depth + 1);
            res.sat = Combine(y.sat, x.sat);
            return res;
        }
        if (fn == "and_b" && nArgs == 2)
        {
            const _P2wshSatPair x = Solve(args[0], depth + 1);
            const _P2wshSatPair y = Solve(args[1], depth + 1);
            res.sat = Combine(y.sat, x.sat);
            res.dissat = Combine(y.dissat, x.dissat);
            return res;
        }
        if (fn == "and_n" && nArgs == 2)
        {
            const _P2wshSatPair x = Solve(args[0], depth + 1);
            const _P2wshSatPair y = Solve(args[1], depth + 1);
            res.sat = Combine(y.sat, x.sat);
            res.dissat = x.dissat;
            return res;
        }
        if (fn == "andor" && nArgs == 3)
        {
            const _P2wshSatPair x = Solve(args[0], depth + 1);
            const _P2wshSatPair y = Solve(args[1], depth + 1);
            const _P2wshSatPair z = Solve(args[2], depth + 1);
            res.sat = Better(Combine(y.sat, x.sat), Combine(z.sat, x.dissat));
            res.dissat = Combine(z.dissat, x.dissat);
            return res;
        }
        if (fn == "or_b" && nArgs == 2)
        {
            const _P2wshSatPair x = Solve(args[0], depth + 1);
            const _P2wshSatPair y = Solve(args[1], depth + 1);
            res.sat = Better(Combine(y.dissat, x.sat), Combine(y.sat, x.dissat));
            res.dissat = Combine(y.dissat, x.dissat);
            return res;
        }
        if (fn == "or_c" && nArgs == 2)
        {
            const _P2wshSatPair x = Solve(args[0], depth + 1);
            const _P2wshSatPair y = Solve(args[1], depth + 1);
            res.sat = Better(x.sat, Combine(y.sat, x.dissat));
            return res;
        }
        if (fn == "or_d" && nArgs == 2)
        {
            const _P2wshSatPair x = Solve(args[0], depth + 1);
            const _P2wshSatPair y = Solve(args[1], depth + 1);
            res.sat = Better(x.sat, Combine(y.sat, x.dissat));
            res.dissat = Combine(y.dissat, x.dissat);
            return res;
        }
        if (fn == "or_i" && nArgs == 2)
        {
            const _P2wshSatPair x = Solve(args[0], depth + 1);
            const _P2wshSatPair y = Solve(args[1], depth + 1);
            _P2wshWit leftSat = x.sat;
            if (leftSat.ok && !leftSat.PushOne()) leftSat.ok = false;
            _P2wshWit rightSat = y.sat;
            if (rightSat.ok && !rightSat.PushEmpty()) rightSat.ok = false;
            res.sat = Better(leftSat, rightSat);

            _P2wshWit leftDis = x.dissat;
            if (leftDis.ok && !leftDis.PushOne()) leftDis.ok = false;
            _P2wshWit rightDis = y.dissat;
            if (rightDis.ok && !rightDis.PushEmpty()) rightDis.ok = false;
            res.dissat = Better(leftDis, rightDis);
            return res;
        }
        if (fn == "thresh" && nArgs >= 2)
        {
            DUInt32 k = 0;
            const DInt32 n = nArgs - 1;
            if (!_MsCompiler::ParseU32Strict(args[0], k) || k == 0u || (DInt32)k > n || n > 20) return res;
            _P2wshSatPair* subs = ::new (DNewNothrow) _P2wshSatPair[(DSizeT)n];
            if (!subs) return res;
            for (DInt32 i = 0; i < n; ++i)
                subs[i] = Solve(args[1 + i], depth + 1);

            // 全部不满足 => dissat
            res.dissat.ok = true;
            for (DInt32 i = n - 1; res.dissat.ok && i >= 0; --i)
            {
                if (!res.dissat.AppendFrom(subs[i].dissat)) res.dissat.ok = false;
            }

            // 动态规划挑出恰好 k 个 sat + (n-k) 个 dissat 的最小权重组合
            // dp[j] 表示前 i 个子表达式中已满足 j 个时的最优选择掩码 (1 = sat, 0 = dissat)
            DInt32 dpCost[22];
            DUInt32 dpMask[22];
            for (DInt32 j = 0; j <= n; ++j)
            {
                dpCost[j] = 0x3FFFFFFF;
                dpMask[j] = 0u;
            }
            dpCost[0] = 0;
            for (DInt32 i = 0; i < n; ++i)
            {
                DInt32 nextCost[22];
                DUInt32 nextMask[22];
                for (DInt32 j = 0; j <= n; ++j)
                {
                    nextCost[j] = 0x3FFFFFFF;
                    nextMask[j] = 0u;
                }
                for (DInt32 j = 0; j <= i; ++j)
                {
                    if (dpCost[j] >= 0x3FFFFFFF) continue;
                    if (subs[i].dissat.ok)
                    {
                        const DInt32 c = dpCost[j] + subs[i].dissat.totalBytes;
                        if (c < nextCost[j])
                        {
                            nextCost[j] = c;
                            nextMask[j] = dpMask[j];
                        }
                    }
                    if (subs[i].sat.ok && j + 1 <= n)
                    {
                        const DInt32 c = dpCost[j] + subs[i].sat.totalBytes;
                        if (c < nextCost[j + 1])
                        {
                            nextCost[j + 1] = c;
                            nextMask[j + 1] = dpMask[j] | (1u << i);
                        }
                    }
                }
                for (DInt32 j = 0; j <= n; ++j)
                {
                    dpCost[j] = nextCost[j];
                    dpMask[j] = nextMask[j];
                }
            }
            if (dpCost[k] < 0x3FFFFFFF)
            {
                res.sat.ok = true;
                for (DInt32 i = n - 1; res.sat.ok && i >= 0; --i)
                {
                    const _P2wshWit& piece = ((dpMask[k] & (1u << i)) != 0u) ? subs[i].sat : subs[i].dissat;
                    if (!res.sat.AppendFrom(piece)) res.sat.ok = false;
                }
            }
            delete[] subs;
            return res;
        }
        return res;
    }
};
}  // namespace

DBool DBtcMiniscript::BuildAndSignP2wshSpend(DCStr miniscriptExpr, DBtcNetwork net, const DBtcUtxo& utxo,
                                             DCStr toAddress, DUInt64 feeSats, DUInt32 nSequence, DUInt32 nLockTime,
                                             const DByte (*signerPrivKeys)[32], DInt32 signerCount,
                                             const DByte (*preimages32)[32], DInt32 preimageCount, DBtcSignedTx& outTx,
                                             DStringA* outWitnessSummary, DStringA* errOut)
{
    outTx = DBtcSignedTx();
    if (outWitnessSummary) outWitnessSummary->Empty();
    if (errOut) errOut->Empty();
    if (!miniscriptExpr || !miniscriptExpr[0] || !toAddress || !toAddress[0] || signerCount < 0 || signerCount > 16 ||
        (signerCount > 0 && !signerPrivKeys) || preimageCount < 0 || preimageCount > 8 ||
        (preimageCount > 0 && !preimages32))
    {
        if (errOut) *errOut = "Invalid P2WSH Miniscript spend parameters";
        outTx.message = "invalid P2WSH Miniscript spend arguments";
        return false;
    }
    if (feeSats == 0ULL || feeSats > ~0ULL - DBTC_DUST_THRESHOLD_SATS ||
        utxo.valueSats <= feeSats + DBTC_DUST_THRESHOLD_SATS)
    {
        if (errOut) *errOut = "UTXO value is insufficient to cover miner fee and dust limit (546 sats)";
        outTx.message = "UTXO value insufficient for fee + dust";
        return false;
    }

    // 1. 编译 P2WSH Miniscript 获取规范表达式与 witnessScript
    DBtcMiniscriptResult msRes;
    if (!Compile(miniscriptExpr, false, net, msRes, errOut) || !msRes.ok || msRes.scriptBytes.GetSize() == 0u ||
        msRes.scriptBytes.GetSize() > 10000u)
    {
        if (errOut && errOut->IsEmpty()) *errOut = "P2WSH Miniscript compilation failed or script exceeds 10KB limit";
        outTx.message = (errOut && !errOut->IsEmpty()) ? *errOut : DStringA("P2WSH Miniscript compile failed");
        return false;
    }

    const DBool netIsTest = DBtcAddress::IsTestNetwork(net);
    DBool toIsTest = false;
    if (!DBtcAddress::Validate(toAddress, NULL, &toIsTest) || toIsTest != netIsTest)
    {
        if (errOut) *errOut = "Invalid recipient address or network mismatch";
        outTx.message = "invalid recipient address or network mismatch";
        return false;
    }
    DBtcAddrInfo toInfo;
    if (!DBtcAddress::ParseAddress(toAddress, toInfo) || toInfo.scriptPubKeyLen <= 0)
    {
        if (errOut) *errOut = "Failed to parse recipient scriptPubKey";
        outTx.message = "failed to resolve recipient scriptPubKey";
        return false;
    }
    const DUInt64 outVal = utxo.valueSats - feeSats;

    // 2. 计算严格 BIP-143 SegWit v0 P2WSH Sighash (SIGHASH_ALL = 0x01)
    DByte prevoutSer[36];
    for (DInt32 b = 0; b < 32; ++b)
        prevoutSer[b] = utxo.txid[31 - b];
    _PutU32LE(prevoutSer + 32, utxo.vout);

    DByte seqSer[4], vLe[4], ltLe[4], amtSer[8], shTypeLe[4];
    _PutU32LE(seqSer, nSequence);
    _PutU32LE(vLe, 2u);
    _PutU32LE(ltLe, nLockTime);
    _PutU64LE(amtSer, utxo.valueSats);
    _PutU32LE(shTypeLe, 1u);

    DBuffer outSer;
    DByte ovLe[8];
    _PutU64LE(ovLe, outVal);
    if (!outSer.Append(ovLe, 8u) || !_AppendCompactSize(outSer, (DUInt64)toInfo.scriptPubKeyLen) ||
        !outSer.Append(toInfo.scriptPubKey, (DUInt32)toInfo.scriptPubKeyLen))
    {
        if (errOut) *errOut = "Out of memory serializing outputs";
        return false;
    }

    DByte hashPrevouts[32], hashSequence[32], hashOutputs[32];
    DBtcTx::Hash256(prevoutSer, 36, hashPrevouts);
    DBtcTx::Hash256(seqSer, 4, hashSequence);
    DBtcTx::Hash256(outSer.GetBuf(), (DInt32)outSer.GetSize(), hashOutputs);

    DBuffer preimage;
    if (!preimage.Append(vLe, 4u) || !preimage.Append(hashPrevouts, 32u) || !preimage.Append(hashSequence, 32u) ||
        !preimage.Append(prevoutSer, 36u) || !_AppendCompactSize(preimage, (DUInt64)msRes.scriptBytes.GetSize()) ||
        !preimage.Append(msRes.scriptBytes.GetBuf(), msRes.scriptBytes.GetSize()) || !preimage.Append(amtSer, 8u) ||
        !preimage.Append(seqSer, 4u) || !preimage.Append(hashOutputs, 32u) || !preimage.Append(ltLe, 4u) ||
        !preimage.Append(shTypeLe, 4u))
    {
        if (errOut) *errOut = "Failed to allocate BIP-143 P2WSH sighash preimage buffer";
        return false;
    }
    DByte sighash[32];
    DBtcTx::Hash256(preimage.GetBuf(), (DInt32)preimage.GetSize(), sighash);

    // 3. 用全部可用 ECDSA 私钥计算低-S BIP-66 DER 签名并即时自验
    _P2wshSignerEntry signerEntries[16];
    DStdLib::memset(signerEntries, 0, sizeof(signerEntries));
    DInt32 validSigners = 0;
    for (DInt32 i = 0; i < signerCount; ++i)
    {
        DByte pub64[64], sig64[64];
        if (!DECP256K1::DerivePublicKey(signerPrivKeys[i], pub64) ||
            !DECP256K1::ECDSA_Sign(signerPrivKeys[i], sighash, sig64) ||
            !DECP256K1::ECDSA_Verify(pub64, sighash, sig64))
        {
            DSecureZero(pub64, sizeof(pub64));
            DSecureZero(sig64, sizeof(sig64));
            DSecureZero(signerEntries, sizeof(signerEntries));
            if (errOut) *errOut = "P2WSH Miniscript ECDSA signing or local self-verification failed";
            outTx.message = "ECDSA sign/verify failed";
            return false;
        }
        _P2wshSignerEntry& e = signerEntries[validSigners];
        DECP256K1::CompressPubKey(pub64, e.pub33);
        DRIPEMD160::Hash160(e.pub33, 33, e.hash160);
        e.derLen = DBtcTx::EncodeDerSigWithHashType(sig64, 0x01u, e.derSig);
        DSecureZero(pub64, sizeof(pub64));
        DSecureZero(sig64, sizeof(sig64));
        if (e.derLen <= 0)
        {
            DSecureZero(signerEntries, sizeof(signerEntries));
            if (errOut) *errOut = "BIP-66 DER signature encoding failed";
            return false;
        }
        ++validSigners;
    }

    // 4. 运行 Miniscript AST 最小权重满足器构造见证栈
    _MsP2wshSatisfier sat;
    sat.signers = signerEntries;
    sat.signerCount = validSigners;
    sat.preimages = preimages32;
    sat.preimageCount = preimageCount;
    sat.nSequence = nSequence;
    sat.nLockTime = nLockTime;

    _P2wshSatPair solved = sat.Solve(msRes.normalizedExpr, 0);
    DSecureZero(signerEntries, sizeof(signerEntries));
    if (!solved.sat.ok)
    {
        if (errOut) *errOut = "Provided keys, hash preimages, or timelocks (nSequence/nLockTime) cannot satisfy any branch of this P2WSH policy";
        outTx.message = "no satisfiable branch for P2WSH Miniscript policy";
        return false;
    }

    // 5. 序列化 BaseTx 与完整 SegWit v0 P2WSH 交易 (witness = [witItems..., witnessScript])
    DBuffer baseTx;
    const DByte one = 1u;
    const DByte zero = 0u;
    if (!baseTx.Append(vLe, 4u) || !baseTx.Append(&one, 1u) || !baseTx.Append(prevoutSer, 36u) ||
        !baseTx.Append(&zero, 1u) || !baseTx.Append(seqSer, 4u) || !baseTx.Append(&one, 1u) ||
        !baseTx.Append(outSer.GetBuf(), outSer.GetSize()) || !baseTx.Append(ltLe, 4u) || baseTx.GetSize() < 8u)
    {
        if (errOut) *errOut = "Failed to serialize P2WSH base transaction";
        return false;
    }

    DByte txidLe[32], txidBe[32];
    DBtcTx::Hash256(baseTx.GetBuf(), (DInt32)baseTx.GetSize(), txidLe);
    for (DInt32 b = 0; b < 32; ++b)
        txidBe[b] = txidLe[31 - b];

    DBuffer fullTx;
    const DByte swFlag[2] = { 0x00u, 0x01u };
    DBool serOk = fullTx.Append(vLe, 4u) && fullTx.Append(swFlag, 2u) &&
                  fullTx.Append(baseTx.GetBuf() + 4, baseTx.GetSize() - 8u);
    const DInt32 totalWitItems = solved.sat.count + 1;
    serOk = serOk && _AppendCompactSize(fullTx, (DUInt64)totalWitItems);
    for (DInt32 i = 0; serOk && i < solved.sat.count; ++i)
    {
        serOk = _AppendCompactSize(fullTx, (DUInt64)solved.sat.items[i].GetSize());
        if (serOk && solved.sat.items[i].GetSize() > 0u)
            serOk = fullTx.Append(solved.sat.items[i].GetBuf(), solved.sat.items[i].GetSize());
    }
    serOk = serOk && _AppendCompactSize(fullTx, (DUInt64)msRes.scriptBytes.GetSize()) &&
            fullTx.Append(msRes.scriptBytes.GetBuf(), msRes.scriptBytes.GetSize()) && fullTx.Append(ltLe, 4u);
    if (!serOk || (DInt32)fullTx.GetSize() > (DInt32)sizeof(outTx.rawBytes))
    {
        if (errOut) *errOut = "Failed to serialize P2WSH Miniscript witness transaction or size exceeds limit";
        return false;
    }

    DStdLib::memcpy(outTx.rawBytes, fullTx.GetBuf(), fullTx.GetSize());
    outTx.rawLen = (DInt32)fullTx.GetSize();
    outTx.baseLen = (DInt32)baseTx.GetSize();
    DStdLib::memcpy(outTx.txid, txidBe, 32);
    outTx.txidHex = _ToHex(txidBe, 32);
    const DUInt32 baseBytes = baseTx.GetSize();
    const DUInt32 witBytes = fullTx.GetSize() - baseBytes;
    const DUInt32 weight = baseBytes * 4u + witBytes;
    outTx.vsize = (weight + 3u) / 4u;
    outTx.totalInSats = utxo.valueSats;
    outTx.totalOutSats = outVal;
    outTx.feeSats = feeSats;
    outTx.changeSats = 0;
    outTx.usedInputCount = 1;
    outTx.finalOutputCount = 1;
    outTx.ok = true;
    outTx.message = "BIP-143 P2WSH Miniscript spend satisfied and signed";
    if (outWitnessSummary)
    {
        DChar sumBuf[192];
        DStdLib::snprintf(
            sumBuf, (DInt32)sizeof(sumBuf), "P2WSH %s | %d witness items (incl. %u B witnessScript) | nSeq=0x%08X nLock=%u",
            msRes.p2wshAddress.GetStr(), totalWitItems, (DUInt32)msRes.scriptBytes.GetSize(), nSequence, nLockTime);
        *outWitnessSummary = sumBuf;
    }
    return true;
}
