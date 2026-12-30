//
//  DBtcMultisig.cpp —— 比特币原生 SegWit P2WSH 多签 (BIP-48 + BIP-67 + BIP-380)
//  Created by BTCWit Contributors.
//

#include "DBtcMultisig.h"
#include "Base/DStdLib.h"
#include "BitCoin/DBase58.h"
#include "BitCoin/DBIP32.h"
#include "BitCoin/DBIP39.h"
#include "Crypt/ECC/DECP256K1.h"
#include "Crypt/Hash/DDigest.h"

namespace
{
static const char kHexLower[] = "0123456789abcdef";

// BIP-380 §Checksum 规范字符集 (精确 95 字符) 与 32 字符校验和字母表
static const char kBip380InputCharset[] =
    "0123456789()[],'/*abcdefgh@:$%{}"
    "IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~"
    "ijklmnopqrstuvwxyzABCDEFGH`\"#\\ ";
static const char kBip380ChecksumCharset[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

static DInt32 _HexNibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static DUInt32 _ReadBE32(const DByte p[4])
{
    return ((DUInt32)p[0] << 24) | ((DUInt32)p[1] << 16) | ((DUInt32)p[2] << 8) | (DUInt32)p[3];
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

static DUInt64 _Bip380PolyMod(DUInt64 c, DUInt64 val)
{
    const DUInt64 c0 = c >> 35;
    c = ((c & 0x7FFFFFFFFULL) << 5) ^ val;
    if (c0 & 1ULL) c ^= 0xf5dee51989ULL;
    if (c0 & 2ULL) c ^= 0xa9fdca3312ULL;
    if (c0 & 4ULL) c ^= 0x1bab10e32dULL;
    if (c0 & 8ULL) c ^= 0x3706b1677aULL;
    if (c0 & 16ULL) c ^= 0x644d626ffdULL;
    return c;
}

static DBool _IsValidSighashType(DByte ht)
{
    const DByte base = (DByte)(ht & 0x1Fu);
    return (base >= 0x01u && base <= 0x03u) && ((ht & 0x7Cu) == 0u);
}

static DBool _ResolveOutScript(const DBtcOutput& item, DByte scriptOut[DBTC_MAX_SCRIPT_SIZE], DInt32& lenOut)
{
    if (item.scriptPubKeyLen > 0 && item.scriptPubKeyLen <= DBTC_MAX_SCRIPT_SIZE)
    {
        DStdLib::memcpy(scriptOut, item.scriptPubKey, (DSizeT)item.scriptPubKeyLen);
        lenOut = item.scriptPubKeyLen;
        return true;
    }
    DBtcAddrInfo info;
    if (!DBtcAddress::ParseAddress(item.address.GetStr(), info)) return false;
    DStdLib::memcpy(scriptOut, info.scriptPubKey, (DSizeT)info.scriptPubKeyLen);
    lenOut = info.scriptPubKeyLen;
    return true;
}

static DBool _IsValidOriginPath(const DStringA& path)
{
    if (path.IsEmpty() || path.GetDataLength() > 96) return false;
    DUInt32 idx[16];
    const DInt32 n = DBIP32::ParsePath(path.GetStr(), idx, 16);
    return n > 0 && n <= 16;
}

static DStringA _NormalizeOriginPath(const DStringA& raw)
{
    DStringA out;
    for (DInt32 i = 0; i < raw.GetDataLength(); ++i)
    {
        char c = raw.GetStr()[i];
        if (c == 'h' || c == 'H') c = '\'';
        out.Append(&c, 1);
    }
    return out;
}
}  // namespace

DBtcCosigner::DBtcCosigner() : hasMasterFp(false), isTestnet(false), isValid(false)
{
    DStdLib::memset(masterFp, 0, sizeof(masterFp));
    DStdLib::memset(chainCode, 0, sizeof(chainCode));
    DStdLib::memset(accountPub, 0, sizeof(accountPub));
}

DBtcMultisigPolicy::DBtcMultisigPolicy() : threshold(0), total(0), isTestnet(false) {}

DBtcMultisigAddress::DBtcMultisigAddress()
    : ok(false), changeBranch(0), addressIndex(0), witnessScriptLen(0), threshold(0), total(0)
{
    DStdLib::memset(scriptPubKey, 0, sizeof(scriptPubKey));
    DStdLib::memset(witnessScript, 0, sizeof(witnessScript));
    DStdLib::memset(sortedPubKeys, 0, sizeof(sortedPubKeys));
    for (DInt32 i = 0; i < DBTC_MULTISIG_MAX_COSIGNERS; ++i)
        cosignerOrder[i] = -1;
}

DStringA DBtcMultisig::FingerprintToHex(const DByte fp[4])
{
    if (!fp) return DStringA();
    char buf[9];
    for (DInt32 i = 0; i < 4; ++i)
    {
        buf[i * 2] = kHexLower[(fp[i] >> 4) & 0x0Fu];
        buf[i * 2 + 1] = kHexLower[fp[i] & 0x0Fu];
    }
    buf[8] = 0;
    return DStringA(buf);
}

DBool DBtcMultisig::FingerprintFromHex(DCStr hex8, DByte fpOut[4])
{
    if (!hex8 || !fpOut || DStdLib::strlen(hex8) != 8) return false;
    for (DInt32 i = 0; i < 4; ++i)
    {
        const DInt32 hi = _HexNibble(hex8[i * 2]);
        const DInt32 lo = _HexNibble(hex8[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        fpOut[i] = (DByte)((hi << 4) | lo);
    }
    return true;
}

DStringA DBtcMultisig::FormatCosignerKeyExpr(const DBtcCosigner& cosigner, DBool includeMultipathSuffix)
{
    if (!cosigner.isValid || cosigner.xpub.IsEmpty()) return DStringA();
    DStringA out;
    if (cosigner.hasMasterFp)
    {
        out.Append("[");
        out.Append(FingerprintToHex(cosigner.masterFp));
        if (!cosigner.originPath.IsEmpty())
        {
            out.Append("/");
            out.Append(cosigner.originPath);
        }
        out.Append("]");
    }
    out.Append(cosigner.xpub);
    if (includeMultipathSuffix) out.Append("/<0;1>/*");
    return out;
}

DBool DBtcMultisig::ParseCosignerKey(DCStr input, DBtcCosigner& out, DStringA* errOut)
{
    out = DBtcCosigner();
    if (errOut) *errOut = DStringA();
    if (!input || !input[0])
    {
        if (errOut) *errOut = "Cosigner extended public key is empty";
        return false;
    }

    DStringA s(input);
    s.Trim();
    if (s.IsEmpty())
    {
        if (errOut) *errOut = "Cosigner extended public key is empty";
        return false;
    }

    DCStr p = s.GetStr();
    // 1. 解析可选的 BIP-380 key-origin 前缀 "[deadbeef/48'/0'/0'/2']"
    if (*p == '[')
    {
        DCStr closeBr = DStdLib::strchr(p, ']');
        if (!closeBr || closeBr <= p + 1)
        {
            if (errOut) *errOut = "Invalid cosigner key origin prefix [...] format";
            return false;
        }
        DStringA origin(p + 1, (DInt32)(closeBr - (p + 1)));
        const DInt32 slash = origin.Find('/');
        DStringA fpStr = (slash >= 0) ? DStringA(origin.GetStr(), slash) : origin;
        if (!FingerprintFromHex(fpStr.GetStr(), out.masterFp))
        {
            if (errOut) *errOut = "Master fingerprint must be 8 hex characters";
            return false;
        }
        out.hasMasterFp = true;
        if (slash >= 0)
        {
            DStringA pathPart =
                _NormalizeOriginPath(DStringA(origin.GetStr() + slash + 1, origin.GetDataLength() - slash - 1));
            if (!_IsValidOriginPath(pathPart))
            {
                if (errOut) *errOut = "Invalid BIP-32 origin derivation path format";
                return false;
            }
            out.originPath = pathPart;
        }
        p = closeBr + 1;
    }

    // 2. 剥离尾部描述符派生通配后缀 ("/<0;1>/*", "/0/*", "/*")
    DCStr keyEnd = p;
    while (*keyEnd != 0 && *keyEnd != '/' && *keyEnd != ' ' && *keyEnd != '\t' && *keyEnd != '\r' && *keyEnd != '\n')
        ++keyEnd;
    if (keyEnd <= p)
    {
        if (errOut) *errOut = "Missing xpub / Zpub / tpub / Vpub extended public key";
        return false;
    }
    if (*keyEnd == '/')
    {
        DStringA suffix(keyEnd);
        suffix.Trim();
        if (suffix != "/<0;1>/*" && suffix != "/<0;1>" && suffix != "/0/*" && suffix != "/*")
        {
            if (errOut) *errOut = "Only standard /<0;1>/* or /0/* derivation suffixes are supported";
            return false;
        }
    }
    else if (*keyEnd != 0)
    {
        if (errOut) *errOut = "Extended public key contains trailing characters";
        return false;
    }

    DStringA rawKey(p, (DInt32)(keyEnd - p));
    DByte bin[80];
    const DInt32 binLen = DBase58::DecodeCheck(rawKey.GetStr(), bin, (DInt32)sizeof(bin));
    if (binLen != DBIP32_EXTKEY_BIN_SIZE)
    {
        if (errOut) *errOut = "Extended public key Base58Check checksum failed or length is not 78 bytes";
        return false;
    }

    const DUInt32 ver = _ReadBE32(bin);
    DBool isTestnet = false;
    if (ver == DBIP32_VERSION_MAINNET_PUB || ver == DBTC_SLIP132_ZPUB_MAINNET)
    {
        isTestnet = false;
    }
    else if (ver == DBIP32_VERSION_TESTNET_PUB || ver == DBTC_SLIP132_VPUB_TESTNET)
    {
        isTestnet = true;
    }
    else
    {
        if (errOut) *errOut = "Only mainnet xpub/Zpub or testnet tpub/Vpub keys are supported (private keys xprv/tprv are rejected)";
        return false;
    }

    const DByte depth = bin[4];
    DByte parentFp[4];
    DStdLib::memcpy(parentFp, bin + 5, 4);
    const DUInt32 childNum = _ReadBE32(bin + 9);
    DStdLib::memcpy(out.chainCode, bin + 13, 32);
    DStdLib::memcpy(out.accountPub, bin + 45, 33);

    // 强制检验公钥确在 secp256k1 曲线上 (fail-closed)
    if (out.accountPub[0] != 0x02u && out.accountPub[0] != 0x03u)
    {
        if (errOut) *errOut = "Extended public key is not a valid 33-byte compressed public key";
        return false;
    }
    DByte pub64[DECP256K1_PUBKEY_SIZE];
    if (!DECP256K1::DecompressPubKey(out.accountPub, pub64))
    {
        if (errOut) *errOut = "Extended public key point is not on the secp256k1 curve";
        return false;
    }

    const DUInt32 normVer = isTestnet ? DBIP32_VERSION_TESTNET_PUB : DBIP32_VERSION_MAINNET_PUB;
    out.xpub = DBIP32::SerializeExtKey(normVer, depth, parentFp, childNum, out.chainCode, out.accountPub);
    if (out.xpub.IsEmpty())
    {
        if (errOut) *errOut = "Failed to serialize canonical extended public key";
        return false;
    }
    out.isTestnet = isTestnet;
    out.isValid = true;
    return true;
}

DBool DBtcMultisig::ExportBip48CosignerFromSeed(const DByte seed64[64], DUInt32 accountIndex, DBool testnet,
                                                DBtcCosigner& out, DStringA* zpubOut, DStringA* errOut)
{
    out = DBtcCosigner();
    if (zpubOut) *zpubOut = DStringA();
    if (errOut) *errOut = DStringA();
    if (!seed64 || accountIndex >= 0x80000000U)
    {
        if (errOut) *errOut = "Invalid seed or account index";
        return false;
    }

    DByte mPriv[32], mChain[32];
    if (!DBIP32::MasterFromSeed(seed64, 64, mPriv, mChain))
    {
        if (errOut) *errOut = "Failed to derive BIP-32 master key";
        return false;
    }

    DBool ok = false;
    DByte p1[32], c1[32], p2[32], c2[32], p3[32], c3[32], p4[32], c4[32];
    DStdLib::memset(p1, 0, sizeof(p1));
    DStdLib::memset(c1, 0, sizeof(c1));
    DStdLib::memset(p2, 0, sizeof(p2));
    DStdLib::memset(c2, 0, sizeof(c2));
    DStdLib::memset(p3, 0, sizeof(p3));
    DStdLib::memset(c3, 0, sizeof(c3));
    DStdLib::memset(p4, 0, sizeof(p4));
    DStdLib::memset(c4, 0, sizeof(c4));

    do
    {
        if (!DBIP32::Fingerprint(mPriv, out.masterFp)) break;
        out.hasMasterFp = true;

        const DUInt32 coinIdx = testnet ? 1U : 0U;
        // m / 48' / {0'|1'} / {account}' / 2' (2' = Native SegWit P2WSH)
        if (!DBIP32::DeriveChildPriv(mPriv, mChain, 48U | DBIP32_HARDENED, p1, c1)) break;
        if (!DBIP32::DeriveChildPriv(p1, c1, coinIdx | DBIP32_HARDENED, p2, c2)) break;
        if (!DBIP32::DeriveChildPriv(p2, c2, accountIndex | DBIP32_HARDENED, p3, c3)) break;
        if (!DBIP32::DeriveChildPriv(p3, c3, 2U | DBIP32_HARDENED, p4, c4)) break;

        DByte parentFp[4];
        if (!DBIP32::Fingerprint(p3, parentFp)) break;

        DByte pub64[DECP256K1_PUBKEY_SIZE];
        if (!DECP256K1::DerivePublicKey(p4, pub64)) break;
        DECP256K1::CompressPubKey(pub64, out.accountPub);
        DSecureZero(pub64, sizeof(pub64));
        DStdLib::memcpy(out.chainCode, c4, 32);

        DChar pathBuf[48];
        DStdLib::snprintf(pathBuf, (DInt32)sizeof(pathBuf), "48'/%u'/%u'/2'", coinIdx, accountIndex);
        out.originPath = pathBuf;

        const DUInt32 stdVer = testnet ? DBIP32_VERSION_TESTNET_PUB : DBIP32_VERSION_MAINNET_PUB;
        const DUInt32 slipVer = testnet ? DBTC_SLIP132_VPUB_TESTNET : DBTC_SLIP132_ZPUB_MAINNET;
        out.xpub = DBIP32::SerializeExtKey(stdVer, 4, parentFp, 2U | DBIP32_HARDENED, out.chainCode, out.accountPub);
        if (out.xpub.IsEmpty()) break;
        if (zpubOut)
        {
            *zpubOut =
                DBIP32::SerializeExtKey(slipVer, 4, parentFp, 2U | DBIP32_HARDENED, out.chainCode, out.accountPub);
        }
        out.isTestnet = testnet;
        out.isValid = true;
        ok = true;
    } while (0);

    DSecureZero(mPriv, sizeof(mPriv));
    DSecureZero(mChain, sizeof(mChain));
    DSecureZero(p1, sizeof(p1));
    DSecureZero(c1, sizeof(c1));
    DSecureZero(p2, sizeof(p2));
    DSecureZero(c2, sizeof(c2));
    DSecureZero(p3, sizeof(p3));
    DSecureZero(c3, sizeof(c3));
    DSecureZero(p4, sizeof(p4));
    DSecureZero(c4, sizeof(c4));
    if (!ok)
    {
        out = DBtcCosigner();
        if (errOut) *errOut = "Failed to export BIP-48 multisig extended public key";
    }
    return ok;
}

DBool DBtcMultisig::ExportBip48CosignerFromMnemonic(DCStr mnemonic, DCStr passphrase, DUInt32 accountIndex,
                                                    DBool testnet, DBtcCosigner& out, DStringA* zpubOut,
                                                    DStringA* errOut)
{
    if (!mnemonic || !mnemonic[0] || !DBIP39::Validate(mnemonic))
    {
        if (errOut) *errOut = "Invalid BIP-39 mnemonic";
        return false;
    }
    DByte seed[64];
    if (!DBIP39::MnemonicToSeed(mnemonic, passphrase ? passphrase : "", seed))
    {
        DSecureZero(seed, sizeof(seed));
        if (errOut) *errOut = "Failed to derive seed from mnemonic";
        return false;
    }
    const DBool ok = ExportBip48CosignerFromSeed(seed, accountIndex, testnet, out, zpubOut, errOut);
    DSecureZero(seed, sizeof(seed));
    return ok;
}

DBool DBtcMultisig::DeriveBip48ChildPrivFromSeed(const DByte seed64[64], DUInt32 accountIndex, DBool testnet,
                                                 DUInt32 changeBranch, DUInt32 addressIndex, DByte privOut32[32],
                                                 DByte pubOut33[33])
{
    if (!seed64 || !privOut32 || accountIndex >= 0x80000000U || changeBranch > 1U || addressIndex >= 0x80000000U)
        return false;
    DByte mPriv[32], mChain[32];
    if (!DBIP32::MasterFromSeed(seed64, 64, mPriv, mChain)) return false;

    DChar path[64];
    DStdLib::snprintf(path, (DInt32)sizeof(path), "m/48'/%u'/%u'/2'/%u/%u", testnet ? 1U : 0U, accountIndex,
                      changeBranch, addressIndex);
    DByte cChain[32];
    const DBool ok = DBIP32::DerivePrivByPath(mPriv, mChain, path, privOut32, cChain);
    DSecureZero(mPriv, sizeof(mPriv));
    DSecureZero(mChain, sizeof(mChain));
    DSecureZero(cChain, sizeof(cChain));
    if (!ok)
    {
        DSecureZero(privOut32, 32);
        return false;
    }
    if (pubOut33)
    {
        DByte pub64[DECP256K1_PUBKEY_SIZE];
        if (!DECP256K1::DerivePublicKey(privOut32, pub64))
        {
            DSecureZero(privOut32, 32);
            return false;
        }
        DECP256K1::CompressPubKey(pub64, pubOut33);
        DSecureZero(pub64, sizeof(pub64));
    }
    return true;
}

DBool DBtcMultisig::ValidatePolicy(const DBtcMultisigPolicy& policy, DStringA* errOut)
{
    if (errOut) *errOut = DStringA();
    if (policy.total < 2 || policy.total > DBTC_MULTISIG_MAX_COSIGNERS)
    {
        if (errOut) *errOut = "Total multisig cosigners N must be between 2 and 15";
        return false;
    }
    if (policy.threshold < 1 || policy.threshold > policy.total)
    {
        if (errOut) *errOut = "Signing threshold M must satisfy 1 <= M <= N";
        return false;
    }
    for (DInt32 i = 0; i < policy.total; ++i)
    {
        const DBtcCosigner& c = policy.cosigners[i];
        if (!c.isValid || c.xpub.IsEmpty())
        {
            if (errOut) *errOut = "Unparsed or invalid cosigner extended public key present";
            return false;
        }
        if (c.isTestnet != policy.isTestnet)
        {
            if (errOut)
                *errOut =
                    policy.isTestnet ? "Testnet multisig wallet cannot mix mainnet xpub/Zpub keys" : "Mainnet multisig wallet cannot mix testnet tpub/Vpub keys";
            return false;
        }
        for (DInt32 j = 0; j < i; ++j)
        {
            if (DStdLib::memcmp(c.accountPub, policy.cosigners[j].accountPub, 33) == 0 &&
                DStdLib::memcmp(c.chainCode, policy.cosigners[j].chainCode, 32) == 0)
            {
                if (errOut) *errOut = "Duplicate cosigner extended public key detected (a single key cannot occupy multiple slots)";
                return false;
            }
        }
    }
    return true;
}

DBool DBtcMultisig::WitnessScriptToScriptPubKey(const DByte* witnessScript, DInt32 witnessScriptLen,
                                                DByte outScriptPubKey[34], DStringA* outAddress, DBool testnet)
{
    if (!witnessScript || witnessScriptLen <= 0 || witnessScriptLen > DBTC_MULTISIG_MAX_WITNESS_SCRIPT ||
        !outScriptPubKey)
        return false;
    DUInt32 h[SHA256_RESULT_SIZE];
    DDigest::sha256_hash((DByte*)witnessScript, witnessScriptLen, h);
    outScriptPubKey[0] = 0x00u;  // OP_0
    outScriptPubKey[1] = 0x20u;  // PUSH 32
    DStdLib::memcpy(outScriptPubKey + 2, (const DByte*)h, 32);
    if (outAddress)
    {
        *outAddress = DBtcAddress::ToBech32P2WSH(outScriptPubKey + 2, testnet);
        if (outAddress->IsEmpty()) return false;
    }
    return true;
}

DBool DBtcMultisig::DeriveAddress(const DBtcMultisigPolicy& policy, DUInt32 changeBranch, DUInt32 addressIndex,
                                  DBtcMultisigAddress& out, DStringA* errOut)
{
    out = DBtcMultisigAddress();
    if (!ValidatePolicy(policy, errOut)) return false;
    if (changeBranch > 1U || addressIndex >= 0x80000000U)
    {
        if (errOut) *errOut = "Derivation branch or address index out of range";
        return false;
    }

    DByte derived[DBTC_MULTISIG_MAX_COSIGNERS][33];
    DInt32 order[DBTC_MULTISIG_MAX_COSIGNERS];
    for (DInt32 i = 0; i < policy.total; ++i)
    {
        DByte branchPub[33], branchChain[32], childChain[32];
        if (!DBIP32::DeriveChildPub(policy.cosigners[i].accountPub, policy.cosigners[i].chainCode, changeBranch,
                                    branchPub, branchChain) ||
            !DBIP32::DeriveChildPub(branchPub, branchChain, addressIndex, derived[i], childChain))
        {
            if (errOut) *errOut = "Failed to derive child public key from cosigner xpub";
            return false;
        }
        order[i] = i;
    }

    // BIP-67 字典序排序 (插入排序, N <= 15)
    for (DInt32 i = 1; i < policy.total; ++i)
    {
        DByte keyPub[33];
        DStdLib::memcpy(keyPub, derived[i], 33);
        const DInt32 keyIdx = order[i];
        DInt32 j = i - 1;
        while (j >= 0 && DStdLib::memcmp(derived[j], keyPub, 33) > 0)
        {
            DStdLib::memcpy(derived[j + 1], derived[j], 33);
            order[j + 1] = order[j];
            --j;
        }
        DStdLib::memcpy(derived[j + 1], keyPub, 33);
        order[j + 1] = keyIdx;
    }

    // 检查排序后无重复子公钥
    for (DInt32 i = 1; i < policy.total; ++i)
    {
        if (DStdLib::memcmp(derived[i - 1], derived[i], 33) == 0)
        {
            if (errOut) *errOut = "Duplicate derived child public keys detected";
            return false;
        }
    }

    // 组装标准 P2WSH witnessScript: OP_M || (0x21 || pub_i)... || OP_N || OP_CHECKMULTISIG(0xAE)
    DInt32 pos = 0;
    out.witnessScript[pos++] = (DByte)(0x50 + policy.threshold);  // OP_1..OP_15
    for (DInt32 i = 0; i < policy.total; ++i)
    {
        out.witnessScript[pos++] = 0x21u;  // PUSH 33 bytes
        DStdLib::memcpy(out.witnessScript + pos, derived[i], 33);
        pos += 33;
        DStdLib::memcpy(out.sortedPubKeys[i], derived[i], 33);
        out.cosignerOrder[i] = order[i];
    }
    out.witnessScript[pos++] = (DByte)(0x50 + policy.total);  // OP_2..OP_15
    out.witnessScript[pos++] = 0xAEu;                         // OP_CHECKMULTISIG
    out.witnessScriptLen = pos;

    if (!WitnessScriptToScriptPubKey(out.witnessScript, out.witnessScriptLen, out.scriptPubKey, &out.address,
                                     policy.isTestnet))
    {
        if (errOut) *errOut = "Failed to encode P2WSH Bech32 address";
        return false;
    }

    out.changeBranch = changeBranch;
    out.addressIndex = addressIndex;
    out.threshold = policy.threshold;
    out.total = policy.total;
    out.ok = true;
    return true;
}

DBool DBtcMultisig::ParseWitnessScript(const DByte* script, DInt32 scriptLen, DInt32& outM, DInt32& outN,
                                       DByte outPubKeys[DBTC_MULTISIG_MAX_COSIGNERS][33])
{
    outM = 0;
    outN = 0;
    if (!script || scriptLen < 3 || scriptLen > DBTC_MULTISIG_MAX_WITNESS_SCRIPT) return false;
    if (script[0] < 0x51u || script[0] > 0x5Fu) return false;  // OP_1..OP_15
    const DInt32 m = (DInt32)(script[0] - 0x50u);
    if (script[scriptLen - 1] != 0xAEu) return false;                                  // OP_CHECKMULTISIG
    if (script[scriptLen - 2] < 0x52u || script[scriptLen - 2] > 0x5Fu) return false;  // OP_2..OP_15
    const DInt32 n = (DInt32)(script[scriptLen - 2] - 0x50u);
    if (m < 1 || m > n || n > DBTC_MULTISIG_MAX_COSIGNERS) return false;
    if (scriptLen != 1 + n * 34 + 2) return false;

    DInt32 pos = 1;
    for (DInt32 i = 0; i < n; ++i)
    {
        if (script[pos] != 0x21u) return false;
        ++pos;
        const DByte* pk = script + pos;
        if (pk[0] != 0x02u && pk[0] != 0x03u) return false;
        DByte pub64[DECP256K1_PUBKEY_SIZE];
        if (!DECP256K1::DecompressPubKey(pk, pub64)) return false;
        if (outPubKeys) DStdLib::memcpy(outPubKeys[i], pk, 33);
        pos += 33;
    }
    outM = m;
    outN = n;
    return true;
}

DStringA DBtcMultisig::DescriptorChecksum(DCStr descNoChecksum)
{
    if (!descNoChecksum || !descNoChecksum[0]) return DStringA();
    DUInt64 c = 1ULL;
    DInt32 cls = 0;
    DInt32 clscount = 0;
    for (DCStr p = descNoChecksum; *p != 0; ++p)
    {
        DCStr found = DStdLib::strchr(kBip380InputCharset, *p);
        if (!found) return DStringA();
        const DInt32 pos = (DInt32)(found - kBip380InputCharset);
        c = _Bip380PolyMod(c, (DUInt64)(pos & 31));
        cls = cls * 3 + (pos >> 5);
        if (++clscount == 3)
        {
            c = _Bip380PolyMod(c, (DUInt64)cls);
            cls = 0;
            clscount = 0;
        }
    }
    if (clscount > 0) c = _Bip380PolyMod(c, (DUInt64)cls);
    for (DInt32 j = 0; j < 8; ++j)
        c = _Bip380PolyMod(c, 0);
    c ^= 1ULL;

    char chk[9];
    for (DInt32 j = 0; j < 8; ++j)
    {
        chk[j] = kBip380ChecksumCharset[(c >> (5 * (7 - j))) & 31ULL];
    }
    chk[8] = 0;
    return DStringA(chk);
}

DStringA DBtcMultisig::FormatDescriptor(const DBtcMultisigPolicy& policy, DBool withChecksum)
{
    if (!ValidatePolicy(policy, NULL)) return DStringA();
    // 确定性排列共签方 (按规范化 xpub 字典序), 保证同一组密钥在任何设备上生成一致的 Descriptor
    DInt32 idx[DBTC_MULTISIG_MAX_COSIGNERS];
    for (DInt32 i = 0; i < policy.total; ++i)
        idx[i] = i;
    for (DInt32 i = 1; i < policy.total; ++i)
    {
        const DInt32 cur = idx[i];
        DInt32 j = i - 1;
        while (j >= 0 &&
               DStdLib::strcmp(policy.cosigners[idx[j]].xpub.GetStr(), policy.cosigners[cur].xpub.GetStr()) > 0)
        {
            idx[j + 1] = idx[j];
            --j;
        }
        idx[j + 1] = cur;
    }

    DStringA body("wsh(sortedmulti(");
    body.Append(policy.threshold);
    for (DInt32 i = 0; i < policy.total; ++i)
    {
        body.Append(",");
        body.Append(FormatCosignerKeyExpr(policy.cosigners[idx[i]], true));
    }
    body.Append("))");

    if (!withChecksum) return body;
    DStringA chk = DescriptorChecksum(body.GetStr());
    if (chk.IsEmpty()) return DStringA();
    body.Append("#");
    body.Append(chk);
    return body;
}

DBool DBtcMultisig::ParseDescriptor(DCStr descStr, DBtcMultisigPolicy& outPolicy, DStringA* errOut)
{
    outPolicy = DBtcMultisigPolicy();
    if (errOut) *errOut = DStringA();
    if (!descStr || !descStr[0])
    {
        if (errOut) *errOut = "Multisig Descriptor is empty";
        return false;
    }

    DStringA s(descStr);
    s.Trim();
    const DInt32 hashPos = s.Find('#');
    DStringA body = s;
    if (hashPos >= 0)
    {
        body = DStringA(s.GetStr(), hashPos);
        DStringA providedChk(s.GetStr() + hashPos + 1, s.GetDataLength() - hashPos - 1);
        DStringA expectedChk = DescriptorChecksum(body.GetStr());
        if (expectedChk.IsEmpty() || providedChk != expectedChk)
        {
            if (errOut) *errOut = "Descriptor BIP-380 checksum mismatch; check for truncation or corruption";
            return false;
        }
    }

    const DCStr prefix = "wsh(sortedmulti(";
    const DInt32 prefLen = (DInt32)DStdLib::strlen(prefix);
    if (body.GetDataLength() <= prefLen + 2 || DStdLib::strncmp(body.GetStr(), prefix, (DSizeT)prefLen) != 0 ||
        body.GetStr()[body.GetDataLength() - 1] != ')' || body.GetStr()[body.GetDataLength() - 2] != ')')
    {
        if (errOut) *errOut = "Only standard Native SegWit multisig descriptors wsh(sortedmulti(M,key1,key2,...)) are supported";
        return false;
    }

    DStringA inner(body.GetStr() + prefLen, body.GetDataLength() - prefLen - 2);
    // 按逗号拆分: 第一段是 M, 后续每段是共签方 key 表达式
    DInt32 partIdx = 0;
    DCStr cur = inner.GetStr();
    while (true)
    {
        DCStr comma = DStdLib::strchr(cur, ',');
        DStringA token = comma ? DStringA(cur, (DInt32)(comma - cur)) : DStringA(cur);
        token.Trim();
        if (token.IsEmpty())
        {
            if (errOut) *errOut = "Empty argument found in Descriptor";
            return false;
        }
        if (partIdx == 0)
        {
            DInt32 mVal = 0;
            for (DInt32 i = 0; i < token.GetDataLength(); ++i)
            {
                char ch = token.GetStr()[i];
                if (ch < '0' || ch > '9')
                {
                    if (errOut) *errOut = "Threshold M must be an integer";
                    return false;
                }
                mVal = mVal * 10 + (ch - '0');
                if (mVal > DBTC_MULTISIG_MAX_COSIGNERS)
                {
                    if (errOut) *errOut = "Threshold M exceeds maximum of 15";
                    return false;
                }
            }
            outPolicy.threshold = mVal;
        }
        else
        {
            if (outPolicy.total >= DBTC_MULTISIG_MAX_COSIGNERS)
            {
                if (errOut) *errOut = "Cosigner count exceeds maximum of 15";
                return false;
            }
            DBtcCosigner cosigner;
            if (!ParseCosignerKey(token.GetStr(), cosigner, errOut)) return false;
            if (outPolicy.total == 0) outPolicy.isTestnet = cosigner.isTestnet;
            outPolicy.cosigners[outPolicy.total++] = cosigner;
        }
        ++partIdx;
        if (!comma) break;
        cur = comma + 1;
    }

    return ValidatePolicy(outPolicy, errOut);
}

DBool DBtcMultisig::ComputeP2WSHSigHash(DUInt32 version, const DBtcUtxo* inputs, DInt32 inputCount, DInt32 inputIdx,
                                        const DByte* witnessScript, DInt32 witnessScriptLen, const DBtcOutput* outputs,
                                        DInt32 outputCount, DUInt32 lockTime, DByte sighashType, DByte sighashOut[32])
{
    if (!inputs || !outputs || !witnessScript || !sighashOut) return false;
    if (inputCount <= 0 || inputCount > DBTC_MAX_INPUTS || inputIdx < 0 || inputIdx >= inputCount) return false;
    if (outputCount <= 0 || outputCount > DBTC_MAX_OUTPUTS) return false;
    if (witnessScriptLen <= 0 || witnessScriptLen > DBTC_MULTISIG_MAX_WITNESS_SCRIPT) return false;
    if (!_IsValidSighashType(sighashType)) return false;

    const DByte baseType = (DByte)(sighashType & 0x1Fu);
    const DBool anyoneCanPay = (sighashType & 0x80u) != 0u;

    // 1. hashPrevouts
    DByte hashPrevouts[32];
    if (!anyoneCanPay)
    {
        DByte prevoutsBuf[DBTC_MAX_INPUTS * 36] = {};
        for (DInt32 i = 0; i < inputCount; ++i)
        {
            DByte* p = prevoutsBuf + i * 36;
            for (DInt32 b = 0; b < 32; ++b)
                p[b] = inputs[i].txid[31 - b];
            _PutU32LE(p + 32, inputs[i].vout);
        }
        DBtcTx::Hash256(prevoutsBuf, inputCount * 36, hashPrevouts);
    }
    else
    {
        DStdLib::memset(hashPrevouts, 0, 32);
    }

    // 2. hashSequence
    DByte hashSequence[32];
    if (!anyoneCanPay && baseType != 0x02u && baseType != 0x03u)
    {
        DByte seqBuf[DBTC_MAX_INPUTS * 4] = {};
        for (DInt32 i = 0; i < inputCount; ++i)
            _PutU32LE(seqBuf + i * 4, inputs[i].sequence);
        DBtcTx::Hash256(seqBuf, inputCount * 4, hashSequence);
    }
    else
    {
        DStdLib::memset(hashSequence, 0, 32);
    }

    // 3. hashOutputs
    DByte outputsBuf[DBTC_MAX_OUTPUTS * (8 + 9 + DBTC_MAX_SCRIPT_SIZE)] = {};
    DInt32 outputsPos = 0;
    DByte singleBuf[8 + 9 + DBTC_MAX_SCRIPT_SIZE] = {};
    DInt32 singleLen = 0;
    for (DInt32 i = 0; i < outputCount; ++i)
    {
        DByte script[DBTC_MAX_SCRIPT_SIZE];
        DInt32 scriptLen = 0;
        if (!_ResolveOutScript(outputs[i], script, scriptLen)) return false;
        const DBool zeroOk =
            (scriptLen > 0 && (script[0] == 0x6Au || (scriptLen == 4 && script[0] == 0x51u && script[1] == 0x02u &&
                                                      script[2] == 0x4Eu && script[3] == 0x73u)));
        if (outputs[i].valueSats == 0 && !zeroOk) return false;
        DByte cs[9];
        const DInt32 csN = DBtcTx::EncodeCompactSize((DUInt64)scriptLen, cs, 9);
        if (csN <= 0 || outputsPos + 8 + csN + scriptLen > (DInt32)sizeof(outputsBuf)) return false;
        _PutU64LE(outputsBuf + outputsPos, outputs[i].valueSats);
        outputsPos += 8;
        DStdLib::memcpy(outputsBuf + outputsPos, cs, (DSizeT)csN);
        outputsPos += csN;
        DStdLib::memcpy(outputsBuf + outputsPos, script, (DSizeT)scriptLen);
        outputsPos += scriptLen;

        if (i == inputIdx)
        {
            _PutU64LE(singleBuf, outputs[i].valueSats);
            DStdLib::memcpy(singleBuf + 8, cs, (DSizeT)csN);
            DStdLib::memcpy(singleBuf + 8 + csN, script, (DSizeT)scriptLen);
            singleLen = 8 + csN + scriptLen;
        }
    }

    DByte hashOutputs[32];
    if (baseType != 0x02u && baseType != 0x03u)
    {
        DBtcTx::Hash256(outputsBuf, outputsPos, hashOutputs);
    }
    else if (baseType == 0x03u && inputIdx < outputCount)
    {
        DBtcTx::Hash256(singleBuf, singleLen, hashOutputs);
    }
    else
    {
        DStdLib::memset(hashOutputs, 0, 32);
    }

    // 4. BIP-143 原像:
    //   nVersion(4) || hashPrevouts(32) || hashSequence(32) || outpoint(36) ||
    //   CompactSize(witnessScriptLen) || witnessScript || value(8) || sequence(4) ||
    //   hashOutputs(32) || nLockTime(4) || sighashType(4)
    DByte preimage[4 + 32 + 32 + 36 + 9 + DBTC_MULTISIG_MAX_WITNESS_SCRIPT + 8 + 4 + 32 + 4 + 4];
    DInt32 pos = 0;
    _PutU32LE(preimage + pos, version);
    pos += 4;
    DStdLib::memcpy(preimage + pos, hashPrevouts, 32);
    pos += 32;
    DStdLib::memcpy(preimage + pos, hashSequence, 32);
    pos += 32;
    for (DInt32 b = 0; b < 32; ++b)
        preimage[pos + b] = inputs[inputIdx].txid[31 - b];
    pos += 32;
    _PutU32LE(preimage + pos, inputs[inputIdx].vout);
    pos += 4;
    const DInt32 wsCsLen = DBtcTx::EncodeCompactSize((DUInt64)witnessScriptLen, preimage + pos, 9);
    if (wsCsLen <= 0) return false;
    pos += wsCsLen;
    DStdLib::memcpy(preimage + pos, witnessScript, (DSizeT)witnessScriptLen);
    pos += witnessScriptLen;
    _PutU64LE(preimage + pos, inputs[inputIdx].valueSats);
    pos += 8;
    _PutU32LE(preimage + pos, inputs[inputIdx].sequence);
    pos += 4;
    DStdLib::memcpy(preimage + pos, hashOutputs, 32);
    pos += 32;
    _PutU32LE(preimage + pos, lockTime);
    pos += 4;
    _PutU32LE(preimage + pos, (DUInt32)sighashType);
    pos += 4;

    DBtcTx::Hash256(preimage, pos, sighashOut);
    return true;
}

DUInt32 DBtcMultisig::EstimateP2WSHVSize(DInt32 inputCount, DInt32 outputCount, DInt32 threshold, DInt32 total)
{
    if (inputCount <= 0) inputCount = 1;
    if (outputCount <= 0) outputCount = 1;
    if (threshold < 1) threshold = 1;
    if (total < threshold) total = threshold;
    if (total > DBTC_MULTISIG_MAX_COSIGNERS) total = DBTC_MULTISIG_MAX_COSIGNERS;

    // 保守按每个输出 43 字节 (兼容 P2WSH/P2TR 收款或找零), 输入基础 41 字节, 头部 10 字节
    const DUInt32 baseBytes = (DUInt32)(10 + 41 * inputCount + 43 * outputCount);
    const DUInt32 wsLen = (DUInt32)(1 + 34 * total + 2);
    const DUInt32 wsPush = (wsLen < 253U) ? (1U + wsLen) : (3U + wsLen);
    // 每个输入 witness: stackCount(1) + dummyOP0(1) + M * (1 + 72 DER sig) + wsPush
    const DUInt32 perInWitness = 1U + 1U + (DUInt32)threshold * 73U + wsPush;
    const DUInt32 witnessBytes = 2U + (DUInt32)inputCount * perInWitness;
    const DUInt32 weight = baseBytes * 4U + witnessBytes;
    return (weight + 3U) / 4U;
}

DBool DBtcMultisig::SignP2WSHInput(const DByte privKey32[32], const DByte sighash32[32], DByte derSigOut[73],
                                   DInt32& derSigLenOut, DByte pubKeyOut[33])
{
    derSigLenOut = 0;
    if (!privKey32 || !sighash32 || !derSigOut) return false;

    DByte pub64[DECP256K1_PUBKEY_SIZE];
    if (!DECP256K1::DerivePublicKey(privKey32, pub64)) return false;

    DByte sig64[DECP256K1_SIG_SIZE];
    if (!DECP256K1::ECDSA_Sign(privKey32, sighash32, sig64))
    {
        DSecureZero(pub64, sizeof(pub64));
        return false;
    }
    if (!DECP256K1::ECDSA_VerifyLowS(pub64, sighash32, sig64))
    {
        DSecureZero(pub64, sizeof(pub64));
        DSecureZero(sig64, sizeof(sig64));
        return false;
    }
    const DInt32 derLen = DBtcTx::EncodeDerSigWithHashType(sig64, 0x01u, derSigOut);
    DSecureZero(sig64, sizeof(sig64));
    if (derLen <= 0)
    {
        DSecureZero(pub64, sizeof(pub64));
        return false;
    }
    if (pubKeyOut) DECP256K1::CompressPubKey(pub64, pubKeyOut);
    DSecureZero(pub64, sizeof(pub64));
    derSigLenOut = derLen;
    return true;
}

DBool DBtcMultisig::VerifyP2WSHInputSig(const DByte pubKey33[33], const DByte sighash32[32],
                                        const DByte* derSigWithType, DInt32 derSigLen)
{
    if (!pubKey33 || !sighash32 || !derSigWithType || derSigLen < 9 || derSigLen > 73) return false;
    DByte sig64[64];
    DByte ht = 0;
    if (!DBtcTx::DecodeDerSigWithHashType(derSigWithType, derSigLen, sig64, &ht)) return false;
    if (ht != 0x01u) return false;  // 多签严格要求 SIGHASH_ALL (0x01), 防止局部签章被拼接篡改
    DByte pub64[DECP256K1_PUBKEY_SIZE];
    if (!DECP256K1::DecompressPubKey(pubKey33, pub64)) return false;
    return DECP256K1::ECDSA_VerifyLowS(pub64, sighash32, sig64);
}

DBool DBtcMultisig::MatchScriptPubKey(const DBtcMultisigPolicy& policy, const DByte* scriptPubKey, DInt32 scriptLen,
                                      DUInt32 maxScanIndex, DUInt32* outBranch, DUInt32* outIndex)
{
    if (!scriptPubKey || scriptLen != 34 || scriptPubKey[0] != 0x00u || scriptPubKey[1] != 0x20u) return false;
    if (!ValidatePolicy(policy, NULL)) return false;
    if (maxScanIndex > 100U) maxScanIndex = 100U;
    for (DUInt32 br = 0; br <= 1U; ++br)
    {
        for (DUInt32 idx = 0; idx <= maxScanIndex; ++idx)
        {
            DBtcMultisigAddress cand;
            if (DeriveAddress(policy, br, idx, cand, NULL) && DStdLib::memcmp(cand.scriptPubKey, scriptPubKey, 34) == 0)
            {
                if (outBranch) *outBranch = br;
                if (outIndex) *outIndex = idx;
                return true;
            }
        }
    }
    return false;
}

DBool DBtcMultisig::InspectSignedP2WSH(const DByte* rawTx, DInt32 rawLen, DByte txidOut[DBTC_TXID_SIZE],
                                       DInt32* inputCountOut, DInt32* outputCountOut)
{
    if (!rawTx || rawLen < 20 || rawLen > 65536) return false;
    // version(4) + marker(0x00) + flag(0x01)
    if (rawTx[4] != 0x00u || rawTx[5] != 0x01u) return false;

    DInt32 pos = 6;
    const DInt32 bodyStart = pos;

    DUInt64 inCnt = 0;
    DInt32 c = 0;
    if (!DBtcTx::DecodeCompactSize(rawTx + pos, rawLen - pos, inCnt, &c) || inCnt == 0 ||
        inCnt > (DUInt64)DBTC_MAX_INPUTS)
        return false;
    pos += c;

    for (DUInt64 i = 0; i < inCnt; ++i)
    {
        if (pos + 36 > rawLen) return false;
        pos += 36;
        DUInt64 ssLen = 0;
        if (!DBtcTx::DecodeCompactSize(rawTx + pos, rawLen - pos, ssLen, &c) || ssLen != 0) return false;
        pos += c;
        if (pos + 4 > rawLen) return false;
        pos += 4;
    }

    DUInt64 outCnt = 0;
    if (!DBtcTx::DecodeCompactSize(rawTx + pos, rawLen - pos, outCnt, &c) || outCnt == 0 ||
        outCnt > (DUInt64)DBTC_MAX_OUTPUTS)
        return false;
    pos += c;

    for (DUInt64 i = 0; i < outCnt; ++i)
    {
        if (pos + 8 > rawLen) return false;
        pos += 8;
        DUInt64 spkLen = 0;
        if (!DBtcTx::DecodeCompactSize(rawTx + pos, rawLen - pos, spkLen, &c) || spkLen == 0 ||
            spkLen > (DUInt64)DBTC_MAX_SCRIPT_SIZE || pos + c + (DInt32)spkLen > rawLen)
            return false;
        pos += c + (DInt32)spkLen;
    }
    const DInt32 bodyEnd = pos;

    // 逐个输入检查 P2WSH 多签 witness 栈: [ "", sig_1..sig_M, witnessScript ]
    for (DUInt64 i = 0; i < inCnt; ++i)
    {
        DUInt64 stackCnt = 0;
        if (!DBtcTx::DecodeCompactSize(rawTx + pos, rawLen - pos, stackCnt, &c)) return false;
        pos += c;
        if (stackCnt < 3 || stackCnt > (DUInt64)(DBTC_MULTISIG_MAX_COSIGNERS + 2)) return false;

        // item 0: OP_0 dummy (length 0)
        DUInt64 itemLen = 0;
        if (!DBtcTx::DecodeCompactSize(rawTx + pos, rawLen - pos, itemLen, &c) || itemLen != 0) return false;
        pos += c;

        // item 1..stackCnt-2: 严格 DER + Low-S 签名
        const DInt32 sigCnt = (DInt32)(stackCnt - 2);
        for (DInt32 s = 0; s < sigCnt; ++s)
        {
            if (!DBtcTx::DecodeCompactSize(rawTx + pos, rawLen - pos, itemLen, &c)) return false;
            pos += c;
            if (itemLen < 9 || itemLen > 73 || pos + (DInt32)itemLen > rawLen) return false;
            DByte sig64[64];
            if (!DBtcTx::DecodeDerSigWithHashType(rawTx + pos, (DInt32)itemLen, sig64, NULL)) return false;
            pos += (DInt32)itemLen;
        }

        // 最后一项: witnessScript, 解析并验证其 M == sigCnt
        if (!DBtcTx::DecodeCompactSize(rawTx + pos, rawLen - pos, itemLen, &c)) return false;
        pos += c;
        if (itemLen < 3 || itemLen > (DUInt64)DBTC_MULTISIG_MAX_WITNESS_SCRIPT || pos + (DInt32)itemLen > rawLen)
            return false;
        DInt32 m = 0, n = 0;
        if (!ParseWitnessScript(rawTx + pos, (DInt32)itemLen, m, n, NULL) || m != sigCnt) return false;
        pos += (DInt32)itemLen;
    }

    if (pos + 4 != rawLen) return false;  // lockTime(4)

    if (txidOut)
    {
        // baseTx = version(4) || body[bodyStart..bodyEnd) || lockTime(4)
        const DInt32 baseLen = 4 + (bodyEnd - bodyStart) + 4;
        DBuffer base;
        base.Append(rawTx, 4);
        base.Append(rawTx + bodyStart, (DUInt32)(bodyEnd - bodyStart));
        base.Append(rawTx + pos, 4);
        if ((DInt32)base.GetSize() != baseLen) return false;
        DByte h[32];
        DBtcTx::Hash256(base.GetBuf(), baseLen, h);
        for (DInt32 b = 0; b < 32; ++b)
            txidOut[b] = h[31 - b];
    }
    if (inputCountOut) *inputCountOut = (DInt32)inCnt;
    if (outputCountOut) *outputCountOut = (DInt32)outCnt;
    return true;
}
