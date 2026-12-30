//
//  DBtcDescriptor.cpp —— 比特币 BIP-380 / BIP-389 单签 Output Descriptor 与纯观察 (Watch-Only) 派生引擎
//  Created by BTCWit Contributors.
//

#include "DBtcDescriptor.h"
#include "DBtcMultisig.h"
#include "Base/DStdLib.h"
#include "BitCoin/DBase58.h"
#include "BitCoin/DBIP32.h"
#include "BitCoin/DBIP39.h"
#include "Crypt/ECC/DECP256K1.h"
#include "Crypt/Hash/DRIPEMD160.h"

namespace
{
// SLIP-132 扩展公钥版本号
static const DUInt32 kVerXpub = 0x0488B21EU;  // xpub (Mainnet P2PKH / universal)
static const DUInt32 kVerYpub = 0x049D7CB2U;  // ypub (Mainnet BIP-49 P2SH-P2WPKH)
static const DUInt32 kVerZpub = 0x04B24746U;  // zpub (Mainnet BIP-84 P2WPKH)
static const DUInt32 kVerTpub = 0x043587CFU;  // tpub (Testnet P2PKH / universal)
static const DUInt32 kVerUpub = 0x044A5262U;  // upub (Testnet BIP-49 P2SH-P2WPKH)
static const DUInt32 kVerVpub = 0x045F1CF6U;  // vpub (Testnet BIP-84 P2WPKH)

// 需拦截的扩展私钥版本号 (防误把私钥当观察钱包导入)
static const DUInt32 kVerXprv = 0x0488ADE4U;
static const DUInt32 kVerYprv = 0x049D7878U;
static const DUInt32 kVerZprv = 0x04B2430CU;
static const DUInt32 kVerTprv = 0x04358394U;
static const DUInt32 kVerUprv = 0x044A4E28U;
static const DUInt32 kVerVprv = 0x045F18BCU;

static const DByte kSecp256k1P[32] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
                                       0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
                                       0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFEu, 0xFFu, 0xFFu, 0xFCu, 0x2Fu };

static DUInt32 _GetU32BE(const DByte* p)
{
    return ((DUInt32)p[0] << 24) | ((DUInt32)p[1] << 16) | ((DUInt32)p[2] << 8) | (DUInt32)p[3];
}

static DInt32 _HexNibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static DBool _ParseHex4(DCStr s, DByte out4[4])
{
    if (!s) return false;
    for (DInt32 i = 0; i < 4; ++i)
    {
        const DInt32 hi = _HexNibble(s[i * 2]);
        const DInt32 lo = _HexNibble(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out4[i] = (DByte)((hi << 4) | lo);
    }
    return true;
}

static DUInt32 _PurposeForKind(DBtcInputSpendKind kind)
{
    switch (kind)
    {
        case DBTC_SPEND_P2TR:
            return 86U;
        case DBTC_SPEND_P2SH_P2WPKH:
            return 49U;
        case DBTC_SPEND_P2PKH_LEGACY:
            return 44U;
        default:
            return 84U;
    }
}

static DUInt32 _Slip132VersionFor(DBtcInputSpendKind kind, DBool isTest)
{
    if (kind == DBTC_SPEND_P2WPKH) return isTest ? kVerVpub : kVerZpub;
    if (kind == DBTC_SPEND_P2SH_P2WPKH) return isTest ? kVerUpub : kVerYpub;
    return isTest ? kVerTpub : kVerXpub;
}

static DBool _ParseAnySinglePubExtKey(DCStr keyStr, DBtcNetwork fallbackNet, DBool hasExplicitKind,
                                      DBtcInputSpendKind explicitKind, DBtcSingleDescriptor& outDesc, DStringA* errOut)
{
    DByte raw[80];
    const DInt32 n = DBase58::DecodeCheck(keyStr, raw, (DInt32)sizeof(raw));
    if (n != DBIP32_EXTKEY_BIN_SIZE)
    {
        if (errOut) *errOut = "Extended public key Base58Check checksum failed or length is not 78 bytes";
        return false;
    }
    const DUInt32 ver = _GetU32BE(raw);
    if (ver == kVerXprv || ver == kVerYprv || ver == kVerZprv || ver == kVerTprv || ver == kVerUprv || ver == kVerVprv)
    {
        DSecureZero(raw, sizeof(raw));
        if (errOut) *errOut = "Security block: importing extended private keys (xprv/yprv/zprv/tprv) into a watch-only wallet is forbidden";
        return false;
    }

    DBool isTest = false;
    DBtcInputSpendKind inferred = DBTC_SPEND_P2WPKH;
    if (ver == kVerXpub)
    {
        isTest = false;
        inferred = DBTC_SPEND_P2WPKH;
    }
    else if (ver == kVerYpub)
    {
        isTest = false;
        inferred = DBTC_SPEND_P2SH_P2WPKH;
    }
    else if (ver == kVerZpub)
    {
        isTest = false;
        inferred = DBTC_SPEND_P2WPKH;
    }
    else if (ver == kVerTpub)
    {
        isTest = true;
        inferred = DBTC_SPEND_P2WPKH;
    }
    else if (ver == kVerUpub)
    {
        isTest = true;
        inferred = DBTC_SPEND_P2SH_P2WPKH;
    }
    else if (ver == kVerVpub)
    {
        isTest = true;
        inferred = DBTC_SPEND_P2WPKH;
    }
    else
    {
        if (errOut) *errOut = "Unsupported extended public key version prefix (supported: xpub/ypub/zpub/tpub/upub/vpub)";
        return false;
    }

    const DByte* pub33 = raw + 45;
    if (pub33[0] != 0x02u && pub33[0] != 0x03u)
    {
        if (errOut) *errOut = "Extended public key data is not a valid 33-byte compressed public key";
        return false;
    }
    DByte pub64[DECP256K1_PUBKEY_SIZE];
    if (!DECP256K1::DecompressPubKey(pub33, pub64))
    {
        if (errOut) *errOut = "Extended public key point is not on the secp256k1 curve";
        return false;
    }

    outDesc.spendKind = hasExplicitKind ? explicitKind : inferred;
    if (isTest)
        outDesc.network = DBtcAddress::IsTestNetwork(fallbackNet) ? fallbackNet : DBTC_NET_TESTNET4;
    else
        outDesc.network = DBTC_NET_MAINNET;

    const DByte depth = raw[4];
    const DByte* parentFp = raw + 5;
    const DUInt32 childNum = _GetU32BE(raw + 9);
    DStdLib::memcpy(outDesc.chainCode, raw + 13, 32);
    DStdLib::memcpy(outDesc.accountPub, pub33, 33);

    const DUInt32 stdVer = isTest ? kVerTpub : kVerXpub;
    const DUInt32 slipVer = _Slip132VersionFor(outDesc.spendKind, isTest);
    outDesc.xpub = DBIP32::SerializeExtKey(stdVer, depth, parentFp, childNum, outDesc.chainCode, outDesc.accountPub);
    outDesc.slip132Key =
        DBIP32::SerializeExtKey(slipVer, depth, parentFp, childNum, outDesc.chainCode, outDesc.accountPub);
    outDesc.isValid = !outDesc.xpub.IsEmpty();
    return outDesc.isValid;
}
}  // namespace

DBtcSingleDescriptor::DBtcSingleDescriptor()
    : spendKind(DBTC_SPEND_P2WPKH), network(DBTC_NET_MAINNET), hasMasterFp(false), isValid(false)
{
    DStdLib::memset(masterFp, 0, sizeof(masterFp));
    DStdLib::memset(accountPub, 0, sizeof(accountPub));
    DStdLib::memset(chainCode, 0, sizeof(chainCode));
}

DStringA DBtcSingleDescriptor::MasterFpHex() const
{
    if (!hasMasterFp) return DStringA();
    static const char kHex[] = "0123456789abcdef";
    char buf[9];
    for (DInt32 i = 0; i < 4; ++i)
    {
        buf[i * 2] = kHex[(masterFp[i] >> 4) & 0x0Fu];
        buf[i * 2 + 1] = kHex[masterFp[i] & 0x0Fu];
    }
    buf[8] = 0;
    return DStringA(buf);
}

DBool DBtcDescriptor::ExportFromSeed(const DByte seed64[64], DBtcInputSpendKind spendKind, DUInt32 accountIndex,
                                     DBtcNetwork network, DBtcSingleDescriptor& outDesc, DStringA* errOut)
{
    outDesc = DBtcSingleDescriptor();
    if (errOut) errOut->Empty();
    if (!seed64 || accountIndex >= 0x80000000U)
    {
        if (errOut) *errOut = "Invalid seed or account index out of range";
        return false;
    }

    DByte mPriv[32], mChain[32];
    if (!DBIP32::MasterFromSeed(seed64, 64, mPriv, mChain))
    {
        if (errOut) *errOut = "Failed to derive BIP-32 master key";
        return false;
    }

    const DBool isTest = DBtcAddress::IsTestNetwork(network);
    const DUInt32 purpose = _PurposeForKind(spendKind);
    const DUInt32 coinIdx = isTest ? 1U : 0U;

    DByte p1[32], c1[32], p2[32], c2[32], p3[32], c3[32];
    DStdLib::memset(p1, 0, sizeof(p1));
    DStdLib::memset(c1, 0, sizeof(c1));
    DStdLib::memset(p2, 0, sizeof(p2));
    DStdLib::memset(c2, 0, sizeof(c2));
    DStdLib::memset(p3, 0, sizeof(p3));
    DStdLib::memset(c3, 0, sizeof(c3));

    DBool ok = false;
    do
    {
        if (!DBIP32::Fingerprint(mPriv, outDesc.masterFp)) break;
        outDesc.hasMasterFp = true;

        if (!DBIP32::DeriveChildPriv(mPriv, mChain, purpose | DBIP32_HARDENED, p1, c1)) break;
        if (!DBIP32::DeriveChildPriv(p1, c1, coinIdx | DBIP32_HARDENED, p2, c2)) break;
        if (!DBIP32::DeriveChildPriv(p2, c2, accountIndex | DBIP32_HARDENED, p3, c3)) break;

        DByte parentFp[4];
        if (!DBIP32::Fingerprint(p2, parentFp)) break;

        DByte pub64[DECP256K1_PUBKEY_SIZE];
        if (!DECP256K1::DerivePublicKey(p3, pub64)) break;
        DECP256K1::CompressPubKey(pub64, outDesc.accountPub);
        DSecureZero(pub64, sizeof(pub64));
        DStdLib::memcpy(outDesc.chainCode, c3, 32);

        DChar pathBuf[48];
        DStdLib::snprintf(pathBuf, (DInt32)sizeof(pathBuf), "%u'/%u'/%u'", purpose, coinIdx, accountIndex);
        outDesc.originPath = pathBuf;
        outDesc.spendKind = spendKind;
        outDesc.network = network;

        const DUInt32 stdVer = isTest ? kVerTpub : kVerXpub;
        const DUInt32 slipVer = _Slip132VersionFor(spendKind, isTest);
        outDesc.xpub = DBIP32::SerializeExtKey(stdVer, 3, parentFp, accountIndex | DBIP32_HARDENED, outDesc.chainCode,
                                               outDesc.accountPub);
        outDesc.slip132Key = DBIP32::SerializeExtKey(slipVer, 3, parentFp, accountIndex | DBIP32_HARDENED,
                                                     outDesc.chainCode, outDesc.accountPub);
        if (outDesc.xpub.IsEmpty()) break;
        outDesc.isValid = true;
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

    if (!ok)
    {
        outDesc = DBtcSingleDescriptor();
        if (errOut) *errOut = "Failed to export single-sig Output Descriptor";
    }
    return ok;
}

DBool DBtcDescriptor::ExportFromMnemonic(DCStr mnemonic, DCStr passphrase, DBtcInputSpendKind spendKind,
                                         DUInt32 accountIndex, DBtcNetwork network, DBtcSingleDescriptor& outDesc,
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
    const DBool ok = ExportFromSeed(seed, spendKind, accountIndex, network, outDesc, errOut);
    DSecureZero(seed, sizeof(seed));
    return ok;
}

DStringA DBtcDescriptor::Format(const DBtcSingleDescriptor& desc, DInt32 branchMode, DBool withChecksum)
{
    if (!desc.isValid || desc.xpub.IsEmpty()) return DStringA();
    DStringA keyExpr;
    if (desc.hasMasterFp && !desc.originPath.IsEmpty())
    {
        keyExpr.Append("[");
        keyExpr.Append(desc.MasterFpHex());
        keyExpr.Append("/");
        keyExpr.Append(desc.originPath);
        keyExpr.Append("]");
    }
    keyExpr.Append(desc.xpub);
    if (branchMode == 0)
        keyExpr.Append("/0/*");
    else if (branchMode == 1)
        keyExpr.Append("/1/*");
    else
        keyExpr.Append("/<0;1>/*");

    DStringA body;
    if (desc.spendKind == DBTC_SPEND_P2TR)
    {
        body = "tr(";
        body.Append(keyExpr);
        body.Append(")");
    }
    else if (desc.spendKind == DBTC_SPEND_P2SH_P2WPKH)
    {
        body = "sh(wpkh(";
        body.Append(keyExpr);
        body.Append("))");
    }
    else if (desc.spendKind == DBTC_SPEND_P2PKH_LEGACY)
    {
        body = "pkh(";
        body.Append(keyExpr);
        body.Append(")");
    }
    else
    {
        body = "wpkh(";
        body.Append(keyExpr);
        body.Append(")");
    }

    if (!withChecksum) return body;
    DStringA chk = DBtcMultisig::DescriptorChecksum(body.GetStr());
    if (chk.IsEmpty()) return DStringA();
    body.Append("#");
    body.Append(chk);
    return body;
}

DBool DBtcDescriptor::Parse(DCStr inputStr, DBtcNetwork fallbackNet, DBtcSingleDescriptor& outDesc, DStringA* errOut)
{
    outDesc = DBtcSingleDescriptor();
    if (errOut) errOut->Empty();
    if (!inputStr || !inputStr[0])
    {
        if (errOut) *errOut = "Descriptor or extended public key is empty";
        return false;
    }

    DStringA s(inputStr);
    s.Trim();

    // 1. 若含 '#' 校验和, 必须先严格核验 BIP-380 校验和 (fail-closed)
    const DInt32 hashPos = s.Find('#');
    DStringA body = s;
    if (hashPos >= 0)
    {
        body = DStringA(s.GetStr(), hashPos);
        DStringA provided(s.GetStr() + hashPos + 1, s.GetDataLength() - hashPos - 1);
        DStringA expected = DBtcMultisig::DescriptorChecksum(body.GetStr());
        if (expected.IsEmpty() || provided != expected)
        {
            if (errOut) *errOut = "BIP-380 Descriptor checksum mismatch; check for truncation or tampering";
            return false;
        }
    }

    // 2. 识别外层脚本包装 (sh(wpkh(...)) / wpkh(...) / tr(...) / pkh(...))
    DBool hasExplicitKind = false;
    DBtcInputSpendKind explicitKind = DBTC_SPEND_P2WPKH;
    DStringA inner = body;

    DCStr bs = body.GetStr();
    const DInt32 blen = body.GetDataLength();
    if (blen > 10 && DStdLib::strncmp(bs, "sh(wpkh(", 8) == 0 && bs[blen - 2] == ')' && bs[blen - 1] == ')')
    {
        hasExplicitKind = true;
        explicitKind = DBTC_SPEND_P2SH_P2WPKH;
        inner = DStringA(bs + 8, blen - 10);
    }
    else if (blen > 6 && DStdLib::strncmp(bs, "wpkh(", 5) == 0 && bs[blen - 1] == ')')
    {
        hasExplicitKind = true;
        explicitKind = DBTC_SPEND_P2WPKH;
        inner = DStringA(bs + 5, blen - 6);
    }
    else if (blen > 4 && DStdLib::strncmp(bs, "tr(", 3) == 0 && bs[blen - 1] == ')')
    {
        hasExplicitKind = true;
        explicitKind = DBTC_SPEND_P2TR;
        inner = DStringA(bs + 3, blen - 4);
    }
    else if (blen > 5 && DStdLib::strncmp(bs, "pkh(", 4) == 0 && bs[blen - 1] == ')')
    {
        hasExplicitKind = true;
        explicitKind = DBTC_SPEND_P2PKH_LEGACY;
        inner = DStringA(bs + 4, blen - 5);
    }
    else if (body.Find('(') >= 0)
    {
        if (errOut) *errOut = "Unsupported single-sig Descriptor wrapper (supported: wpkh / tr / sh(wpkh) / pkh)";
        return false;
    }

    inner.Trim();

    // 3. 解析可选 [masterFp/originPath]
    DByte parsedFp[4] = { 0, 0, 0, 0 };
    DBool hasFp = false;
    DStringA originPath;
    if (!inner.IsEmpty() && inner.GetStr()[0] == '[')
    {
        const DInt32 rb = inner.Find(']');
        if (rb < 9)
        {
            if (errOut) *errOut = "Invalid Descriptor key origin [fingerprint/path] format";
            return false;
        }
        DStringA orig(inner.GetStr() + 1, rb - 1);
        const DInt32 sl = orig.Find('/');
        DStringA fpStr = (sl >= 0) ? DStringA(orig.GetStr(), sl) : orig;
        if (fpStr.GetDataLength() != 8 || !_ParseHex4(fpStr.GetStr(), parsedFp))
        {
            if (errOut) *errOut = "Descriptor master fingerprint must be 8 hex characters";
            return false;
        }
        hasFp = true;
        if (sl >= 0 && sl + 1 < orig.GetDataLength())
            originPath = DStringA(orig.GetStr() + sl + 1, orig.GetDataLength() - sl - 1);
        inner = DStringA(inner.GetStr() + rb + 1, inner.GetDataLength() - rb - 1);
        inner.Trim();
    }

    // 4. 剥离尾部派生通配符 (/0/*, /1/*, /<0;1>/*, /*)
    const DInt32 slPos = inner.Find('/');
    DStringA keyPart = (slPos >= 0) ? DStringA(inner.GetStr(), slPos) : inner;
    if (slPos >= 0)
    {
        DStringA tail(inner.GetStr() + slPos, inner.GetDataLength() - slPos);
        if (tail != "/0/*" && tail != "/1/*" && tail != "/<0;1>/*" && tail != "/<0;1>/*" && tail != "/*")
        {
            if (errOut) *errOut = "Descriptor derivation suffix must be /0/*, /1/*, or /<0;1>/*";
            return false;
        }
    }

    if (!_ParseAnySinglePubExtKey(keyPart.GetStr(), fallbackNet, hasExplicitKind, explicitKind, outDesc, errOut))
        return false;

    if (hasFp)
    {
        outDesc.hasMasterFp = true;
        DStdLib::memcpy(outDesc.masterFp, parsedFp, 4);
        outDesc.originPath = originPath;
    }
    return true;
}

DBool DBtcDescriptor::TweakTaprootPubKey(const DByte internalPub33[33], DByte internalXOnlyOut[32],
                                         DByte tweakedXOnlyOut[32])
{
    if (!internalPub33 || !tweakedXOnlyOut) return false;
    DByte pub64[DECP256K1_PUBKEY_SIZE];
    if (!DECP256K1::DecompressPubKey(internalPub33, pub64)) return false;

    // BIP-341: 内部点 P 须取偶 Y 坐标
    if ((pub64[63] & 1u) != 0u)
    {
        DUInt32 borrow = 0;
        for (DInt32 i = 31; i >= 0; --i)
        {
            const DUInt32 a = (DUInt32)kSecp256k1P[i];
            const DUInt32 b = (DUInt32)pub64[32 + i] + borrow;
            if (a >= b)
            {
                pub64[32 + i] = (DByte)(a - b);
                borrow = 0;
            }
            else
            {
                pub64[32 + i] = (DByte)(a + 256U - b);
                borrow = 1;
            }
        }
    }
    if (internalXOnlyOut) DStdLib::memcpy(internalXOnlyOut, pub64, 32);

    DByte tweak[32];
    DECP256K1::TaggedHash("TapTweak", pub64, 32, tweak);

    DByte q64[DECP256K1_PUBKEY_SIZE];
    if (!DECP256K1::PointAddScalarG(tweak, pub64, q64)) return false;
    DStdLib::memcpy(tweakedXOnlyOut, q64, 32);
    return true;
}

DBool DBtcDescriptor::DeriveAddress(const DBtcSingleDescriptor& desc, DUInt32 changeBranch, DUInt32 addressIndex,
                                    DStringA& addressOut, DByte scriptPubKeyOut[DBTC_MAX_SCRIPT_SIZE],
                                    DInt32* scriptPubKeyLenOut, DByte childPub33Out[33], DByte tapInternalX32Out[32])
{
    addressOut.Empty();
    if (scriptPubKeyLenOut) *scriptPubKeyLenOut = 0;
    if (!desc.isValid || changeBranch > 1U || addressIndex >= 0x80000000U) return false;

    DByte brPub[33], brChain[32];
    if (!DBIP32::DeriveChildPub(desc.accountPub, desc.chainCode, changeBranch, brPub, brChain)) return false;
    DByte leafPub[33], leafChain[32];
    if (!DBIP32::DeriveChildPub(brPub, brChain, addressIndex, leafPub, leafChain)) return false;
    if (childPub33Out) DStdLib::memcpy(childPub33Out, leafPub, 33);

    const DBool isTest = DBtcAddress::IsTestNetwork(desc.network);
    if (desc.spendKind == DBTC_SPEND_P2TR)
    {
        DByte intX[32], twkX[32];
        if (!TweakTaprootPubKey(leafPub, intX, twkX)) return false;
        if (tapInternalX32Out) DStdLib::memcpy(tapInternalX32Out, intX, 32);
        addressOut = DBtcAddress::ToBech32mP2TRNet(twkX, desc.network);
        if (scriptPubKeyOut)
        {
            scriptPubKeyOut[0] = 0x51u;
            scriptPubKeyOut[1] = 0x20u;
            DStdLib::memcpy(scriptPubKeyOut + 2, twkX, 32);
            if (scriptPubKeyLenOut) *scriptPubKeyLenOut = 34;
        }
        return !addressOut.IsEmpty();
    }

    DByte h160[20];
    DRIPEMD160::Hash160(leafPub, 33, h160);
    if (desc.spendKind == DBTC_SPEND_P2SH_P2WPKH)
    {
        DByte redeem[22];
        addressOut = DBtcAddress::ToBase58NestedP2WPKH(h160, isTest, redeem);
        if (scriptPubKeyOut)
        {
            DByte sh[20];
            DRIPEMD160::Hash160(redeem, 22, sh);
            scriptPubKeyOut[0] = 0xA9u;
            scriptPubKeyOut[1] = 0x14u;
            DStdLib::memcpy(scriptPubKeyOut + 2, sh, 20);
            scriptPubKeyOut[22] = 0x87u;
            if (scriptPubKeyLenOut) *scriptPubKeyLenOut = 23;
        }
        return !addressOut.IsEmpty();
    }
    if (desc.spendKind == DBTC_SPEND_P2PKH_LEGACY)
    {
        addressOut = DBtcAddress::ToBase58P2PKH(h160, isTest);
        if (scriptPubKeyOut)
        {
            scriptPubKeyOut[0] = 0x76u;
            scriptPubKeyOut[1] = 0xA9u;
            scriptPubKeyOut[2] = 0x14u;
            DStdLib::memcpy(scriptPubKeyOut + 3, h160, 20);
            scriptPubKeyOut[23] = 0x88u;
            scriptPubKeyOut[24] = 0xACu;
            if (scriptPubKeyLenOut) *scriptPubKeyLenOut = 25;
        }
        return !addressOut.IsEmpty();
    }

    // Native SegWit P2WPKH
    addressOut = DBtcAddress::ToBech32P2WPKHNet(h160, desc.network);
    if (scriptPubKeyOut)
    {
        scriptPubKeyOut[0] = 0x00u;
        scriptPubKeyOut[1] = 0x14u;
        DStdLib::memcpy(scriptPubKeyOut + 2, h160, 20);
        if (scriptPubKeyLenOut) *scriptPubKeyLenOut = 22;
    }
    return !addressOut.IsEmpty();
}

DBool DBtcDescriptor::MatchScriptPubKey(const DBtcSingleDescriptor& desc, const DByte* scriptPubKey, DInt32 scriptLen,
                                        DUInt32 maxScanIndex, DUInt32* outBranch, DUInt32* outIndex)
{
    if (!desc.isValid || !scriptPubKey || scriptLen <= 0 || scriptLen > DBTC_MAX_SCRIPT_SIZE) return false;
    if (maxScanIndex > 100U) maxScanIndex = 100U;
    for (DUInt32 br = 0; br <= 1U; ++br)
    {
        for (DUInt32 idx = 0; idx <= maxScanIndex; ++idx)
        {
            DStringA addr;
            DByte spk[DBTC_MAX_SCRIPT_SIZE];
            DInt32 slen = 0;
            if (DeriveAddress(desc, br, idx, addr, spk, &slen) && slen == scriptLen &&
                DStdLib::memcmp(spk, scriptPubKey, (DSizeT)scriptLen) == 0)
            {
                if (outBranch) *outBranch = br;
                if (outIndex) *outIndex = idx;
                return true;
            }
        }
    }
    return false;
}
