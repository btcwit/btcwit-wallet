//
//  DBtcAddress.cpp
//  Created by BTCWit Contributors.
//

#include "DBtcAddress.h"
#include "Base/DStdLib.h"
#include "BitCoin/DBase58.h"
#include "Crypt/ECC/DECP256K1.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Hash/DRIPEMD160.h"
#include "Crypt/Misc/DBech32.h"

DBtcAddrInfo::DBtcAddrInfo()
    : type(DBTC_ADDR_UNKNOWN), isTestnet(false), isRegtest(false), programLen(0), scriptPubKeyLen(0)
{
    DStdLib::memset(program, 0, sizeof(program));
    DStdLib::memset(scriptPubKey, 0, sizeof(scriptPubKey));
}

DBool DBtcAddress::PubKeyHashFromPrivateKey(const DByte sk[DBTC_PRIVKEY_SIZE], DByte hash160Out[DBTC_HASH160_SIZE],
                                            DByte compressedPubOut[DBTC_COMP_PUBKEY_SIZE])
{
    if (sk == NULL || hash160Out == NULL) return false;
    DByte pk64[DECP256K1_PUBKEY_SIZE];
    if (!DECP256K1::DerivePublicKey(sk, pk64))
    {
        DSecureZero(pk64, sizeof(pk64));
        return false;
    }
    DByte pub33[DBTC_COMP_PUBKEY_SIZE];
    DECP256K1::CompressPubKey(pk64, pub33);
    DSecureZero(pk64, sizeof(pk64));

    DRIPEMD160::Hash160(pub33, DBTC_COMP_PUBKEY_SIZE, hash160Out);
    if (compressedPubOut != NULL)
    {
        DStdLib::memcpy(compressedPubOut, pub33, DBTC_COMP_PUBKEY_SIZE);
    }
    return true;
}

static DStringA encode_segwit_hrp(DByte witnessVer, const DByte* prog, DInt32 progLen, DCStr hrp)
{
    if (prog == NULL || hrp == NULL || progLen < 2 || progLen > 40 || witnessVer > 16) return DStringA();
    if (witnessVer == 0 && progLen != 20 && progLen != 32) return DStringA();
    DByte data5[68];
    data5[0] = witnessVer;
    DInt32 n5 = DBech32::Convert8To5(prog, progLen, data5 + 1, (DInt32)sizeof(data5) - 1);
    if (n5 <= 0) return DStringA();
    DBech32::Mode mode = (witnessVer == 0) ? DBech32::Mode_Bech32 : DBech32::Mode_Bech32m;
    return DBech32::Encode(mode, DStringA(hrp), data5, 1 + n5);
}

static DStringA encode_segwit(DByte witnessVer, const DByte* prog, DInt32 progLen, DBool testnet)
{
    return encode_segwit_hrp(witnessVer, prog, progLen, testnet ? "tb" : "bc");
}

static DCStr _SegwitHrpForNet(DBtcNetwork net)
{
    if (net == DBTC_NET_MAINNET) return "bc";
    if (net == DBTC_NET_REGTEST) return "bcrt";
    return "tb";
}

DStringA DBtcAddress::ToBech32P2WPKH(const DByte hash160[DBTC_HASH160_SIZE], DBool testnet)
{
    if (hash160 == NULL) return DStringA();
    return encode_segwit(0, hash160, DBTC_HASH160_SIZE, testnet);
}

DStringA DBtcAddress::ToBech32P2WSH(const DByte scriptSha256[32], DBool testnet)
{
    if (scriptSha256 == NULL) return DStringA();
    return encode_segwit(0, scriptSha256, 32, testnet);
}

DStringA DBtcAddress::ToBech32mP2TR(const DByte xonlyPub[32], DBool testnet)
{
    if (xonlyPub == NULL) return DStringA();
    return encode_segwit(1, xonlyPub, 32, testnet);
}

DStringA DBtcAddress::ToBase58P2PKH(const DByte hash160[DBTC_HASH160_SIZE], DBool testnet)
{
    if (hash160 == NULL) return DStringA();
    DByte payload[1 + DBTC_HASH160_SIZE];
    payload[0] = testnet ? 0x6FU : 0x00U;
    DStdLib::memcpy(payload + 1, hash160, DBTC_HASH160_SIZE);
    return DBase58::EncodeCheck(payload, 1 + DBTC_HASH160_SIZE);
}

DStringA DBtcAddress::ToBase58P2SH(const DByte scriptHash[DBTC_HASH160_SIZE], DBool testnet)
{
    if (scriptHash == NULL) return DStringA();
    DByte payload[1 + DBTC_HASH160_SIZE];
    payload[0] = testnet ? 0xC4U : 0x05U;
    DStdLib::memcpy(payload + 1, scriptHash, DBTC_HASH160_SIZE);
    return DBase58::EncodeCheck(payload, 1 + DBTC_HASH160_SIZE);
}

DStringA DBtcAddress::ToBase58NestedP2WPKH(const DByte hash160[DBTC_HASH160_SIZE], DBool testnet,
                                           DByte redeemScriptOut[22])
{
    if (hash160 == NULL) return DStringA();
    DByte redeem[22];
    redeem[0] = 0x00U;  // OP_0
    redeem[1] = 0x14U;  // PUSH 20
    DStdLib::memcpy(redeem + 2, hash160, DBTC_HASH160_SIZE);
    if (redeemScriptOut != NULL) DStdLib::memcpy(redeemScriptOut, redeem, 22);
    DByte sh[DBTC_HASH160_SIZE];
    DRIPEMD160::Hash160(redeem, 22, sh);
    return ToBase58P2SH(sh, testnet);
}

DStringA DBtcAddress::ToBech32mP2A(DBool testnet)
{
    static const DByte kP2aProg[2] = { 0x4EU, 0x73U };
    return encode_segwit(1, kP2aProg, 2, testnet);
}

DBool DBtcAddress::BuildP2AScript(DByte out[4], DInt32* lenOut)
{
    if (out == NULL) return false;
    out[0] = 0x51U;  // OP_1
    out[1] = 0x02U;  // PUSH 2
    out[2] = 0x4EU;
    out[3] = 0x73U;
    if (lenOut != NULL) *lenOut = 4;
    return true;
}

DBool DBtcAddress::BuildOpReturnScript(const DByte* data, DInt32 dataLen, DByte out[DBTC_MAX_SCRIPT_SIZE],
                                       DInt32* lenOut)
{
    if (out == NULL || dataLen < 0 || dataLen > 80) return false;
    if (dataLen > 0 && data == NULL) return false;
    DInt32 pos = 0;
    out[pos++] = 0x6AU;  // OP_RETURN
    if (dataLen == 0)
    {
        if (lenOut != NULL) *lenOut = pos;
        return true;
    }
    if (dataLen <= 75)
    {
        out[pos++] = (DByte)dataLen;
    }
    else
    {
        out[pos++] = 0x4CU;  // OP_PUSHDATA1
        out[pos++] = (DByte)dataLen;
    }
    DStdLib::memcpy(out + pos, data, (DSizeT)dataLen);
    pos += dataLen;
    if (lenOut != NULL) *lenOut = pos;
    return true;
}

DStringA DBtcAddress::FromPrivateKey(const DByte sk[DBTC_PRIVKEY_SIZE], DBool testnet, DBool legacyP2PKH)
{
    DByte hash160[DBTC_HASH160_SIZE];
    if (!PubKeyHashFromPrivateKey(sk, hash160, NULL)) return DStringA();
    return legacyP2PKH ? ToBase58P2PKH(hash160, testnet) : ToBech32P2WPKH(hash160, testnet);
}

DBool DBtcAddress::ParseAddress(DCStr addrStr, DBtcAddrInfo& out)
{
    out = DBtcAddrInfo();
    if (addrStr == NULL || addrStr[0] == 0) return false;
    DSizeT slen = DStdLib::strlen(addrStr);
    if (slen < 14 || slen > 90) return false;

    // 1. 尝试 Bech32 / Bech32m (bc1... / tb1... / bcrt1... 或全大写)
    const DBool maybeBech32 =
        (((addrStr[0] == 'b' || addrStr[0] == 'B' || addrStr[0] == 't' || addrStr[0] == 'T') &&
          (addrStr[1] == 'c' || addrStr[1] == 'C' || addrStr[1] == 'b' || addrStr[1] == 'B') && addrStr[2] == '1') ||
         (slen >= 18 && (addrStr[0] == 'b' || addrStr[0] == 'B') && (addrStr[1] == 'c' || addrStr[1] == 'C') &&
          (addrStr[2] == 'r' || addrStr[2] == 'R') && (addrStr[3] == 't' || addrStr[3] == 'T') && addrStr[4] == '1'));
    if (maybeBech32)
    {
        DStringA hrp;
        DByte data5[90];
        DInt32 data5Len = 0;
        DBech32::Mode mode = DBech32::Mode_Bech32;
        if (!DBech32::Decode(addrStr, hrp, data5, (DInt32)sizeof(data5), &data5Len, &mode)) return false;
        if (hrp != "bc" && hrp != "tb" && hrp != "bcrt") return false;
        if (data5Len < 2) return false;

        DByte witnessVer = data5[0];
        if (witnessVer > 16) return false;
        if (witnessVer == 0 && mode != DBech32::Mode_Bech32) return false;
        if (witnessVer >= 1 && mode != DBech32::Mode_Bech32m) return false;

        DByte prog[64];
        DInt32 progLen = DBech32::Convert5To8(data5 + 1, data5Len - 1, prog, (DInt32)sizeof(prog), true);
        if (progLen < 2 || progLen > 40) return false;

        out.isRegtest = (hrp == "bcrt");
        out.isTestnet = (hrp == "tb" || hrp == "bcrt");
        if (witnessVer == 0 && progLen == 20)
        {
            out.type = DBTC_ADDR_P2WPKH;
            out.programLen = 20;
            DStdLib::memcpy(out.program, prog, 20);
            out.scriptPubKey[0] = 0x00;  // OP_0
            out.scriptPubKey[1] = 0x14;  // PUSH 20
            DStdLib::memcpy(out.scriptPubKey + 2, prog, 20);
            out.scriptPubKeyLen = 22;
            out.canonical = encode_segwit_hrp(0, prog, 20, hrp.GetStr());
            return true;
        }
        if (witnessVer == 0 && progLen == 32)
        {
            out.type = DBTC_ADDR_P2WSH;
            out.programLen = 32;
            DStdLib::memcpy(out.program, prog, 32);
            out.scriptPubKey[0] = 0x00;  // OP_0
            out.scriptPubKey[1] = 0x20;  // PUSH 32
            DStdLib::memcpy(out.scriptPubKey + 2, prog, 32);
            out.scriptPubKeyLen = 34;
            out.canonical = encode_segwit_hrp(0, prog, 32, hrp.GetStr());
            return true;
        }
        if (witnessVer == 1 && progLen == 32)
        {
            out.type = DBTC_ADDR_P2TR;
            out.programLen = 32;
            DStdLib::memcpy(out.program, prog, 32);
            out.scriptPubKey[0] = 0x51;  // OP_1
            out.scriptPubKey[1] = 0x20;  // PUSH 32
            DStdLib::memcpy(out.scriptPubKey + 2, prog, 32);
            out.scriptPubKeyLen = 34;
            out.canonical = encode_segwit_hrp(1, prog, 32, hrp.GetStr());
            return true;
        }
        if (witnessVer == 1 && progLen == 2 && prog[0] == 0x4EU && prog[1] == 0x73U)
        {
            out.type = DBTC_ADDR_P2A;
            out.programLen = 2;
            out.program[0] = 0x4EU;
            out.program[1] = 0x73U;
            out.scriptPubKey[0] = 0x51;
            out.scriptPubKey[1] = 0x02;
            out.scriptPubKey[2] = 0x4E;
            out.scriptPubKey[3] = 0x73;
            out.scriptPubKeyLen = 4;
            out.canonical = encode_segwit_hrp(1, prog, 2, hrp.GetStr());
            return true;
        }
        return false;
    }

    // 2. 尝试 Base58Check (P2PKH / P2SH)
    DByte raw[64];
    DInt32 rawLen = DBase58::DecodeCheck(addrStr, raw, (DInt32)sizeof(raw));
    if (rawLen != 21) return false;

    DByte ver = raw[0];
    if (ver == 0x00U || ver == 0x6FU)
    {
        out.type = DBTC_ADDR_P2PKH;
        out.isTestnet = (ver == 0x6FU);
        out.programLen = 20;
        DStdLib::memcpy(out.program, raw + 1, 20);
        out.scriptPubKey[0] = 0x76;  // OP_DUP
        out.scriptPubKey[1] = 0xA9;  // OP_HASH160
        out.scriptPubKey[2] = 0x14;  // PUSH 20
        DStdLib::memcpy(out.scriptPubKey + 3, raw + 1, 20);
        out.scriptPubKey[23] = 0x88;  // OP_EQUALVERIFY
        out.scriptPubKey[24] = 0xAC;  // OP_CHECKSIG
        out.scriptPubKeyLen = 25;
        out.canonical = DStringA(addrStr);
        return true;
    }
    if (ver == 0x05U || ver == 0xC4U)
    {
        out.type = DBTC_ADDR_P2SH;
        out.isTestnet = (ver == 0xC4U);
        out.programLen = 20;
        DStdLib::memcpy(out.program, raw + 1, 20);
        out.scriptPubKey[0] = 0xA9;  // OP_HASH160
        out.scriptPubKey[1] = 0x14;  // PUSH 20
        DStdLib::memcpy(out.scriptPubKey + 2, raw + 1, 20);
        out.scriptPubKey[22] = 0x87;  // OP_EQUAL
        out.scriptPubKeyLen = 23;
        out.canonical = DStringA(addrStr);
        return true;
    }
    return false;
}

DBool DBtcAddress::Validate(DCStr addrStr, DStringA* canonicalOut, DBool* isTestnetOut)
{
    DBtcAddrInfo info;
    if (!ParseAddress(addrStr, info)) return false;
    if (canonicalOut != NULL) *canonicalOut = info.canonical;
    if (isTestnetOut != NULL) *isTestnetOut = info.isTestnet;
    return true;
}

DStringA DBtcAddress::ScriptPubKeyToAddress(const DByte* script, DInt32 scriptLen, DBool testnet)
{
    if (script == NULL || scriptLen <= 0) return DStringA();
    if (scriptLen == 22 && script[0] == 0x00 && script[1] == 0x14)
    {
        return ToBech32P2WPKH(script + 2, testnet);
    }
    if (scriptLen == 34 && script[0] == 0x00 && script[1] == 0x20)
    {
        return encode_segwit(0, script + 2, 32, testnet);
    }
    if (scriptLen == 34 && script[0] == 0x51 && script[1] == 0x20)
    {
        return ToBech32mP2TR(script + 2, testnet);
    }
    if (scriptLen == 4 && script[0] == 0x51 && script[1] == 0x02 && script[2] == 0x4E && script[3] == 0x73)
    {
        return ToBech32mP2A(testnet);
    }
    if (scriptLen == 25 && script[0] == 0x76 && script[1] == 0xA9 && script[2] == 0x14 && script[23] == 0x88 &&
        script[24] == 0xAC)
    {
        return ToBase58P2PKH(script + 3, testnet);
    }
    if (scriptLen == 23 && script[0] == 0xA9 && script[1] == 0x14 && script[22] == 0x87)
    {
        return ToBase58P2SH(script + 2, testnet);
    }
    return DStringA();
}

DCStr DBtcAddress::NetworkToName(DBtcNetwork net)
{
    switch (net)
    {
        case DBTC_NET_TESTNET3:
            return "testnet3";
        case DBTC_NET_TESTNET4:
            return "testnet4";
        case DBTC_NET_SIGNET:
            return "signet";
        case DBTC_NET_REGTEST:
            return "regtest";
        default:
            return "mainnet";
    }
}

DBtcNetwork DBtcAddress::ParseNetwork(DCStr name)
{
    if (!name || !name[0]) return DBTC_NET_MAINNET;
    DStringA s(name);
    s.Trim();
    if (s.CompareNoCase("testnet4") == 0 || s.CompareNoCase("btc-testnet4") == 0) return DBTC_NET_TESTNET4;
    if (s.CompareNoCase("testnet3") == 0 || s.CompareNoCase("testnet") == 0 || s.CompareNoCase("btc-testnet") == 0)
        return DBTC_NET_TESTNET3;
    if (s.CompareNoCase("signet") == 0 || s.CompareNoCase("btc-signet") == 0) return DBTC_NET_SIGNET;
    if (s.CompareNoCase("regtest") == 0 || s.CompareNoCase("btc-regtest") == 0) return DBTC_NET_REGTEST;
    return DBTC_NET_MAINNET;
}

DBool DBtcAddress::IsTestNetwork(DBtcNetwork net)
{
    return net != DBTC_NET_MAINNET;
}

DCStr DBtcAddress::DefaultEsploraUrl(DBtcNetwork net)
{
    switch (net)
    {
        case DBTC_NET_TESTNET3:
            return "https://mempool.space/testnet/api";
        case DBTC_NET_TESTNET4:
            return "https://mempool.space/testnet4/api";
        case DBTC_NET_SIGNET:
            return "https://mempool.space/signet/api";
        case DBTC_NET_REGTEST:
            return "http://127.0.0.1:3002/api";
        default:
            return "https://mempool.space/api";
    }
}

DStringA DBtcAddress::ToBech32P2WPKHNet(const DByte hash160[DBTC_HASH160_SIZE], DBtcNetwork net)
{
    if (hash160 == NULL) return DStringA();
    return encode_segwit_hrp(0, hash160, DBTC_HASH160_SIZE, _SegwitHrpForNet(net));
}

DStringA DBtcAddress::ToBech32P2WSHNet(const DByte scriptSha256[32], DBtcNetwork net)
{
    if (scriptSha256 == NULL) return DStringA();
    return encode_segwit_hrp(0, scriptSha256, 32, _SegwitHrpForNet(net));
}

DStringA DBtcAddress::ToBech32mP2TRNet(const DByte xonlyPub[32], DBtcNetwork net)
{
    if (xonlyPub == NULL) return DStringA();
    return encode_segwit_hrp(1, xonlyPub, 32, _SegwitHrpForNet(net));
}

DStringA DBtcAddress::ToBech32mP2ANet(DBtcNetwork net)
{
    static const DByte kP2aProg[2] = { 0x4EU, 0x73U };
    return encode_segwit_hrp(1, kP2aProg, 2, _SegwitHrpForNet(net));
}

DStringA DBtcAddress::ScriptPubKeyToAddressNet(const DByte* script, DInt32 scriptLen, DBtcNetwork net)
{
    if (script == NULL || scriptLen <= 0) return DStringA();
    const DBool isTest = IsTestNetwork(net);
    if (scriptLen == 22 && script[0] == 0x00 && script[1] == 0x14) return ToBech32P2WPKHNet(script + 2, net);
    if (scriptLen == 34 && script[0] == 0x00 && script[1] == 0x20) return ToBech32P2WSHNet(script + 2, net);
    if (scriptLen == 34 && script[0] == 0x51 && script[1] == 0x20) return ToBech32mP2TRNet(script + 2, net);
    if (scriptLen == 4 && script[0] == 0x51 && script[1] == 0x02 && script[2] == 0x4E && script[3] == 0x73)
        return ToBech32mP2ANet(net);
    if (scriptLen == 25 && script[0] == 0x76 && script[1] == 0xA9 && script[2] == 0x14 && script[23] == 0x88 &&
        script[24] == 0xAC)
        return ToBase58P2PKH(script + 3, isTest);
    if (scriptLen == 23 && script[0] == 0xA9 && script[1] == 0x14 && script[22] == 0x87)
        return ToBase58P2SH(script + 2, isTest);
    return DStringA();
}

DStringA DBtcAddress::ElectrumScriptHash(const DByte* script, DInt32 scriptLen)
{
    if (!script || scriptLen <= 0) return DStringA();
    DByte h[32];
    DDigest::SHA256Span(script, (DSizeT)scriptLen, h);
    static const char kHex[] = "0123456789abcdef";
    char out[65];
    for (DInt32 i = 0; i < 32; ++i)
    {
        const DByte b = h[31 - i];  // Electrum scripthash = reversed SHA256(scriptPubKey)
        out[i * 2] = kHex[(b >> 4) & 0x0Fu];
        out[i * 2 + 1] = kHex[b & 0x0Fu];
    }
    out[64] = 0;
    return DStringA(out);
}

DStringA DBtcAddress::AddressToElectrumScriptHash(DCStr addrStr)
{
    DBtcAddrInfo info;
    if (!ParseAddress(addrStr, info) || info.scriptPubKeyLen <= 0) return DStringA();
    return ElectrumScriptHash(info.scriptPubKey, info.scriptPubKeyLen);
}
