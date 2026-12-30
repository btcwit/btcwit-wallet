//
//  DBtcAddress.h —— 比特币全格式地址与锁定脚本 (Dream Web3 · BTC)
//  Created by BTCWit Contributors.
//
//  支持主流比特币地址格式:
//    1. Native SegWit v0 P2WPKH (BIP-84 / BIP-173 Bech32):
//       - 主网 "bc1q..." (42 字符), 测试网 "tb1q..." (42 字符)
//       - witness version = 0, program = HASH160(compressed_pubkey) (20 字节)
//       - scriptPubKey = OP_0 (0x00) || 0x14 || hash160(20) (共 22 字节)
//    2. Native SegWit v0 P2WSH (BIP-173 Bech32):
//       - 主网 "bc1q..." (62 字符), 测试网 "tb1q..." (62 字符)
//       - witness version = 0, program = SHA256(witnessScript) (32 字节)
//       - scriptPubKey = OP_0 (0x00) || 0x20 || sha256(32) (共 34 字节)
//    3. Taproot SegWit v1 P2TR (BIP-86 / BIP-350 Bech32m):
//       - 主网 "bc1p..." (62 字符), 测试网 "tb1p..." (62 字符)
//       - witness version = 1, program = 32 字节 X-only Tweaked PubKey
//       - scriptPubKey = OP_1 (0x51) || 0x20 || xonly(32) (共 34 字节)
//    4. Legacy P2PKH (BIP-44 Base58Check):
//       - 主网 version=0x00 ("1..."), 测试网 version=0x6F ("m..." / "n...")
//       - scriptPubKey = OP_DUP(0x76) OP_HASH160(0xA9) 0x14 || hash160(20) || OP_EQUALVERIFY(0x88) OP_CHECKSIG(0xAC) (25 字节)
//    5. Nested / Script P2SH (BIP-49 Base58Check):
//       - 主网 version=0x05 ("3..."), 测试网 version=0xC4 ("2...")
//       - scriptPubKey = OP_HASH160(0xA9) 0x14 || scriptHash(20) || OP_EQUAL(0x87) (23 字节)
//
#pragma once

#include "DTypes.h"
#include "Base/DString.h"

#define DBTC_PRIVKEY_SIZE 32
#define DBTC_COMP_PUBKEY_SIZE 33
#define DBTC_HASH160_SIZE 20
#define DBTC_MAX_SCRIPT_SIZE 128

enum DBtcNetwork
{
    DBTC_NET_MAINNET = 0,
    DBTC_NET_TESTNET3 = 1,
    DBTC_NET_TESTNET4 = 2,
    DBTC_NET_SIGNET = 3,
    DBTC_NET_REGTEST = 4
};

enum DBtcAddrType
{
    DBTC_ADDR_UNKNOWN = 0,
    DBTC_ADDR_P2WPKH = 1,    // bc1q... / tb1q... / bcrt1q... (20B HASH160)
    DBTC_ADDR_P2PKH = 2,     // 1... / m,n...                 (20B HASH160)
    DBTC_ADDR_P2SH = 3,      // 3... / 2...                   (20B scriptHash)
    DBTC_ADDR_P2WSH = 4,     // bc1q... / tb1q... / bcrt1q... (32B SHA256)
    DBTC_ADDR_P2TR = 5,      // bc1p... / tb1p... / bcrt1p... (32B X-only pubkey, Bech32m)
    DBTC_ADDR_P2A = 6,       // bc1pfeessrawgf / tb1pfees9rn5nz / bcrt1pfeesnyr2tx (v1 2B 0x4e73 锚点)
    DBTC_ADDR_OP_RETURN = 7  // OP_RETURN 不可花费数据存证输出
};

struct DAPI DBtcAddrInfo
{
    DBtcAddrType type;
    DBool isTestnet;
    DBool isRegtest;
    DByte program[32];  // 20 字节 (P2WPKH/P2PKH/P2SH) 或 32 字节 (P2WSH/P2TR)
    DInt32 programLen;  // 20 或 32
    DByte scriptPubKey[DBTC_MAX_SCRIPT_SIZE];
    DInt32 scriptPubKeyLen;  // 22 / 23 / 25 / 34
    DStringA canonical;      // 规范化地址字符串 (Bech32 全小写, Base58Check 原样)

    DBtcAddrInfo();
};

class DAPI DBtcAddress
{
public:
    // 32 字节 secp256k1 私钥 → 33 字节压缩公钥与 20 字节 HASH160(compressedPubKey)
    static DBool PubKeyHashFromPrivateKey(const DByte sk[DBTC_PRIVKEY_SIZE], DByte hash160Out[DBTC_HASH160_SIZE],
                                          DByte compressedPubOut[DBTC_COMP_PUBKEY_SIZE] = NULL);

    // 20 字节公钥 HASH160 → Native SegWit P2WPKH 地址 ("bc1q..." 或测试网 "tb1q...")
    static DStringA ToBech32P2WPKH(const DByte hash160[DBTC_HASH160_SIZE], DBool testnet = false);

    // 32 字节 SHA256(witnessScript) → Native SegWit P2WSH 地址 (62 字符 "bc1q..." 或测试网 "tb1q...")
    static DStringA ToBech32P2WSH(const DByte scriptSha256[32], DBool testnet = false);

    // 32 字节 X-only 公钥 → Taproot P2TR 地址 ("bc1p..." 或测试网 "tb1p...")
    static DStringA ToBech32mP2TR(const DByte xonlyPub[32], DBool testnet = false);

    // 20 字节 HASH160 → Legacy P2PKH 地址 ("1..." 或测试网 "m..."/"n...")
    static DStringA ToBase58P2PKH(const DByte hash160[DBTC_HASH160_SIZE], DBool testnet = false);

    // 20 字节 scriptHash → P2SH 地址 ("3..." 或测试网 "2...")
    static DStringA ToBase58P2SH(const DByte scriptHash[DBTC_HASH160_SIZE], DBool testnet = false);

    // 20 字节公钥 HASH160 → BIP-49 嵌套隔离见证 P2SH-P2WPKH 地址 ("3..." / 测试网 "2...")
    static DStringA ToBase58NestedP2WPKH(const DByte hash160[DBTC_HASH160_SIZE], DBool testnet = false,
                                         DByte redeemScriptOut[22] = NULL);

    // Bitcoin Core v28 Pay-to-Anchor (P2A, witness v1 2B 0x4E73) 无密钥锚点地址与脚本
    static DStringA ToBech32mP2A(DBool testnet = false);
    static DBool BuildP2AScript(DByte out[4], DInt32* lenOut = NULL);

    // 标准 OP_RETURN 存证输出脚本 (严格校验 0 <= dataLen <= 80 字节)
    static DBool BuildOpReturnScript(const DByte* data, DInt32 dataLen, DByte out[DBTC_MAX_SCRIPT_SIZE],
                                     DInt32* lenOut = NULL);

    // 32 字节私钥 → 默认派生 Native SegWit P2WPKH 地址 ("bc1q..." / "tb1q...");
    // 若 legacyP2PKH = true 则返回 Legacy P2PKH ("1..." / "m,n...")
    static DStringA FromPrivateKey(const DByte sk[DBTC_PRIVKEY_SIZE], DBool testnet = false, DBool legacyP2PKH = false);

    // 解析并校验任意格式比特币地址, 同时生成其锁定脚本 scriptPubKey
    static DBool ParseAddress(DCStr addrStr, DBtcAddrInfo& out);

    // 校验比特币地址是否合法; 可选回填规范化地址与是否测试网
    static DBool Validate(DCStr addrStr, DStringA* canonicalOut = NULL, DBool* isTestnetOut = NULL);

    // 从 scriptPubKey 反解标准地址 (用于交易检查器 Inspect)
    static DStringA ScriptPubKeyToAddress(const DByte* script, DInt32 scriptLen, DBool testnet = false);

    // ── 多网络扩展 (Mainnet / Testnet3 / Testnet4 / Signet / Regtest) ──
    static DCStr NetworkToName(DBtcNetwork net);
    static DBtcNetwork ParseNetwork(DCStr name);
    static DBool IsTestNetwork(DBtcNetwork net);
    static DCStr DefaultEsploraUrl(DBtcNetwork net);
    static DStringA ToBech32P2WPKHNet(const DByte hash160[DBTC_HASH160_SIZE], DBtcNetwork net);
    static DStringA ToBech32P2WSHNet(const DByte scriptSha256[32], DBtcNetwork net);
    static DStringA ToBech32mP2TRNet(const DByte xonlyPub[32], DBtcNetwork net);
    static DStringA ToBech32mP2ANet(DBtcNetwork net);
    static DStringA ScriptPubKeyToAddressNet(const DByte* script, DInt32 scriptLen, DBtcNetwork net);

    // Electrum Protocol 1.4 标准 ScriptHash = reversed(SHA256(scriptPubKey)) (64 字符小写 Hex)
    static DStringA ElectrumScriptHash(const DByte* script, DInt32 scriptLen);
    static DStringA AddressToElectrumScriptHash(DCStr addrStr);
};
