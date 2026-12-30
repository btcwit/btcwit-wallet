//
//  DBtcMiniscript.h —— 通用比特币 Miniscript 策略编译器 & BIP-341/342 多叶 Tapscript 树引擎 (零 CRT, 跨平台)
//  Created by BTCWit Contributors.
//
//  对标 Sparrow Wallet 高级策略钱包 (遗产继承 / 降级容灾多签 / 多路径 Tapscript):
//    1. Compile: 解析标准 BIP-380/388 Miniscript 表达式 (pk / pkh / older / after / sha256 / hash256 / ripemd160 /
//       hash160 / and_v / and_b / and_n / andor / or_b / or_c / or_d / or_i / thresh / multi / multi_a 及全部包装符
//       a:/s:/c:/d:/v:/j:/n:/t:/l:/u:), 编译为标准 Bitcoin Script 字节码、汇编、P2WSH 地址与策略路径分析;
//    2. BuildTapscriptTree: 将内部 X-only 公钥与 1~8 片 Tapscript 叶子构造为 BIP-341 Merkle 树、TapTweak 输出地址
//       及每片叶子对应的精确 BIP-341 Control Block;
//    3. BuildAndSignTapscriptSpend: 按 BIP-342 规范计算 Tapscript Sighash (ext_flag=1, tapleaf_hash, key_version=0x00,
//       codesep_pos=0xFFFFFFFF), 以 BIP-340 Schnorr 签名并拼装 [witness..., leafScript, controlBlock] 可广播交易。
//
#pragma once

#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"
#include "btc/DBtcAddress.h"
#include "btc/DBtcTx.h"

#define DBTC_TAPSCRIPT_MAX_LEAVES 8

struct DAPI DBtcMiniscriptResult
{
    DBool ok;
    DBool isTapscript;
    DStringA normalizedExpr;
    DBuffer scriptBytes;
    DStringA scriptHex;
    DStringA scriptAsm;
    DStringA p2wshAddress;  // 非 Tapscript 模式生成标准 P2WSH 地址
    DByte tapLeafHash[32];  // Tapscript 模式生成 BIP-341 TapLeaf (0xC0) 哈希
    DStringA tapLeafHashHex;
    DInt32 keyCount;
    DInt32 branchCount;
    DBool hasRelativeTimelock;
    DUInt32 maxRelativeTimelock;
    DBool hasAbsoluteTimelock;
    DUInt32 maxAbsoluteTimelock;
    DBool hasHashlock;
    DStringA policySummary;
    DStringA message;

    DBtcMiniscriptResult();
};

struct DAPI DBtcTapscriptLeaf
{
    DStringA label;
    DStringA miniscriptExpr;
    DBuffer scriptBytes;
    DStringA scriptHex;
    DStringA scriptAsm;
    DByte leafHash[32];
    DBuffer controlBlock;  // (0xC0 | parity) || internalXOnly[32] || merklePath[32 * depth]
    DStringA controlBlockHex;

    DBtcTapscriptLeaf();
};

struct DAPI DBtcTapscriptTree
{
    DBool ok;
    DBtcNetwork network;
    DByte internalXOnly[32];
    DByte outputXOnly[32];
    DByte outputParity;
    DByte merkleRoot[32];
    DStringA merkleRootHex;
    DStringA taprootAddress;  // bc1p... / tb1p... / bcrt1p...
    DBtcTapscriptLeaf leaves[DBTC_TAPSCRIPT_MAX_LEAVES];
    DInt32 leafCount;
    DStringA message;

    DBtcTapscriptTree();
};

class DAPI DBtcMiniscript
{
public:
    // 编译并分析任意 Miniscript 表达式 (可带外层 wsh(...) 与 #checksum)
    static DBool Compile(DCStr expr, DBool isTapscript, DBtcNetwork net, DBtcMiniscriptResult& out,
                         DStringA* errOut = NULL);

    // 快捷生成经典“遗产继承 / 定时恢复” Miniscript 表达式:
    //   P2WSH:     or_d(pk(owner33),and_v(v:pk(heir33),older(delayBlocks)))
    //   Tapscript: or_d(pk(ownerXOnly32),and_v(v:pk(heirXOnly32),older(delayBlocks)))
    static DStringA BuildInheritancePolicy(DCStr ownerPubHex, DCStr heirPubHex, DUInt32 delayBlocks);

    // 快捷生成“2-of-3 降级为 1-of-3 定时容灾” Miniscript 表达式:
    //   or_i(multi(2,K1,K2,K3),and_v(v:multi(1,K1,K2,K3),older(delayBlocks)))
    static DStringA BuildDegradingMultisigPolicy(DCStr pub1Hex, DCStr pub2Hex, DCStr pub3Hex, DUInt32 delayBlocks,
                                                 DBool isTapscript);

    // 构造 BIP-341 多叶 Taproot 脚本树 (支持 1~8 片 Miniscript 叶子)
    static DBool BuildTapscriptTree(const DByte internalXOnly32[32], const DStringA* leafExprs,
                                    const DStringA* leafLabels, DInt32 leafCount, DBtcNetwork net,
                                    DBtcTapscriptTree& outTree, DStringA* errOut = NULL);

    // 使用真实 BIP-342 Tapscript Sighash + BIP-340 Schnorr 花费指定叶子路径 (支持单签/多签/CSV/CLTV 叶子!)
    // leafSignerPrivKeys: 按叶子脚本消耗栈顶的逆序提供私钥 (例如 pk(K) 传 1 个私钥; multi_a(k,K1..Kn) 传匹配密钥)
    // extraWitnessBottom: 可选额外栈底见证项 (如哈希锁原像或 or_i 分支选择 0x01/""), 可为 NULL
    static DBool BuildAndSignTapscriptSpend(const DBtcTapscriptTree& tree, DInt32 leafIndex, const DBtcUtxo& utxo,
                                            DCStr toAddress, DUInt64 feeSats, DUInt32 nSequence, DUInt32 nLockTime,
                                            const DByte (*leafSignerPrivKeys)[32], DInt32 signerCount,
                                            const DBuffer* extraWitnessBottom, DInt32 extraWitnessCount,
                                            DBtcSignedTx& outTx, DStringA* errOut = NULL);

    // 使用 BIP-143 SegWit v0 P2WSH Sighash + Miniscript AST 自动最小见证满足器花费任意 P2WSH 策略
    // 自动匹配可用 ECDSA 私钥 (signerPrivKeys)、可选 32B 哈希原像 (preimages32)、相对/绝对时间锁 (nSequence/nLockTime),
    // 自动构造满足 BIP-146/147 规范的最小权重见证栈 [witnessItems..., witnessScript] 并自验签
    static DBool BuildAndSignP2wshSpend(DCStr miniscriptExpr, DBtcNetwork net, const DBtcUtxo& utxo, DCStr toAddress,
                                        DUInt64 feeSats, DUInt32 nSequence, DUInt32 nLockTime,
                                        const DByte (*signerPrivKeys)[32], DInt32 signerCount,
                                        const DByte (*preimages32)[32], DInt32 preimageCount, DBtcSignedTx& outTx,
                                        DStringA* outWitnessSummary = NULL, DStringA* errOut = NULL);
};
