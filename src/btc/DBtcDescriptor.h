//
//  DBtcDescriptor.h —— 比特币 BIP-380 / BIP-389 单签 Output Descriptor 与纯观察 (Watch-Only) 派生引擎
//  Created by BTCWit Contributors.
//
//  全面兼容 Sparrow Wallet / Bitcoin Core 描述符规范:
//    · pkh([fp/44'/0'/0']xpub.../<0;1>/*)#checksum         (Legacy P2PKH: 1... / m,n...)
//    · sh(wpkh([fp/49'/0'/0']xpub.../<0;1>/*))#checksum    (Nested SegWit P2SH-P2WPKH: 3... / 2...)
//    · wpkh([fp/84'/0'/0']xpub.../<0;1>/*)#checksum        (Native SegWit P2WPKH: bc1q... / tb1q... / bcrt1q...)
//    · tr([fp/86'/0'/0']xpub.../<0;1>/*)#checksum          (Taproot P2TR: bc1p... / tb1p... / bcrt1p...)
//  同时兼容裸 SLIP-132 扩展公钥导入 (xpub/ypub/zpub/tpub/upub/vpub), 严格拒收任何扩展私钥 (xprv/yprv/zprv/tprv)。
//
#pragma once

#include "DTypes.h"
#include "Base/DString.h"
#include "btc/DBtcAddress.h"
#include "btc/DBtcTx.h"

struct DAPI DBtcSingleDescriptor
{
    DBtcInputSpendKind spendKind;  // P2WPKH / P2TR / P2SH-P2WPKH / P2PKH
    DBtcNetwork network;           // Mainnet / Testnet3 / Testnet4 / Signet / Regtest
    DBool hasMasterFp;
    DByte masterFp[4];     // 4 字节 BIP-32 主指纹
    DStringA originPath;   // 如 "84'/0'/0'" (不含前导 m/)
    DStringA xpub;         // 规范化标准 xpub / tpub
    DStringA slip132Key;   // SLIP-132 对应版本 (zpub/ypub/xpub 或 vpub/upub/tpub)
    DByte accountPub[33];  // 账户级 33 字节压缩公钥
    DByte chainCode[32];   // 账户级 32 字节链码
    DBool isValid;

    DBtcSingleDescriptor();
    DStringA MasterFpHex() const;
};

class DAPI DBtcDescriptor
{
public:
    // 从 64 字节 BIP-39 种子导出指定地址类型与账户序号的 BIP-380 单签描述符 (私钥派生后立即清零)
    static DBool ExportFromSeed(const DByte seed64[64], DBtcInputSpendKind spendKind, DUInt32 accountIndex,
                                DBtcNetwork network, DBtcSingleDescriptor& outDesc, DStringA* errOut = NULL);

    static DBool ExportFromMnemonic(DCStr mnemonic, DCStr passphrase, DBtcInputSpendKind spendKind,
                                    DUInt32 accountIndex, DBtcNetwork network, DBtcSingleDescriptor& outDesc,
                                    DStringA* errOut = NULL);

    // 格式化输出标准 BIP-380 / BIP-389 Descriptor 字符串
    //   branchMode: 0 = "/0/*" (外部收款), 1 = "/1/*" (内部找零), 2 = "/<0;1>/*" (BIP-389 多路径, Sparrow 默认)
    static DStringA Format(const DBtcSingleDescriptor& desc, DInt32 branchMode = 2, DBool withChecksum = true);

    // 解析单签 BIP-380/389 Descriptor 或裸 xpub/ypub/zpub/tpub/upub/vpub (fail-closed 校验和与私钥拦截)
    static DBool Parse(DCStr inputStr, DBtcNetwork fallbackNet, DBtcSingleDescriptor& outDesc, DStringA* errOut = NULL);

    // Watch-Only 纯公钥派生指定分支 (0=收款 / 1=找零) 与序号的地址、锁定脚本与子公钥 (支持 Taproot 公钥 Tweak!)
    static DBool DeriveAddress(const DBtcSingleDescriptor& desc, DUInt32 changeBranch, DUInt32 addressIndex,
                               DStringA& addressOut, DByte scriptPubKeyOut[DBTC_MAX_SCRIPT_SIZE] = NULL,
                               DInt32* scriptPubKeyLenOut = NULL, DByte childPub33Out[33] = NULL,
                               DByte tapInternalX32Out[32] = NULL);

    // Taproot BIP-341 纯公钥 Tweak (无需私钥): 33B 内部压缩公钥 -> 32B 内部 X-only + 32B Tweaked 输出 X-only
    static DBool TweakTaprootPubKey(const DByte internalPub33[33], DByte internalXOnlyOut[32],
                                    DByte tweakedXOnlyOut[32]);

    // 在前 maxScanIndex 个收款/找零槽位中匹配 scriptPubKey (用于 PSBT 找零防劫持核验)
    static DBool MatchScriptPubKey(const DBtcSingleDescriptor& desc, const DByte* scriptPubKey, DInt32 scriptLen,
                                   DUInt32 maxScanIndex, DUInt32* outBranch, DUInt32* outIndex);
};
