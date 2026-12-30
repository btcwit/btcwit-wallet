//
//  DBtcScripts.h —— 比特币可编程脚本与时间锁金库引擎 (CLTV / CSV 遗产金库 / HTLC 哈希时间锁)
//  Created by BTCWit Contributors.
//
//  基于标准原生 SegWit P2WSH (bc1q... / tb1q..., 62 字符):
//    1. CLTV 绝对时间锁: <locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP <ownerPub> OP_CHECKSIG
//    2. CSV 延迟恢复/遗产金库:
//       OP_IF <ownerPub> OP_CHECKSIG OP_ELSE <csvBlocks> OP_CHECKSEQUENCEVERIFY OP_DROP <heirPub> OP_CHECKSIG OP_ENDIF
//    3. HTLC 哈希时间锁 (原子交换 / 闪电风格):
//       OP_IF OP_SHA256 <32B hash> OP_EQUALVERIFY <recipientPub> OP_CHECKSIG
//       OP_ELSE <refundLocktime> OP_CHECKLOCKTIMEVERIFY OP_DROP <senderPub> OP_CHECKSIG OP_ENDIF
//
#pragma once

#include "DTypes.h"
#include "Base/DString.h"
#include "btc/DBtcMultisig.h"
#include "btc/DBtcTx.h"

enum DBtcScriptTemplateKind
{
    DBTC_SCRIPT_CLTV = 1,       // 绝对时间锁 (区块高度或 Unix 时间戳)
    DBTC_SCRIPT_CSV_VAULT = 2,  // 双路径延迟恢复/遗产金库 (主密钥即时花, 备用密钥等待 N 区块)
    DBTC_SCRIPT_HTLC = 3        // 哈希时间锁 (原像立即领款, 超时原路退回)
};

struct DAPI DBtcScriptVault
{
    DBool ok;
    DBtcScriptTemplateKind kind;
    DBool isTestnet;
    DUInt32 lockValue;         // CLTV 绝对高度/时间, 或 CSV 相对区块数 (1..65535), 或 HTLC 退款高度/时间
    DByte primaryPub33[33];    // CLTV owner / CSV owner / HTLC recipient
    DByte secondaryPub33[33];  // CSV heir / HTLC sender refund
    DByte hashLock32[32];      // HTLC SHA-256(preimage)
    DByte witnessScript[DBTC_MULTISIG_MAX_WITNESS_SCRIPT];
    DInt32 witnessScriptLen;
    DByte scriptPubKey[34];
    DStringA address;           // 62 字符 P2WSH 地址 (bc1q... / tb1q...)
    DStringA scriptAsm;         // 脚本汇编
    DStringA witnessScriptHex;  // 十六进制备份 (花款必备)
    DStringA summary;

    DBtcScriptVault();
};

class DAPI DBtcScripts
{
public:
    // Bitcoin Script 最小有符号小端整数编码 (CScriptNum, 严格符合 BIP-62 MINIMALDATA)
    static DInt32 EncodeScriptNum(DInt64 val, DByte out[9]);

    // 1. 构建 CLTV 绝对时间锁 P2WSH 地址与赎回脚本
    static DBool BuildCltvVault(const DByte ownerPub33[33], DUInt32 lockTime, DBool testnet, DBtcScriptVault& out,
                                DStringA* errOut = NULL);

    // 2. 构建 CSV 双路径遗产/延迟恢复 P2WSH 金库
    static DBool BuildCsvRecoveryVault(const DByte ownerPub33[33], const DByte heirPub33[33], DUInt32 relativeBlocks,
                                       DBool testnet, DBtcScriptVault& out, DStringA* errOut = NULL);

    // 3. 构建 HTLC 哈希时间锁合约 (传入 32 字节 SHA256(preimage) 或由调用方先计算)
    static DBool BuildHtlcVault(const DByte recipientPub33[33], const DByte senderRefundPub33[33],
                                const DByte paymentHash32[32], DUInt32 refundLockTime, DBool testnet,
                                DBtcScriptVault& out, DStringA* errOut = NULL);

    // 4. 构造并签名花费 CLTV 金库 UTXO 的交易 (自动设置 tx.lockTime = lockTime, seq = 0xFFFFFFFE)
    static DBool SpendCltvVault(const DBtcScriptVault& vault, const DByte ownerSk32[32], const DBtcUtxo& utxo,
                                DCStr toAddress, DUInt64 feeRateSatVb, DBtcSignedTx& out, DStringA* errOut = NULL);

    // 5. 花费 CSV 双路径金库: useRecoveryPath=false 走主密钥即时花; true 走备用密钥相对时间锁恢复
    static DBool SpendCsvRecoveryVault(const DBtcScriptVault& vault, const DByte signerSk32[32], DBool useRecoveryPath,
                                       const DBtcUtxo& utxo, DCStr toAddress, DUInt64 feeRateSatVb, DBtcSignedTx& out,
                                       DStringA* errOut = NULL);

    // 6. 花费 HTLC 合约: isRefund=false 提供原像立即领款; true 超时后由发起人原路退回
    static DBool SpendHtlcVault(const DBtcScriptVault& vault, const DByte signerSk32[32], DBool isRefund,
                                const DByte* preimage, DInt32 preimageLen, const DBtcUtxo& utxo, DCStr toAddress,
                                DUInt64 feeRateSatVb, DBtcSignedTx& out, DStringA* errOut = NULL);
};
