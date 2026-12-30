//
//  DBtcMusig2.h —— 比特币 Taproot MuSig2 (BIP-327) N-of-N 隐私聚合签名引擎
//  Created by BTCWit Contributors.
//
//  特点:
//    - 遵循 BIP-327 KeySort + KeyAgg (TaggedHash("KeyAgg list") / "KeyAgg coefficient" + 第二唯一公钥优化)
//    - 结合 BIP-341 / BIP-86 TapTweak 派生标准 62 字符 Taproot 地址 (bc1p... / tb1p...)
//    - 链上花费仅 1 个 64 字节 BIP-340 Schnorr 签名, 链上外观与单签完全不可区分 (极致隐私 + 最低矿工费)
//    - 所有含私钥的标量乘均走常数时间 DECP256K1::DerivePublicKey, 一次性 secNonce 用毕即 DSecureZero
//
#pragma once

#include "DTypes.h"
#include "Base/DString.h"
#include "btc/DBtcTx.h"

#define DBTC_MUSIG2_MAX_SIGNERS 15

// BIP-327 聚合公钥与 Taproot Tweak 上下文
struct DAPI DBtcMusig2KeyAgg
{
    DBool ok;
    DInt32 signerCount;
    DByte sortedPubKeys[DBTC_MUSIG2_MAX_SIGNERS][33];  // 字典序排列后的 N 个 33B 压缩公钥
    DByte keyCoeffs[DBTC_MUSIG2_MAX_SIGNERS][32];      // 每个共签方对应的 BIP-327 系数 a_i
    DByte aggInternalPub[64];                          // 聚合内部点 Q_int (64B X||Y)
    DByte tweakedOutputPub[64];                        // TapTweak 后输出点 Q_out (64B X||Y, 恒为偶 Y)
    DByte tweakedOutputXOnly[32];                      // 32B X-only 输出公钥 (直接编码为 bc1p/tb1p)
    DByte tweakScalar[32];                             // t = TaggedHash("TapTweak", x(Q_int))
    DBool internalNegated;                             // Q_int 原本为奇 Y
    DBool outputNegated;                               // Q_tweaked 原本为奇 Y
    DStringA taprootAddress;                           // 62 字符 bc1p... / tb1p...

    DBtcMusig2KeyAgg();
};

// 第 1 轮本地一次性秘密 Nonce (绝不可复用于两条不同消息! 用毕立即 Wipe())
struct DAPI DBtcMusig2SecNonce
{
    DByte k1[32];
    DByte k2[32];
    DByte pubNonce[66];  // R1(33B compressed) || R2(33B compressed), 可公开分享给其他共签方
    DBool consumed;      // 防误复用的单次消费锁

    DBtcMusig2SecNonce();
    ~DBtcMusig2SecNonce()
    {
        Wipe();
    }
    DVoid Wipe();
};

class DAPI DBtcMusig2
{
public:
    // BIP-327 KeySort + KeyAgg + BIP-341 TapTweak → 生成 Taproot 隐私多签地址
    static DBool AggregateKeys(const DByte pubKeys33[][33], DInt32 signerCount, DBool testnet, DBtcMusig2KeyAgg& out,
                               DStringA* errOut = NULL);

    // 第 1 轮: 使用系统 CSPRNG + 确定性对冲生成一次性 secNonce 与 66B 公开 pubNonce
    static DBool NonceGen(const DByte sk32[32], const DByte msg32[32], DBtcMusig2SecNonce& outSec,
                          DByte outPubNonce66[66]);

    // 第 1 轮聚合: 将全部 N 位共签方的 66B pubNonce 聚合成单个 66B aggNonce
    static DBool AggregateNonces(const DByte pubNonces66[][66], DInt32 signerCount, DByte outAggNonce66[66],
                                 DStringA* errOut = NULL);

    // 第 2 轮: 共签方生成 32B 局部签名 s_i (调用后立即消费并擦除 secNonce 防止 nonce 复用泄露私钥!)
    static DBool PartialSign(DBtcMusig2SecNonce& secNonce, const DByte sk32[32], const DBtcMusig2KeyAgg& keyAgg,
                             const DByte aggNonce66[66], const DByte msg32[32], DByte outPartialSig32[32],
                             DStringA* errOut = NULL);

    // 校验单个共签方的 32B 局部签名合法性
    static DBool PartialSigVerify(const DByte partialSig32[32], const DByte signerPubNonce66[66],
                                  const DByte signerPubKey33[33], const DBtcMusig2KeyAgg& keyAgg,
                                  const DByte aggNonce66[66], const DByte msg32[32]);

    // 聚合全部 N 份局部签名并加上 TapTweak 项, 输出最终标准 64B BIP-340 Schnorr 签名 (且本地自动 SchnorrVerify 复核)
    static DBool PartialSigAggregate(const DByte partialSigs32[][32], DInt32 signerCount,
                                     const DBtcMusig2KeyAgg& keyAgg, const DByte aggNonce66[66], const DByte msg32[32],
                                     DByte outSchnorrSig64[64], DStringA* errOut = NULL);

    // 将聚合好的每输入 64B Schnorr 签名装配为标准可广播 SegWit v1 Taproot (P2TR Key-Path) 原始交易
    static DBool AssembleSignedTaprootTx(const DBtcUtxo* inputs, DInt32 inputCount, const DBtcOutput* outputs,
                                         DInt32 outputCount, const DByte schnorrSigs64[][64], DUInt32 txVersion,
                                         DUInt32 lockTime, DBtcSignedTx& out);
};
