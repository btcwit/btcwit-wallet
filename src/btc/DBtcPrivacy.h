//
//  DBtcPrivacy.h —— 比特币高阶隐私协议引擎: Stonewall 单人模拟 CoinJoin & BIP-352 Silent Payments (静默支付)
//  Created by BTCWit Contributors.
//
//  对标 Sparrow Wallet / Bitcoin Core 现代隐私协议栈 (全零 CRT, 常量时间密钥擦除):
//    1. BIP-352 Silent Payments (sp1q... / tsp1q...):
//       - DeriveAddress: 从 BIP-39 种子按 m/352'/{0|1}'/{acct}'/{1'|0'}/0 派生扫描公钥 B_scan 与花费公钥 B_spend,
//         编码为标准 Bech32m 静默支付码 (主网 sp1q... / 测试网 tsp1q..., 支持长达 117 字符编码)。
//       - ParseAddress: 严格校验 Bech32m 校验和、版本号 v0 及两个 33B secp256k1 曲线点合法性。
//       - CreateOutput: 付款方利用选中输入的私钥与最小 outpoint 执行 BIP-352 ECDH 推导, 为收款方生成全球唯一的
//         一次性 Taproot (bc1p/tb1p) 输出地址, 链上零地址复用、零交易关联。
//       - ScanOutput: 收款方仅凭只读扫描私钥 b_scan + 公钥 B_spend 即可从交易输入公钥与最小 outpoint 实时识别属于
//         自己的静默收款, 并输出精确花费 Tweak 标量 t_k。
//    2. Stonewall 单人模拟 CoinJoin (对标 Sparrow / Samourai Stonewall):
//       - 无需协调服务器、无需对手方, 自动将本钱包至少 2 笔独立 UTXO 拆组构造为“双等额输出 + 双独立找零”的 4 输出
//         伪双人 CoinJoin 形态, 并以 CSPRNG 随机打乱输出顺序、计算 Boltzmann 交易熵 (bits)。
//
#pragma once

#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"
#include "btc/DBtcAddress.h"
#include "btc/DBtcTx.h"

// BIP-352 静默支付账户元数据 (析构自动安全擦除扫描私钥)
struct DAPI DBtcSilentPaymentIdentity
{
    DStringA spAddress;     // sp1q... (主网) 或 tsp1q... (测试网/Signet/Regtest)
    DByte scanPrivKey[32];  // b_scan (m/352'/coin'/acct'/1'/0)
    DByte scanPubKey[33];   // B_scan = b_scan * G
    DByte spendPubKey[33];  // B_spend = b_spend * G (花费私钥不常驻此结构)
    DBtcNetwork network;
    DUInt32 accountIndex;

    DBtcSilentPaymentIdentity();
    ~DBtcSilentPaymentIdentity();
    DVoid WipeSecrets();
};

// BIP-352 发送端派生的一次性 Taproot 输出
struct DAPI DBtcSilentPaymentOutput
{
    DStringA taprootAddress;  // bc1p... / tb1p... / bcrt1p...
    DByte outputXOnly[32];    // 32B Taproot 输出 X-only 公钥
    DByte tweakScalar[32];    // t_k = TaggedHash("BIP0352/SharedSecret", ecdh_shared || k)
    DUInt32 outputIndexK;

    DBtcSilentPaymentOutput();
};

// Stonewall 单人隐私交易构造结果
struct DAPI DBtcStonewallResult
{
    DBool ok;
    DBtcSignedTx signedTx;
    DUInt64 paymentSats;
    DUInt64 decoyEqualSats;
    DUInt64 changeASats;
    DUInt64 changeBSats;
    DUInt64 feeSats;
    DInt32 selectedInputCount;
    DInt32 outputCount;
    DInt32 entropyMilliBits;  // Boltzmann 交易熵 × 1000 (例如 1492 表示 1.492 bits)
    DStringA summary;
    DStringA message;

    DBtcStonewallResult();
};

class DAPI DBtcPrivacy
{
public:
    // ── 1. BIP-352 Silent Payments (静默支付) ──
    static DStringA EncodeSilentPaymentAddress(const DByte scanPub33[33], const DByte spendPub33[33],
                                               DBtcNetwork network);
    static DBool ParseSilentPaymentAddress(DCStr spAddr, DByte outScanPub33[33], DByte outSpendPub33[33],
                                           DBool* outIsTestnet = NULL, DStringA* errOut = NULL);

    static DBool DeriveSilentPaymentIdentity(const DByte seed64[64], DUInt32 accountIndex, DBtcNetwork network,
                                             DBtcSilentPaymentIdentity& outId, DStringA* errOut = NULL);

    // 付款方: 用所有选中输入的私钥 + outpoint 为目标 sp1q... 生成第 outputK 个一次性 Taproot 输出
    // inputIsTaproot 可为 NULL (NULL 表示全部为非 Taproot 压缩公钥输入; 为 true 时按 BIP-341 规范将私钥对齐偶 Y)
    static DBool CreateSilentPaymentOutput(const DByte (*inputPrivKeys32)[32], const DBtcUtxo* inputOutpoints,
                                           const DBool* inputIsTaproot, DInt32 inputCount, DCStr recipientSpAddr,
                                           DUInt32 outputK, DBtcNetwork network, DBtcSilentPaymentOutput& outOutput,
                                           DStringA* errOut = NULL);

    // 收款方: 仅用扫描私钥 b_scan + 花费公钥 B_spend 扫描交易中所有压缩输入公钥与候选 Taproot X-only 输出
    // 若命中, 返回 true 并输出精确花费 tweak 标量 t_k (实际花费私钥 = (b_spend + t_k) mod n)
    static DBool ScanSilentPaymentOutput(const DByte scanPrivKey32[32], const DByte spendPubKey33[33],
                                         const DByte (*inputPubKeys33)[33], const DBtcUtxo* inputOutpoints,
                                         DInt32 inputCount, const DByte candidateOutputXOnly32[32], DUInt32 maxK,
                                         DByte outTweakScalar32[32], DUInt32* outMatchedK = NULL,
                                         DStringA* errOut = NULL);

    // 收款方花费密钥派生 (BIP-352): 从种子派生 m/352'/{0|1}'/{acct}'/0'/0 的 b_spend 并常数时间计算
    // d = (b_spend + t_k) mod n (若对应公钥 Y 为奇则自动取负对齐 BIP-340 偶 Y; BIP-352 规范不对 P_k 叠加 TapTweak)
    static DBool DeriveSilentPaymentSpendKey(const DByte seed64[64], DUInt32 accountIndex, DBtcNetwork network,
                                             const DByte tweakScalar32[32], DByte outTweakedPrivKey32[32],
                                             DByte outOutputXOnly32[32], DStringA* errOut = NULL);

    // 收款方直接花费 1~32 枚 BIP-352 静默支付 UTXO (每枚可带独立 t_k, BIP-341 密钥路径 + BIP-340 Schnorr 签名)
    // amountSats == 0 表示扣除 feeSats 后全额转出; amountSats > 0 时将剩余 >= 546 sats 退回 changeAddress
    static DBool BuildAndSignSilentPaymentSpend(const DByte seed64[64], DUInt32 accountIndex, DBtcNetwork network,
                                                const DBtcUtxo* utxos, const DByte (*tweakScalars32)[32],
                                                DInt32 utxoCount, DCStr toAddress, DUInt64 amountSats,
                                                DCStr changeAddress, DUInt64 feeSats, DUInt32 lockTime,
                                                DBtcSignedTx& outTx, DStringA* errOut = NULL);

    // ── 2. Stonewall 单人模拟 CoinJoin ──
    static DBool BuildStonewall(const DBtcUtxo* availableUtxos, const DBtcInputSpendKind* availableKinds,
                                const DByte (*availablePrivKeys)[DBTC_PRIVKEY_SIZE], DInt32 utxoCount,
                                DCStr recipientAddress, DUInt64 paymentSats, DCStr decoyOwnAddress,
                                DCStr changeOwnAddressA, DCStr changeOwnAddressB, DUInt64 feeRateSatVb,
                                DBtcStonewallResult& outResult, DStringA* errOut = NULL);

    // ── 3. BIP-78 PayJoin (P2EP) 收发双端协议与 13 项防窃取门禁校验 ──
    struct PayJoinUri
    {
        DBool valid;
        DStringA address;
        DBool hasAmount;
        DUInt64 amountSats;
        DStringA pjEndpoint;
        DBool disableOutputSubstitution;  // pjos=0 时禁止收款方替换付款地址
        DStringA message;

        PayJoinUri();
    };

    struct PayJoinCheckResult
    {
        DBool ok;
        DInt32 addedReceiverInputs;
        DUInt64 receiverAddedSats;
        DInt64 feeDeltaSats;
        DInt64 senderChangeDeltaSats;
        DStringA summary;
        DStringA message;

        PayJoinCheckResult();
    };

    static DBool IsSafePayJoinEndpoint(DCStr pjEndpointUrl);
    static DBool ParsePayJoinUri(DCStr uri, PayJoinUri& outUri, DStringA* errOut = NULL);
    static DStringA BuildPayJoinUri(DCStr address, DUInt64 amountSats, DCStr pjEndpointUrl,
                                    DBool allowOutputSubstitution = true);

    // BIP-78 收款方: 在付款方原 Fallback PSBT 中注入 1 笔收款方自己的 UTXO 并签名收款方输入, 返回 Proposal PSBT
    static DBool BuildPayJoinProposal(DCStr originalFallbackPsbtBase64, DCStr receiverAddress,
                                      const DBtcUtxo& receiverUtxo, DBtcInputSpendKind receiverKind,
                                      const DByte receiverPrivKey32[DBTC_PRIVKEY_SIZE], DUInt64 feeRateSatVb,
                                      DStringA& outProposalPsbtBase64, DStringA* errOut = NULL);

    // BIP-78 付款方安全门禁: 逐项校验收款方回传的 Proposal PSBT (防输入丢失、防见证注入、防找零盗扣、防费率溢出)
    static DBool ValidatePayJoinProposal(DCStr originalFallbackPsbtBase64, DCStr proposalPsbtBase64,
                                         DCStr senderChangeAddress, DUInt64 maxAdditionalFeeSats,
                                         DBool disableOutputSubstitution, PayJoinCheckResult& outCheck,
                                         DStringA* errOut = NULL);

    // ── 4. BIP-77 Async PayJoin v2 (异步免在线 + RFC 9458 OHTTP / RFC 9180 HPKE-X25519-ChaCha20Poly1305) ──
    struct PayJoinV2Uri
    {
        DBool valid;
        DStringA address;
        DBool hasAmount;
        DUInt64 amountSats;
        DStringA mailboxUrl;         // pj= 目录邮箱地址 (异步中转邮箱)
        DStringA ohttpRelayUrl;      // OHTTP 中继 URL (剥离发送方 IP)
        DByte ohttpKeyId;            // RFC 9458 密钥 ID
        DByte ohttpReceiverPub[32];  // 收款方目录网关 X25519 公钥
        DBool hasOhttpKey;
        DUInt64 expiresAtUnix;  // 过期时间 (0 = 未指定)
        DBool disableOutputSubstitution;
        DStringA message;

        PayJoinV2Uri();
    };

    static DBool ParsePayJoinV2Uri(DCStr uri, PayJoinV2Uri& outUri, DStringA* errOut = NULL);
    static DStringA BuildPayJoinV2Uri(DCStr address, DUInt64 amountSats, DCStr mailboxUrl, DCStr ohttpRelayUrl,
                                      DByte ohttpKeyId, const DByte ohttpReceiverPub32[32], DUInt64 expiresAtUnix = 0,
                                      DBool allowOutputSubstitution = true);

    // RFC 9458 OHTTP + RFC 9180 HPKE (DHKEM-X25519-HKDF-SHA256 / HKDF-SHA256 / ChaCha20Poly1305)
    static DBool OhttpEncapsulateRequest(DByte keyId, const DByte receiverPub32[32], const DByte* plaintext,
                                         DInt32 plainLen, DBuffer& outEncapReq, DByte outExporterSecret32[32],
                                         DByte outEncPub32[32], DStringA* errOut = NULL);
    static DBool OhttpDecapsulateRequest(const DByte receiverPriv32[32], const DByte* encapReq, DInt32 encapLen,
                                         DBuffer& outPlaintext, DByte outExporterSecret32[32], DByte outEncPub32[32],
                                         DStringA* errOut = NULL);
    static DBool OhttpEncapsulateResponse(const DByte exporterSecret32[32], const DByte encPub32[32],
                                          const DByte* respPlain, DInt32 respLen, DBuffer& outEncapResp,
                                          DStringA* errOut = NULL);
    static DBool OhttpDecapsulateResponse(const DByte exporterSecret32[32], const DByte encPub32[32],
                                          const DByte* encapResp, DInt32 encapLen, DBuffer& outRespPlain,
                                          DStringA* errOut = NULL);
};
