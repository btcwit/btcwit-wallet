//
//  DBtcTools.h —— 对标 Sparrow Wallet 比特币标准工具集 (BIP-137 / BIP-322 / BIP-21 / BIP-329 / BBQr / WIF / BIP-85)
//  Created by BTCWit Contributors.
//
//  全离线纯密码学与标准协议工具 (零外部依赖, 100% 可离线单测):
//    1. 消息签名与验签: BIP-137 (传统 Base64 紧凑可恢复签名) + BIP-322 Simple (支持 P2WPKH / P2SH-P2WPKH / Taproot P2TR!)
//    2. BIP-21 支付 URI: bitcoin:<address>?amount=...&label=...&message=... 严格编解码
//    3. BIP-329 标签标准: Sparrow 原生 JSON Lines 格式 (tx / addr / output / input / pubkey / xpub) 导入与导出
//    4. BBQr (Better Bitcoin QR): 多帧动画二维码分片编解码 (支持 PSBT / RawTx / Descriptor, 兼容 Sparrow & Coldcard Q)
//    5. WIF 纸钱包私钥解析: Base58Check WIF -> 派生全部 4 种地址类型供一键 Sweep 扫币
//    6. BIP-85 子助记词派生: 从主种子确定性派生隔离的 12/24 词子助记词 (m/83696968'/39'/0'/{12|24}'/{index}')
//
#pragma once

#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"
#include "btc/DBtcAddress.h"
#include "btc/DBtcTx.h"

struct DAPI DBtcBip21Uri
{
    DBool valid;
    DStringA address;
    DBool hasAmount;
    DUInt64 amountSats;
    DStringA label;
    DStringA message;

    DBtcBip21Uri();
};

struct DAPI DBtcBip329Record
{
    DStringA type;       // "tx" | "addr" | "pubkey" | "input" | "output" | "xpub"
    DStringA ref;        // txid / address / txid:vout / pubkey / xpub
    DStringA label;      // UTF-8 标签备注
    DBool hasSpendable;  // 仅 type == "output" 时可选
    DBool spendable;     // false 表示冻结 (与冻结 UTXO 双向映射)

    DBtcBip329Record();
};

struct DAPI DBtcWifInfo
{
    DBool ok;
    DBool isTestnet;
    DBool compressed;
    DStringA p2wpkhAddress;
    DStringA p2trAddress;
    DStringA p2shP2wpkhAddress;
    DStringA p2pkhAddress;
    DStringA message;

    DBtcWifInfo();
};

// BIP-353 DNS 人类可读比特币地址 (user@domain.com) 解析结果
struct DAPI DBtcBip353Result
{
    DBool ok;
    DStringA humanAddress;          // 规范化 user@domain.com
    DStringA qname;                 // user.user._bitcoin-payment.domain.com
    DBool dnssecValidated;          // DoH 返回的 DNSSEC AD=true 校验标志
    DStringA bitcoinUri;            // 原始 bitcoin:... TXT 载荷
    DStringA address;               // 链上地址 (bc1q / bc1p / 1... / 3..., 可能为空若仅含 sp=)
    DStringA silentPaymentAddress;  // BIP-352 sp1q... / tsp1q... (若存在 sp= 参数)
    DStringA payjoinEndpoint;       // BIP-78/77 pj= 端点 (若存在)
    DBool hasAmount;
    DUInt64 amountSats;
    DStringA label;
    DStringA message;
    DStringA dohEndpoint;

    DBtcBip353Result();
};

#define DBTC_BBQR_MAX_PARTS 64

class DAPI DBtcTools
{
public:
    // ── 1. BIP-137 传统比特币消息签名与验签 (P2PKH / P2SH-P2WPKH / P2WPKH) ──
    static DBool SignMessageBip137(const DByte privKey32[32], DBtcInputSpendKind kind, DCStr message,
                                   DStringA& sigBase64Out, DStringA* errOut = NULL);
    static DBool VerifyMessageBip137(DCStr address, DCStr message, DCStr sigBase64, DStringA* detailOut = NULL);

    // ── 2. BIP-322 Simple 通用比特币消息签名与验签 (全面支持 P2WPKH / P2SH-P2WPKH / Taproot P2TR!) ──
    static DBool SignMessageBip322Simple(const DByte privKey32[32], DBtcInputSpendKind kind, DCStr message,
                                         DStringA& sigBase64Out, DStringA* errOut = NULL);
    static DBool VerifyMessageBip322Simple(DCStr address, DCStr message, DCStr sigBase64, DStringA* detailOut = NULL);

    // ── 3. BIP-21 支付 URI 编解码 ──
    static DStringA BuildBip21Uri(DCStr address, DUInt64 amountSats, DCStr label = NULL, DCStr message = NULL);
    static DBool ParseBip21Uri(DCStr uriStr, DBtcBip21Uri& out, DStringA* errOut = NULL);

    // ── 4. BIP-329 标准标签 JSON Lines 导入导出 ──
    static DStringA ExportBip329Jsonl(const DBtcBip329Record* records, DInt32 count);
    static DBool ParseBip329Jsonl(DCStr jsonl, DBtcBip329Record* outRecords, DInt32 maxRecords, DInt32& countOut,
                                  DStringA* errOut = NULL);

    // ── 5. BBQr (Better Bitcoin QR) 动画二维码多帧编解码 ──
    //   fileType: 'P' = PSBT, 'T' = Raw Tx, 'U' = UTF-8 Text/Descriptor
    //   encoding: '2' = Base32 (紧凑默认), 'H' = Hex
    static DBool EncodeBbqr(const DByte* data, DInt32 len, char fileType, char encoding, DInt32 maxCharsPerPart,
                            DStringA* outParts, DInt32 maxParts, DInt32& partCountOut, DStringA* errOut = NULL);
    static DBool DecodeBbqr(const DStringA* parts, DInt32 partCount, DBuffer& outData, char* fileTypeOut = NULL,
                            DStringA* errOut = NULL);

    // ── 6. WIF 私钥检查与解析 (输出私钥用毕须 DSecureZero) ──
    static DBool InspectWifKey(DCStr wif, DBtcNetwork net, DBtcWifInfo& outInfo, DByte privKeyOut32[32] = NULL);

    // ── 7. BIP-85 确定性子助记词派生 (支持 12 或 24 词, 100% 兼容 Sparrow / Coldcard) ──
    static DBool DeriveBip85MnemonicFromMaster(const DByte masterPriv[32], const DByte masterChain[32],
                                               DInt32 wordCount, DUInt32 index, DStringA& outMnemonic,
                                               DStringA* errOut = NULL);
    static DBool DeriveBip85MnemonicFromSeed(const DByte seed64[64], DInt32 wordCount, DUInt32 index,
                                             DStringA& outMnemonic, DStringA* errOut = NULL);

    // ── 8. XRandom 多源物理熵增强 (借鉴比太钱包 XRandom: OS CSPRNG + 鼠标/骰子/硬币物理熵 SHA-512 混合, 只增不降) ──
    static DBool MixExtraEntropy32(const DByte osEntropy32[32], const DByte* extraEntropy, DInt32 extraLen,
                                   DByte outMixed32[32]);
    static DBool GenerateMnemonicWithXRandom(DInt32 wordCount, const DByte* extraEntropy, DInt32 extraLen,
                                             DStringA& outMnemonic, DStringA* errOut = NULL);

    // ── 9. BIP-38 密码加密纸钱包私钥 (6P... 非 EC 乘法标准 0x01 0x42, 基于 Scrypt N=16384 r=8 p=8 + AES-256) ──
    static DBool IsBip38EncryptedKey(DCStr str);
    static DStringA EncodeWif(const DByte privKey32[32], DBool compressed, DBool testnet);
    static DBool EncryptBip38(const DByte privKey32[32], DBool compressed, DCStr passphrase, DStringA& outBip38,
                              DStringA* errOut = NULL);
    static DBool DecryptBip38(DCStr bip38Str, DCStr passphrase, DBtcNetwork net, DBtcWifInfo& outInfo,
                              DByte privKeyOut32[32] = NULL, DStringA* errOut = NULL);

    // ── 10. BC-UR 2.0 动画二维码编解码 (BCR-2020-005/010/012 + Fountain Codes 喷泉码 GF(2) 消元, 兼容 Keystone/SeedSigner/Jade/Passport/Sparrow) ──
    static DBool EncodeBcUr(DCStr urType, const DByte* data, DInt32 len, DInt32 maxFragmentBytes, DStringA* outParts,
                            DInt32 maxParts, DInt32& partCountOut, DStringA* errOut = NULL);
    static DBool EncodeBcUrFountain(DCStr urType, const DByte* data, DInt32 len, DInt32 maxFragmentBytes,
                                    DInt32 extraFountainParts, DStringA* outParts, DInt32 maxParts,
                                    DInt32& partCountOut, DStringA* errOut = NULL);
    static DBool DecodeBcUr(const DStringA* parts, DInt32 partCount, DBuffer& outData, DStringA* urTypeOut = NULL,
                            DStringA* errOut = NULL);

    // ── 11. SeedQR & Compact SeedQR (SeedSigner 纸质/冷签助记词二维码标准) ──
    static DBool EncodeSeedQr(DCStr mnemonic, DBool compact, DBuffer& outBytes, DStringA* outDigits = NULL,
                              DStringA* errOut = NULL);
    static DBool DecodeSeedQr(const DByte* data, DInt32 len, DStringA& outMnemonic, DBool* outWasCompact = NULL,
                              DStringA* errOut = NULL);

    // ── 12. BIP-353 人类可读比特币支付地址 (user@domain.com -> DNS TXT + DNSSEC DoH 验真) ──
    static DBool BuildBip353QueryName(DCStr humanAddr, DStringA& outNormalizedHuman, DStringA& outQname,
                                      DStringA* errOut = NULL);
    static DBool ParseBip353BitcoinUri(DCStr uri, DBtcBip353Result& outRes, DStringA* errOut = NULL);
    static DBool ParseBip353DohJson(DCStr json, DCStr humanAddr, DCStr qname, DBtcBip353Result& outRes,
                                    DStringA* errOut = NULL);
    static DBool ResolveBip353(DCStr humanAddr, DCStr dohEndpointUrl, DCStr proxyUrl, DUInt32 timeoutMs,
                               DBtcBip353Result& outRes, DStringA* errOut = NULL);
};
