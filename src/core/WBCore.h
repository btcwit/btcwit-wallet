//
//  WBCore.h -- BTCWit Wallet multi-chain wallet profiles and secure key storage (cross-platform, UI-neutral)
//
//  ── 密钥隔离原则 ──────────────────────────────────────────────────
//  多链钱包档案元数据 (名称 / 派生出的公开地址 / 派生序号 / 自定义 RPC) 与私钥/助记词严格分离:
//    · 元数据 → 存入 wallets.json (LPStore), 不含任何私钥或助记词, 可安全展示与备份;
//    · 助记词或私钥 → 走 Component/DSecretStore (Windows DPAPI / macOS Keychain / Linux Secret Service),
//      磁盘与配置文件中绝不明文落盘。
//
#pragma once

#include "Dream.h"
#include "Base/DString.h"
#include "btc/DBtcAssets.h"
#include "btc/DBtcBackend.h"
#include "btc/DBtcDescriptor.h"
#include "btc/DBtcHwi.h"
#include "btc/DBtcInspector.h"
#include "btc/DBtcMiniscript.h"
#include "btc/DBtcMultisig.h"
#include "btc/DBtcMusig2.h"
#include "btc/DBtcPrivacy.h"
#include "btc/DBtcPsbt.h"
#include "btc/DBtcScripts.h"
#include "btc/DBtcSpv.h"
#include "btc/DBtcTools.h"
#include "btc/DWeb3Engine.h"
#include "btc/DWeb3Pqc.h"

struct WBWallet
{
    DStringA id;                 // 稳定 ID, 也是 DSecretStore 的引用键
    DStringA name;               // 用户备注名
    DStringA btcAddress;         // Bitcoin 地址 (bc1q... Native SegWit BIP-84)
    DStringA btcTaprootAddress;  // Bitcoin 地址 (bc1p... Native Taproot BIP-86 P2TR)
    DInt32 accountIndex;         // BIP-44/84/86 账户索引 (默认 0)
    DBool btcPreferTaproot;      // BTC 默认首选地址类型兼容位: true 等价于 btcDefaultAddrKind == 1 (Taproot)
    DInt32 btcDefaultAddrKind;   // BTC 持久化默认地址类型 (0=SegWit bc1q, 1=Taproot bc1p, 2=Legacy 1..., 3=Nested 3...)
    DInt32 schemaVersion;        // 1 = 经典档案, 2 = PQC 算法敏捷 + HD 轮换档案
    DInt32 btcReceiveIndex;      // BTC HD 当前收款序号 (m/{84|86}'/0'/0'/0/k)
    DInt32 btcChangeIndex;       // BTC HD 当前找零序号 (m/{84|86}'/0'/0'/1/c)
    DBool btcAutoRotateChange;   // 发送 BTC 时是否自动将找零路由至独立找零分支 /1/c 防公钥复用
    DStringA pqMlDsa65Fp;        // 单种子确定性派生的 ML-DSA-65 公钥 SHA3-256 指纹
    DStringA pqSlhDsa128sFp;     // 单种子确定性派生的 SLH-DSA-128s 公钥 SHA3-256 指纹
    DStringA pqXWingFp;          // 单种子确定性派生的 X-Wing (X25519+ML-KEM-768) 公钥指纹
    DBool btcIsMultisig;         // true = 原生 SegWit P2WSH M-of-N 多签钱包
    DInt32 btcMultisigM;         // 多签门槛 M (1..N)
    DInt32 btcMultisigN;         // 多签共签方总数 N (2..15)
    DBool btcMultisigTestnet;    // 多签网络归属: false = 主网, true = 测试网
    DStringA btcMultisigDescriptor;     // 标准 BIP-380 Output Descriptor (wsh(sortedmulti(...))#checksum)
    DStringA btcMultisigLocalWalletId;  // 若复用已有本机单签钱包作为共签钥匙, 记录其 walletId
    DBool btcIsWatchOnly;               // true = 单签纯观察钱包 (Watch-Only, 仅存 xpub/Descriptor, 零私钥)
    DStringA btcSingleDescriptor;       // 单签 BIP-380 Descriptor (wpkh/tr/sh(wpkh)/pkh)
    DInt32 btcWatchOnlyKind;            // DBtcInputSpendKind
    DBool btcWatchOnlyTestnet;          // Watch-Only 是否测试网
    DBool btcIsMiniscript;              // true = 一等 Miniscript (P2WSH) 或多叶 Tapscript (P2TR) 策略金库钱包
    DBool btcMiniscriptIsTapscript;     // true = 多叶 BIP-341 Tapscript 树; false = P2WSH Miniscript
    DBool btcMiniscriptTestnet;         // Miniscript/Tapscript 策略网络归属
    DStringA btcMiniscriptPolicy;       // P2WSH Miniscript 表达式或 Tapscript 树摘要
    DStringA btcTapscriptInternalKey;   // BIP-341 内部 X-only 公钥 (64 hex)
    DStringA btcTapscriptLeafLines;     // 多叶 Tapscript 叶子配置 (按行 "标签|表达式")
    DStringA btcLedgerWalletIdHex;      // Ledger Bitcoin App v2 已注册策略钱包 ID (64 hex)
    DStringA btcLedgerHmacHex;          // Ledger Bitcoin App v2 策略钱包认证 HMAC (64 hex)

    WBWallet()
        : accountIndex(0),
          btcPreferTaproot(false),
          btcDefaultAddrKind(0),
          schemaVersion(2),
          btcReceiveIndex(0),
          btcChangeIndex(0),
          btcAutoRotateChange(true),
          btcIsMultisig(false),
          btcMultisigM(0),
          btcMultisigN(0),
          btcMultisigTestnet(false),
          btcIsWatchOnly(false),
          btcWatchOnlyKind(0),
          btcWatchOnlyTestnet(false),
          btcIsMiniscript(false),
          btcMiniscriptIsTapscript(false),
          btcMiniscriptTestnet(false)
    {
    }
};

// 地址簿联系人 (跨链收款常用地址)
struct WBContact
{
    DStringA id;
    DStringA name;     // 联系人备注名
    DStringA family;   // "EVM" / "TRON" / "SOL"
    DStringA address;  // 规范化链上地址
    DStringA note;     // 可选标签或说明
};

// 本地交易记录与状态归档
struct WBTxRecord
{
    DStringA txid;         // 交易哈希 / 签名 ID
    DStringA chain;        // 链标识 (如 "eth", "tron", "solana")
    DStringA fromAddress;  // 付款方
    DStringA toAddress;    // 收款方
    DStringA amount;       // 人类可读金额
    DStringA symbol;       // 币种或代币符号 (如 "ETH", "USDT")
    DStringA status;       // "SIGNED" / "BROADCAST" / "CONFIRMED" / "FAILED"
    DStringA rawHex;       // 可选缓存的原始签名报文 Hex (供离线透视解剖与一键 RBF 加速/取消)
    DInt64 timestampSec;   // 记录时间 (秒)

    WBTxRecord() : timestampSec(0) {}
};

// UTXO 冻结/资产保护标记 (防止自动选币误花铭文 Ordinals / 符文 Runes 或大额锁定 UTXO)
struct WBFrozenUtxo
{
    DStringA outpoint;  // "<64-hex-txid>:<vout>"
    DStringA reason;    // 备注原因 (如 "Ordinals 铭文保护" / "Runes 符文保护" / "手动锁定")
};

static const DInt32 kWBMnemonicQuizCount = 3;

// 原生层托管的助记词创建草稿元信息 (只暴露给 UI 的脱敏元信息与 3 个随机抽查词位)
struct WBMnemonicDraftInfo
{
    DStringA draftId;
    DInt32 wordCount;
    DInt32 challengeIndices[kWBMnemonicQuizCount];  // 1-based 升序词位 (1..wordCount)
    DStringA btcAddress;
    DStringA btcTaprootAddress;

    WBMnemonicDraftInfo() : wordCount(0)
    {
        for (DInt32 i = 0; i < kWBMnemonicQuizCount; ++i)
            challengeIndices[i] = 0;
    }
};

// 私钥与金库一键深度体检报告 (借鉴比太钱包"私钥体检")
struct WBWalletHealthReport
{
    DStringA walletId;
    DStringA walletKind;  // "hot-hd" / "hot-privkey" / "watch-only" / "multisig"
    DBool ok;
    DBool secretReadable;        // 系统加密凭据库可读并成功解密 (观察钱包/多签纯观察视为 true)
    DBool addressesMatched;      // 派生出的地址与档案记录 100% 一致
    DBool descriptorValid;       // BIP-380 描述符及校验和完整有效
    DBool pqcMatched;            // 后量子身份指纹 (ML-DSA-65 / SLH-DSA-128s / X-Wing) 一致
    DStringA masterFingerprint;  // 8 位小写 hex 主指纹
    DStringA checkedBtcSegwit;
    DStringA checkedBtcTaproot;
    DStringA summary;

    WBWalletHealthReport()
        : ok(false), secretReadable(false), addressesMatched(false), descriptorValid(false), pqcMatched(false)
    {
    }
};

// 纸质助记词备份离线盲测演练结果 (不写入磁盘, 校验毕立即 DSecureZero)
struct WBBackupDrillResult
{
    DBool bip39Valid;
    DBool matched;
    DStringA derivedFingerprint;
    DStringA matchMode;  // "hot-address" / "watch-only-desc" / "multisig-cosigner" / "mismatch"
    DStringA message;

    WBBackupDrillResult() : bip39Valid(false), matched(false) {}
};

// Air-Gap 纯离线冷签状态与操作系统网卡探测器结果
struct WBAirGapStatus
{
    DBool airGapMode;           // 用户是否开启纯离线冷签模式 (持久保存, 开启后底层硬阻断全部网络请求)
    DBool networkOnline;        // OS 实时探测是否存在非回环活动网卡 (Wi-Fi/以太网等)
    DInt32 activeAdapterCount;  // 活动非回环 IPv4 网卡数量
    DStringA activeAdaptersSummary;

    WBAirGapStatus() : airGapMode(false), networkOnline(false), activeAdapterCount(0) {}
};

class WBStore
{
public:
    static DVoid Init();

    static DInt32 Count();
    static DBool Get(DInt32 index, WBWallet* out);
    static DBool GetById(const DStringA& id, WBWallet* out);

    // 新增或更新多链钱包档案。secret 为空表示不修改已存密钥。
    static DStringA Upsert(const WBWallet& w, const DStringA& secret, DBool* outSecretStored = NULL);

    // 删除档案并同步擦除 DSecretStore 中的加密密钥。
    static DBool Remove(const DStringA& id);

    static DStringA LoadSecret(const DStringA& id);
    static DBool HasSecret(const DStringA& id);

    // ---- 地址簿 (Contacts) ----
    static DInt32 ContactCount();
    static DBool GetContact(DInt32 index, WBContact* out);
    static DStringA UpsertContact(const WBContact& c);
    static DBool RemoveContact(const DStringA& id);

    // ---- 交易历史记录 (Tx History) ----
    static DInt32 TxRecordCount();
    static DBool GetTxRecord(DInt32 index, WBTxRecord* out);
    static DBool AddOrUpdateTxRecord(const WBTxRecord& r);
    static DBool ClearTxRecords();

    // ---- 自定义节点 RPC 配置 (加密存入 DSecretStore, 不明文写入 wallets.json) ----
    static DStringA GetCustomRpc(DCStr chainKey);
    static DBool SetCustomRpc(DCStr chainKey, DCStr rpcUrl);
    static DStringA RedactRpcUrl(DCStr rawUrl);

    // ---- 全局网络代理配置 (HTTP CONNECT / SOCKS5 / SOCKS4a, 加密存入 DSecretStore) ----
    static DStringA GetProxyUrl();
    static DBool SetProxyUrl(DCStr proxyUrl, DStringA* errOut = NULL);
    static DStringA RedactProxyUrl(DCStr rawUrl);

    // ---- CSPRNG BIP-39 助记词生成与公开泄露测试向量拦截 ----
    static DBool GenerateMnemonic(DInt32 wordCount, DStringA& outMnemonic);
    static DBool IsKnownCompromisedMnemonic(DCStr mnemonic);

    // ---- 原生助记词草稿会话 (内存锁页 + TTL + 随机 3 词备份回填校验, 避免明文经 IPC 往返) ----
    static DBool CreateMnemonicDraft(DInt32 wordCount, DInt32 accountIndex, DCStr passphrase,
                                     WBMnemonicDraftInfo& outInfo, DStringA& outMnemonic,
                                     const DByte* extraEntropy = NULL, DInt32 extraEntropyLen = 0);
    static DBool DeriveMnemonicDraft(const DStringA& draftId, DInt32 accountIndex, DCStr passphrase,
                                     WBWallet& outAddrs);
    static DBool DeriveBtcNestedLegacyPreview(DCStr mnemonic, DCStr passphrase, DInt32 accountIndex,
                                              DStringA& outNestedMain, DStringA& outNestedTest, DStringA& outLegacyMain,
                                              DStringA& outLegacyTest);
    static DBool DeriveDraftBtcNestedLegacyPreview(const DStringA& draftId, DInt32 accountIndex, DCStr passphrase,
                                                   DStringA& outNestedMain, DStringA& outNestedTest,
                                                   DStringA& outLegacyMain, DStringA& outLegacyTest);
    static DBool VerifyMnemonicDraftWords(const DStringA& draftId, const DInt32* positions, const DStringA* words,
                                          DInt32 count);
    static DStringA SaveWalletFromDraft(const DStringA& draftId, const DStringA& walletName, DInt32 accountIndex,
                                        DCStr passphrase, const DInt32* verifyPositions, const DStringA* verifyWords,
                                        DInt32 verifyCount, WBWallet* outWallet = NULL, DBool* outSecretStored = NULL,
                                        DBool* outVerifyFailed = NULL, DBool btcPreferTaproot = false,
                                        DInt32 btcDefaultAddrKind = -1);
    static DBool SetWalletDefaultAddrKind(const DStringA& walletId, DInt32 addrKind);
    static DBool SaveWalletLedgerHmac(const DStringA& walletId, DCStr ledgerWalletIdHex, DCStr ledgerHmacHex);
    static DVoid DiscardMnemonicDraft(const DStringA& draftId);
    static DVoid ClearAllMnemonicDrafts();

    // ---- Bitcoin address derivation ----
    static DBool PopulateDerivedAddresses(WBWallet& inoutWallet, DCStr mnemonicOrPrivKey, DCStr passphrase = "",
                                          DStringA* outSecretJson = NULL);

    // ---- P0 / P1 Post-Quantum Security, Local Argon2id Vault Lock, .btcwitvault Encrypted Backup & BTC HD Rotation ----
    static DBool IsLocalVaultLockEnabled();
    static DBool IsLocalVaultLocked();
    static DBool EnableLocalVaultLock(DCStr passphrase, DStringA* errOut = NULL, const DWeb3LocalLockOpts* opts = NULL);
    static DBool UnlockLocalVault(DCStr passphrase, DStringA* errOut = NULL);
    static DVoid LockLocalVault();
    static DBool DisableLocalVaultLock(DCStr passphrase, DStringA* errOut = NULL);

    static DBool DerivePqBundle(const DStringA& walletId, DWeb3PqBundle& outBundle, DBool testnetPreviewAddr = false,
                                DStringA* errOut = NULL);
    static DBool DeriveBtcSlot(const DStringA& walletId, DUInt32 changeBranch, DUInt32 addressIndex, DBool taproot,
                               DBool testnet, DWeb3DerivedAccount& outAccount, DBool* outIsHd = NULL,
                               DStringA* errOut = NULL);
    static DBool DeriveBtcSlotByKind(const DStringA& walletId, DBtcInputSpendKind spendKind, DUInt32 changeBranch,
                                     DUInt32 addressIndex, DBool testnet, DWeb3DerivedAccount& outAccount,
                                     DBool* outIsHd = NULL, DStringA* errOut = NULL);
    static DBool DeriveWalletBtcPubKey33(const DStringA& walletId, DBtcInputSpendKind spendKind, DUInt32 changeBranch,
                                         DUInt32 addressIndex, DByte pub33Out[33], DStringA* errOut = NULL,
                                         DBool testnet = false);

    // ---- BTC UTXO 冻结保护 (防误花 Ordinals / Runes / 锁定资金) ----
    static DInt32 FrozenUtxoCount();
    static DBool GetFrozenUtxo(DInt32 index, WBFrozenUtxo* out);
    static DBool IsUtxoFrozen(DCStr outpoint);
    static DBool SetUtxoFrozen(DCStr outpoint, DBool frozen, DCStr reason = "");

    // ---- Taproot MuSig2 一次性安全 Nonce 会话 (secNonce 永不离开原生内存, 用毕立即 DSecureZero) ----
    static DBool CreateMusig2NonceSession(const DStringA& walletId, const DByte msg32[32], DStringA& outSessionId,
                                          DByte outPubNonce66[66], DStringA* errOut = NULL,
                                          DBtcNetwork net = DBTC_NET_MAINNET, DUInt32 changeBranch = 0u,
                                          DUInt32 addressIndex = 0u);
    static DBool PartialSignMusig2Session(const DStringA& sessionId, const DStringA& walletId,
                                          const DBtcMusig2KeyAgg& keyAgg, const DByte aggNonce66[66],
                                          const DByte msg32[32], DByte outPartialSig32[32], DStringA* errOut = NULL,
                                          DBtcNetwork net = DBTC_NET_MAINNET, DUInt32 changeBranch = 0u,
                                          DUInt32 addressIndex = 0u);
    static DBool AdvanceBtcReceiveIndex(const DStringA& walletId, DInt32* outNewIndex = NULL);
    static DBool AdvanceBtcChangeIndex(const DStringA& walletId, DInt32* outNewIndex = NULL);
    static DBool SetBtcAutoRotateChange(const DStringA& walletId, DBool enabled);

    static DBool ExportWalletVault(const DStringA& walletId, DCStr passphrase, DWeb3KeyScheme sigScheme,
                                   const DBuffer* recipientXWingEk, DStringA& outVaultJson, DStringA* errOut = NULL,
                                   const DWeb3VaultSealOpts* customOpts = NULL);
    static DBool ImportWalletVault(DCStr vaultJson, DCStr passphrase, const DStringA& recipientWalletId,
                                   DStringA& outImportedWalletId, DWeb3VaultOpenInfo* outInfo = NULL,
                                   DStringA* errOut = NULL);

    // ---- BTC 原生 SegWit P2WSH 多签钱包 (BIP-48 / BIP-67 / BIP-380 / BIP-174 PSBT) ----
    static DBool ExportWalletBtcXpub(const DStringA& walletId, DBool testnet, DBtcCosigner& outCosigner,
                                     DStringA* outZpub = NULL, DStringA* errOut = NULL);
    static DBool ExportDraftBtcXpub(const DStringA& draftId, DInt32 accountIndex, DCStr passphrase, DBool testnet,
                                    DBtcCosigner& outCosigner, DStringA* outZpub = NULL, DStringA* errOut = NULL);
    static DStringA CreateBtcMultisigWallet(const DStringA& walletName, DCStr descriptorStr,
                                            const DStringA& localSignerWalletId, const DStringA& draftId,
                                            DInt32 accountIndex, DCStr passphrase, const DInt32* verifyPositions,
                                            const DStringA* verifyWords, DInt32 verifyCount, WBWallet* outWallet = NULL,
                                            DBool* outSecretStored = NULL, DBool* outVerifyFailed = NULL,
                                            DStringA* errOut = NULL);
    static DBool DeriveBtcMultisigSlot(const DStringA& walletId, DUInt32 changeBranch, DUInt32 addressIndex,
                                       DBtcMultisigAddress& outAddr, DStringA* errOut = NULL);
    static DBool SignBtcPsbtWithWallet(const DStringA& walletId, DBool testnet, DCStr psbtBase64,
                                       DStringA& outSignedPsbtBase64, DInt32* outAddedSigs = NULL,
                                       DStringA* errOut = NULL);

    // ---- 对标 Sparrow Wallet: Watch-Only 观察钱包 / 单签 Descriptor / BIP-329 标签 / BIP-322 消息签名 / BIP-85 ----
    static DStringA CreateBtcWatchOnlyWallet(const DStringA& walletName, DCStr descOrExtKey, DBtcNetwork fallbackNet,
                                             WBWallet* outWallet = NULL, DStringA* errOut = NULL);
    static DStringA CreateBtcMiniscriptWallet(const DStringA& walletName, DBool isTapscript, DCStr policyOrLeafLines,
                                              DCStr internalXOnlyHex, DBtcNetwork net, WBWallet* outWallet = NULL,
                                              DStringA* errOut = NULL);
    static DBool RebuildWalletTapscriptTree(const DStringA& walletId, DBtcTapscriptTree& outTree,
                                            DStringA* errOut = NULL);
    static DBool ExportWalletSingleDescriptor(const DStringA& walletId, DBtcInputSpendKind spendKind, DBtcNetwork net,
                                              DBtcSingleDescriptor& outDesc, DStringA* errOut = NULL);
    static DBool DeriveBtcSlotNet(const DStringA& walletId, DBtcInputSpendKind spendKind, DUInt32 changeBranch,
                                  DUInt32 addressIndex, DBtcNetwork net, DWeb3DerivedAccount& outAccount,
                                  DBool* outIsHd = NULL, DStringA* errOut = NULL);
    static DBool SignBtcMessageWithWallet(const DStringA& walletId, DBtcInputSpendKind spendKind, DUInt32 changeBranch,
                                          DUInt32 addressIndex, DBool useBip322, DCStr message, DStringA& outSigBase64,
                                          DStringA* errOut = NULL, DBtcNetwork net = DBTC_NET_MAINNET);
    static DBool DeriveBip85ChildMnemonic(const DStringA& walletId, DInt32 wordCount, DUInt32 index,
                                          DStringA& outMnemonic, DStringA* errOut = NULL);

    static DInt32 LabelCount();
    static DBool GetLabel(DInt32 index, DBtcBip329Record* out);
    static DStringA GetLabelByRef(DCStr type, DCStr ref);
    static DBool SetLabel(DCStr type, DCStr ref, DCStr label);
    static DStringA ExportBip329Jsonl();
    static DBool ImportBip329Jsonl(DCStr jsonl, DInt32* outImportedCount = NULL, DStringA* errOut = NULL);

    // ---- 借鉴比太钱包: Air-Gap 纯离线冷签模式 / 实时网卡探测 / 一键私钥体检 / 离线盲测备份演练 ----
    static DBool IsAirGapMode();
    static DBool SetAirGapMode(DBool enabled);
    static WBAirGapStatus ProbeAirGapStatus();
    static DBool RunWalletHealthCheck(const DStringA& walletId, WBWalletHealthReport& outReport,
                                      DStringA* errOut = NULL);
    static DBool VerifyBackupBlindDrill(const DStringA& walletId, DCStr candidateMnemonic, DCStr candidatePassphrase,
                                        WBBackupDrillResult& outResult);

    // ---- 终极补齐: 持久化扫描缓存 / 本地 SPV 区块头锚点 / 同助记词多账户 / BIP-352 静默支付 / SeedQR ----
    static DBool SaveWalletScanCacheJson(const DStringA& walletId, DCStr chainKey, const DStringA& cacheJson);
    static DBool LoadWalletScanCacheJson(const DStringA& walletId, DCStr chainKey, DStringA& outCacheJson);
    static DBool SaveSpvTipHeader(DCStr chainKey, DUInt64 height, DCStr header160Hex, DStringA* errOut = NULL);
    static DBool LoadSpvTipHeader(DCStr chainKey, DUInt64& outHeight, DStringA& outHeader160Hex,
                                  DStringA* outHashHex = NULL);
    static DStringA CreateDerivedAccountWallet(const DStringA& sourceWalletId, DInt32 newAccountIndex,
                                               const DStringA& newName, WBWallet* outWallet = NULL,
                                               DStringA* errOut = NULL);
    static DBool DeriveWalletSilentPayment(const DStringA& walletId, DBtcNetwork network,
                                           DBtcSilentPaymentIdentity& outId, DStringA* errOut = NULL);
    static DBool SignWalletSilentPaymentSpend(const DStringA& walletId, DBtcNetwork network, const DBtcUtxo* utxos,
                                              const DByte (*tweakScalars32)[32], DInt32 utxoCount,
                                              DCStr expectedOutputAddr, DCStr toAddress, DUInt64 amountSats,
                                              DCStr changeAddress, DUInt64 feeSats, DUInt32 lockTime,
                                              DBtcSignedTx& outTx, DStringA* derivedSpInputAddrOut = NULL,
                                              DStringA* errOut = NULL);
    static DBool ExportWalletSeedQr(const DStringA& walletId, DBool compact, DBuffer& outBytes,
                                    DStringA* outDigits = NULL, DStringA* errOut = NULL);
    static DBool RecordWalletBalancePoint(const DStringA& walletId, DCStr chainKey, DUInt64 timestampSec,
                                          DUInt64 blockHeight, DUInt64 totalSats, DInt32 utxoCount, DCStr note = NULL);
    static DBool LoadWalletBalanceHistoryJson(const DStringA& walletId, DCStr chainKey, DStringA& outJsonArray);
    static DStringA TorDataDir();
    static DStringA GetTorBinaryPath();
    static DBool SetTorBinaryPath(DCStr path);

    static DBool Clear();
    static DVoid Reload();
    static DStringA ConfigPath();
    static DVoid SetDataDirName(DCStr dirName);
    static DStringA DataDirName();

    static DStringA LangTag();
    static DBool SetLangTag(DCStr tag);

private:
    static DBool _Save();
};
