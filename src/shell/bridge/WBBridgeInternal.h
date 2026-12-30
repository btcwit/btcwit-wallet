//
//  WBBridgeInternal.h -- Internal shared types, RAII guards, and helpers for WBBridge domain modules
//
#pragma once

#include "UIWeb/DWebShellBase.h"
#include "shell/WBBridge.h"
#include "UICore/DUIClipboard.h"
#include "UICore/DUIDialog.h"
#include "UICore/DUIWindow.h"
#include "core/WBCore.h"
#include "core/WBStrings.h"
#include "core/WBVersion.h"
#include "Component/DI18N.h"
#include "Component/DSecretStore.h"
#include "Component/DFileMgr.h"
#include "Base/DFile.h"
#include "Base/DStdLib.h"
#include "Base/DNew.h"
#include "Base/DPath.h"
#include "Base/DAPI.h"
#include "Base/DAtomic.h"
#include "Base/DThread.h"
#include "Base/DTime.h"
#include "Data/Serialize/DJson.h"
#include "Net/Base/DNet.h"
#include "core/support/HAJson.h"
#include "core/support/LPCrash.h"
#include "core/support/LPStore.h"
#include "core/support/LPSelfTest.h"
#include "Crypt/ECC/DECP256K1.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Hash/DSHA3.h"
#include "btc/DBtcAssets.h"
#include "btc/DBtcHwi.h"
#include "btc/DBtcInspector.h"
#include "btc/DBtcMiniscript.h"
#include "btc/DBtcMultisig.h"
#include "btc/DBtcMusig2.h"
#include "btc/DBtcNode.h"
#include "btc/DBtcP2p.h"
#include "btc/DBtcPrivacy.h"
#include "btc/DBtcScripts.h"
#include "btc/DBtcSpv.h"
#include "btc/DBtcTx.h"
#include "btc/DWeb3Engine.h"
#include "btc/DWeb3Pqc.h"
#include "shell/WBEmbeddedWeb.h"
#include "shell/WBHidPlatform.h"
#include "shell/WBTorManager.h"

namespace WBBridgeDetail
{

// RAII secret wiper for raw byte arrays and DStringA buffers
struct WBScopedBytesZero
{
    DVoid* ptr;
    DSizeT len;
    WBScopedBytesZero(DVoid* p, DSizeT n) : ptr(p), len(n) {}
    ~WBScopedBytesZero()
    {
        if (ptr && len > 0) DSecureZero(ptr, len);
    }

private:
    WBScopedBytesZero(const WBScopedBytesZero&);
    WBScopedBytesZero& operator=(const WBScopedBytesZero&);
};

struct WBScopedStrZero
{
    DStringA& ref;
    explicit WBScopedStrZero(DStringA& s) : ref(s) {}
    ~WBScopedStrZero()
    {
        ref.Zero();
        ref.Empty();
    }

private:
    WBScopedStrZero(const WBScopedStrZero&);
    WBScopedStrZero& operator=(const WBScopedStrZero&);
};

struct WBBatchItem
{
    DStringA toAddress;
    DStringA humanAmount;
};

enum WBRpcOp
{
    WB_RPC_SEND_ONLINE = 1,
    WB_RPC_SIMULATE = 2,
    WB_RPC_RECEIPT = 3,
    WB_RPC_BTC_NETWORK_INFO = 6,
    WB_RPC_BTC_MULTIOUT_SEND = 7,
    WB_RPC_BTC_PSBT_CREATE = 11,
    WB_RPC_BTC_PSBT_BROADCAST = 12,
    WB_RPC_BTC_INSPECT_TX = 13,
    WB_RPC_BTC_ADV_TX = 14,
    WB_RPC_BTC_RBF_BUMP = 15,
    WB_RPC_BTC_CPFP = 16,
    WB_RPC_BTC_RAW_BROADCAST = 17,
    WB_RPC_BTC_WALLET_SCAN = 18,
    WB_RPC_BTC_BACKEND_TEST = 19,
    WB_RPC_BTC_WIF_SWEEP = 20,
    WB_RPC_BTC_SPV_SYNC_TIP = 21,
    WB_RPC_BTC_STONEWALL = 22,
    WB_RPC_BTC_HWI_GET_XPUB = 23,
    WB_RPC_BTC_HWI_VERIFY_ADDR = 24,
    WB_RPC_BTC_HWI_SIGN_PSBT = 25,
    WB_RPC_BTC_FIAT_RATES = 26,
    WB_RPC_BTC_P2P_SYNC_HEADERS = 27,
    WB_RPC_BTC_PAYJOIN_SEND = 28,
    WB_RPC_BTC_TOR_START = 29,
    WB_RPC_BTC_P2P_SCAN_FILTERS = 30,
    WB_RPC_BTC_HWI_REGISTER_LEDGER = 31,
    WB_RPC_BTC_P2P_FETCH_BLOCKS = 32,
    WB_RPC_BTC_HWI_BITBOX_PAIR = 33,
    WB_RPC_BTC_BIP353_RESOLVE = 34
};

DVoid _WipeTransferReq(DWeb3TransferReq& req);

struct WBRpcJob
{
    WBRpcOp op;
    DWebReply rep;

    DWeb3TransferReq req;
    DStringA walletId;
    DBool advanceBtcChangeOnSuccess;
    DWeb3ChainFamily family;
    DStringA chainKey;
    DStringA symbol;
    DStringA explorerPrefix;

    DStringA rpcUrl;
    DStringA apiKey;
    DStringA txid;
    DStringA address;

    DStringA psbtBase64;
    DStringA multisigDescriptor;
    DUInt32 multisigSpendBranch;
    DUInt32 multisigSpendIndex;
    DUInt32 multisigChangeIndex;
    DUInt64 multisigFeeRateSatVb;
    DBool multisigAutoSign;
    DBool multisigTestnet;
    DBtcOutput multisigRecipient;

    DBtcBuildOptions btcBuildOpts;
    DBtcUtxo btcManualUtxos[DBTC_MAX_INPUTS];
    DUInt32 btcManualBranches[DBTC_MAX_INPUTS];
    DUInt32 btcManualIndices[DBTC_MAX_INPUTS];
    DBool btcManualHasSlots;
    DInt32 btcManualUtxoCount;
    DBtcOutput btcAdvRecips[DBTC_MAX_OUTPUTS];
    DInt32 btcAdvRecipCount;
    DStringA btcChangeAddr;
    DStringA btcRawTxHex;
    DUInt64 btcFeeRate;
    DBool btcShouldBroadcast;
    DBool btcRbfCancel;
    DUInt32 btcParentVout;
    DUInt64 btcParentValSats;
    DUInt32 btcParentVSize;
    DUInt64 btcParentFeeSats;

    DBtcNetwork btcNet;
    DInt32 btcGapLimit;
    DBool btcAllowSelfSigned;
    DBtcSingleDescriptor btcSingleDesc;
    DStringA btcWifSecret;

    DBtcHwiDeviceInfo hwiDev;
    DStringA hwiPath;
    DBtcInputSpendKind btcSpendKind;
    DStringA stonewallDecoyAddr;
    DStringA stonewallChangeAddrA;
    DStringA stonewallChangeAddrB;
    DUInt64 stonewallAmountSats;

    DStringA p2pPeer;
    DInt32 p2pMaxBatches;
    DUInt32 p2pFilterStartHeight;
    DStringA p2pFilterStopHashHex;
    DStringA p2pBlockHashesCsv;
    DBool p2pAutoFetchBlocks;
    DStringA payjoinUri;
    DUInt64 payjoinMaxAddFee;
    DBool payjoinConfirmed;
    DStringA payjoinProposalB64;
    DStringA btcSilentPaymentTo;
    DUInt64 btcSilentPaymentAmountSats;
    DStringA ledgerWalletName;
    DStringA ledgerDescTemplate;
    DStringA ledgerKeyLines;
    DStringA bip353HumanAddr;
    DStringA bip353DohUrl;

    WBBatchItem batchItems[64];
    DInt32 batchCount;

    DBool resolveOk;
    DStringA jsonPayload;
    DStringA errCode;
    DStringA errMsg;
    WBRpcJob* next;

    WBRpcJob()
        : op(WB_RPC_BTC_NETWORK_INFO),
          advanceBtcChangeOnSuccess(false),
          family(DWEB3_FAMILY_BTC),
          multisigSpendBranch(0),
          multisigSpendIndex(0),
          multisigChangeIndex(0),
          multisigFeeRateSatVb(0),
          multisigAutoSign(true),
          multisigTestnet(false),
          btcManualHasSlots(false),
          btcManualUtxoCount(0),
          btcAdvRecipCount(0),
          btcFeeRate(0),
          btcShouldBroadcast(false),
          btcRbfCancel(false),
          btcParentVout(0),
          btcParentValSats(0),
          btcParentVSize(0),
          btcParentFeeSats(0),
          btcNet(DBTC_NET_MAINNET),
          btcGapLimit(8),
          btcAllowSelfSigned(false),
          btcSpendKind(DBTC_SPEND_P2WPKH),
          stonewallAmountSats(0),
          p2pMaxBatches(2),
          p2pFilterStartHeight(0),
          p2pAutoFetchBlocks(false),
          payjoinMaxAddFee(5000ULL),
          payjoinConfirmed(false),
          btcSilentPaymentAmountSats(0),
          batchCount(0),
          resolveOk(false),
          next(NULL)
    {
        DStdLib::memset(btcManualBranches, 0, sizeof(btcManualBranches));
        DStdLib::memset(btcManualIndices, 0, sizeof(btcManualIndices));
    }

    ~WBRpcJob()
    {
        _WipeTransferReq(req);
        apiKey.Zero();
        apiKey.Empty();
        rpcUrl.Zero();
        rpcUrl.Empty();
        btcWifSecret.Zero();
        btcWifSecret.Empty();
    }

private:
    WBRpcJob(const WBRpcJob&);
    WBRpcJob& operator=(const WBRpcJob&);
};

extern WBBridge::Host* g_host;
extern DAtomInt32 g_modalDialogBusy;
extern DAtomInt32 g_shuttingDown;

// Shared utilities (WBBridgeCore.cpp)
DBool _HexToBytesStrict(DCStr hex, DByte* out, DInt32 expectedBytes);
DBool _ParseDecimalU64Strict(DCStr s, DUInt64& out);
DBool _ReadU64Field(DCStr json, DCStr key, DUInt64 defaultVal, DUInt64& outVal, DBool* outProvided = NULL);
DStringA _FmtU64Quoted(DUInt64 v);
DStringA _FmtU64Plain(DUInt64 v);
DStringA _BytesToHexLower(const DByte* bytes, DInt32 len);
DStringA _FormatSatsAsBtc(DUInt64 sats);
DBool _FlavorAllowsChain(const DWeb3ChainPreset* p);
DBool _FlavorAllowsFamily(DWeb3ChainFamily fam);
DBool _IsStrictLoopbackHost(const DStringA& host);
DBool _IsStrictOnionHost(const DStringA& host);
DBool _IsAllowedRpcEndpointUrl(const DStringA& rawUrl, DStringA* outReason);
DStringA _ResolveKeyForChain(DCStr a, const DWeb3ChainPreset* preset, DBool btcUseTaproot = false);
DBool _FillTransferRequest(DCStr a, DWeb3TransferReq& req, DBool requireOfflineParams,
                           const DWeb3ChainPreset** outPreset, DStringA* symbolOut, DStringA* errOut);
DVoid _RecordTx(const DStringA& chainKey, const DWeb3TransferResult& res, const DStringA& amount,
                const DStringA& symbol, const DStringA& status);
DInt32 _ParseBatchLines(const DStringA& text, WBBatchItem* out, DInt32 maxItems);
DBool _BuildBtcMultiOutRecipients(const WBBatchItem* items, DInt32 count, DBool expectTestnet, DBtcOutput* outRecips,
                                  DUInt64& outTotalSentSats, DStringA& outErr);
DStringA _FormatBtcMultiOutResultJson(DCStr chainKey, const DStringA& fromAddress, const DBtcSignedTx& stx,
                                      DInt32 recipCount, DUInt64 totalSentSats, const DStringA& explorerUrl,
                                      DBool includeRawHex);
DBtcInputSpendKind _ParseBtcSpendKind(DCStr s, DBool fallbackTaproot);
DStringA _FormatDecodedTxJson(const DBtcDecodedTx& d);
DStringA _FormatTxFullDetailJson(const DBtcTxFullDetail& f);
DInt32 _ParseManualUtxoSpec(const DStringA& spec, DBtcUtxo* out, DInt32 maxCount, DUInt32* outBranches = NULL,
                            DUInt32* outIndices = NULL, DBool* outHasSlots = NULL);
DBtcNetwork _BtcNetFromChainKey(DCStr chainKey, DBool fallbackTestnet);
DCStr _CanonicalBtcChainKey(DBtcNetwork net);
DBool _ParseStrictIpv4Octets(DCStr s, DInt32 len, DByte out4[4]);
DBool _ParseStrictIpv6Bytes(DCStr s, DInt32 len, DByte out16[16]);
DBool _IsSafeP2pPeerEndpoint(const DStringA& peer, DStringA* errOut);
DBool _BroadcastRawTxAnyBackend(const DStringA& endpointUrl, const DStringA& apiKey, const DByte* rawBytes,
                                DInt32 rawLen, DBool allowSelfSigned, DStringA& txidOut, DStringA& errOut);
DStringA _FormatSignedTxWithAnatomyJson(const DBtcSignedTx& stx, DBool testnet, DBool broadcasted,
                                        const DStringA& explorerUrl);
DBool _IsSafeLocalFilePath(const DStringA& p);
DBool _HexToDynamicBuf(DCStr hex, DBuffer& out, DInt32 maxBytes);
DBool _ResolveBtcRpcUrl(DCStr a, DBool testnet, DStringA& chainKeyOut, DStringA& rpcUrlOut,
                        DStringA& explorerPrefixOut, DStringA& errOut);
DStringA _FormatPsbtSummaryJson(const DBtcPsbtInspectSummary& sum, const DStringA& psbtBase64, DInt32 addedSigs);
DInt32 _ParseHexTokenList(const DStringA& text, DInt32 bytesPerItem, DByte* outFlat, DInt32 maxItems);
DVoid _ShutdownClipboardGuard();

// Background RPC worker (WBBridgeRpcWorker.cpp)
DBool _EnqueueRpcJob(WBRpcJob* job);
DVoid PumpRpcJobs();
DVoid ShutdownRpcWorker();

// Domain handler registration entry points
DVoid BindCoreHandlers(DWebView* web);
DVoid BindTxHandlers(DWebView* web);
DVoid BindPsbtHandlers(DWebView* web);
DVoid BindPrivacyHandlers(DWebView* web);
DVoid BindScriptHandlers(DWebView* web);
DVoid BindNetHandlers(DWebView* web);

}  // namespace WBBridgeDetail
