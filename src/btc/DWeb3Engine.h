//
//  DWeb3Engine.h -- Bitcoin-native account derivation, amount conversion, RPC netlog, and transfer facade
//
#pragma once

#include "DTypes.h"
#include "Base/DString.h"
#include "btc/DBtcNode.h"

enum DWeb3ChainFamily
{
    DWEB3_FAMILY_UNKNOWN = 0,
    DWEB3_FAMILY_BTC = 4
};

struct DAPI DWeb3ChainPreset
{
    DCStr key;
    DCStr name;
    DCStr symbol;
    DInt32 decimals;
    DWeb3ChainFamily family;
    DCStr defaultRpcUrl;
    DCStr explorerTxPrefix;
    DBool isTestnet;
};

struct DAPI DWeb3DerivedAccount
{
    DWeb3ChainFamily family;
    DStringA derivationPath;
    DStringA address;
    DByte privateKey[32];

    DWeb3DerivedAccount();
    DWeb3DerivedAccount(const DWeb3DerivedAccount& other);
    DWeb3DerivedAccount& operator=(const DWeb3DerivedAccount& other);
    ~DWeb3DerivedAccount();
};

struct DAPI DWeb3TransferReq
{
    DWeb3ChainFamily family;
    DStringA rpcUrl;
    DStringA apiKey;
    DStringA proxyUrl;
    DUInt32 timeoutMs;

    DByte privateKey[32];
    DStringA toAddress;
    DStringA humanAmount;
    DInt32 decimals;

    DByte btcPrevTxid[32];
    DUInt32 btcPrevVout;
    DUInt64 btcPrevValueSats;
    DUInt64 btcFeeRateSatVb;
    DBtcUtxo btcUtxos[DBTC_MAX_INPUTS];
    DInt32 btcUtxoCount;
    DBool btcUseTaproot;
    DStringA btcChangeAddress;

    DBool AddBtcUtxo(const DByte txid[32], DUInt32 vout, DUInt64 valueSats);
    DBool AddBtcUtxoHex(DCStr txidHex, DUInt32 vout, DUInt64 valueSats);
    DVoid ClearBtcUtxos();

    DWeb3TransferReq();
    DWeb3TransferReq(const DWeb3TransferReq& other);
    DWeb3TransferReq& operator=(const DWeb3TransferReq& other);
    ~DWeb3TransferReq();
};

struct DAPI DWeb3TransferResult
{
    DBool ok;
    DWeb3ChainFamily family;
    DStringA fromAddress;
    DStringA toAddress;
    DStringA amountRawHex;
    DStringA txid;
    DStringA signedTxHex;
    DInt32 httpStatus;
    DBool txidMatches;
    DStringA message;

    DWeb3TransferResult();
};

struct DAPI DWeb3SimulateResult
{
    DBool ok;
    DWeb3ChainFamily family;
    DUInt64 estimatedUnits;
    DUInt64 unitPrice;
    DStringA estimatedFeeHuman;
    DStringA message;

    DWeb3SimulateResult();
};

struct DAPI DWeb3ReceiptResult
{
    DBool queryOk;
    DBool found;
    DBool txSuccess;
    DWeb3ChainFamily family;
    DStringA txid;
    DUInt64 blockOrSlot;
    DUInt64 gasOrEnergyUsed;
    DStringA statusText;
    DStringA message;

    DWeb3ReceiptResult();
};

struct DAPI DWeb3NetLogEntry
{
    DUInt64 seq = 0;
    DStringA timeText;
    DStringA chain;
    DStringA method;
    DStringA operation;
    DStringA url;
    DStringA proxy;
    DInt32 statusCode = 0;
    DUInt64 durationMs = 0;
    DBool ok = false;
    DStringA requestBody;
    DStringA responseBody;
    DStringA error;
};

class DAPI DWeb3Engine
{
public:
    // ---- 1. Bitcoin network presets ----
    static DInt32 GetBuiltinChainCount();
    static const DWeb3ChainPreset* GetBuiltinChain(DInt32 index);
    static const DWeb3ChainPreset* FindChain(DCStr key);
    static DCStr FamilyName(DWeb3ChainFamily family);
    static DWeb3ChainFamily ParseFamily(DCStr familyStr);
    static DInt32 DefaultDecimals(DWeb3ChainFamily family);

    // ---- 1b. Global default proxy configuration ----
    static DBool ValidateProxyUrl(DCStr proxyUrl, DStringA* errOut = NULL);
    static DBool SetDefaultProxy(DCStr proxyUrl, DStringA* errOut = NULL);
    static DStringA GetDefaultProxy();

    // ---- 2. Mnemonic and Bitcoin key derivation ----
    static DBool GenerateMnemonic(DInt32 wordCount, DStringA& outMnemonic);
    static DBool ParsePrivateKeyHex(DCStr hex, DByte skOut[32]);
    static DStringA PrivateKeyToHex(const DByte sk[32]);

    static DBool DeriveFromPrivateKey(DWeb3ChainFamily family, const DByte sk[32], DWeb3DerivedAccount& out);
    static DBool DeriveFromMnemonic(DWeb3ChainFamily family, DCStr mnemonic, DCStr passphrase, DUInt32 accountIndex,
                                    DWeb3DerivedAccount& out);

    static DBool DeriveTaprootAccount(DCStr mnemonic, DCStr passphrase, DUInt32 accountIndex,
                                      DWeb3DerivedAccount& outAccount, DBool testnet = false);
    static DBool DeriveBtcAccountFromSeed(const DByte masterSeed[64], DUInt32 changeBranch, DUInt32 addressIndex,
                                          DBool taproot, DBool testnet, DWeb3DerivedAccount& outAccount,
                                          DUInt32 accountIndex = 0);
    static DBool DeriveBtcAccountByKindFromSeed(const DByte masterSeed[64], DBtcInputSpendKind spendKind,
                                                DUInt32 changeBranch, DUInt32 addressIndex, DBool testnet,
                                                DWeb3DerivedAccount& outAccount, DUInt32 accountIndex = 0);
    static DBool DeriveBtcAccountEx(DCStr mnemonic, DCStr passphrase, DUInt32 changeBranch, DUInt32 addressIndex,
                                    DBool taproot, DBool testnet, DWeb3DerivedAccount& outAccount,
                                    DUInt32 accountIndex = 0);

    // ---- 3. Address validation ----
    static DBool ValidateAddress(DWeb3ChainFamily family, DCStr addrStr, DStringA* canonicalOut = NULL);

    // ---- 4. Exact fixed-point decimal conversion ----
    static DBool ParseHumanAmount(DCStr humanAmount, DInt32 decimals, DByte amount256Out[32]);
    static DBool Amount256ToU64(const DByte amount256[32], DUInt64& u64Out);
    static DStringA FormatHumanAmount(const DByte amount256[32], DInt32 decimals);

    // ---- 5. Offline Bitcoin transaction build & sign ----
    static DBool BuildOfflineTransfer(const DWeb3TransferReq& req, DWeb3TransferResult& out);

    // ---- 6. Online Bitcoin balance, simulation, receipt, and broadcast ----
    static DBool CoQueryNativeBalance(DEventLoop* loop, DWeb3ChainFamily family, DCStr rpcUrl, DCStr apiKey,
                                      DCStr address, DStringA& humanBalanceOut, DByte rawBalance32Out[32],
                                      DStringA* err = NULL);
    static DBool QueryNativeBalance(DWeb3ChainFamily family, DCStr rpcUrl, DCStr apiKey, DCStr address,
                                    DStringA& humanBalanceOut, DByte rawBalance32Out[32], DStringA* err = NULL);

    static DBool CoSimulateTransfer(DEventLoop* loop, const DWeb3TransferReq& req, DWeb3SimulateResult& out);
    static DBool SimulateTransfer(const DWeb3TransferReq& req, DWeb3SimulateResult& out);

    static DBool CoGetTransactionReceipt(DEventLoop* loop, DWeb3ChainFamily family, DCStr rpcUrl, DCStr apiKey,
                                         DCStr txid, DWeb3ReceiptResult& out);
    static DBool GetTransactionReceipt(DWeb3ChainFamily family, DCStr rpcUrl, DCStr apiKey, DCStr txid,
                                       DWeb3ReceiptResult& out);

    static DBool CoExecuteTransfer(DEventLoop* loop, const DWeb3TransferReq& req, DWeb3TransferResult& out);
    static DBool ExecuteTransfer(const DWeb3TransferReq& req, DWeb3TransferResult& out);

    // ---- 7. Sanitized HTTP / RPC call trace ring buffer ----
    static DVoid InitNetLog();
    static DInt32 GetNetLogs(DWeb3NetLogEntry* outEntries, DInt32 maxEntries, DUInt64* outTotalCount = NULL);
    static DVoid ClearNetLogs();
    static DStringA RedactLogUrl(DCStr rawUrl);
    static DVoid RecordNetLog(DCStr chain, DCStr method, DCStr operation, DCStr rawUrl, DCStr rawProxy,
                              DInt32 statusCode, DUInt64 durationMs, DBool ok, DCStr reqBody, DInt32 reqLen,
                              DCStr respBody, DInt32 respLen, DCStr error);
};
