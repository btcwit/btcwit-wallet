//
//  WBStoreInternal.h -- Internal shared state and helpers for WBStore modules
//
#pragma once

#include "core/WBCore.h"
#include "core/WBVersion.h"
#include "core/support/HAJson.h"
#include "core/support/LPStore.h"
#include "Component/DSecretStore.h"
#include "Component/DFileMgr.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/Hash/DDigest.h"
#include "Data/Serialize/DJson.h"
#include "Base/DFile.h"
#include "Base/DNew.h"
#include "Base/DPath.h"
#include "Base/DStdLib.h"
#include "Base/DTime.h"
#include "Base/DAPI.h"
#include "Base/DThread.h"
#include "btc/DBtcAddress.h"
#include "btc/DBtcTx.h"
#include "btc/DWeb3Engine.h"

namespace WBStoreDetail
{

static const DInt32 kMaxWallets = 128;
static const DInt32 kMaxContacts = 128;
static const DInt32 kMaxTxRecords = 128;
static const DInt32 kMaxRpcChains = 64;
static const DInt32 kMaxFrozenUtxos = 256;
static const DInt32 kMaxBip329Labels = 512;
static const DInt32 kMaxMusig2Sessions = 16;
static const DInt32 kMaxMnemonicDrafts = 4;
static const DUInt64 kMnemonicDraftTtlMs = 10ULL * 60ULL * 1000ULL;
static const DInt32 kMaxDraftVerifyFailures = 10;
static const DCStr kVaultLockCanary = "BTCWITWALLET-LOCK-OK-v1";

struct _WBMnemonicDraftSlot
{
    DBool active;
    DBool locked;
    char id[40];
    char mnemonic[256];
    DInt32 mnemonicLen;
    DInt32 wordCount;
    DInt32 challengeIndices[kWBMnemonicQuizCount];
    DUInt64 expiresAtMs;
    DInt32 failedVerifyAttempts;
};

extern DMutexLock g_lk;
extern LPStore g_cfg;
extern WBWallet g_wallets[kMaxWallets];
extern DInt32 g_n;
extern WBContact g_contacts[kMaxContacts];
extern DInt32 g_contactN;
extern WBTxRecord g_txRecords[kMaxTxRecords];
extern DInt32 g_txRecordN;
extern DStringA g_rpcChains[kMaxRpcChains];
extern DInt32 g_rpcChainN;
extern WBFrozenUtxo g_frozenUtxos[kMaxFrozenUtxos];
extern DInt32 g_frozenUtxoN;
extern DBtcBip329Record g_labels[kMaxBip329Labels];
extern DInt32 g_labelN;
extern DBool g_inited;
extern DBool g_writable;
extern DStringA g_dataDirOverride;
extern DStringA g_langTag;
extern DBool g_vaultLockEnabled;
extern DStringA g_vaultLockCheck;
extern DStringA g_sessionPassphrase;
extern DBool g_airGapMode;

extern DMutexLock g_draftLk;
extern _WBMnemonicDraftSlot g_drafts[kMaxMnemonicDrafts];
extern DInt32 g_draftLockedCount;

// Shared persistence/path helpers (WBStorePersistence.cpp)
DStringA _EffectiveDataDir();
DBool _AsciiPrefixEqI(DCStr s, DCStr prefix, DInt32 len);
DBool _IsSafeDataName(DCStr id, DBool allowSystemPrefixes);
DBool _IsSafeWalletId(DCStr id);
DStringA _SystemSecretPathOf(const DStringA& key);
DStringA _SecretPathOf(const DStringA& id);
DStringA _WbExtractJsonStringField(DCStr json, DCStr key);
DStringA _SafeCacheRelName(DCStr prefix, DCStr idA, DCStr idB);
DBool _ReadDataDirFileSafe(DCStr relName, DStringA& outText, DInt64 maxBytes);

// Shared draft/seed helpers (WBStoreKeys.cpp)
DVoid _WipeDraftSlot(_WBMnemonicDraftSlot& s);
DVoid _PruneExpiredDraftsLocked(DUInt64 nowMs);
DInt32 _FindDraftIndexLocked(DCStr draftId);
DBool _VerifyDraftLocked(_WBMnemonicDraftSlot& slot, const DInt32* positions, const DStringA* words, DInt32 count);
DBool _ParseHex64Seed(DCStr hex128, DByte outSeed64[64]);
DBool _ExtractMasterSeedFromStoredSecret(const DStringA& sec, DByte outSeed64[64], DBool* outIsHdSeed);
DVoid _ClearAllMusig2Sessions();

}  // namespace WBStoreDetail
