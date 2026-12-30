//
//  WBStoreProtocols.cpp -- Bitcoin HD derivation, Multisig, Watch-Only, PSBT, MuSig2, Silent Payments & Miniscript
//
#include "core/WBStoreInternal.h"

using namespace WBStoreDetail;

namespace
{
struct _WBMusig2Session
{
    DBool active;
    DUInt64 createdSeq;
    char sessionId[33];
    DStringA walletId;
    DBtcNetwork net;
    DUInt32 changeBranch;
    DUInt32 addressIndex;
    DBtcMusig2SecNonce secNonce;
    _WBMusig2Session() : active(false), createdSeq(0), net(DBTC_NET_MAINNET), changeBranch(0u), addressIndex(0u)
    {
        DStdLib::memset(sessionId, 0, sizeof(sessionId));
    }
};
static DMutexLock g_musigLk;
static _WBMusig2Session g_musigSessions[kMaxMusig2Sessions];
static DUInt64 g_musigSeqCounter = 0;
}  // namespace

namespace WBStoreDetail
{
DVoid _ClearAllMusig2Sessions()
{
    DMutexLockGuard mg(g_musigLk);
    for (DInt32 i = 0; i < kMaxMusig2Sessions; ++i)
    {
        g_musigSessions[i].secNonce.Wipe();
        g_musigSessions[i].active = false;
        g_musigSessions[i].createdSeq = 0;
        DStdLib::memset(g_musigSessions[i].sessionId, 0, sizeof(g_musigSessions[i].sessionId));
        g_musigSessions[i].walletId.Empty();
    }
}
}  // namespace WBStoreDetail

DBool WBStore::DeriveBtcSlot(const DStringA& walletId, DUInt32 changeBranch, DUInt32 addressIndex, DBool taproot,
                             DBool testnet, DWeb3DerivedAccount& outAccount, DBool* outIsHd, DStringA* errOut)
{
    outAccount = DWeb3DerivedAccount();
    if (outIsHd) *outIsHd = false;
    WBWallet w;
    if (!GetById(walletId, &w))
    {
        if (errOut) *errOut = "Wallet not found";
        return false;
    }
    if (IsLocalVaultLocked())
    {
        if (errOut) *errOut = "Local vault is locked; please unlock first";
        return false;
    }
    DStringA sec = LoadSecret(walletId);
    if (sec.IsEmpty())
    {
        if (errOut) *errOut = "Encrypted key not found for this wallet";
        return false;
    }

    DByte masterSeed64[64];
    DBool isHd = false;
    const DBool haveSeed = _ExtractMasterSeedFromStoredSecret(sec, masterSeed64, &isHd);
    if (haveSeed && isHd)
    {
        sec.Zero();
        sec.Empty();
        const DUInt32 acct = (w.accountIndex >= 0) ? (DUInt32)w.accountIndex : 0U;
        const DBool ok = DWeb3Engine::DeriveBtcAccountFromSeed(masterSeed64, changeBranch, addressIndex, taproot,
                                                               testnet, outAccount, acct);
        DSecureZero(masterSeed64, sizeof(masterSeed64));
        if (outIsHd) *outIsHd = true;
        if (!ok && errOut) *errOut = "BTC HD branch derivation failed";
        return ok;
    }
    DSecureZero(masterSeed64, sizeof(masterSeed64));

    // 单私钥导入或旧版无 masterSeedHex 档案: 仅支持主索引 (changeBranch == 0 && addressIndex == w.accountIndex)
    if (changeBranch != 0 || (DInt32)addressIndex != w.accountIndex)
    {
        sec.Zero();
        sec.Empty();
        if (errOut) *errOut = "This wallet is a single-key or legacy profile and does not support BIP-32 HD branch rotation";
        return false;
    }

    DByte priv32[32];
    DBool haveKey = false;
    DCStr sp = sec.GetStr();
    while (*sp == ' ' || *sp == '\t' || *sp == '\r' || *sp == '\n')
        ++sp;
    if (*sp == '{')
    {
        DStringA kHex = _WbExtractJsonStringField(sp, taproot ? "btcTaprootKey" : "btcKey");
        if (kHex.IsEmpty()) kHex = _WbExtractJsonStringField(sp, "btcKey");
        if (kHex.IsEmpty()) kHex = _WbExtractJsonStringField(sp, "evmKey");
        haveKey = !kHex.IsEmpty() && DWeb3Engine::ParsePrivateKeyHex(kHex.GetStr(), priv32);
        kHex.Zero();
        kHex.Empty();
    }
    else
    {
        haveKey = DWeb3Engine::ParsePrivateKeyHex(sp, priv32);
    }
    sec.Zero();
    sec.Empty();
    if (!haveKey)
    {
        DSecureZero(priv32, sizeof(priv32));
        if (errOut) *errOut = "Failed to parse BTC signing private key";
        return false;
    }
    outAccount.family = DWEB3_FAMILY_BTC;
    outAccount.derivationPath = "raw";
    outAccount.address = taproot ? DBtcTx::PrivKeyToTaprootAddress(priv32, testnet)
                                 : DBtcAddress::FromPrivateKey(priv32, testnet, false);
    DStdLib::memcpy(outAccount.privateKey, priv32, 32);
    DSecureZero(priv32, sizeof(priv32));
    return !outAccount.address.IsEmpty();
}

DBool WBStore::AdvanceBtcReceiveIndex(const DStringA& walletId, DInt32* outNewIndex)
{
    DMutexLockGuard g(g_lk);
    Init();
    for (DInt32 i = 0; i < g_n; ++i)
    {
        if (!(g_wallets[i].id == walletId)) continue;
        if (g_wallets[i].btcReceiveIndex >= 10000) return false;
        g_wallets[i].btcReceiveIndex += 1;
        if (!_Save())
        {
            g_wallets[i].btcReceiveIndex -= 1;
            return false;
        }
        if (outNewIndex) *outNewIndex = g_wallets[i].btcReceiveIndex;
        return true;
    }
    return false;
}

DBool WBStore::AdvanceBtcChangeIndex(const DStringA& walletId, DInt32* outNewIndex)
{
    DMutexLockGuard g(g_lk);
    Init();
    for (DInt32 i = 0; i < g_n; ++i)
    {
        if (!(g_wallets[i].id == walletId)) continue;
        if (g_wallets[i].btcChangeIndex >= 10000) return false;
        g_wallets[i].btcChangeIndex += 1;
        if (!_Save())
        {
            g_wallets[i].btcChangeIndex -= 1;
            return false;
        }
        if (outNewIndex) *outNewIndex = g_wallets[i].btcChangeIndex;
        return true;
    }
    return false;
}

DBool WBStore::SetBtcAutoRotateChange(const DStringA& walletId, DBool enabled)
{
    DMutexLockGuard g(g_lk);
    Init();
    for (DInt32 i = 0; i < g_n; ++i)
    {
        if (!(g_wallets[i].id == walletId)) continue;
        const DBool prev = g_wallets[i].btcAutoRotateChange;
        g_wallets[i].btcAutoRotateChange = enabled;
        if (!_Save())
        {
            g_wallets[i].btcAutoRotateChange = prev;
            return false;
        }
        return true;
    }
    return false;
}


DBool WBStore::ExportWalletBtcXpub(const DStringA& walletId, DBool testnet, DBtcCosigner& outCosigner,
                                   DStringA* outZpub, DStringA* errOut)
{
    outCosigner = DBtcCosigner();
    if (outZpub) *outZpub = DStringA();
    if (errOut) *errOut = DStringA();

    WBWallet w;
    if (!GetById(walletId, &w))
    {
        if (errOut) *errOut = "Wallet not found";
        return false;
    }
    if (IsLocalVaultLocked())
    {
        if (errOut) *errOut = "Local vault is locked; please unlock first";
        return false;
    }
    DStringA secId = (w.btcIsMultisig && !w.btcMultisigLocalWalletId.IsEmpty() && !HasSecret(w.id))
                         ? w.btcMultisigLocalWalletId
                         : w.id;
    DStringA sec = LoadSecret(secId);
    if (sec.IsEmpty())
    {
        if (errOut) *errOut = "This wallet is watch-only or has no local mnemonic key; cannot export BIP-48 xpub";
        return false;
    }
    DByte seed64[64];
    DBool isHd = false;
    const DBool haveSeed = _ExtractMasterSeedFromStoredSecret(sec, seed64, &isHd);
    sec.Zero();
    sec.Empty();
    if (!haveSeed || !isHd)
    {
        DSecureZero(seed64, sizeof(seed64));
        if (errOut) *errOut = "Single-key profile: BIP-48 multisig extended public key export requires a BIP-39 mnemonic wallet";
        return false;
    }
    const DUInt32 acctIdx = (DUInt32)(w.accountIndex >= 0 ? w.accountIndex : 0);
    const DBool ok = DBtcMultisig::ExportBip48CosignerFromSeed(seed64, acctIdx, testnet, outCosigner, outZpub, errOut);
    DSecureZero(seed64, sizeof(seed64));
    if (ok) outCosigner.label = w.name;
    return ok;
}

DBool WBStore::ExportDraftBtcXpub(const DStringA& draftId, DInt32 accountIndex, DCStr passphrase, DBool testnet,
                                  DBtcCosigner& outCosigner, DStringA* outZpub, DStringA* errOut)
{
    outCosigner = DBtcCosigner();
    if (outZpub) *outZpub = DStringA();
    if (errOut) *errOut = DStringA();
    if (accountIndex < 0) accountIndex = 0;

    char localMnem[256];
    DStdLib::memset(localMnem, 0, sizeof(localMnem));
    {
        DMutexLockGuard g(g_draftLk);
        _PruneExpiredDraftsLocked(DBaseAPI::MonotonicMs());
        const DInt32 idx = _FindDraftIndexLocked(draftId.GetStr());
        if (idx < 0)
        {
            if (errOut) *errOut = "Mnemonic draft has expired; please regenerate";
            return false;
        }
        DStdLib::memcpy(localMnem, g_drafts[idx].mnemonic, (DSizeT)(g_drafts[idx].mnemonicLen + 1));
    }
    const DBool ok = DBtcMultisig::ExportBip48CosignerFromMnemonic(
        localMnem, passphrase ? passphrase : "", (DUInt32)accountIndex, testnet, outCosigner, outZpub, errOut);
    DSecureZero(localMnem, sizeof(localMnem));
    return ok;
}

DStringA WBStore::CreateBtcMultisigWallet(const DStringA& walletName, DCStr descriptorStr,
                                          const DStringA& localSignerWalletId, const DStringA& draftId,
                                          DInt32 accountIndex, DCStr passphrase, const DInt32* verifyPositions,
                                          const DStringA* verifyWords, DInt32 verifyCount, WBWallet* outWallet,
                                          DBool* outSecretStored, DBool* outVerifyFailed, DStringA* errOut)
{
    if (outWallet) *outWallet = WBWallet();
    if (outSecretStored) *outSecretStored = false;
    if (outVerifyFailed) *outVerifyFailed = false;
    if (errOut) *errOut = DStringA();
    if (accountIndex < 0) accountIndex = 0;

    DBtcMultisigPolicy pol;
    if (!DBtcMultisig::ParseDescriptor(descriptorStr, pol, errOut)) return DStringA();
    DBtcMultisigAddress firstAddr;
    if (!DBtcMultisig::DeriveAddress(pol, 0u, 0u, firstAddr, errOut)) return DStringA();

    WBWallet w;
    w.name = walletName.IsEmpty() ? DStringA("BTC Multisig Wallet") : walletName;
    w.accountIndex = accountIndex;
    w.btcAddress = firstAddr.address;
    w.btcIsMultisig = true;
    w.btcMultisigM = pol.threshold;
    w.btcMultisigN = pol.total;
    w.btcMultisigTestnet = pol.isTestnet;
    w.btcMultisigDescriptor = DBtcMultisig::FormatDescriptor(pol, true);
    w.btcReceiveIndex = 0;
    w.btcChangeIndex = 0;
    w.btcAutoRotateChange = true;

    DStringA secretJson;
    if (!draftId.IsEmpty())
    {
        // 本机新建助记词作为多签成员: 强制经过 v1.0.7 随机 3 词备份回填校验
        char localMnem[256];
        DStdLib::memset(localMnem, 0, sizeof(localMnem));
        DBool verified = false;
        {
            DMutexLockGuard g(g_draftLk);
            _PruneExpiredDraftsLocked(DBaseAPI::MonotonicMs());
            const DInt32 idx = _FindDraftIndexLocked(draftId.GetStr());
            if (idx < 0)
            {
                if (errOut) *errOut = "Mnemonic draft has expired; please refresh and retry";
                return DStringA();
            }
            if (!_VerifyDraftLocked(g_drafts[idx], verifyPositions, verifyWords, verifyCount))
            {
                ++g_drafts[idx].failedVerifyAttempts;
                if (g_drafts[idx].failedVerifyAttempts >= kMaxDraftVerifyFailures) _WipeDraftSlot(g_drafts[idx]);
                if (outVerifyFailed) *outVerifyFailed = true;
                if (errOut) *errOut = "Mnemonic random word verification failed";
                return DStringA();
            }
            DStdLib::memcpy(localMnem, g_drafts[idx].mnemonic, (DSizeT)(g_drafts[idx].mnemonicLen + 1));
            verified = true;
        }
        if (verified)
        {
            // 校验该草稿的 BIP-48 公钥确实在多签策略中
            DBtcCosigner draftCs;
            if (!DBtcMultisig::ExportBip48CosignerFromMnemonic(localMnem, passphrase ? passphrase : "",
                                                               (DUInt32)accountIndex, pol.isTestnet, draftCs, NULL,
                                                               errOut))
            {
                DSecureZero(localMnem, sizeof(localMnem));
                return DStringA();
            }
            DBool matched = false;
            for (DInt32 i = 0; i < pol.total; ++i)
            {
                if (DStdLib::memcmp(pol.cosigners[i].accountPub, draftCs.accountPub, 33) == 0)
                {
                    matched = true;
                    break;
                }
            }
            if (!matched)
            {
                DSecureZero(localMnem, sizeof(localMnem));
                if (errOut) *errOut = "The BIP-48 xpub derived from the new mnemonic is not in this multisig policy";
                return DStringA();
            }

            WBWallet tmpDerived;
            tmpDerived.accountIndex = accountIndex;
            if (!PopulateDerivedAddresses(tmpDerived, localMnem, passphrase ? passphrase : "", &secretJson))
            {
                DSecureZero(localMnem, sizeof(localMnem));
                if (errOut) *errOut = "Failed to package encrypted mnemonic secret";
                return DStringA();
            }
            w.pqMlDsa65Fp = tmpDerived.pqMlDsa65Fp;
            w.pqSlhDsa128sFp = tmpDerived.pqSlhDsa128sFp;
            w.pqXWingFp = tmpDerived.pqXWingFp;
            DSecureZero(localMnem, sizeof(localMnem));
        }
    }
    else if (!localSignerWalletId.IsEmpty())
    {
        // 复用已有本机单签钱包作为共签方
        WBWallet refW;
        if (!GetById(localSignerWalletId, &refW))
        {
            if (errOut) *errOut = "Selected local cosigner wallet does not exist";
            return DStringA();
        }
        DBtcCosigner refCs;
        if (!ExportWalletBtcXpub(localSignerWalletId, pol.isTestnet, refCs, NULL, errOut)) return DStringA();
        DBool matched = false;
        for (DInt32 i = 0; i < pol.total; ++i)
        {
            if (DStdLib::memcmp(pol.cosigners[i].accountPub, refCs.accountPub, 33) == 0)
            {
                matched = true;
                break;
            }
        }
        if (!matched)
        {
            if (errOut) *errOut = "Selected local wallet's BIP-48 xpub is not in this multisig policy";
            return DStringA();
        }
        w.btcMultisigLocalWalletId = localSignerWalletId;
        w.accountIndex = refW.accountIndex;
        w.pqMlDsa65Fp = refW.pqMlDsa65Fp;
        w.pqSlhDsa128sFp = refW.pqSlhDsa128sFp;
        w.pqXWingFp = refW.pqXWingFp;
    }

    DBool stored = false;
    DStringA savedId = Upsert(w, secretJson, &stored);
    secretJson.Zero();
    secretJson.Empty();
    if (savedId.IsEmpty() || (!draftId.IsEmpty() && !stored))
    {
        if (errOut) *errOut = "Failed to save multisig wallet profile or encrypted secret";
        return DStringA();
    }
    if (!draftId.IsEmpty()) DiscardMnemonicDraft(draftId);

    w.id = savedId;
    if (outWallet) *outWallet = w;
    if (outSecretStored) *outSecretStored = stored || !w.btcMultisigLocalWalletId.IsEmpty();
    return savedId;
}

DBool WBStore::DeriveBtcMultisigSlot(const DStringA& walletId, DUInt32 changeBranch, DUInt32 addressIndex,
                                     DBtcMultisigAddress& outAddr, DStringA* errOut)
{
    outAddr = DBtcMultisigAddress();
    WBWallet w;
    if (!GetById(walletId, &w) || !w.btcIsMultisig || w.btcMultisigDescriptor.IsEmpty())
    {
        if (errOut) *errOut = "Specified wallet is not a BTC multisig wallet";
        return false;
    }
    DBtcMultisigPolicy pol;
    if (!DBtcMultisig::ParseDescriptor(w.btcMultisigDescriptor.GetStr(), pol, errOut)) return false;
    return DBtcMultisig::DeriveAddress(pol, changeBranch, addressIndex, outAddr, errOut);
}

DBool WBStore::SignBtcPsbtWithWallet(const DStringA& walletId, DBool testnet, DCStr psbtBase64,
                                     DStringA& outSignedPsbtBase64, DInt32* outAddedSigs, DStringA* errOut)
{
    outSignedPsbtBase64.Empty();
    if (outAddedSigs) *outAddedSigs = 0;
    if (errOut) *errOut = DStringA();

    WBWallet w;
    if (!GetById(walletId, &w))
    {
        if (errOut) *errOut = "Signing wallet not found";
        return false;
    }
    if (IsLocalVaultLocked())
    {
        if (errOut) *errOut = "Local vault is locked; please unlock first";
        return false;
    }
    const DBool effTestnet = w.btcIsMultisig ? w.btcMultisigTestnet : testnet;
    DStringA secWalletId = (w.btcIsMultisig && !w.btcMultisigLocalWalletId.IsEmpty() && !HasSecret(w.id))
                               ? w.btcMultisigLocalWalletId
                               : w.id;
    WBWallet signerW;
    const DUInt32 acctIdx = (GetById(secWalletId, &signerW) && signerW.accountIndex >= 0)
                                ? (DUInt32)signerW.accountIndex
                                : (DUInt32)(w.accountIndex >= 0 ? w.accountIndex : 0);

    DStringA sec = LoadSecret(secWalletId);
    if (sec.IsEmpty())
    {
        if (errOut) *errOut = "Watch-only multisig wallet has no local private key; sign on a device or wallet holding a cosigner key";
        return false;
    }
    DByte seed64[64];
    DBool isHd = false;
    const DBool haveSeed = _ExtractMasterSeedFromStoredSecret(sec, seed64, &isHd);
    sec.Zero();
    sec.Empty();
    if (!haveSeed || !isHd)
    {
        DSecureZero(seed64, sizeof(seed64));
        if (errOut) *errOut = "Only BIP-39 mnemonic wallets support BIP-48 multisig PSBT signing";
        return false;
    }

    DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
    if (!doc)
    {
        DSecureZero(seed64, sizeof(seed64));
        if (errOut) *errOut = "Out of memory";
        return false;
    }

    DInt32 added = 0;
    DBool ok = DBtcPsbt::FromBase64(psbtBase64, *doc, errOut) &&
               DBtcPsbt::SignWithSeed(*doc, seed64, acctIdx, effTestnet, added, errOut) &&
               DBtcPsbt::ToBase64(*doc, outSignedPsbtBase64, errOut);
    DSecureZero(seed64, sizeof(seed64));
    delete doc;
    if (ok && outAddedSigs) *outAddedSigs = added;
    return ok;
}

DBool WBStore::DeriveBtcSlotByKind(const DStringA& walletId, DBtcInputSpendKind spendKind, DUInt32 changeBranch,
                                   DUInt32 addressIndex, DBool testnet, DWeb3DerivedAccount& outAccount, DBool* outIsHd,
                                   DStringA* errOut)
{
    if (spendKind == DBTC_SPEND_P2WPKH)
        return DeriveBtcSlot(walletId, changeBranch, addressIndex, false, testnet, outAccount, outIsHd, errOut);
    if (spendKind == DBTC_SPEND_P2TR)
        return DeriveBtcSlot(walletId, changeBranch, addressIndex, true, testnet, outAccount, outIsHd, errOut);

    outAccount = DWeb3DerivedAccount();
    if (outIsHd) *outIsHd = false;
    WBWallet w;
    if (!GetById(walletId, &w))
    {
        if (errOut) *errOut = "Wallet not found";
        return false;
    }
    if (IsLocalVaultLocked())
    {
        if (errOut) *errOut = "Local vault is locked; please unlock first";
        return false;
    }
    DStringA sec = LoadSecret(walletId);
    if (sec.IsEmpty())
    {
        if (errOut) *errOut = "Encrypted key not found for this wallet";
        return false;
    }
    DByte masterSeed64[64];
    DBool isHd = false;
    const DBool haveSeed = _ExtractMasterSeedFromStoredSecret(sec, masterSeed64, &isHd);
    if (haveSeed && isHd)
    {
        sec.Zero();
        sec.Empty();
        const DUInt32 acct = (w.accountIndex >= 0) ? (DUInt32)w.accountIndex : 0U;
        const DBool ok = DWeb3Engine::DeriveBtcAccountByKindFromSeed(masterSeed64, spendKind, changeBranch,
                                                                     addressIndex, testnet, outAccount, acct);
        DSecureZero(masterSeed64, sizeof(masterSeed64));
        if (outIsHd) *outIsHd = true;
        if (!ok && errOut) *errOut = "BTC Legacy/Nested HD derivation failed";
        return ok;
    }
    DSecureZero(masterSeed64, sizeof(masterSeed64));

    // 单私钥模式兼容派生 1... / 3... 地址
    DWeb3DerivedAccount baseAcc;
    sec.Zero();
    sec.Empty();
    if (!DeriveBtcSlot(walletId, 0u, (DUInt32)(w.accountIndex >= 0 ? w.accountIndex : 0), false, testnet, baseAcc,
                       outIsHd, errOut))
        return false;
    DByte h160[DBTC_HASH160_SIZE];
    if (!DBtcAddress::PubKeyHashFromPrivateKey(baseAcc.privateKey, h160, NULL))
    {
        DSecureZero(baseAcc.privateKey, sizeof(baseAcc.privateKey));
        return false;
    }
    outAccount = baseAcc;
    outAccount.address = (spendKind == DBTC_SPEND_P2SH_P2WPKH) ? DBtcAddress::ToBase58NestedP2WPKH(h160, testnet)
                                                               : DBtcAddress::ToBase58P2PKH(h160, testnet);
    DSecureZero(h160, sizeof(h160));
    DSecureZero(baseAcc.privateKey, sizeof(baseAcc.privateKey));
    return !outAccount.address.IsEmpty();
}

DBool WBStore::DeriveWalletBtcPubKey33(const DStringA& walletId, DBtcInputSpendKind spendKind, DUInt32 changeBranch,
                                       DUInt32 addressIndex, DByte pub33Out[33], DStringA* errOut, DBool testnet)
{
    if (!pub33Out) return false;
    DWeb3DerivedAccount acc;
    if (!DeriveBtcSlotByKind(walletId, spendKind, changeBranch, addressIndex, testnet, acc, NULL, errOut)) return false;
    DByte h160[20];
    const DBool ok = DBtcAddress::PubKeyHashFromPrivateKey(acc.privateKey, h160, pub33Out);
    DSecureZero(acc.privateKey, sizeof(acc.privateKey));
    DSecureZero(h160, sizeof(h160));
    return ok;
}


DBool WBStore::CreateMusig2NonceSession(const DStringA& walletId, const DByte msg32[32], DStringA& outSessionId,
                                        DByte outPubNonce66[66], DStringA* errOut, DBtcNetwork net,
                                        DUInt32 changeBranch, DUInt32 addressIndex)
{
    outSessionId.Empty();
    if (!msg32 || !outPubNonce66) return false;
    DWeb3DerivedAccount acc;
    if (!DeriveBtcSlotNet(walletId, DBTC_SPEND_P2TR, changeBranch, addressIndex, net, acc, NULL, errOut)) return false;

    DByte rndId[16];
    if (!DBaseAPI::SecureRandom(rndId, sizeof(rndId)))
    {
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        if (errOut) *errOut = "Random number generation failed";
        return false;
    }
    static const char kHex[] = "0123456789abcdef";
    char sid[33];
    for (DInt32 i = 0; i < 16; ++i)
    {
        sid[i * 2] = kHex[rndId[i] >> 4];
        sid[i * 2 + 1] = kHex[rndId[i] & 0x0Fu];
    }
    sid[32] = 0;

    DMutexLockGuard mg(g_musigLk);
    DInt32 slot = -1;
    for (DInt32 i = 0; i < kMaxMusig2Sessions; ++i)
    {
        if (!g_musigSessions[i].active)
        {
            slot = i;
            break;
        }
    }
    if (slot < 0)
    {
        // 按单调序号淘汰最旧槽位并安全清零 (而非每次覆盖槽位 0)
        slot = 0;
        DUInt64 minSeq = g_musigSessions[0].createdSeq;
        for (DInt32 i = 1; i < kMaxMusig2Sessions; ++i)
        {
            if (g_musigSessions[i].createdSeq < minSeq)
            {
                minSeq = g_musigSessions[i].createdSeq;
                slot = i;
            }
        }
        g_musigSessions[slot].secNonce.Wipe();
    }
    const DBool ok = DBtcMusig2::NonceGen(acc.privateKey, msg32, g_musigSessions[slot].secNonce, outPubNonce66);
    DSecureZero(acc.privateKey, sizeof(acc.privateKey));
    if (!ok)
    {
        g_musigSessions[slot].active = false;
        if (errOut) *errOut = "Failed to generate MuSig2 nonce";
        return false;
    }
    g_musigSessions[slot].active = true;
    g_musigSessions[slot].createdSeq = ++g_musigSeqCounter;
    DStdLib::memcpy(g_musigSessions[slot].sessionId, sid, 33);
    g_musigSessions[slot].walletId = walletId;
    g_musigSessions[slot].net = net;
    g_musigSessions[slot].changeBranch = changeBranch;
    g_musigSessions[slot].addressIndex = addressIndex;
    outSessionId = sid;
    return true;
}

DBool WBStore::PartialSignMusig2Session(const DStringA& sessionId, const DStringA& walletId,
                                        const DBtcMusig2KeyAgg& keyAgg, const DByte aggNonce66[66],
                                        const DByte msg32[32], DByte outPartialSig32[32], DStringA* errOut,
                                        DBtcNetwork net, DUInt32 changeBranch, DUInt32 addressIndex)
{
    if (sessionId.GetDataLength() != 32 || !aggNonce66 || !msg32 || !outPartialSig32) return false;
    DWeb3DerivedAccount acc;
    if (!DeriveBtcSlotNet(walletId, DBTC_SPEND_P2TR, changeBranch, addressIndex, net, acc, NULL, errOut)) return false;

    DMutexLockGuard mg(g_musigLk);
    DInt32 slot = -1;
    DCStr reqSid = sessionId.GetStr();
    for (DInt32 i = 0; i < kMaxMusig2Sessions; ++i)
    {
        if (!g_musigSessions[i].active) continue;
        DByte diff = 0;
        for (DInt32 c = 0; c < 32; ++c)
            diff |= (DByte)(g_musigSessions[i].sessionId[c] ^ reqSid[c]);
        if (diff == 0)
        {
            slot = i;
            break;
        }
    }
    if (slot < 0)
    {
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        if (errOut) *errOut = "MuSig2 nonce session does not exist or has already been consumed (nonce reuse forbidden)";
        return false;
    }
    if (g_musigSessions[slot].walletId != walletId || g_musigSessions[slot].net != net ||
        g_musigSessions[slot].changeBranch != changeBranch || g_musigSessions[slot].addressIndex != addressIndex)
    {
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        if (errOut) *errOut = "Security block: MuSig2 nonce session wallet/network does not match signing parameters";
        return false;
    }
    const DBool ok = DBtcMusig2::PartialSign(g_musigSessions[slot].secNonce, acc.privateKey, keyAgg, aggNonce66, msg32,
                                             outPartialSig32, errOut);
    DSecureZero(acc.privateKey, sizeof(acc.privateKey));
    // 无论成功或失败, 立即销毁槽位防复用
    g_musigSessions[slot].secNonce.Wipe();
    g_musigSessions[slot].active = false;
    g_musigSessions[slot].createdSeq = 0;
    g_musigSessions[slot].walletId.Empty();
    DStdLib::memset(g_musigSessions[slot].sessionId, 0, sizeof(g_musigSessions[slot].sessionId));
    return ok;
}

DStringA WBStore::CreateBtcWatchOnlyWallet(const DStringA& walletName, DCStr descOrExtKey, DBtcNetwork fallbackNet,
                                           WBWallet* outWallet, DStringA* errOut)
{
    if (errOut) errOut->Empty();
    DBtcSingleDescriptor sdesc;
    if (!DBtcDescriptor::Parse(descOrExtKey, fallbackNet, sdesc, errOut)) return DStringA();

    DStringA firstAddr;
    if (!DBtcDescriptor::DeriveAddress(sdesc, 0U, 0U, firstAddr))
    {
        if (errOut) *errOut = "Failed to derive first address from watch-only descriptor";
        return DStringA();
    }

    DStringA canonDesc = DBtcDescriptor::Format(sdesc, 2, true);
    if (canonDesc.IsEmpty())
    {
        if (errOut) *errOut = "Failed to format single-sig descriptor";
        return DStringA();
    }

    WBWallet w;
    w.name = walletName.IsEmpty() ? DStringA("BTC Watch-Only Wallet") : walletName;
    w.btcAddress = firstAddr;
    if (sdesc.spendKind == DBTC_SPEND_P2TR) w.btcTaprootAddress = firstAddr;
    w.btcDefaultAddrKind = (DInt32)sdesc.spendKind;
    w.btcPreferTaproot = (sdesc.spendKind == DBTC_SPEND_P2TR);
    w.btcIsWatchOnly = true;
    w.btcSingleDescriptor = canonDesc;
    w.btcWatchOnlyKind = (DInt32)sdesc.spendKind;
    w.btcWatchOnlyTestnet = DBtcAddress::IsTestNetwork(sdesc.network);
    w.btcReceiveIndex = 0;
    w.btcChangeIndex = 0;
    w.btcAutoRotateChange = true;
    w.schemaVersion = 2;

    DStringA wid = Upsert(w, DStringA(""));  // 纯观察钱包：零私钥、零密文落盘
    if (wid.IsEmpty())
    {
        if (errOut) *errOut = "Failed to save watch-only wallet profile";
        return DStringA();
    }
    w.id = wid;
    if (outWallet) *outWallet = w;
    return wid;
}

DBool WBStore::ExportWalletSingleDescriptor(const DStringA& walletId, DBtcInputSpendKind spendKind, DBtcNetwork net,
                                            DBtcSingleDescriptor& outDesc, DStringA* errOut)
{
    outDesc = DBtcSingleDescriptor();
    if (errOut) errOut->Empty();
    WBWallet w;
    if (!GetById(walletId, &w))
    {
        if (errOut) *errOut = "Wallet not found";
        return false;
    }
    if (w.btcIsMultisig)
    {
        if (errOut) *errOut = "Multisig wallets must use BIP-380 wsh(sortedmulti) descriptors";
        return false;
    }
    if (w.btcIsWatchOnly && !w.btcSingleDescriptor.IsEmpty())
    {
        if (!DBtcDescriptor::Parse(w.btcSingleDescriptor.GetStr(), net, outDesc, errOut)) return false;
        // 同步网络前缀 (如在 Testnet3 / Testnet4 / Signet / Regtest 间切换)
        if (DBtcAddress::IsTestNetwork(outDesc.network) && DBtcAddress::IsTestNetwork(net)) outDesc.network = net;
        return true;
    }

    DStringA sec = LoadSecret(walletId);
    if (sec.IsEmpty())
    {
        if (errOut) *errOut = "Wallet is locked or has no mnemonic secret";
        return false;
    }
    DByte seed64[64];
    DBool isHd = false;
    const DBool hasSeed = _ExtractMasterSeedFromStoredSecret(sec, seed64, &isHd);
    sec.Zero();
    sec.Empty();
    if (!hasSeed || !isHd)
    {
        DSecureZero(seed64, sizeof(seed64));
        if (errOut) *errOut = "Single-key imported wallet does not support BIP-32/380 extended public key descriptors";
        return false;
    }
    const DUInt32 acct = (w.accountIndex >= 0) ? (DUInt32)w.accountIndex : 0U;
    const DBool ok = DBtcDescriptor::ExportFromSeed(seed64, spendKind, acct, net, outDesc, errOut);
    DSecureZero(seed64, sizeof(seed64));
    return ok;
}

DBool WBStore::DeriveBtcSlotNet(const DStringA& walletId, DBtcInputSpendKind spendKind, DUInt32 changeBranch,
                                DUInt32 addressIndex, DBtcNetwork net, DWeb3DerivedAccount& outAccount, DBool* outIsHd,
                                DStringA* errOut)
{
    outAccount = DWeb3DerivedAccount();
    if (outIsHd) *outIsHd = false;
    WBWallet w;
    if (!GetById(walletId, &w))
    {
        if (errOut) *errOut = "Wallet not found";
        return false;
    }
    if (w.btcIsWatchOnly && !w.btcSingleDescriptor.IsEmpty())
    {
        DBtcSingleDescriptor sdesc;
        if (!ExportWalletSingleDescriptor(walletId, spendKind, net, sdesc, errOut)) return false;
        if (!DBtcDescriptor::DeriveAddress(sdesc, changeBranch, addressIndex, outAccount.address)) return false;
        DChar pbuf[96];
        if (!sdesc.originPath.IsEmpty())
            DStdLib::snprintf(pbuf, (DInt32)sizeof(pbuf), "m/%s/%u/%u", sdesc.originPath.GetStr(), changeBranch,
                              addressIndex);
        else
            DStdLib::snprintf(pbuf, (DInt32)sizeof(pbuf), "xpub/%u/%u", changeBranch, addressIndex);
        outAccount.derivationPath = pbuf;
        if (outIsHd) *outIsHd = true;
        return true;
    }

    const DBool isTest = DBtcAddress::IsTestNetwork(net);
    if (!DeriveBtcSlotByKind(walletId, spendKind, changeBranch, addressIndex, isTest, outAccount, outIsHd, errOut))
        return false;

    // Regtest 需要 bcrt1... HRP 重编码 (私钥不变)
    if (net == DBTC_NET_REGTEST && (spendKind == DBTC_SPEND_P2WPKH || spendKind == DBTC_SPEND_P2TR))
    {
        if (spendKind == DBTC_SPEND_P2TR)
        {
            DByte twkSk[32], twkX[32];
            if (DBtcTx::DeriveTaprootOutputKey(outAccount.privateKey, twkSk, twkX, NULL))
                outAccount.address = DBtcAddress::ToBech32mP2TRNet(twkX, net);
            DSecureZero(twkSk, sizeof(twkSk));
        }
        else
        {
            DByte h160[20];
            if (DBtcAddress::PubKeyHashFromPrivateKey(outAccount.privateKey, h160))
                outAccount.address = DBtcAddress::ToBech32P2WPKHNet(h160, net);
            DSecureZero(h160, sizeof(h160));
        }
    }
    return !outAccount.address.IsEmpty();
}

DBool WBStore::SignBtcMessageWithWallet(const DStringA& walletId, DBtcInputSpendKind spendKind, DUInt32 changeBranch,
                                        DUInt32 addressIndex, DBool useBip322, DCStr message, DStringA& outSigBase64,
                                        DStringA* errOut, DBtcNetwork net)
{
    outSigBase64.Empty();
    WBWallet w;
    if (!GetById(walletId, &w))
    {
        if (errOut) *errOut = "Wallet not found";
        return false;
    }
    if (w.btcIsWatchOnly || w.btcIsMultisig || w.btcIsMiniscript)
    {
        if (errOut) *errOut = "Watch-only, multisig, or Miniscript policy wallets do not hold a single-sig private key to sign messages directly";
        return false;
    }
    DWeb3DerivedAccount acc;
    if (!DeriveBtcSlotNet(walletId, spendKind, changeBranch, addressIndex, net, acc, NULL, errOut)) return false;
    const DBool ok = useBip322
                         ? DBtcTools::SignMessageBip322Simple(acc.privateKey, spendKind, message, outSigBase64, errOut)
                         : DBtcTools::SignMessageBip137(acc.privateKey, spendKind, message, outSigBase64, errOut);
    DSecureZero(acc.privateKey, sizeof(acc.privateKey));
    return ok;
}


DBool WBStore::DeriveWalletSilentPayment(const DStringA& walletId, DBtcNetwork network,
                                         DBtcSilentPaymentIdentity& outId, DStringA* errOut)
{
    outId.WipeSecrets();
    outId.spAddress.Empty();
    if (errOut) errOut->Empty();
    WBWallet w;
    if (!GetById(walletId, &w) || w.btcIsMultisig || w.btcIsWatchOnly || w.btcIsMiniscript)
    {
        if (errOut) *errOut = "BIP-352 Silent Payment addresses must be derived from a local HD mnemonic wallet";
        return false;
    }
    if (IsLocalVaultLocked())
    {
        if (errOut) *errOut = "Local vault is locked; please unlock first";
        return false;
    }
    DStringA sec = LoadSecret(walletId);
    if (sec.IsEmpty())
    {
        if (errOut) *errOut = "Failed to read wallet secret";
        return false;
    }
    DByte seed64[64];
    DBool isHd = false;
    const DBool haveSeed = _ExtractMasterSeedFromStoredSecret(sec, seed64, &isHd);
    sec.Zero();
    sec.Empty();
    if (!haveSeed || !isHd)
    {
        DSecureZero(seed64, sizeof(seed64));
        if (errOut) *errOut = "Only HD mnemonic wallets support BIP-352 Silent Payments (m/352')";
        return false;
    }
    const DUInt32 acct = (DUInt32)(w.accountIndex >= 0 ? w.accountIndex : 0);
    const DBool ok = DBtcPrivacy::DeriveSilentPaymentIdentity(seed64, acct, network, outId, errOut);
    DSecureZero(seed64, sizeof(seed64));
    return ok;
}

DBool WBStore::SignWalletSilentPaymentSpend(const DStringA& walletId, DBtcNetwork network, const DBtcUtxo* utxos,
                                            const DByte (*tweakScalars32)[32], DInt32 utxoCount,
                                            DCStr expectedOutputAddr, DCStr toAddress, DUInt64 amountSats,
                                            DCStr changeAddress, DUInt64 feeSats, DUInt32 lockTime, DBtcSignedTx& outTx,
                                            DStringA* derivedSpInputAddrOut, DStringA* errOut)
{
    outTx = DBtcSignedTx();
    if (derivedSpInputAddrOut) derivedSpInputAddrOut->Empty();
    if (errOut) errOut->Empty();
    WBWallet w;
    if (!GetById(walletId, &w) || w.btcIsMultisig || w.btcIsWatchOnly || w.btcIsMiniscript)
    {
        if (errOut) *errOut = "BIP-352 Silent Payment spending is only supported for local HD mnemonic wallets";
        return false;
    }
    if (IsLocalVaultLocked())
    {
        if (errOut) *errOut = "Local vault is locked; please unlock first";
        return false;
    }
    if (!utxos || !tweakScalars32 || utxoCount <= 0 || utxoCount > DBTC_MAX_INPUTS)
    {
        if (errOut) *errOut = "Invalid Silent Payment UTXO parameters";
        return false;
    }
    DStringA sec = LoadSecret(walletId);
    if (sec.IsEmpty())
    {
        if (errOut) *errOut = "Failed to read wallet secret";
        return false;
    }
    DByte seed64[64];
    DBool isHd = false;
    const DBool haveSeed = _ExtractMasterSeedFromStoredSecret(sec, seed64, &isHd);
    sec.Zero();
    sec.Empty();
    if (!haveSeed || !isHd)
    {
        DSecureZero(seed64, sizeof(seed64));
        if (errOut) *errOut = "Only HD mnemonic wallets support BIP-352 Silent Payment spending (m/352')";
        return false;
    }
    const DUInt32 acct = (DUInt32)(w.accountIndex >= 0 ? w.accountIndex : 0);

    // 派生首输入对应 Taproot 地址用于界面展示与可选防错校验
    DByte tmpSk[32], tmpXOnly[32];
    if (!DBtcPrivacy::DeriveSilentPaymentSpendKey(seed64, acct, network, tweakScalars32[0], tmpSk, tmpXOnly, errOut))
    {
        DSecureZero(tmpSk, sizeof(tmpSk));
        DSecureZero(seed64, sizeof(seed64));
        return false;
    }
    DSecureZero(tmpSk, sizeof(tmpSk));
    DStringA derivedAddr = DBtcAddress::ToBech32mP2TRNet(tmpXOnly, network);
    if (derivedSpInputAddrOut) *derivedSpInputAddrOut = derivedAddr;
    if (expectedOutputAddr && expectedOutputAddr[0])
    {
        DStringA expClean(expectedOutputAddr);
        expClean.Trim();
        expClean.MakeLower();
        DStringA drvLower(derivedAddr);
        drvLower.MakeLower();
        if (expClean != drvLower)
        {
            DSecureZero(seed64, sizeof(seed64));
            if (errOut) *errOut = "Tweak scalar or wallet does not match the scanned Silent Payment Taproot address";
            return false;
        }
    }

    const DBool ok =
        DBtcPrivacy::BuildAndSignSilentPaymentSpend(seed64, acct, network, utxos, tweakScalars32, utxoCount, toAddress,
                                                    amountSats, changeAddress, feeSats, lockTime, outTx, errOut);
    DSecureZero(seed64, sizeof(seed64));
    return ok;
}


static DBool _ParseHex32StrictStore(DCStr hex, DByte out[32])
{
    if (!hex) return false;
    DStringA h(hex);
    h.Trim();
    if (h.GetDataLength() != 64u) return false;
    DCStr s = h.GetStr();
    for (DInt32 i = 0; i < 32; ++i)
    {
        auto hv = [](char c) -> DInt32
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        const DInt32 hi = hv(s[i * 2]);
        const DInt32 lo = hv(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (DByte)((hi << 4) | lo);
    }
    return true;
}

static DInt32 _ParseTapLeafLines(DCStr leafLines, DStringA outLabels[DBTC_TAPSCRIPT_MAX_LEAVES],
                                 DStringA outExprs[DBTC_TAPSCRIPT_MAX_LEAVES])
{
    if (!leafLines || !leafLines[0]) return 0;
    DInt32 cnt = 0;
    DCStr p = leafLines;
    while (*p != 0 && cnt < DBTC_TAPSCRIPT_MAX_LEAVES)
    {
        DCStr nl = p;
        while (*nl != 0 && *nl != '\n' && *nl != '\r')
            ++nl;
        DStringA line(p, (DUInt32)(nl - p));
        line.Trim();
        if (!line.IsEmpty())
        {
            const DInt32 bar = line.Find('|');
            if (bar > 0)
            {
                DStringA lb = line.Left(bar);
                DStringA ex = line.Mid(bar + 1, line.GetDataLength() - bar - 1);
                lb.Trim();
                ex.Trim();
                if (!ex.IsEmpty())
                {
                    outLabels[cnt] = lb.IsEmpty() ? DStringA("TapLeaf") : lb;
                    outExprs[cnt] = ex;
                    ++cnt;
                }
            }
            else
            {
                DChar defLbl[32];
                DStdLib::snprintf(defLbl, (DInt32)sizeof(defLbl), "Leaf #%d", cnt + 1);
                outLabels[cnt] = defLbl;
                outExprs[cnt] = line;
                ++cnt;
            }
        }
        p = nl;
        while (*p == '\n' || *p == '\r')
            ++p;
    }
    return cnt;
}

DStringA WBStore::CreateBtcMiniscriptWallet(const DStringA& walletName, DBool isTapscript, DCStr policyOrLeafLines,
                                            DCStr internalXOnlyHex, DBtcNetwork net, WBWallet* outWallet,
                                            DStringA* errOut)
{
    if (errOut) errOut->Empty();
    if (walletName.IsEmpty() || !policyOrLeafLines || !policyOrLeafLines[0])
    {
        if (errOut) *errOut = "Policy wallet name and Miniscript/Tapscript expression cannot be empty";
        return DStringA();
    }

    WBWallet w;
    w.name = walletName;
    w.btcIsMiniscript = true;
    w.btcMiniscriptIsTapscript = isTapscript;
    w.btcMiniscriptTestnet = DBtcAddress::IsTestNetwork(net);

    if (isTapscript)
    {
        DByte intX[32];
        if (!_ParseHex32StrictStore(internalXOnlyHex, intX))
        {
            if (errOut) *errOut = "Tapscript internal X-only public key must be 64 hex characters";
            return DStringA();
        }
        DStringA labels[DBTC_TAPSCRIPT_MAX_LEAVES];
        DStringA exprs[DBTC_TAPSCRIPT_MAX_LEAVES];
        const DInt32 leafCnt = _ParseTapLeafLines(policyOrLeafLines, labels, exprs);
        if (leafCnt <= 0)
        {
            if (errOut) *errOut = "Provide at least 1 valid Tapscript leaf expression";
            return DStringA();
        }
        DBtcTapscriptTree* tree = ::new (DNewNothrow) DBtcTapscriptTree();
        if (!tree)
        {
            if (errOut) *errOut = "Out of memory";
            return DStringA();
        }
        const DBool ok = DBtcMiniscript::BuildTapscriptTree(intX, exprs, labels, leafCnt, net, *tree, errOut);
        if (!ok || tree->taprootAddress.IsEmpty())
        {
            delete tree;
            return DStringA();
        }
        w.btcTaprootAddress = tree->taprootAddress;
        w.btcAddress = tree->taprootAddress;
        w.btcPreferTaproot = true;
        w.btcTapscriptInternalKey = DStringA(internalXOnlyHex);
        w.btcTapscriptInternalKey.Trim();
        DStringA normLines;
        for (DInt32 i = 0; i < tree->leafCount; ++i)
        {
            if (i > 0) normLines.Append("\n");
            normLines.Append(tree->leaves[i].label);
            normLines.Append("|");
            normLines.Append(tree->leaves[i].miniscriptExpr);
        }
        w.btcTapscriptLeafLines = normLines;
        DChar sumBuf[96];
        DStdLib::snprintf(sumBuf, (DInt32)sizeof(sumBuf), "Tapscript Tree (%d leaves) root=%s", tree->leafCount,
                          tree->merkleRootHex.Left(12).GetStr());
        w.btcMiniscriptPolicy = sumBuf;
        delete tree;
    }
    else
    {
        DBtcMiniscriptResult mr;
        if (!DBtcMiniscript::Compile(policyOrLeafLines, false, net, mr, errOut) || mr.p2wshAddress.IsEmpty())
        {
            return DStringA();
        }
        w.btcAddress = mr.p2wshAddress;
        w.btcPreferTaproot = false;
        w.btcMiniscriptPolicy = mr.normalizedExpr;
    }

    DStringA id = Upsert(w, DStringA(), NULL);
    if (id.IsEmpty())
    {
        if (errOut) *errOut = "Failed to save Miniscript/Tapscript policy wallet";
        return DStringA();
    }
    w.id = id;
    if (outWallet) *outWallet = w;
    return id;
}

DBool WBStore::RebuildWalletTapscriptTree(const DStringA& walletId, DBtcTapscriptTree& outTree, DStringA* errOut)
{
    outTree = DBtcTapscriptTree();
    if (errOut) errOut->Empty();
    WBWallet w;
    if (!GetById(walletId, &w) || !w.btcIsMiniscript || !w.btcMiniscriptIsTapscript)
    {
        if (errOut) *errOut = "Target wallet is not a first-class Tapscript policy wallet";
        return false;
    }
    DByte intX[32];
    if (!_ParseHex32StrictStore(w.btcTapscriptInternalKey.GetStr(), intX))
    {
        if (errOut) *errOut = "Stored internal Taproot public key is invalid";
        return false;
    }
    DStringA labels[DBTC_TAPSCRIPT_MAX_LEAVES];
    DStringA exprs[DBTC_TAPSCRIPT_MAX_LEAVES];
    const DInt32 cnt = _ParseTapLeafLines(w.btcTapscriptLeafLines.GetStr(), labels, exprs);
    if (cnt <= 0)
    {
        if (errOut) *errOut = "Stored Tapscript leaf configuration is empty";
        return false;
    }
    const DBtcNetwork net = w.btcAddress.StartsWith("bcrt1")
                                ? DBTC_NET_REGTEST
                                : (w.btcMiniscriptTestnet ? DBTC_NET_TESTNET3 : DBTC_NET_MAINNET);
    return DBtcMiniscript::BuildTapscriptTree(intX, exprs, labels, cnt, net, outTree, errOut);
}

DBool WBStore::SetWalletDefaultAddrKind(const DStringA& walletId, DInt32 addrKind)
{
    if (walletId.IsEmpty() || addrKind < 0 || addrKind > 3) return false;
    DMutexLockGuard g(g_lk);
    Init();
    if (!g_writable) return false;
    for (DInt32 i = 0; i < g_n; ++i)
    {
        if (g_wallets[i].id == walletId)
        {
            const DInt32 prevKind = g_wallets[i].btcDefaultAddrKind;
            const DBool prevPref = g_wallets[i].btcPreferTaproot;
            g_wallets[i].btcDefaultAddrKind = addrKind;
            g_wallets[i].btcPreferTaproot = (addrKind == 1);
            if (!_Save())
            {
                g_wallets[i].btcDefaultAddrKind = prevKind;
                g_wallets[i].btcPreferTaproot = prevPref;
                return false;
            }
            return true;
        }
    }
    return false;
}

static DBool _IsHex64Store(DCStr s)
{
    if (!s) return false;
    for (DInt32 i = 0; i < 64; ++i)
    {
        const char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    }
    return s[64] == '\0';
}

DBool WBStore::SaveWalletLedgerHmac(const DStringA& walletId, DCStr ledgerWalletIdHex, DCStr ledgerHmacHex)
{
    if (walletId.IsEmpty() || !ledgerWalletIdHex || !ledgerHmacHex) return false;
    DStringA widClean(ledgerWalletIdHex), hmacClean(ledgerHmacHex);
    widClean.Trim();
    hmacClean.Trim();
    if (!_IsHex64Store(widClean.GetStr()) || !_IsHex64Store(hmacClean.GetStr())) return false;
    DMutexLockGuard g(g_lk);
    Init();
    if (!g_writable) return false;
    for (DInt32 i = 0; i < g_n; ++i)
    {
        if (g_wallets[i].id == walletId)
        {
            const DStringA prevWid = g_wallets[i].btcLedgerWalletIdHex;
            const DStringA prevHmac = g_wallets[i].btcLedgerHmacHex;
            g_wallets[i].btcLedgerWalletIdHex = widClean;
            g_wallets[i].btcLedgerHmacHex = hmacClean;
            if (!_Save())
            {
                g_wallets[i].btcLedgerWalletIdHex = prevWid;
                g_wallets[i].btcLedgerHmacHex = prevHmac;
                return false;
            }
            return true;
        }
    }
    return false;
}

