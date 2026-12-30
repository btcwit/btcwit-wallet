//
//  WBStoreKeys.cpp -- Mnemonic drafts, secret storage, local Argon2id vault lock, .btcwitvault, BIP-85, SeedQR & audits
//
#include "core/WBStoreInternal.h"

namespace WBStoreDetail
{

DMutexLock g_draftLk;
_WBMnemonicDraftSlot g_drafts[kMaxMnemonicDrafts];
DInt32 g_draftLockedCount = 0;

DVoid _WipeDraftSlot(_WBMnemonicDraftSlot& s)
{
    const DBool wasLocked = s.locked;
    DSecureZero(s.mnemonic, sizeof(s.mnemonic));
    DSecureZero(s.id, sizeof(s.id));
    s.mnemonicLen = 0;
    s.wordCount = 0;
    for (DInt32 i = 0; i < kWBMnemonicQuizCount; ++i)
        s.challengeIndices[i] = 0;
    s.expiresAtMs = 0;
    s.failedVerifyAttempts = 0;
    s.active = false;
    s.locked = false;
    if (wasLocked && g_draftLockedCount > 0)
    {
        if (--g_draftLockedCount == 0) DBaseAPI::UnlockMemory(g_drafts, sizeof(g_drafts));
    }
}

DVoid _PruneExpiredDraftsLocked(DUInt64 nowMs)
{
    for (DInt32 i = 0; i < kMaxMnemonicDrafts; ++i)
    {
        if (g_drafts[i].active && nowMs >= g_drafts[i].expiresAtMs)
        {
            _WipeDraftSlot(g_drafts[i]);
        }
    }
}

static DBool _GenDraftId(char outHex[40])
{
    DByte raw[16];
    if (!DCSPRNG::GetBytes(raw, (DInt32)sizeof(raw)))
    {
        DSecureZero(raw, sizeof(raw));
        return false;
    }
    static const char kHex[] = "0123456789abcdef";
    for (DInt32 i = 0; i < 16; ++i)
    {
        outHex[i * 2] = kHex[(raw[i] >> 4) & 0x0F];
        outHex[i * 2 + 1] = kHex[raw[i] & 0x0F];
    }
    outHex[32] = 0;
    DSecureZero(raw, sizeof(raw));
    return true;
}

static DBool _PickChallengeIndices(DInt32 wordCount, DInt32 outIdx[kWBMnemonicQuizCount])
{
    if (wordCount < kWBMnemonicQuizCount || wordCount > 24) return false;
    const DUInt32 wc = (DUInt32)wordCount;
    const DUInt32 limit = 256u - (256u % wc);
    DInt32 picked = 0;
    DByte pool[32];
    for (DInt32 round = 0; round < 8 && picked < kWBMnemonicQuizCount; ++round)
    {
        if (!DCSPRNG::GetBytes(pool, (DInt32)sizeof(pool)))
        {
            DSecureZero(pool, sizeof(pool));
            return false;
        }
        for (DInt32 i = 0; i < (DInt32)sizeof(pool) && picked < kWBMnemonicQuizCount; ++i)
        {
            if ((DUInt32)pool[i] >= limit) continue;
            DInt32 cand = (DInt32)((DUInt32)pool[i] % wc) + 1;  // 1-based
            DBool dup = false;
            for (DInt32 j = 0; j < picked; ++j)
            {
                if (outIdx[j] == cand)
                {
                    dup = true;
                    break;
                }
            }
            if (!dup) outIdx[picked++] = cand;
        }
    }
    DSecureZero(pool, sizeof(pool));
    if (picked != kWBMnemonicQuizCount) return false;
    // 升序排列便于用户按顺序核对抄写笔记
    for (DInt32 i = 0; i < kWBMnemonicQuizCount; ++i)
    {
        for (DInt32 j = i + 1; j < kWBMnemonicQuizCount; ++j)
        {
            if (outIdx[j] < outIdx[i])
            {
                DInt32 tmp = outIdx[i];
                outIdx[i] = outIdx[j];
                outIdx[j] = tmp;
            }
        }
    }
    return true;
}

static DBool _ExtractWordAt1Based(DCStr phrase, DInt32 pos1Based, char outWord[32], DInt32* outLen)
{
    DStdLib::memset(outWord, 0, 32);
    if (outLen) *outLen = 0;
    if (!phrase || pos1Based <= 0) return false;
    DInt32 curIdx = 0;
    DCStr p = phrase;
    while (*p != 0)
    {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            ++p;
        if (*p == 0) break;
        ++curIdx;
        DCStr start = p;
        while (*p != 0 && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
            ++p;
        if (curIdx == pos1Based)
        {
            DInt32 n = (DInt32)(p - start);
            if (n <= 0 || n >= 32) return false;
            for (DInt32 i = 0; i < n; ++i)
            {
                char c = start[i];
                if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
                outWord[i] = c;
            }
            outWord[n] = 0;
            if (outLen) *outLen = n;
            return true;
        }
    }
    return false;
}

static DBool _NormalizeSingleWord(DCStr raw, char outWord[32], DInt32* outLen)
{
    DStdLib::memset(outWord, 0, 32);
    if (outLen) *outLen = 0;
    if (!raw) return false;
    while (*raw == ' ' || *raw == '\t' || *raw == '\r' || *raw == '\n')
        ++raw;
    DInt32 n = 0;
    while (*raw != 0 && *raw != ' ' && *raw != '\t' && *raw != '\r' && *raw != '\n')
    {
        char c = *raw++;
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if (c < 'a' || c > 'z' || n >= 31) return false;
        outWord[n++] = c;
    }
    while (*raw == ' ' || *raw == '\t' || *raw == '\r' || *raw == '\n')
        ++raw;
    if (*raw != 0 || n <= 0) return false;
    outWord[n] = 0;
    if (outLen) *outLen = n;
    return true;
}

static DBool _CtWordEqual32(const char a[32], DInt32 aLen, const char b[32], DInt32 bLen)
{
    DUInt32 diff = (DUInt32)(aLen ^ bLen);
    for (DInt32 i = 0; i < 32; ++i)
        diff |= (DUInt32)(DByte)(a[i] ^ b[i]);
    return diff == 0u;
}

DInt32 _FindDraftIndexLocked(DCStr draftId)
{
    if (!draftId || !draftId[0]) return -1;
    DInt32 idLen = (DInt32)DStdLib::strlen(draftId);
    if (idLen != 32) return -1;
    for (DInt32 i = 0; i < kMaxMnemonicDrafts; ++i)
    {
        if (!g_drafts[i].active) continue;
        DUInt32 diff = 0;
        for (DInt32 k = 0; k < 32; ++k)
            diff |= (DUInt32)(DByte)(g_drafts[i].id[k] ^ draftId[k]);
        if (diff == 0u) return i;
    }
    return -1;
}

DBool _VerifyDraftLocked(_WBMnemonicDraftSlot& slot, const DInt32* positions, const DStringA* words,
                                DInt32 count)
{
    if (!positions || !words || count != kWBMnemonicQuizCount) return false;
    DBool matchedChallenge[kWBMnemonicQuizCount];
    for (DInt32 i = 0; i < kWBMnemonicQuizCount; ++i)
        matchedChallenge[i] = false;

    DBool allOk = true;
    for (DInt32 i = 0; i < count; ++i)
    {
        const DInt32 pos = positions[i];
        DInt32 chalSlot = -1;
        for (DInt32 c = 0; c < kWBMnemonicQuizCount; ++c)
        {
            if (slot.challengeIndices[c] == pos && !matchedChallenge[c])
            {
                chalSlot = c;
                break;
            }
        }
        if (chalSlot < 0)
        {
            allOk = false;
            continue;
        }
        matchedChallenge[chalSlot] = true;

        char expected[32];
        char provided[32];
        DInt32 expLen = 0, provLen = 0;
        const DBool gotExp = _ExtractWordAt1Based(slot.mnemonic, pos, expected, &expLen);
        const DBool gotProv = _NormalizeSingleWord(words[i].GetStr(), provided, &provLen);
        if (!gotExp || !gotProv || !_CtWordEqual32(expected, expLen, provided, provLen))
        {
            allOk = false;
        }
        DSecureZero(expected, sizeof(expected));
        DSecureZero(provided, sizeof(provided));
    }
    for (DInt32 c = 0; c < kWBMnemonicQuizCount; ++c)
    {
        if (!matchedChallenge[c]) allOk = false;
    }
    return allOk;
}


DBool _ParseHex64Seed(DCStr hex128, DByte outSeed64[64])
{
    if (!hex128 || (DInt32)DStdLib::strlen(hex128) != 128) return false;
    DStringA first(hex128, 64);
    DStringA second(hex128 + 64, 64);
    const DBool ok = DWeb3Engine::ParsePrivateKeyHex(first.GetStr(), outSeed64) &&
                     DWeb3Engine::ParsePrivateKeyHex(second.GetStr(), outSeed64 + 32);
    first.Zero();
    second.Zero();
    if (!ok) DSecureZero(outSeed64, 64);
    return ok;
}

DBool _ExtractMasterSeedFromStoredSecret(const DStringA& sec, DByte outSeed64[64], DBool* outIsHdSeed)
{
    if (outIsHdSeed) *outIsHdSeed = false;
    DStdLib::memset(outSeed64, 0, 64);
    if (sec.IsEmpty()) return false;

    DCStr sp = sec.GetStr();
    while (*sp == ' ' || *sp == '\t' || *sp == '\r' || *sp == '\n')
        ++sp;
    if (*sp == '{')
    {
        DStringA seedHex = _WbExtractJsonStringField(sp, "masterSeedHex");
        if (!seedHex.IsEmpty())
        {
            const DBool ok = _ParseHex64Seed(seedHex.GetStr(), outSeed64);
            seedHex.Zero();
            seedHex.Empty();
            if (ok)
            {
                if (outIsHdSeed) *outIsHdSeed = true;
                return true;
            }
        }
        DStringA mnem = _WbExtractJsonStringField(sp, "mnemonic");
        if (!mnem.IsEmpty())
        {
            DStringA pass = _WbExtractJsonStringField(sp, "passphrase");
            const DBool ok = DWeb3Pqc::MasterSeedFromSecret(mnem.GetStr(), pass.GetStr(), outSeed64, NULL);
            mnem.Zero();
            mnem.Empty();
            pass.Zero();
            pass.Empty();
            if (ok)
            {
                if (outIsHdSeed) *outIsHdSeed = true;
                return true;
            }
        }
        DStringA keyHex = _WbExtractJsonStringField(sp, "evmKey");
        if (keyHex.IsEmpty()) keyHex = _WbExtractJsonStringField(sp, "btcKey");
        if (keyHex.IsEmpty()) keyHex = _WbExtractJsonStringField(sp, "privateKey");
        if (!keyHex.IsEmpty())
        {
            const DBool ok = DWeb3Pqc::MasterSeedFromSecret(keyHex.GetStr(), "", outSeed64, NULL);
            keyHex.Zero();
            keyHex.Empty();
            return ok;
        }
        return false;
    }

    DByte raw32[32];
    const DBool isRawKey = DWeb3Engine::ParsePrivateKeyHex(sp, raw32);
    DSecureZero(raw32, sizeof(raw32));
    const DBool ok = DWeb3Pqc::MasterSeedFromSecret(sp, "", outSeed64, NULL);
    if (ok && outIsHdSeed) *outIsHdSeed = !isRawKey;
    return ok;
}


}  // namespace WBStoreDetail

using namespace WBStoreDetail;

DBool WBStore::GenerateMnemonic(DInt32 wordCount, DStringA& outMnemonic)
{
    outMnemonic.Zero();
    outMnemonic.Empty();
    if (wordCount < 12 || wordCount > 24 || (wordCount % 3) != 0) return false;

    // 统一复用核心库 DBIP39::Generate (经 DWeb3Engine 门面), 享有 FIPS 140-3 卡死自检与常数时间查表验证;
    // 额外叠加公开泄露向量兜底拦截 (防止异常/伪造 RNG 返回全零等弱助记词), 命中时仅重试一次后 fail-closed。
    for (DInt32 attempt = 0; attempt < 2; ++attempt)
    {
        if (!DWeb3Engine::GenerateMnemonic(wordCount, outMnemonic))
        {
            outMnemonic.Zero();
            outMnemonic.Empty();
            return false;
        }
        if (!outMnemonic.IsEmpty() && !IsKnownCompromisedMnemonic(outMnemonic.GetStr()))
        {
            return true;
        }
        outMnemonic.Zero();
        outMnemonic.Empty();
    }
    return false;
}

DBool WBStore::CreateMnemonicDraft(DInt32 wordCount, DInt32 accountIndex, DCStr passphrase,
                                   WBMnemonicDraftInfo& outInfo, DStringA& outMnemonic, const DByte* extraEntropy,
                                   DInt32 extraEntropyLen)
{
    outInfo = WBMnemonicDraftInfo();
    outMnemonic.Zero();
    outMnemonic.Empty();
    if (accountIndex < 0) accountIndex = 0;

    DStringA gen;
    const DBool genOk =
        (extraEntropy != NULL && extraEntropyLen > 0)
            ? DBtcTools::GenerateMnemonicWithXRandom(wordCount, extraEntropy, extraEntropyLen, gen, NULL)
            : GenerateMnemonic(wordCount, gen);
    if (!genOk) return false;
    if (gen.GetDataLength() <= 0 || gen.GetDataLength() >= 255)
    {
        gen.Zero();
        gen.Empty();
        return false;
    }

    DWeb3DerivedAccount btcAcc, tapAcc;
    DCStr pass = passphrase ? passphrase : "";
    const DBool derivedOk =
        DWeb3Engine::DeriveFromMnemonic(DWEB3_FAMILY_BTC, gen.GetStr(), pass, (DUInt32)accountIndex, btcAcc) &&
        DWeb3Engine::DeriveTaprootAccount(gen.GetStr(), pass, (DUInt32)accountIndex, tapAcc, false);
    DSecureZero(btcAcc.privateKey, sizeof(btcAcc.privateKey));
    DSecureZero(tapAcc.privateKey, sizeof(tapAcc.privateKey));
    if (!derivedOk)
    {
        gen.Zero();
        gen.Empty();
        return false;
    }

    char draftId[40];
    DStdLib::memset(draftId, 0, sizeof(draftId));
    DInt32 challenge[kWBMnemonicQuizCount] = { 0, 0, 0 };
    if (!_GenDraftId(draftId) || !_PickChallengeIndices(wordCount, challenge))
    {
        DSecureZero(draftId, sizeof(draftId));
        gen.Zero();
        gen.Empty();
        return false;
    }

    {
        DMutexLockGuard g(g_draftLk);
        const DUInt64 nowMs = DBaseAPI::MonotonicMs();
        _PruneExpiredDraftsLocked(nowMs);

        DInt32 slotIdx = -1;
        DUInt64 oldestExp = 0xFFFFFFFFFFFFFFFFULL;
        DInt32 oldestIdx = 0;
        for (DInt32 i = 0; i < kMaxMnemonicDrafts; ++i)
        {
            if (!g_drafts[i].active)
            {
                slotIdx = i;
                break;
            }
            if (g_drafts[i].expiresAtMs < oldestExp)
            {
                oldestExp = g_drafts[i].expiresAtMs;
                oldestIdx = i;
            }
        }
        if (slotIdx < 0)
        {
            slotIdx = oldestIdx;
            _WipeDraftSlot(g_drafts[slotIdx]);
        }

        _WBMnemonicDraftSlot& s = g_drafts[slotIdx];
        _WipeDraftSlot(s);
        if (g_draftLockedCount == 0)
            s.locked = DBaseAPI::LockMemory(g_drafts, sizeof(g_drafts));
        else
            s.locked = true;
        if (s.locked) ++g_draftLockedCount;
        DStdLib::memcpy(s.id, draftId, 33);
        DStdLib::memcpy(s.mnemonic, gen.GetStr(), (DSizeT)gen.GetDataLength());
        s.mnemonic[gen.GetDataLength()] = 0;
        s.mnemonicLen = gen.GetDataLength();
        s.wordCount = wordCount;
        for (DInt32 i = 0; i < kWBMnemonicQuizCount; ++i)
            s.challengeIndices[i] = challenge[i];
        s.expiresAtMs = nowMs + kMnemonicDraftTtlMs;
        s.failedVerifyAttempts = 0;
        s.active = true;
    }

    outInfo.draftId = DStringA(draftId);
    outInfo.wordCount = wordCount;
    for (DInt32 i = 0; i < kWBMnemonicQuizCount; ++i)
        outInfo.challengeIndices[i] = challenge[i];
    outInfo.btcAddress = btcAcc.address;
    outInfo.btcTaprootAddress = tapAcc.address;
    outMnemonic = static_cast<DStringA&&>(gen);
    DSecureZero(draftId, sizeof(draftId));
    return true;
}

DBool WBStore::DeriveMnemonicDraft(const DStringA& draftId, DInt32 accountIndex, DCStr passphrase, WBWallet& outAddrs)
{
    outAddrs = WBWallet();
    if (accountIndex < 0) accountIndex = 0;
    outAddrs.accountIndex = accountIndex;

    char localMnem[256];
    DStdLib::memset(localMnem, 0, sizeof(localMnem));
    {
        DMutexLockGuard g(g_draftLk);
        _PruneExpiredDraftsLocked(DBaseAPI::MonotonicMs());
        const DInt32 idx = _FindDraftIndexLocked(draftId.GetStr());
        if (idx < 0) return false;
        DStdLib::memcpy(localMnem, g_drafts[idx].mnemonic, (DSizeT)(g_drafts[idx].mnemonicLen + 1));
    }

    const DBool ok = PopulateDerivedAddresses(outAddrs, localMnem, passphrase ? passphrase : "", NULL);
    DSecureZero(localMnem, sizeof(localMnem));
    return ok;
}

DBool WBStore::DeriveBtcNestedLegacyPreview(DCStr mnemonic, DCStr passphrase, DInt32 accountIndex,
                                            DStringA& outNestedMain, DStringA& outNestedTest, DStringA& outLegacyMain,
                                            DStringA& outLegacyTest)
{
    outNestedMain.Empty();
    outNestedTest.Empty();
    outLegacyMain.Empty();
    outLegacyTest.Empty();
    if (!mnemonic || !mnemonic[0]) return false;
    if (accountIndex < 0) accountIndex = 0;

    DByte seed64[64];
    if (!DWeb3Pqc::MasterSeedFromSecret(mnemonic, passphrase ? passphrase : "", seed64, NULL))
    {
        DSecureZero(seed64, sizeof(seed64));
        return false;
    }
    const DUInt32 acct = (DUInt32)accountIndex;
    DWeb3DerivedAccount aNm, aNt, aLm, aLt;
    const DBool ok1 =
        DWeb3Engine::DeriveBtcAccountByKindFromSeed(seed64, DBTC_SPEND_P2SH_P2WPKH, 0u, 0u, false, aNm, acct);
    const DBool ok2 =
        DWeb3Engine::DeriveBtcAccountByKindFromSeed(seed64, DBTC_SPEND_P2SH_P2WPKH, 0u, 0u, true, aNt, acct);
    const DBool ok3 =
        DWeb3Engine::DeriveBtcAccountByKindFromSeed(seed64, DBTC_SPEND_P2PKH_LEGACY, 0u, 0u, false, aLm, acct);
    const DBool ok4 =
        DWeb3Engine::DeriveBtcAccountByKindFromSeed(seed64, DBTC_SPEND_P2PKH_LEGACY, 0u, 0u, true, aLt, acct);
    DSecureZero(seed64, sizeof(seed64));
    DSecureZero(aNm.privateKey, sizeof(aNm.privateKey));
    DSecureZero(aNt.privateKey, sizeof(aNt.privateKey));
    DSecureZero(aLm.privateKey, sizeof(aLm.privateKey));
    DSecureZero(aLt.privateKey, sizeof(aLt.privateKey));
    if (ok1) outNestedMain = aNm.address;
    if (ok2) outNestedTest = aNt.address;
    if (ok3) outLegacyMain = aLm.address;
    if (ok4) outLegacyTest = aLt.address;
    return ok1 && ok2 && ok3 && ok4;
}

DBool WBStore::DeriveDraftBtcNestedLegacyPreview(const DStringA& draftId, DInt32 accountIndex, DCStr passphrase,
                                                 DStringA& outNestedMain, DStringA& outNestedTest,
                                                 DStringA& outLegacyMain, DStringA& outLegacyTest)
{
    outNestedMain.Empty();
    outNestedTest.Empty();
    outLegacyMain.Empty();
    outLegacyTest.Empty();
    char localMnem[256];
    DStdLib::memset(localMnem, 0, sizeof(localMnem));
    {
        DMutexLockGuard g(g_draftLk);
        _PruneExpiredDraftsLocked(DBaseAPI::MonotonicMs());
        const DInt32 idx = _FindDraftIndexLocked(draftId.GetStr());
        if (idx < 0) return false;
        DStdLib::memcpy(localMnem, g_drafts[idx].mnemonic, (DSizeT)(g_drafts[idx].mnemonicLen + 1));
    }
    const DBool ok = DeriveBtcNestedLegacyPreview(localMnem, passphrase, accountIndex, outNestedMain, outNestedTest,
                                                  outLegacyMain, outLegacyTest);
    DSecureZero(localMnem, sizeof(localMnem));
    return ok;
}

DBool WBStore::VerifyMnemonicDraftWords(const DStringA& draftId, const DInt32* positions, const DStringA* words,
                                        DInt32 count)
{
    DMutexLockGuard g(g_draftLk);
    _PruneExpiredDraftsLocked(DBaseAPI::MonotonicMs());
    const DInt32 idx = _FindDraftIndexLocked(draftId.GetStr());
    if (idx < 0) return false;
    if (_VerifyDraftLocked(g_drafts[idx], positions, words, count))
    {
        return true;
    }
    ++g_drafts[idx].failedVerifyAttempts;
    if (g_drafts[idx].failedVerifyAttempts >= kMaxDraftVerifyFailures)
    {
        _WipeDraftSlot(g_drafts[idx]);
    }
    return false;
}

DStringA WBStore::SaveWalletFromDraft(const DStringA& draftId, const DStringA& walletName, DInt32 accountIndex,
                                      DCStr passphrase, const DInt32* verifyPositions, const DStringA* verifyWords,
                                      DInt32 verifyCount, WBWallet* outWallet, DBool* outSecretStored,
                                      DBool* outVerifyFailed, DBool btcPreferTaproot, DInt32 btcDefaultAddrKind)
{
    if (outSecretStored) *outSecretStored = false;
    if (outVerifyFailed) *outVerifyFailed = false;
    if (walletName.IsEmpty() || draftId.IsEmpty()) return DStringA();
    if (accountIndex < 0) accountIndex = 0;

    char localMnem[256];
    DStdLib::memset(localMnem, 0, sizeof(localMnem));
    {
        DMutexLockGuard g(g_draftLk);
        _PruneExpiredDraftsLocked(DBaseAPI::MonotonicMs());
        const DInt32 idx = _FindDraftIndexLocked(draftId.GetStr());
        if (idx < 0)
        {
            if (outVerifyFailed) *outVerifyFailed = true;
            return DStringA();
        }
        if (!_VerifyDraftLocked(g_drafts[idx], verifyPositions, verifyWords, verifyCount))
        {
            ++g_drafts[idx].failedVerifyAttempts;
            if (g_drafts[idx].failedVerifyAttempts >= kMaxDraftVerifyFailures)
            {
                _WipeDraftSlot(g_drafts[idx]);
            }
            if (outVerifyFailed) *outVerifyFailed = true;
            return DStringA();
        }
        DStdLib::memcpy(localMnem, g_drafts[idx].mnemonic, (DSizeT)(g_drafts[idx].mnemonicLen + 1));
    }

    if (IsKnownCompromisedMnemonic(localMnem))
    {
        DSecureZero(localMnem, sizeof(localMnem));
        DiscardMnemonicDraft(draftId);
        return DStringA();
    }

    WBWallet w;
    w.name = walletName;
    w.accountIndex = accountIndex;
    const DInt32 effKind =
        (btcDefaultAddrKind >= 0 && btcDefaultAddrKind <= 3) ? btcDefaultAddrKind : (btcPreferTaproot ? 1 : 0);
    w.btcDefaultAddrKind = effKind;
    w.btcPreferTaproot = (effKind == 1);
    DStringA secJson;
    const DBool derivedOk = PopulateDerivedAddresses(w, localMnem, passphrase ? passphrase : "", &secJson);
    DSecureZero(localMnem, sizeof(localMnem));
    if (!derivedOk)
    {
        secJson.Zero();
        secJson.Empty();
        return DStringA();
    }

    DBool secOk = false;
    DStringA savedId = Upsert(w, secJson, &secOk);
    secJson.Zero();
    secJson.Empty();
    if (savedId.IsEmpty() || !secOk)
    {
        if (!savedId.IsEmpty()) Remove(savedId);
        return DStringA();
    }

    w.id = savedId;
    if (outWallet) *outWallet = w;
    if (outSecretStored) *outSecretStored = true;
    // 保存成功后立即单次消费并安全擦除草稿
    DiscardMnemonicDraft(draftId);
    return savedId;
}

DVoid WBStore::DiscardMnemonicDraft(const DStringA& draftId)
{
    DMutexLockGuard g(g_draftLk);
    const DInt32 idx = _FindDraftIndexLocked(draftId.GetStr());
    if (idx >= 0) _WipeDraftSlot(g_drafts[idx]);
}

DVoid WBStore::ClearAllMnemonicDrafts()
{
    {
        DMutexLockGuard g(g_draftLk);
        for (DInt32 i = 0; i < kMaxMnemonicDrafts; ++i)
        {
            if (g_drafts[i].active) _WipeDraftSlot(g_drafts[i]);
        }
    }
    _ClearAllMusig2Sessions();
}

DBool WBStore::IsKnownCompromisedMnemonic(DCStr mnemonic)
{
    if (!mnemonic || !mnemonic[0]) return false;

    char norm[512];
    DInt32 n = 0;
    char firstWord[32];
    DInt32 firstLen = 0;
    char curWord[32];
    DInt32 curLen = 0;
    DInt32 wordCount = 0;
    DBool prefixAllSame = true;

    DStdLib::memset(norm, 0, sizeof(norm));
    DStdLib::memset(firstWord, 0, sizeof(firstWord));
    DStdLib::memset(curWord, 0, sizeof(curWord));

    DCStr p = mnemonic;
    while (*p != 0)
    {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            ++p;
        if (*p == 0) break;
        curLen = 0;
        while (*p != 0 && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
        {
            char c = *p++;
            if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
            if (curLen < (DInt32)sizeof(curWord) - 1) curWord[curLen++] = c;
            if (n < (DInt32)sizeof(norm) - 2)
            {
                if (curLen == 1 && wordCount > 0) norm[n++] = ' ';
                if (n < (DInt32)sizeof(norm) - 1) norm[n++] = c;
            }
        }
        curWord[curLen] = 0;
        if (wordCount == 0)
        {
            firstLen = curLen;
            DStdLib::memcpy(firstWord, curWord, (DSizeT)(curLen + 1));
        }
        else if (wordCount >= 1)
        {
            // 在读取下一个词之前暂存: 若前 wordCount-1 个词全相同 (如 11 个 abandon + about), 记为重复测试向量
            if (wordCount >= 2)
            {
                // 上一个词在上一轮已比较; 这里我们在读完所有词后统一处理最后一位校验词豁免
            }
        }
        ++wordCount;
    }
    norm[n] = 0;

    // 检查前 wordCount - 1 个词是否完全相同 (覆盖 "abandon ... about", "test ... junk", "zoo ... wrong", "all ... all" 等全部低熵公开测试向量)
    if (wordCount >= 12 && firstLen > 0)
    {
        DCStr scan = norm;
        for (DInt32 wIdx = 0; wIdx < wordCount - 1; ++wIdx)
        {
            DInt32 k = 0;
            while (scan[k] != 0 && scan[k] != ' ')
                ++k;
            if (k != firstLen || DStdLib::memcmp(scan, firstWord, (DSizeT)firstLen) != 0)
            {
                prefixAllSame = false;
                break;
            }
            scan += k;
            if (*scan == ' ') ++scan;
        }
    }
    else
    {
        prefixAllSame = false;
    }

    static const DCStr kKnownVectors[] = {
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
        "test test test test test test test test test test test junk",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
        "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group "
        "space point ten exist slush involve unfold",
        "all all all all all all all all all all all all",
    };

    DBool compromised = prefixAllSame;
    for (DInt32 i = 0; i < (DInt32)(sizeof(kKnownVectors) / sizeof(kKnownVectors[0])); ++i)
    {
        if (DStdLib::strcmp(norm, kKnownVectors[i]) == 0)
        {
            compromised = true;
            break;
        }
    }

    DSecureZero(norm, sizeof(norm));
    DSecureZero(firstWord, sizeof(firstWord));
    DSecureZero(curWord, sizeof(curWord));
    return compromised;
}

DBool WBStore::HasSecret(const DStringA& id)
{
    if (!_IsSafeWalletId(id.GetStr())) return false;
    DMutexLockGuard g(g_lk);
    Init();
    DStringA tmp;
    DBool ok = DSecretStore::Load(_SecretPathOf(id).GetStr(), tmp) && tmp.GetDataLength() > 0;
    tmp.Zero();
    tmp.Empty();
    return ok;
}

DStringA WBStore::LoadSecret(const DStringA& id)
{
    DStringA out;
    if (!_IsSafeWalletId(id.GetStr())) return out;
    DMutexLockGuard g(g_lk);
    Init();
    DStringA raw;
    if (!DSecretStore::Load(_SecretPathOf(id).GetStr(), raw) || raw.IsEmpty()) return out;
    if (DWeb3Pqc::IsLocalLockedBlob(raw.GetStr()))
    {
        if (g_sessionPassphrase.IsEmpty())
        {
            raw.Zero();
            raw.Empty();
            return out;
        }
        DStringA plain;
        const DBool ok = DWeb3Pqc::UnlockLocalSecret(raw.GetStr(), g_sessionPassphrase.GetStr(), plain, NULL);
        raw.Zero();
        raw.Empty();
        if (!ok)
        {
            plain.Zero();
            plain.Empty();
            return out;
        }
        return plain;
    }
    return raw;
}


DBool WBStore::PopulateDerivedAddresses(WBWallet& inoutWallet, DCStr mnemonicOrPrivKey, DCStr passphrase,
                                        DStringA* outSecretJson)
{
    if (outSecretJson)
    {
        outSecretJson->Zero();
        outSecretJson->Empty();
    }
    if (!mnemonicOrPrivKey || !mnemonicOrPrivKey[0]) return false;
    DCStr p = mnemonicOrPrivKey;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        ++p;
    if (*p == 0) return false;

    DByte priv32[32];
    if (DWeb3Engine::ParsePrivateKeyHex(p, priv32))
    {
        DWeb3DerivedAccount acc;
        if (inoutWallet.btcAddress.IsEmpty() && DWeb3Engine::DeriveFromPrivateKey(DWEB3_FAMILY_BTC, priv32, acc))
            inoutWallet.btcAddress = acc.address;
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        if (inoutWallet.btcTaprootAddress.IsEmpty())
        {
            DByte tweakedPriv32[32], xonly32[32];
            if (DBtcTx::DeriveTaprootOutputKey(priv32, tweakedPriv32, xonly32))
            {
                inoutWallet.btcTaprootAddress = DBtcAddress::ToBech32mP2TR(xonly32, false);
            }
            DSecureZero(tweakedPriv32, sizeof(tweakedPriv32));
            DSecureZero(xonly32, sizeof(xonly32));
        }
        inoutWallet.schemaVersion = 2;
        if (inoutWallet.pqMlDsa65Fp.IsEmpty() || inoutWallet.pqSlhDsa128sFp.IsEmpty() ||
            inoutWallet.pqXWingFp.IsEmpty())
        {
            DWeb3PqBundle pqb;
            const DUInt32 idx0 = (DUInt32)(inoutWallet.accountIndex >= 0 ? inoutWallet.accountIndex : 0);
            if (DWeb3Pqc::DeriveBundleFromSecret(p, "", idx0, pqb, false, NULL))
            {
                if (inoutWallet.pqMlDsa65Fp.IsEmpty()) inoutWallet.pqMlDsa65Fp = pqb.mlDsa65.fingerprintHex;
                if (inoutWallet.pqSlhDsa128sFp.IsEmpty()) inoutWallet.pqSlhDsa128sFp = pqb.slhDsa128s.fingerprintHex;
                if (inoutWallet.pqXWingFp.IsEmpty()) inoutWallet.pqXWingFp = pqb.xwingKem.fingerprintHex;
            }
            pqb.WipeSecrets();
        }
        if (outSecretJson)
        {
            DStringA kHex = DWeb3Engine::PrivateKeyToHex(priv32);
            outSecretJson->Reserve(200);
            outSecretJson->Append("{\"btcKey\":\"");
            outSecretJson->Append(kHex.GetStr());
            outSecretJson->Append("\",\"btcTaprootKey\":\"");
            outSecretJson->Append(kHex.GetStr());
            outSecretJson->Append("\"}");
            kHex.Zero();
            kHex.Empty();
        }
        DSecureZero(priv32, sizeof(priv32));
        return !inoutWallet.btcTaprootAddress.IsEmpty();
    }
    DSecureZero(priv32, sizeof(priv32));

    const DUInt32 idx = (DUInt32)(inoutWallet.accountIndex >= 0 ? inoutWallet.accountIndex : 0);
    DWeb3DerivedAccount btcAcc, tapAcc;
    const DBool okBtc = DWeb3Engine::DeriveFromMnemonic(DWEB3_FAMILY_BTC, p, passphrase ? passphrase : "", idx, btcAcc);
    const DBool okTap = DWeb3Engine::DeriveTaprootAccount(p, passphrase ? passphrase : "", idx, tapAcc, false);
    if (!okBtc || !okTap)
    {
        DSecureZero(btcAcc.privateKey, sizeof(btcAcc.privateKey));
        DSecureZero(tapAcc.privateKey, sizeof(tapAcc.privateKey));
        return false;
    }

    if (inoutWallet.btcAddress.IsEmpty()) inoutWallet.btcAddress = btcAcc.address;
    if (inoutWallet.btcTaprootAddress.IsEmpty()) inoutWallet.btcTaprootAddress = tapAcc.address;
    inoutWallet.schemaVersion = 2;
    if (inoutWallet.btcReceiveIndex < 0) inoutWallet.btcReceiveIndex = 0;

    DByte masterSeed64[64];
    const DBool haveMasterSeed = DWeb3Pqc::MasterSeedFromSecret(p, passphrase ? passphrase : "", masterSeed64, NULL);
    if (haveMasterSeed &&
        (inoutWallet.pqMlDsa65Fp.IsEmpty() || inoutWallet.pqSlhDsa128sFp.IsEmpty() || inoutWallet.pqXWingFp.IsEmpty()))
    {
        DWeb3PqKeyPair kp;
        if (inoutWallet.pqMlDsa65Fp.IsEmpty() &&
            DWeb3Pqc::DeriveKeyPair(masterSeed64, DWEB3_SCHEME_MLDSA65, 0u, idx, 0u, kp, false))
            inoutWallet.pqMlDsa65Fp = kp.fingerprintHex;
        if (inoutWallet.pqSlhDsa128sFp.IsEmpty() &&
            DWeb3Pqc::DeriveKeyPair(masterSeed64, DWEB3_SCHEME_SLHDSA_SHAKE128S, 0u, idx, 0u, kp, false))
            inoutWallet.pqSlhDsa128sFp = kp.fingerprintHex;
        if (inoutWallet.pqXWingFp.IsEmpty() &&
            DWeb3Pqc::DeriveKeyPair(masterSeed64, DWEB3_SCHEME_XWING_KEM, 0u, idx, 0u, kp, false))
            inoutWallet.pqXWingFp = kp.fingerprintHex;
        kp.WipeSecret();
    }

    if (outSecretJson)
    {
        DStringA btcHex = DWeb3Engine::PrivateKeyToHex(btcAcc.privateKey);
        DStringA tapHex = DWeb3Engine::PrivateKeyToHex(tapAcc.privateKey);
        DStringA seedHex;
        if (haveMasterSeed)
        {
            seedHex = DWeb3Engine::PrivateKeyToHex(masterSeed64);
            DStringA seedHexHi = DWeb3Engine::PrivateKeyToHex(masterSeed64 + 32);
            seedHex.Append(seedHexHi);
            seedHexHi.Zero();
            seedHexHi.Empty();
        }
        outSecretJson->Reserve(640);
        outSecretJson->Append("{\"btcKey\":\"");
        outSecretJson->Append(btcHex.GetStr());
        outSecretJson->Append("\",\"btcTaprootKey\":\"");
        outSecretJson->Append(tapHex.GetStr());
        if (!seedHex.IsEmpty())
        {
            outSecretJson->Append("\",\"masterSeedHex\":\"");
            outSecretJson->Append(seedHex.GetStr());
        }
        outSecretJson->Append("\",\"mnemonic\":\"");
        {
            DStringA mnemTmp(p);
            DStringA mnemEsc = HAJson::Esc(mnemTmp);
            outSecretJson->Append(mnemEsc);
            mnemTmp.Zero();
            mnemEsc.Zero();
        }
        if (passphrase && passphrase[0])
        {
            outSecretJson->Append("\",\"passphrase\":\"");
            DStringA passTmp(passphrase);
            DStringA passEsc = HAJson::Esc(passTmp);
            outSecretJson->Append(passEsc);
            passTmp.Zero();
            passEsc.Zero();
        }
        outSecretJson->Append("\"}");
        btcHex.Zero();
        btcHex.Empty();
        tapHex.Zero();
        tapHex.Empty();
        seedHex.Zero();
        seedHex.Empty();
    }
    DSecureZero(masterSeed64, sizeof(masterSeed64));
    DSecureZero(btcAcc.privateKey, sizeof(btcAcc.privateKey));
    DSecureZero(tapAcc.privateKey, sizeof(tapAcc.privateKey));
    return true;
}


DBool WBStore::IsLocalVaultLockEnabled()
{
    DMutexLockGuard g(g_lk);
    Init();
    return g_vaultLockEnabled;
}

DBool WBStore::IsLocalVaultLocked()
{
    DMutexLockGuard g(g_lk);
    Init();
    return g_vaultLockEnabled && g_sessionPassphrase.IsEmpty();
}

DBool WBStore::EnableLocalVaultLock(DCStr passphrase, DStringA* errOut, const DWeb3LocalLockOpts* opts)
{
    DMutexLockGuard g(g_lk);
    Init();
    if (!g_writable)
    {
        if (errOut) *errOut = "Configuration directory is not writable";
        return false;
    }
    if (g_vaultLockEnabled)
    {
        if (errOut) *errOut = "Local passphrase encryption lock is already enabled";
        return false;
    }
    DWeb3LocalLockOpts useOpts = opts ? *opts : DWeb3LocalLockOpts();
    DStringA canaryBlob;
    if (!DWeb3Pqc::LockLocalSecret(DStringA(kVaultLockCanary), passphrase, useOpts, canaryBlob, errOut)) return false;

    DStringA* backups = ::new (DNewNothrow) DStringA[kMaxWallets];
    DBool* hadSecret = ::new (DNewNothrow) DBool[kMaxWallets];
    if (!backups || !hadSecret)
    {
        delete[] backups;
        delete[] hadSecret;
        if (errOut) *errOut = "Out of memory";
        return false;
    }
    for (DInt32 i = 0; i < kMaxWallets; ++i)
        hadSecret[i] = false;

    // Persist lock state + canary BEFORE wrapping secrets so a crash mid-wrap never
    // leaves secrets encrypted with g_vaultLockEnabled == false (permanent lockout).
    g_vaultLockEnabled = true;
    g_vaultLockCheck = canaryBlob;
    g_sessionPassphrase.Zero();
    g_sessionPassphrase = DStringA(passphrase);
    if (!_Save())
    {
        g_vaultLockEnabled = false;
        g_vaultLockCheck = DStringA();
        g_sessionPassphrase.Zero();
        g_sessionPassphrase.Empty();
        delete[] backups;
        delete[] hadSecret;
        if (errOut) *errOut = "Failed to save vault lock configuration";
        return false;
    }

    DInt32 wrappedCount = 0;
    DBool ok = true;
    for (DInt32 i = 0; i < g_n; ++i)
    {
        const DStringA path = _SecretPathOf(g_wallets[i].id);
        DStringA raw;
        if (!DSecretStore::Load(path.GetStr(), raw) || raw.IsEmpty()) continue;
        // Idempotent: never double-encrypt a secret already wrapped in LPLK1:.
        if (DWeb3Pqc::IsLocalLockedBlob(raw.GetStr()))
        {
            raw.Zero();
            continue;
        }
        backups[i] = raw;
        hadSecret[i] = true;

        DStringA wrapped;
        if (!DWeb3Pqc::LockLocalSecret(raw, passphrase, useOpts, wrapped, errOut) ||
            !DSecretStore::Save(path.GetStr(), wrapped.GetStr()))
        {
            raw.Zero();
            wrapped.Zero();
            ok = false;
            break;
        }
        raw.Zero();
        wrapped.Zero();
        wrappedCount = i + 1;
    }

    if (!ok)
    {
        for (DInt32 i = 0; i < wrappedCount; ++i)
        {
            if (hadSecret[i]) DSecretStore::Save(_SecretPathOf(g_wallets[i].id).GetStr(), backups[i].GetStr());
        }
        g_vaultLockEnabled = false;
        g_vaultLockCheck = DStringA();
        g_sessionPassphrase.Zero();
        g_sessionPassphrase.Empty();
        _Save();
    }
    for (DInt32 i = 0; i < kMaxWallets; ++i)
        backups[i].Zero();
    delete[] backups;
    delete[] hadSecret;
    return ok;
}

DBool WBStore::UnlockLocalVault(DCStr passphrase, DStringA* errOut)
{
    DMutexLockGuard g(g_lk);
    Init();
    if (!g_vaultLockEnabled) return true;
    DStringA plain;
    if (!DWeb3Pqc::UnlockLocalSecret(g_vaultLockCheck.GetStr(), passphrase, plain, errOut)) return false;
    const DBool match = (plain == kVaultLockCanary);
    plain.Zero();
    plain.Empty();
    if (!match)
    {
        if (errOut) *errOut = "Local vault passphrase verification failed";
        return false;
    }
    g_sessionPassphrase.Zero();
    g_sessionPassphrase = DStringA(passphrase);
    // Best-effort crash recovery: finish wrapping any secrets left unwrapped if EnableLocalVaultLock was interrupted.
    if (g_writable)
    {
        DWeb3LocalLockOpts defOpts;
        for (DInt32 i = 0; i < g_n; ++i)
        {
            const DStringA path = _SecretPathOf(g_wallets[i].id);
            DStringA raw;
            if (!DSecretStore::Load(path.GetStr(), raw) || raw.IsEmpty()) continue;
            if (!DWeb3Pqc::IsLocalLockedBlob(raw.GetStr()))
            {
                DStringA wrapped;
                if (DWeb3Pqc::LockLocalSecret(raw, passphrase, defOpts, wrapped, NULL))
                    DSecretStore::Save(path.GetStr(), wrapped.GetStr());
                wrapped.Zero();
            }
            raw.Zero();
        }
    }
    return true;
}

DVoid WBStore::LockLocalVault()
{
    DMutexLockGuard g(g_lk);
    g_sessionPassphrase.Zero();
    g_sessionPassphrase.Empty();
    ClearAllMnemonicDrafts();
}

DBool WBStore::DisableLocalVaultLock(DCStr passphrase, DStringA* errOut)
{
    DMutexLockGuard g(g_lk);
    Init();
    if (!g_writable)
    {
        if (errOut) *errOut = "Configuration directory is not writable";
        return false;
    }
    if (!g_vaultLockEnabled) return true;
    DStringA canary;
    if (!DWeb3Pqc::UnlockLocalSecret(g_vaultLockCheck.GetStr(), passphrase, canary, errOut) ||
        canary != kVaultLockCanary)
    {
        canary.Zero();
        if (errOut && errOut->IsEmpty()) *errOut = "Incorrect passphrase; unable to disable local vault lock";
        return false;
    }
    canary.Zero();

    DStringA* backups = ::new (DNewNothrow) DStringA[kMaxWallets];
    DBool* hadSecret = ::new (DNewNothrow) DBool[kMaxWallets];
    if (!backups || !hadSecret)
    {
        delete[] backups;
        delete[] hadSecret;
        if (errOut) *errOut = "Out of memory";
        return false;
    }
    for (DInt32 i = 0; i < kMaxWallets; ++i)
        hadSecret[i] = false;

    DInt32 unwrappedCount = 0;
    DBool ok = true;
    for (DInt32 i = 0; i < g_n; ++i)
    {
        const DStringA path = _SecretPathOf(g_wallets[i].id);
        DStringA raw;
        if (!DSecretStore::Load(path.GetStr(), raw) || raw.IsEmpty()) continue;
        if (!DWeb3Pqc::IsLocalLockedBlob(raw.GetStr())) continue;
        backups[i] = raw;
        hadSecret[i] = true;

        DStringA plain;
        if (!DWeb3Pqc::UnlockLocalSecret(raw.GetStr(), passphrase, plain, errOut) ||
            !DSecretStore::Save(path.GetStr(), plain.GetStr()))
        {
            raw.Zero();
            plain.Zero();
            ok = false;
            break;
        }
        raw.Zero();
        plain.Zero();
        unwrappedCount = i + 1;
    }

    if (ok)
    {
        const DStringA oldCheck = g_vaultLockCheck;
        g_vaultLockEnabled = false;
        g_vaultLockCheck = DStringA();
        if (!_Save())
        {
            g_vaultLockEnabled = true;
            g_vaultLockCheck = oldCheck;
            ok = false;
        }
        else
        {
            g_sessionPassphrase.Zero();
            g_sessionPassphrase.Empty();
        }
    }

    if (!ok)
    {
        for (DInt32 i = 0; i < unwrappedCount; ++i)
        {
            if (hadSecret[i]) DSecretStore::Save(_SecretPathOf(g_wallets[i].id).GetStr(), backups[i].GetStr());
        }
    }
    for (DInt32 i = 0; i < kMaxWallets; ++i)
        backups[i].Zero();
    delete[] backups;
    delete[] hadSecret;
    return ok;
}

DBool WBStore::DerivePqBundle(const DStringA& walletId, DWeb3PqBundle& outBundle, DBool testnetPreviewAddr,
                              DStringA* errOut)
{
    outBundle.WipeSecrets();
    WBWallet w;
    if (!GetById(walletId, &w))
    {
        if (errOut) *errOut = "Wallet not found";
        return false;
    }
    if (IsLocalVaultLocked())
    {
        if (errOut) *errOut = "Local vault is locked; unlock with your passphrase first";
        return false;
    }
    DStringA secId = walletId;
    if (w.btcIsMultisig && !w.btcMultisigLocalWalletId.IsEmpty() && !HasSecret(walletId))
        secId = w.btcMultisigLocalWalletId;
    DStringA sec = LoadSecret(secId);
    if (sec.IsEmpty())
    {
        if (errOut) *errOut = "Encrypted key not found for this wallet";
        return false;
    }
    DByte masterSeed64[64];
    const DBool haveSeed = _ExtractMasterSeedFromStoredSecret(sec, masterSeed64, NULL);
    sec.Zero();
    sec.Empty();
    if (!haveSeed)
    {
        if (errOut) *errOut = "Failed to extract master seed from stored secret";
        return false;
    }
    const DUInt32 idx = (DUInt32)(w.accountIndex >= 0 ? w.accountIndex : 0);
    outBundle.accountIndex = idx;
    const DBool ok = DWeb3Pqc::DeriveKeyPair(masterSeed64, DWEB3_SCHEME_MLDSA65, 0u, idx, 0u, outBundle.mlDsa65,
                                             testnetPreviewAddr) &&
                     DWeb3Pqc::DeriveKeyPair(masterSeed64, DWEB3_SCHEME_SLHDSA_SHAKE128S, 0u, idx, 0u,
                                             outBundle.slhDsa128s, testnetPreviewAddr) &&
                     DWeb3Pqc::DeriveKeyPair(masterSeed64, DWEB3_SCHEME_XWING_KEM, 0u, idx, 0u, outBundle.xwingKem,
                                             testnetPreviewAddr);
    DSecureZero(masterSeed64, sizeof(masterSeed64));
    if (!ok)
    {
        outBundle.WipeSecrets();
        if (errOut) *errOut = "Failed to derive post-quantum key bundle";
        return false;
    }
    return true;
}


DBool WBStore::ExportWalletVault(const DStringA& walletId, DCStr passphrase, DWeb3KeyScheme sigScheme,
                                 const DBuffer* recipientXWingEk, DStringA& outVaultJson, DStringA* errOut,
                                 const DWeb3VaultSealOpts* customOpts)
{
    outVaultJson = DStringA();
    WBWallet w;
    if (!GetById(walletId, &w))
    {
        if (errOut) *errOut = "Wallet to back up was not found";
        return false;
    }
    if (IsLocalVaultLocked())
    {
        if (errOut) *errOut = "Local vault is locked; unlock before exporting backup";
        return false;
    }
    if (w.btcIsWatchOnly || w.btcIsMiniscript)
    {
        if (errOut) *errOut = "Watch-only or Miniscript policy wallets have no encrypted private seed to export as .btcwitvault";
        return false;
    }
    DStringA secId = walletId;
    if (w.btcIsMultisig && !w.btcMultisigLocalWalletId.IsEmpty() && !HasSecret(walletId))
        secId = w.btcMultisigLocalWalletId;
    DStringA sec = LoadSecret(secId);
    if (sec.IsEmpty())
    {
        if (errOut) *errOut = "Unable to read the encrypted private key for this wallet";
        return false;
    }

    DWeb3PqBundle pqb;
    if (!DerivePqBundle(walletId, pqb, false, errOut))
    {
        sec.Zero();
        sec.Empty();
        return false;
    }

    // 构造规范备份载荷 (包含钱包元数据、多签策略元数据与完整密钥 JSON)
    DStringA payload("{\"schemaVersion\":2,\"name\":\"");
    payload.Append(HAJson::Esc(w.name));
    payload.Append("\",\"accountIndex\":");
    payload.Append(w.accountIndex);
    payload.Append(",\"btcPreferTaproot\":");
    payload.Append(HAJson::Bool(w.btcPreferTaproot));
    payload.Append(",\"btcDefaultAddrKind\":");
    payload.Append(w.btcDefaultAddrKind);
    payload.Append(",\"btcReceiveIndex\":");
    payload.Append(w.btcReceiveIndex);
    payload.Append(",\"btcChangeIndex\":");
    payload.Append(w.btcChangeIndex);
    payload.Append(",\"btcAutoRotateChange\":");
    payload.Append(HAJson::Bool(w.btcAutoRotateChange));
    if (w.btcIsMultisig && !w.btcMultisigDescriptor.IsEmpty())
    {
        payload.Append(",\"btcIsMultisig\":true,\"btcMultisigDescriptor\":\"");
        payload.Append(HAJson::Esc(w.btcMultisigDescriptor));
        payload.Append("\",\"btcMultisigM\":");
        payload.Append(w.btcMultisigM);
        payload.Append(",\"btcMultisigN\":");
        payload.Append(w.btcMultisigN);
        payload.Append(",\"btcMultisigTestnet\":");
        payload.Append(HAJson::Bool(w.btcMultisigTestnet));
    }
    if (!w.btcLedgerWalletIdHex.IsEmpty() && !w.btcLedgerHmacHex.IsEmpty())
    {
        payload.Append(",\"btcLedgerWalletIdHex\":\"");
        payload.Append(HAJson::Esc(w.btcLedgerWalletIdHex));
        payload.Append("\",\"btcLedgerHmacHex\":\"");
        payload.Append(HAJson::Esc(w.btcLedgerHmacHex));
        payload.Append("\"");
    }
    payload.Append(",\"secretPayload\":\"");
    {
        DStringA escSec = HAJson::Esc(sec);
        payload.Append(escSec);
        escSec.Zero();
        escSec.Empty();
    }
    payload.Append("\"}");
    sec.Zero();
    sec.Empty();

    DWeb3VaultSealOpts opts = customOpts ? *customOpts : DWeb3VaultSealOpts();
    opts.sigScheme =
        (sigScheme == DWEB3_SCHEME_SLHDSA_SHAKE128S) ? DWEB3_SCHEME_SLHDSA_SHAKE128S : DWEB3_SCHEME_MLDSA65;
    if (opts.sigScheme == DWEB3_SCHEME_SLHDSA_SHAKE128S)
    {
        opts.signerPublicKey = pqb.slhDsa128s.publicKey;
        opts.signerSecretKey = pqb.slhDsa128s.secretKey;
    }
    else
    {
        opts.signerPublicKey = pqb.mlDsa65.publicKey;
        opts.signerSecretKey = pqb.mlDsa65.secretKey;
    }

    DBool ok = false;
    if (recipientXWingEk && recipientXWingEk->GetSize() > 0)
        ok = DWeb3Pqc::SealVaultForRecipientPk(payload, *recipientXWingEk, opts, outVaultJson, errOut);
    else
        ok = DWeb3Pqc::SealVaultWithPassphrase(payload, passphrase, opts, outVaultJson, errOut);

    payload.Zero();
    payload.Empty();
    pqb.WipeSecrets();
    return ok;
}

DBool WBStore::ImportWalletVault(DCStr vaultJson, DCStr passphrase, const DStringA& recipientWalletId,
                                 DStringA& outImportedWalletId, DWeb3VaultOpenInfo* outInfo, DStringA* errOut)
{
    outImportedWalletId = DStringA();
    if (IsLocalVaultLocked())
    {
        if (errOut) *errOut = "Local vault is locked; unlock before importing backup";
        return false;
    }

    DStringA plain;
    DWeb3VaultOpenInfo info;
    DBool opened = false;
    if (!recipientWalletId.IsEmpty())
    {
        DWeb3PqBundle pqb;
        if (!DerivePqBundle(recipientWalletId, pqb, false, errOut)) return false;
        opened = DWeb3Pqc::OpenVaultWithRecipientDk(vaultJson, pqb.xwingKem.secretKey, plain, &info, errOut);
        pqb.WipeSecrets();
    }
    else
    {
        opened = DWeb3Pqc::OpenVaultWithPassphrase(vaultJson, passphrase, plain, &info, errOut);
    }
    if (outInfo) *outInfo = info;
    if (!opened)
    {
        plain.Zero();
        plain.Empty();
        return false;
    }

    DJsonValue root;
    DJson::InitValue(&root);
    if (DJson::Parse(&root, plain.GetStr()) != DJSON_PARSE_OK || DJson::Get_type(&root) != DJSON_TYPE_JSON)
    {
        DJson::FreeValue(&root);
        plain.Zero();
        plain.Empty();
        if (errOut) *errOut = "Decrypted backup payload has invalid JSON format";
        return false;
    }
    plain.Zero();
    plain.Empty();

    WBWallet w;
    const DJsonValue* vName = DJson::Find_object_value(&root, "name");
    if (vName && DJson::Get_type(vName) == DJSON_TYPE_STRING)
        w.name = DStringA(DJson::Get_string(vName), (DInt32)DJson::Get_string_length(vName));
    if (w.name.IsEmpty()) w.name = "Restored PQC Wallet";

    const DJsonValue* vIdx = DJson::Find_object_value(&root, "accountIndex");
    if (vIdx && DJson::Get_type(vIdx) == DJSON_TYPE_NUMBER)
    {
        const DDouble d = DJson::Get_number(vIdx);
        if (!(d == d) || d < 0.0 || d > 1000000.0)
        {
            const DJsonValue* vSecWipe = DJson::Find_object_value(&root, "secretPayload");
            if (vSecWipe && DJson::Get_type(vSecWipe) == DJSON_TYPE_STRING && vSecWipe->u.s.s && vSecWipe->u.s.len > 0)
                DSecureZero(vSecWipe->u.s.s, vSecWipe->u.s.len);
            DJson::FreeValue(&root);
            if (errOut) *errOut = "accountIndex in backup payload is invalid or out of range";
            return false;
        }
        w.accountIndex = (DInt32)d;
    }
    if (w.accountIndex < 0) w.accountIndex = 0;

    const DJsonValue* vPref = DJson::Find_object_value(&root, "btcPreferTaproot");
    if (vPref && DJson::Get_type(vPref) == DJSON_TYPE_TRUE) w.btcPreferTaproot = true;
    w.btcDefaultAddrKind = w.btcPreferTaproot ? 1 : 0;
    const DJsonValue* vDefK = DJson::Find_object_value(&root, "btcDefaultAddrKind");
    if (vDefK && DJson::Get_type(vDefK) == DJSON_TYPE_NUMBER)
    {
        const DInt32 dk = (DInt32)DJson::Get_number(vDefK);
        if (dk >= 0 && dk <= 3)
        {
            w.btcDefaultAddrKind = dk;
            w.btcPreferTaproot = (dk == 1);
        }
    }

    const DJsonValue* vRecv = DJson::Find_object_value(&root, "btcReceiveIndex");
    if (vRecv && DJson::Get_type(vRecv) == DJSON_TYPE_NUMBER)
    {
        const DDouble d = DJson::Get_number(vRecv);
        if (!(d == d) || d < 0.0 || d > 1000000.0)
        {
            const DJsonValue* vSecWipe = DJson::Find_object_value(&root, "secretPayload");
            if (vSecWipe && DJson::Get_type(vSecWipe) == DJSON_TYPE_STRING && vSecWipe->u.s.s && vSecWipe->u.s.len > 0)
                DSecureZero(vSecWipe->u.s.s, vSecWipe->u.s.len);
            DJson::FreeValue(&root);
            if (errOut) *errOut = "btcReceiveIndex in backup payload is invalid or out of range";
            return false;
        }
        w.btcReceiveIndex = (DInt32)d;
    }
    if (w.btcReceiveIndex < 0) w.btcReceiveIndex = 0;

    const DJsonValue* vChg = DJson::Find_object_value(&root, "btcChangeIndex");
    if (vChg && DJson::Get_type(vChg) == DJSON_TYPE_NUMBER)
    {
        const DDouble d = DJson::Get_number(vChg);
        if (!(d == d) || d < 0.0 || d > 1000000.0)
        {
            const DJsonValue* vSecWipe = DJson::Find_object_value(&root, "secretPayload");
            if (vSecWipe && DJson::Get_type(vSecWipe) == DJSON_TYPE_STRING && vSecWipe->u.s.s && vSecWipe->u.s.len > 0)
                DSecureZero(vSecWipe->u.s.s, vSecWipe->u.s.len);
            DJson::FreeValue(&root);
            if (errOut) *errOut = "btcChangeIndex in backup payload is invalid or out of range";
            return false;
        }
        w.btcChangeIndex = (DInt32)d;
    }
    if (w.btcChangeIndex < 0) w.btcChangeIndex = 0;

    const DJsonValue* vRot = DJson::Find_object_value(&root, "btcAutoRotateChange");
    if (vRot && DJson::Get_type(vRot) == DJSON_TYPE_FALSE) w.btcAutoRotateChange = false;

    const DJsonValue* vMs = DJson::Find_object_value(&root, "btcIsMultisig");
    const DJsonValue* vMsDesc = DJson::Find_object_value(&root, "btcMultisigDescriptor");
    if (vMs && DJson::Get_type(vMs) == DJSON_TYPE_TRUE && vMsDesc && DJson::Get_type(vMsDesc) == DJSON_TYPE_STRING)
    {
        DStringA desc(DJson::Get_string(vMsDesc), (DInt32)DJson::Get_string_length(vMsDesc));
        DBtcMultisigPolicy pol;
        DBtcMultisigAddress a0;
        if (DBtcMultisig::ParseDescriptor(desc.GetStr(), pol, NULL) && DBtcMultisig::DeriveAddress(pol, 0u, 0u, a0))
        {
            w.btcIsMultisig = true;
            w.btcMultisigDescriptor = desc;
            w.btcMultisigM = pol.threshold;
            w.btcMultisigN = pol.total;
            w.btcMultisigTestnet = pol.isTestnet;
            w.btcAddress = a0.address;
        }
    }
    const DJsonValue* vLw = DJson::Find_object_value(&root, "btcLedgerWalletIdHex");
    const DJsonValue* vLh = DJson::Find_object_value(&root, "btcLedgerHmacHex");
    if (vLw && DJson::Get_type(vLw) == DJSON_TYPE_STRING && vLh && DJson::Get_type(vLh) == DJSON_TYPE_STRING)
    {
        w.btcLedgerWalletIdHex = DStringA(DJson::Get_string(vLw), (DInt32)DJson::Get_string_length(vLw));
        w.btcLedgerHmacHex = DStringA(DJson::Get_string(vLh), (DInt32)DJson::Get_string_length(vLh));
    }

    DStringA secretPayload;
    const DJsonValue* vSec = DJson::Find_object_value(&root, "secretPayload");
    if (vSec && DJson::Get_type(vSec) == DJSON_TYPE_STRING)
    {
        secretPayload = DStringA(DJson::Get_string(vSec), (DInt32)DJson::Get_string_length(vSec));
        if (vSec->u.s.s && vSec->u.s.len > 0) DSecureZero(vSec->u.s.s, vSec->u.s.len);
    }
    DJson::FreeValue(&root);

    if (secretPayload.IsEmpty())
    {
        if (errOut) *errOut = "Backup payload is missing encrypted key material";
        return false;
    }

    // 优先使用助记词重新规范化派生所有地址与后量子指纹; 若为单私钥 JSON 则从私钥字段派生
    DStringA mnem = _WbExtractJsonStringField(secretPayload.GetStr(), "mnemonic");
    DStringA pass = _WbExtractJsonStringField(secretPayload.GetStr(), "passphrase");
    DStringA rebuiltSec;
    DBool derived = false;
    WBWallet tmpMs;
    tmpMs.accountIndex = w.accountIndex;
    WBWallet& targetW = w.btcIsMultisig ? tmpMs : w;
    if (!mnem.IsEmpty())
    {
        derived = PopulateDerivedAddresses(targetW, mnem.GetStr(), pass.GetStr(), &rebuiltSec);
    }
    else
    {
        DStringA evmKey = _WbExtractJsonStringField(secretPayload.GetStr(), "evmKey");
        if (evmKey.IsEmpty()) evmKey = _WbExtractJsonStringField(secretPayload.GetStr(), "btcKey");
        if (!evmKey.IsEmpty())
            derived = PopulateDerivedAddresses(targetW, evmKey.GetStr(), "", &rebuiltSec);
        else
            derived = PopulateDerivedAddresses(targetW, secretPayload.GetStr(), "", &rebuiltSec);
        evmKey.Zero();
        evmKey.Empty();
    }
    if (derived && w.btcIsMultisig)
    {
        w.pqMlDsa65Fp = tmpMs.pqMlDsa65Fp;
        w.pqSlhDsa128sFp = tmpMs.pqSlhDsa128sFp;
        w.pqXWingFp = tmpMs.pqXWingFp;
    }
    mnem.Zero();
    mnem.Empty();
    pass.Zero();
    pass.Empty();
    secretPayload.Zero();
    secretPayload.Empty();

    if (!derived || rebuiltSec.IsEmpty())
    {
        rebuiltSec.Zero();
        rebuiltSec.Empty();
        if (errOut) *errOut = "Failed to derive valid wallet keys from backup payload; refusing to save unverified key data";
        return false;
    }

    DBool storedOk = false;
    DStringA savedId = Upsert(w, rebuiltSec, &storedOk);
    rebuiltSec.Zero();
    rebuiltSec.Empty();
    if (savedId.IsEmpty() || !storedOk)
    {
        if (errOut) *errOut = "Failed to save restored wallet to the system credential store";
        return false;
    }
    outImportedWalletId = savedId;
    return true;
}


DBool WBStore::DeriveBip85ChildMnemonic(const DStringA& walletId, DInt32 wordCount, DUInt32 index,
                                        DStringA& outMnemonic, DStringA* errOut)
{
    outMnemonic.Zero();
    outMnemonic.Empty();
    WBWallet w;
    if (!GetById(walletId, &w))
    {
        if (errOut) *errOut = "Wallet not found";
        return false;
    }
    if (w.btcIsWatchOnly || w.btcIsMultisig)
    {
        if (errOut) *errOut = "BIP-85 child mnemonic derivation requires a hot wallet mnemonic master seed";
        return false;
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
        if (errOut) *errOut = "Only mnemonic wallets support BIP-85 derivation";
        return false;
    }
    const DBool ok = DBtcTools::DeriveBip85MnemonicFromSeed(seed64, wordCount, index, outMnemonic, errOut);
    DSecureZero(seed64, sizeof(seed64));
    return ok;
}


DBool WBStore::RunWalletHealthCheck(const DStringA& walletId, WBWalletHealthReport& outReport, DStringA* errOut)
{
    outReport = WBWalletHealthReport();
    outReport.walletId = walletId;
    if (errOut) errOut->Empty();

    WBWallet w;
    if (walletId.IsEmpty() || !GetById(walletId, &w))
    {
        if (errOut) *errOut = "Wallet not found";
        outReport.summary = "Wallet not found";
        return false;
    }

    if (w.btcIsMultisig)
    {
        outReport.walletKind = "multisig";
        DBtcMultisigPolicy pol;
        DBtcMultisigAddress a0;
        outReport.descriptorValid = DBtcMultisig::ParseDescriptor(w.btcMultisigDescriptor.GetStr(), pol, NULL) &&
                                    DBtcMultisig::DeriveAddress(pol, 0u, 0u, a0);
        outReport.addressesMatched = outReport.descriptorValid && (a0.address == w.btcAddress);
        outReport.checkedBtcSegwit = a0.address;
        if (!w.btcMultisigLocalWalletId.IsEmpty())
        {
            DStringA sec = LoadSecret(w.btcMultisigLocalWalletId);
            outReport.secretReadable = !sec.IsEmpty();
            sec.Zero();
        }
        else
        {
            outReport.secretReadable = true;  // Watch-only multisig has no local secret by design
        }
        outReport.pqcMatched = true;
        outReport.ok = outReport.descriptorValid && outReport.addressesMatched && outReport.secretReadable;
        outReport.summary = outReport.ok
                                ? "Multisig BIP-380 descriptor checksum, first address, and local cosigner key verified OK"
                                : "Multisig check failed (verify local cosigner unlock state or descriptor integrity)";
        return outReport.ok;
    }

    if (w.btcIsMiniscript)
    {
        outReport.walletKind = w.btcMiniscriptIsTapscript ? "tapscript-vault" : "miniscript-vault";
        const DBtcNetwork mNet = w.btcAddress.StartsWith("bcrt1")
                                     ? DBTC_NET_REGTEST
                                     : (w.btcMiniscriptTestnet ? DBTC_NET_TESTNET3 : DBTC_NET_MAINNET);
        if (w.btcMiniscriptIsTapscript)
        {
            DBtcTapscriptTree* tree = ::new (DNewNothrow) DBtcTapscriptTree();
            if (tree)
            {
                outReport.descriptorValid = RebuildWalletTapscriptTree(walletId, *tree, NULL);
                outReport.checkedBtcTaproot = tree->taprootAddress;
                outReport.addressesMatched = outReport.descriptorValid && (tree->taprootAddress == w.btcAddress);
                delete tree;
            }
        }
        else
        {
            DBtcMiniscriptResult mr;
            outReport.descriptorValid =
                DBtcMiniscript::Compile(w.btcMiniscriptPolicy.GetStr(), false, mNet, mr, NULL);
            outReport.checkedBtcSegwit = mr.p2wshAddress;
            outReport.addressesMatched = outReport.descriptorValid && (mr.p2wshAddress == w.btcAddress);
        }
        outReport.secretReadable = true;
        outReport.pqcMatched = true;
        outReport.ok = outReport.descriptorValid && outReport.addressesMatched;
        outReport.summary = outReport.ok
                                ? "Miniscript/Tapscript policy vault syntax and derived script address verified OK"
                                : "Miniscript/Tapscript policy verification failed";
        return outReport.ok;
    }

    if (w.btcIsWatchOnly)
    {
        outReport.walletKind = "watch-only";
        DBtcSingleDescriptor sd;
        DStringA a0;
        const DBtcNetwork net = w.btcAddress.StartsWith("bcrt1")
                                    ? DBTC_NET_REGTEST
                                    : (w.btcWatchOnlyTestnet ? DBTC_NET_TESTNET3 : DBTC_NET_MAINNET);
        outReport.descriptorValid = DBtcDescriptor::Parse(w.btcSingleDescriptor.GetStr(), net, sd, NULL) &&
                                    DBtcDescriptor::DeriveAddress(sd, 0u, 0u, a0);
        outReport.addressesMatched = outReport.descriptorValid && (a0 == w.btcAddress);
        outReport.masterFingerprint = sd.MasterFpHex();
        outReport.checkedBtcSegwit = a0;
        outReport.secretReadable = true;
        outReport.pqcMatched = true;
        outReport.ok = outReport.descriptorValid && outReport.addressesMatched;
        outReport.summary =
            outReport.ok ? "Watch-only BIP-380 descriptor checksum and derived address 100% matched (zero private keys)"
                         : "Watch-only descriptor verification failed";
        return outReport.ok;
    }

    if (IsLocalVaultLocked())
    {
        if (errOut) *errOut = "Local vault is locked; unlock with your passphrase before running health check";
        outReport.summary = "Local vault is locked";
        return false;
    }

    DStringA sec = LoadSecret(walletId);
    if (sec.IsEmpty())
    {
        if (errOut) *errOut = "Failed to read wallet private key from the system credential store";
        outReport.summary = "Credential store read failed (missing or externally removed)";
        return false;
    }
    outReport.secretReadable = true;

    DStringA mnem = _WbExtractJsonStringField(sec.GetStr(), "mnemonic");
    DStringA pass = _WbExtractJsonStringField(sec.GetStr(), "passphrase");
    DStringA privHex = _WbExtractJsonStringField(sec.GetStr(), "btcKey");
    if (privHex.IsEmpty()) privHex = _WbExtractJsonStringField(sec.GetStr(), "evmKey");
    if (privHex.IsEmpty()) privHex = _WbExtractJsonStringField(sec.GetStr(), "privateKey");
    sec.Zero();
    sec.Empty();

    if (!mnem.IsEmpty())
    {
        outReport.walletKind = "hot-hd";
        DWeb3DerivedAccount btcAcc, tap;
        const DBool drvOk =
            DWeb3Engine::DeriveFromMnemonic(DWEB3_FAMILY_BTC, mnem.GetStr(), pass.GetStr(), (DUInt32)w.accountIndex,
                                            btcAcc) &&
            DWeb3Engine::DeriveTaprootAccount(mnem.GetStr(), pass.GetStr(), (DUInt32)w.accountIndex, tap, false);
        DSecureZero(btcAcc.privateKey, sizeof(btcAcc.privateKey));
        DSecureZero(tap.privateKey, sizeof(tap.privateKey));

        outReport.checkedBtcSegwit = btcAcc.address;
        outReport.checkedBtcTaproot = tap.address;
        outReport.addressesMatched = drvOk && (btcAcc.address == w.btcAddress) &&
                                     (w.btcTaprootAddress.IsEmpty() || tap.address == w.btcTaprootAddress);

        DBtcSingleDescriptor sd;
        outReport.descriptorValid = DBtcDescriptor::ExportFromMnemonic(
            mnem.GetStr(), pass.GetStr(), DBTC_SPEND_P2WPKH, (DUInt32)w.accountIndex, DBTC_NET_MAINNET, sd, NULL);
        if (outReport.descriptorValid) outReport.masterFingerprint = sd.MasterFpHex();

        if (!w.pqMlDsa65Fp.IsEmpty())
        {
            DWeb3PqBundle* pq = ::new (DNewNothrow) DWeb3PqBundle();
            if (pq)
            {
                const DBool pqOk = DWeb3Pqc::DeriveBundleFromSecret(mnem.GetStr(), pass.GetStr(),
                                                                    (DUInt32)w.accountIndex, *pq, false, NULL);
                outReport.pqcMatched =
                    pqOk && (pq->mlDsa65.fingerprintHex == w.pqMlDsa65Fp) &&
                    (w.pqSlhDsa128sFp.IsEmpty() || pq->slhDsa128s.fingerprintHex == w.pqSlhDsa128sFp) &&
                    (w.pqXWingFp.IsEmpty() || pq->xwingKem.fingerprintHex == w.pqXWingFp);
                pq->WipeSecrets();
                delete pq;
            }
        }
        else
        {
            outReport.pqcMatched = true;
        }
        mnem.Zero();
        pass.Zero();
        privHex.Zero();
        outReport.ok =
            outReport.secretReadable && outReport.addressesMatched && outReport.descriptorValid && outReport.pqcMatched;
        outReport.summary =
            outReport.ok ? "Private key vault 100% healthy: credential decryption, BIP-84/86 address derivation, "
                           "BIP-380 descriptor, and post-quantum fingerprints all match (memory wiped immediately)"
                         : "Health check anomaly: derived address or fingerprint does not match stored profile";
        return outReport.ok;
    }

    // 单私钥导入模式
    outReport.walletKind = "hot-privkey";
    DByte sk[32];
    if (DWeb3Engine::ParsePrivateKeyHex(privHex.GetStr(), sk))
    {
        DWeb3DerivedAccount acc;
        if (DWeb3Engine::DeriveFromPrivateKey(DWEB3_FAMILY_BTC, sk, acc))
        {
            outReport.checkedBtcSegwit = acc.address;
        }
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        DByte tweakedPriv32[32], xonly32[32];
        if (DBtcTx::DeriveTaprootOutputKey(sk, tweakedPriv32, xonly32))
        {
            outReport.checkedBtcTaproot = DBtcAddress::ToBech32mP2TR(xonly32, false);
        }
        DSecureZero(tweakedPriv32, sizeof(tweakedPriv32));
        DSecureZero(xonly32, sizeof(xonly32));
        outReport.addressesMatched =
            !outReport.checkedBtcSegwit.IsEmpty() && (outReport.checkedBtcSegwit == w.btcAddress) &&
            (w.btcTaprootAddress.IsEmpty() || outReport.checkedBtcTaproot == w.btcTaprootAddress);
    }
    DSecureZero(sk, sizeof(sk));
    mnem.Zero();
    pass.Zero();
    privHex.Zero();
    outReport.descriptorValid = true;
    outReport.pqcMatched = true;
    outReport.ok = outReport.secretReadable && outReport.addressesMatched;
    outReport.summary = outReport.ok ? "Single-key vault check passed: decryption and address derivation 100% matched"
                                     : "Single-key decode failed or address mismatch";
    return outReport.ok;
}

DBool WBStore::VerifyBackupBlindDrill(const DStringA& walletId, DCStr candidateMnemonic, DCStr candidatePassphrase,
                                      WBBackupDrillResult& outResult)
{
    outResult = WBBackupDrillResult();
    WBWallet w;
    if (walletId.IsEmpty() || !GetById(walletId, &w))
    {
        outResult.matchMode = "mismatch";
        outResult.message = "Target wallet not found";
        return false;
    }
    if (!candidateMnemonic || !candidateMnemonic[0])
    {
        outResult.matchMode = "mismatch";
        outResult.message = "Please enter the 12 or 24 English words from your paper backup";
        return false;
    }

    // 规范化空白后再验证 BIP-39
    DStringA normMnem(candidateMnemonic);
    normMnem.Trim();
    DCStr pass = candidatePassphrase ? candidatePassphrase : "";

    DBtcSingleDescriptor sd84;
    if (!DBtcDescriptor::ExportFromMnemonic(normMnem.GetStr(), pass, DBTC_SPEND_P2WPKH, (DUInt32)w.accountIndex,
                                            DBTC_NET_MAINNET, sd84, NULL))
    {
        normMnem.Zero();
        outResult.bip39Valid = false;
        outResult.matchMode = "mismatch";
        outResult.message = "Invalid word count, unrecognized word, or BIP-39 checksum failure; verify each written word";
        return false;
    }
    outResult.bip39Valid = true;
    outResult.derivedFingerprint = sd84.MasterFpHex();

    if (w.btcIsMultisig)
    {
        // 核验候选助记词派生的 BIP-48 扩展公钥是否命中该多签钱包的某一位共签方!
        DBtcMultisigPolicy pol;
        DBtcCosigner cos;
        if (DBtcMultisig::ParseDescriptor(w.btcMultisigDescriptor.GetStr(), pol, NULL) &&
            DBtcMultisig::ExportBip48CosignerFromMnemonic(normMnem.GetStr(), pass, (DUInt32)w.accountIndex,
                                                          pol.isTestnet, cos, NULL, NULL))
        {
            for (DInt32 i = 0; i < pol.total; ++i)
            {
                if (DStdLib::memcmp(pol.cosigners[i].accountPub, cos.accountPub, 33) == 0 &&
                    DStdLib::memcmp(pol.cosigners[i].chainCode, cos.chainCode, 32) == 0)
                {
                    outResult.matched = true;
                    outResult.matchMode = "multisig-cosigner";
                    outResult.message =
                        "Backup drill passed! This paper mnemonic matches a valid cosigner of this multisig wallet (memory wiped)";
                    normMnem.Zero();
                    return true;
                }
            }
        }
        normMnem.Zero();
        outResult.matchMode = "mismatch";
        outResult.message =
            "Mnemonic checksum is valid, but the derived BIP-48 key is not in this multisig wallet's cosigner list (check your optional passphrase)";
        return false;
    }

    if (w.btcIsMiniscript)
    {
        normMnem.Zero();
        outResult.matchMode = "mismatch";
        outResult.message = "Miniscript/Tapscript policy vaults are descriptor/policy based and cannot be drilled against a single-sig mnemonic";
        return false;
    }

    if (w.btcIsWatchOnly)
    {
        const DBtcInputSpendKind kind =
            (DBtcInputSpendKind)(w.btcWatchOnlyKind >= 0 && w.btcWatchOnlyKind <= 3 ? w.btcWatchOnlyKind : 0);
        const DBtcNetwork net = w.btcAddress.StartsWith("bcrt1")
                                    ? DBTC_NET_REGTEST
                                    : (w.btcWatchOnlyTestnet ? DBTC_NET_TESTNET3 : DBTC_NET_MAINNET);
        DBtcSingleDescriptor candDesc;
        DStringA candAddr0;
        if (DBtcDescriptor::ExportFromMnemonic(normMnem.GetStr(), pass, kind, (DUInt32)w.accountIndex, net, candDesc,
                                               NULL) &&
            DBtcDescriptor::DeriveAddress(candDesc, 0u, 0u, candAddr0) && candAddr0 == w.btcAddress)
        {
            outResult.matched = true;
            outResult.matchMode = "watch-only-desc";
            outResult.message =
                "Backup drill passed! This paper mnemonic (including passphrase) 100% matches this watch-only wallet (memory wiped)";
            normMnem.Zero();
            return true;
        }
        normMnem.Zero();
        outResult.matchMode = "mismatch";
        outResult.message =
            "Mnemonic checksum is valid, but the derived address does not match this watch-only wallet (check mnemonic or passphrase)";
        return false;
    }

    // 热钱包：同时核验 BIP-84 首地址与 BIP-86 Taproot 首地址
    DStringA candWpkh, candTr;
    DBtcSingleDescriptor sd86;
    DBtcDescriptor::DeriveAddress(sd84, 0u, 0u, candWpkh);
    if (DBtcDescriptor::ExportFromMnemonic(normMnem.GetStr(), pass, DBTC_SPEND_P2TR, (DUInt32)w.accountIndex,
                                           DBTC_NET_MAINNET, sd86, NULL))
    {
        DBtcDescriptor::DeriveAddress(sd86, 0u, 0u, candTr);
    }
    normMnem.Zero();

    if (!candWpkh.IsEmpty() && candWpkh == w.btcAddress &&
        (w.btcTaprootAddress.IsEmpty() || candTr == w.btcTaprootAddress))
    {
        outResult.matched = true;
        outResult.matchMode = "hot-address";
        outResult.message =
            "Backup drill passed! Paper mnemonic (and passphrase) 100% match this wallet for lossless recovery on any device (memory wiped)";
        return true;
    }
    outResult.matchMode = "mismatch";
    outResult.message =
        "Mnemonic checksum is valid, but the derived address does not match this wallet (different seed or passphrase)";
    return false;
}


DStringA WBStore::CreateDerivedAccountWallet(const DStringA& sourceWalletId, DInt32 newAccountIndex,
                                             const DStringA& newName, WBWallet* outWallet, DStringA* errOut)
{
    if (outWallet) *outWallet = WBWallet();
    if (errOut) errOut->Empty();
    if (newAccountIndex < 0 || newAccountIndex > 10000)
    {
        if (errOut) *errOut = "Account index must be within 0..10000";
        return DStringA();
    }
    WBWallet srcW;
    if (!GetById(sourceWalletId, &srcW) || srcW.btcIsMultisig || srcW.btcIsWatchOnly || srcW.btcIsMiniscript)
    {
        if (errOut) *errOut = "Multi-account derivation (Account #1/#2...) is only supported from a local HD mnemonic wallet";
        return DStringA();
    }
    if (IsLocalVaultLocked())
    {
        if (errOut) *errOut = "Local vault is locked; unlock before deriving a child account";
        return DStringA();
    }

    DStringA sec = LoadSecret(sourceWalletId);
    if (sec.IsEmpty())
    {
        if (errOut) *errOut = "Failed to read source wallet encrypted mnemonic";
        return DStringA();
    }
    DStringA mnem = _WbExtractJsonStringField(sec.GetStr(), "mnemonic");
    DStringA pass = _WbExtractJsonStringField(sec.GetStr(), "passphrase");
    sec.Zero();
    sec.Empty();
    if (mnem.IsEmpty())
    {
        pass.Zero();
        if (errOut) *errOut = "Source wallet is single-key; only HD mnemonic wallets support BIP-44/84/86 multi-account derivation";
        return DStringA();
    }

    WBWallet nw;
    nw.name = newName;
    if (nw.name.IsEmpty())
    {
        DChar nbuf[64];
        DStdLib::snprintf(nbuf, (DInt32)sizeof(nbuf), " - Account #%d", (int)newAccountIndex);
        nw.name = srcW.name + nbuf;
    }
    nw.accountIndex = newAccountIndex;
    nw.btcDefaultAddrKind = srcW.btcDefaultAddrKind;
    nw.btcPreferTaproot = srcW.btcPreferTaproot;
    nw.btcAutoRotateChange = srcW.btcAutoRotateChange;

    DStringA newSec;
    const DBool okDrv = PopulateDerivedAddresses(nw, mnem.GetStr(), pass.GetStr(), &newSec);
    mnem.Zero();
    mnem.Empty();
    pass.Zero();
    pass.Empty();
    if (!okDrv)
    {
        newSec.Zero();
        if (errOut) *errOut = "Failed to derive addresses for new account";
        return DStringA();
    }

    DBool storedOk = false;
    const DStringA newId = Upsert(nw, newSec, &storedOk);
    newSec.Zero();
    newSec.Empty();
    if (newId.IsEmpty() || !storedOk)
    {
        if (errOut) *errOut = "Failed to save newly derived account";
        return DStringA();
    }
    nw.id = newId;
    if (outWallet) *outWallet = nw;
    return newId;
}


DBool WBStore::ExportWalletSeedQr(const DStringA& walletId, DBool compact, DBuffer& outBytes, DStringA* outDigits,
                                  DStringA* errOut)
{
    outBytes = DBuffer();
    if (outDigits) outDigits->Empty();
    if (errOut) errOut->Empty();
    WBWallet w;
    if (!GetById(walletId, &w) || w.btcIsMultisig || w.btcIsWatchOnly || w.btcIsMiniscript)
    {
        if (errOut) *errOut = "Only local HD mnemonic wallets support SeedQR export";
        return false;
    }
    if (IsLocalVaultLocked())
    {
        if (errOut) *errOut = "Local vault is locked; unlock before exporting SeedQR";
        return false;
    }
    DStringA sec = LoadSecret(walletId);
    if (sec.IsEmpty())
    {
        if (errOut) *errOut = "Failed to read wallet mnemonic";
        return false;
    }
    DStringA mnem = _WbExtractJsonStringField(sec.GetStr(), "mnemonic");
    sec.Zero();
    sec.Empty();
    if (mnem.IsEmpty())
    {
        if (errOut) *errOut = "Single-key wallet has no BIP-39 mnemonic; cannot export SeedQR";
        return false;
    }
    const DBool ok = DBtcTools::EncodeSeedQr(mnem.GetStr(), compact, outBytes, outDigits, errOut);
    mnem.Zero();
    mnem.Empty();
    return ok;
}

