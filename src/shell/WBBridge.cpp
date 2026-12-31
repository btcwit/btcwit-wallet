//
//  WBBridge.cpp -- BTCWit Wallet JS bridge entrypoint (dispatches to modular domain handlers under src/shell/bridge/)
//
#include "shell/bridge/WBBridgeInternal.h"

using namespace WBBridgeDetail;

DVoid WBBridge::BindAll(DWebView* web, Host* host)
{
    DAtomStore32(&g_shuttingDown, 0);
    DAtomStore32(&g_modalDialogBusy, 0);
    g_host = host;
    WBStore::Init();
    {
        const DStringA savedTor = WBStore::GetTorBinaryPath();
        if (!savedTor.IsEmpty()) WBTorManager::SetCustomBinaryPath(savedTor.GetStr(), NULL);
    }
    DI18N::SetTable(kWBStrings, (DInt32)(sizeof(kWBStrings) / sizeof(kWBStrings[0])));
    DI18N::SetLang(DI18N::FromTag(WBStore::LangTag().GetStr()));

    if (!web) return;
    DWebShellBase::Bind(web, host);
    DWeb3Engine::InitNetLog();
    BindCoreHandlers(web);
    BindTxHandlers(web);
    BindPsbtHandlers(web);
    BindPrivacyHandlers(web);
    BindScriptHandlers(web);
    BindNetHandlers(web);
}

DVoid WBBridge::Pump()
{
    PumpRpcJobs();
}

DVoid WBBridge::Shutdown()
{
    DAtomStore32(&g_shuttingDown, 1);
    ShutdownRpcWorker();
    _ShutdownClipboardGuard();
    WBTorManager::StopManaged();
    WBStore::ClearAllMnemonicDrafts();
    WBStore::LockLocalVault();
}

DInt32 WBBridge::RunSelfTest(DCStr outPath)
{
    if (LPSelfTest::BeginSandbox(WB_APP_NAME_EN "_selftest").IsEmpty()) return 1;
    WBStore::Init();

    DInt32 pass = 0, total = 0;

    // 0. Verify compiled-in embedded HTML assembled CSS, shared helpers, QR decoder, and modular JS bundle
    DStringA embeddedHtml = WBEmbeddedWeb::BuildIndexHtml();
    ++total;
    if (embeddedHtml.GetDataLength() > 50000 &&
        DStdLib::strstr(embeddedHtml.GetStr(), "<style>") != NULL &&
        DStdLib::strstr(embeddedHtml.GetStr(), "openAboutModal") != NULL &&
        DStdLib::strstr(embeddedHtml.GetStr(), "BTCWitQrDecoder") != NULL &&
        DStdLib::strstr(embeddedHtml.GetStr(), "BTCWitI18n") != NULL &&
        DStdLib::strstr(embeddedHtml.GetStr(), "NET_LOG_TRIGGERS") != NULL &&
        DStdLib::strstr(embeddedHtml.GetStr(), "styles/app.css") == NULL &&
        DStdLib::strstr(embeddedHtml.GetStr(), "js/app-bundle.js") == NULL)
    {
        ++pass;
    }
    embeddedHtml.Empty();

    // 1. Store round-trip + CSPRNG BIP-39 mnemonic generation & compromised vector guard
    WBWallet w;
    w.id = "st-wallet-1";
    w.name = "SelfTest Bitcoin Wallet";
    w.btcAddress = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
    ++total;
    if (WBStore::Upsert(w, "") == w.id && WBStore::Count() == 1) ++pass;

    DStringA gen12, gen24;
    DWeb3DerivedAccount genBtc;
    ++total;
    if (WBStore::GenerateMnemonic(12, gen12) && WBStore::GenerateMnemonic(24, gen24) &&
        !WBStore::IsKnownCompromisedMnemonic(gen12.GetStr()) &&
        DWeb3Engine::DeriveFromMnemonic(DWEB3_FAMILY_BTC, gen12.GetStr(), "", 0u, genBtc))
    {
        ++pass;
    }
    gen12.Zero();
    gen12.Empty();
    gen24.Zero();
    gen24.Empty();
    DSecureZero(genBtc.privateKey, sizeof(genBtc.privateKey));

    // 1b. Native draft session (draftId) + 3-word quiz guard + discard replay protection
    {
        WBMnemonicDraftInfo stDraft;
        DStringA stMnem;
        DBool draftOk = WBStore::CreateMnemonicDraft(12, 0, "", stDraft, stMnem);
        WBWallet stDerived;
        if (draftOk) draftOk = WBStore::DeriveMnemonicDraft(stDraft.draftId, 1, "selftest", stDerived);
        if (draftOk)
        {
            DStringA badW[3] = { DStringA("invalidword"), DStringA("invalidword"), DStringA("invalidword") };
            if (WBStore::VerifyMnemonicDraftWords(stDraft.draftId, stDraft.challengeIndices, badW, 3)) draftOk = false;
        }
        if (draftOk)
        {
            WBStore::DiscardMnemonicDraft(stDraft.draftId);
            WBWallet gone;
            if (WBStore::DeriveMnemonicDraft(stDraft.draftId, 0, "", gone)) draftOk = false;
        }
        stMnem.Zero();
        stMnem.Empty();
        ++total;
        if (draftOk) ++pass;
    }

    // 2. Bitcoin BIP-84 & BIP-86 derivation + offline P2WPKH / P2TR / 1-to-N batch signing
    const DChar* mnemonic =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    ++total;
    if (WBStore::IsKnownCompromisedMnemonic(mnemonic)) ++pass;

    DWeb3DerivedAccount btcAcc;
    ++total;
    if (DWeb3Engine::DeriveFromMnemonic(DWEB3_FAMILY_BTC, mnemonic, "", 0, btcAcc)) ++pass;

    DWeb3TransferReq reqBtc;
    reqBtc.family = DWEB3_FAMILY_BTC;
    DStdLib::memcpy(reqBtc.privateKey, btcAcc.privateKey, 32);
    reqBtc.toAddress = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
    reqBtc.humanAmount = "0.001";
    DBtcTx::TxidFromHex("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff", reqBtc.btcPrevTxid);
    reqBtc.btcPrevVout = 0;
    reqBtc.btcPrevValueSats = 500000ULL;
    reqBtc.btcFeeRateSatVb = 8ULL;
    DWeb3TransferResult sigBtc;
    ++total;
    if (DWeb3Engine::BuildOfflineTransfer(reqBtc, sigBtc)) ++pass;

    DWeb3DerivedAccount tapStAcc;
    DWeb3TransferReq reqBtcTap = reqBtc;
    reqBtcTap.btcUseTaproot = true;
    DWeb3TransferResult sigBtcTap;
    ++total;
    if (DWeb3Engine::DeriveTaprootAccount(mnemonic, "", 0u, tapStAcc) &&
        (DStdLib::memcpy(reqBtcTap.privateKey, tapStAcc.privateKey, 32), true) &&
        DWeb3Engine::BuildOfflineTransfer(reqBtcTap, sigBtcTap) && !sigBtcTap.txid.IsEmpty())
    {
        ++pass;
    }
    DSecureZero(reqBtcTap.privateKey, sizeof(reqBtcTap.privateKey));
    DSecureZero(tapStAcc.privateKey, sizeof(tapStAcc.privateKey));

    DBtcUtxo multiUtxo;
    DBtcTx::TxidFromHex("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff", multiUtxo.txid);
    multiUtxo.vout = 0;
    multiUtxo.valueSats = 1000000ULL;
    DBtcOutput multiOuts[2];
    multiOuts[0].address = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
    multiOuts[0].valueSats = 200000ULL;
    multiOuts[1].address = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
    multiOuts[1].valueSats = 300000ULL;
    DBtcSignedTx* multiSigned = ::new (DNewNothrow) DBtcSignedTx();
    ++total;
    if (multiSigned &&
        DBtcTx::SelectCoinsAndBuildP2WPKH(btcAcc.privateKey, &multiUtxo, 1, multiOuts, 2, 5ULL,
                                          btcAcc.address.GetStr(), *multiSigned) &&
        multiSigned->finalOutputCount == 3 && multiSigned->changeSats > 0)
    {
        ++pass;
    }
    delete multiSigned;

    // 3. Contacts, Tx history, 64-bit integer parser & Taproot derivation
    DUInt64 bigU64 = 0ULL;
    ++total;
    if (_ReadU64Field("{\"val\":\"10000000000000000005\"}", "val", 0ULL, bigU64, NULL) &&
        bigU64 == 10000000000000000005ULL)
    {
        ++pass;
    }

    WBContact ct;
    ct.id = "st-contact-1";
    ct.name = "Treasury";
    ct.family = "BTC";
    ct.address = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
    ++total;
    if (WBStore::UpsertContact(ct) == ct.id && WBStore::ContactCount() == 1) ++pass;

    WBTxRecord txRec;
    txRec.txid = sigBtc.txid;
    txRec.chain = "btc";
    txRec.fromAddress = sigBtc.fromAddress;
    txRec.toAddress = sigBtc.toAddress;
    txRec.amount = "0.001";
    txRec.symbol = "BTC";
    txRec.status = "SIGNED";
    ++total;
    if (WBStore::AddOrUpdateTxRecord(txRec) && WBStore::TxRecordCount() == 1) ++pass;

    WBWallet tapW;
    tapW.id = "st-tap-wallet";
    tapW.name = "Taproot SelfTest";
    DStringA tapSecJson;
    ++total;
    if (WBStore::PopulateDerivedAddresses(tapW, mnemonic, "", &tapSecJson) &&
        DStdLib::strncmp(tapW.btcTaprootAddress.GetStr(), "bc1p", 4) == 0)
    {
        ++pass;
    }
    tapSecJson.Zero();
    tapSecJson.Empty();

    // 3b. Post-quantum crypto agility and .btcwitvault encrypted backup self-test
    DWeb3PqBundle pqSelf;
    ++total;
    if (DWeb3Pqc::DeriveBundleFromSecret(mnemonic, "", 0u, pqSelf, false, NULL) &&
        (DInt32)pqSelf.mlDsa65.publicKey.GetSize() == DWEB3_PQC_MLDSA65_PK_SIZE &&
        (DInt32)pqSelf.slhDsa128s.publicKey.GetSize() == DWEB3_PQC_SLHDSA128S_PK_SIZE &&
        (DInt32)pqSelf.xwingKem.publicKey.GetSize() == DWEB3_PQC_XWING_EK_SIZE &&
        !pqSelf.mlDsa65.bip360PreviewAddr.IsEmpty())
    {
        ++pass;
    }

    DWeb3VaultSealOpts selfVaultOpts;
    selfVaultOpts.argon2MemoryKiB = 16384u;
    selfVaultOpts.argon2TimeCost = 1u;
    selfVaultOpts.argon2Lanes = 1u;
    selfVaultOpts.sigScheme = DWEB3_SCHEME_MLDSA65;
    selfVaultOpts.signerPublicKey = pqSelf.mlDsa65.publicKey;
    selfVaultOpts.signerSecretKey = pqSelf.mlDsa65.secretKey;
    DStringA selfVaultJson, selfOpened;
    DWeb3VaultOpenInfo selfOpenInfo;
    ++total;
    if (DWeb3Pqc::SealVaultWithPassphrase(DStringA("{\"test\":\"pqc-selftest\"}"), "SelftestPass!2026", selfVaultOpts,
                                          selfVaultJson, NULL) &&
        DWeb3Pqc::OpenVaultWithPassphrase(selfVaultJson.GetStr(), "SelftestPass!2026", selfOpened, &selfOpenInfo,
                                          NULL) &&
        selfOpenInfo.signatureVerified && selfOpened == "{\"test\":\"pqc-selftest\"}")
    {
        DStringA tampered = selfVaultJson;
        DCStr ctPos = DStdLib::strstr(tampered.GetStr(), "\"tagHex\": \"");
        DBool tamperRejected = false;
        if (ctPos != NULL)
        {
            const DInt32 off = (DInt32)(ctPos - tampered.GetStr()) + 11;
            if (off < tampered.GetDataLength())
            {
                DStringA bad(tampered.GetStr(), off);
                bad.Append(tampered.GetStr()[off] == 'a' ? "b" : "a");
                bad.Append(tampered.GetStr() + off + 1);
                DStringA dummyOut;
                tamperRejected =
                    !DWeb3Pqc::OpenVaultWithPassphrase(bad.GetStr(), "SelftestPass!2026", dummyOut, NULL, NULL);
            }
        }
        if (tamperRejected) ++pass;
    }
    pqSelf.WipeSecrets();

    DSecureZero(btcAcc.privateKey, sizeof(btcAcc.privateKey));
    DSecureZero(reqBtc.privateKey, sizeof(reqBtc.privateKey));

    // 4. Crash handler & breadcrumb redaction self-test
    LPCrash::Install(WB_APP_NAME_EN "_selftest", WB_DATA_DIR);
    LPCrash::RecordBreadcrumb(
        "selftest", "web3.walletSave",
        "{\"name\":\"Demo\",\"mnemonic\":\"abandon ability able\",\"privateKeyHex\":\"0xdeadbeef\"}");
    const DStringA redactedRpc = WBStore::RedactRpcUrl("https://node.example.com/v3/super_secret_rpc_token_999");
    LPCrash::RecordBreadcrumb("web3.rpc", "btc", redactedRpc.GetStr());
    DStringA bcText = LPCrash::WriteReportNow("SelfTest diagnostic snapshot");
    DStringA crashJson = LPCrash::BuildStatusJson();
    LPCrash::ClearPreviousCrash();
    ++total;
    if (LPCrash::IsInstalled() && DStdLib::strstr(bcText.GetStr(), "web3.walletSave") != NULL &&
        DStdLib::strstr(bcText.GetStr(), "sensitive-fields-redacted") != NULL &&
        DStdLib::strstr(bcText.GetStr(), "abandon ability able") == NULL &&
        DStdLib::strstr(bcText.GetStr(), "0xdeadbeef") == NULL &&
        DStdLib::strstr(bcText.GetStr(), "super_secret_rpc_token_999") == NULL &&
        DStdLib::strstr(bcText.GetStr(), "https://node.example.com/<redacted>") != NULL &&
        DStdLib::strstr(crashJson.GetStr(), "\"installed\":true") != NULL)
    {
        ++pass;
    }

    WBStore::Clear();
    LPSelfTest::EndSandbox();

    DStringA report("{\"ok\":");
    report.Append(HAJson::Bool(pass == total));
    report.Append(",\"passed\":");
    report.Append(HAJson::Num(pass));
    report.Append(",\"total\":");
    report.Append(HAJson::Num(total));
    report.Append(",\"btcTxId\":\"");
    report.Append(HAJson::Esc(sigBtc.txid));
    report.Append("\"}\n");

    if (outPath && outPath[0] != 0)
    {
        LPStore::WriteTextAtomic(outPath, report);
    }
    DStdLib::printf("%s", report.GetStr());
    return (pass == total) ? 0 : 1;
}

