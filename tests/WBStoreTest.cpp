#include "core/WBCore.h"
#if defined(_WIN32) || defined(__APPLE__) || defined(__linux__)
#include "shell/WBHidPlatform.h"
#endif
#include "core/support/LPSelfTest.h"
#include "core/support/LPStore.h"
#include "Base/DAPI.h"
#include "Base/DNew.h"
#include "Base/DTest.h"
#include "Base/DThread.h"
#include "Base/DStdLib.h"
#include "Net/Base/DNet.h"
#include "Net/Socket/DTCP.h"
#include "Component/DFileMgr.h"
#include "Component/DSecretStore.h"
#include "Crypt/Cipher/Sym/DChaChaPoly.h"
#include "Crypt/ECC/DCurve25519.h"
#include "Crypt/ECC/DECP256K1.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Hash/DSHA3.h"
#include "Crypt/MAC/DHMAC.h"
#include "btc/DBtcAssets.h"
#include "btc/DBtcBackend.h"
#include "btc/DBtcDescriptor.h"
#include "btc/DBtcHwi.h"
#include "btc/DBtcInspector.h"
#include "btc/DBtcMiniscript.h"
#include "btc/DBtcMultisig.h"
#include "btc/DBtcMusig2.h"
#include "btc/DBtcNode.h"
#include "btc/DBtcP2p.h"
#include "btc/DBtcPrivacy.h"
#include "btc/DBtcPsbt.h"
#include "btc/DBtcScripts.h"
#include "btc/DBtcSpv.h"
#include "btc/DBtcTools.h"
#include "btc/DWeb3Engine.h"
#include "btc/DWeb3Pqc.h"

struct _MockBip157PeerCtx
{
    DTCPSocket* srv;
    DBuffer cfheadersFrame;
    DBuffer cfilterFrame;
};

static DVoid* DX86_CCALL _MockBip157PeerThread(DVoid* para)
{
    _MockBip157PeerCtx* ctx = (_MockBip157PeerCtx*)para;
    if (!ctx || !ctx->srv) return NULL;
    DSocket sock = ctx->srv->Accept(NULL);
    if (sock == DBadSocket) return NULL;
    DTCPClient conn;
    conn.Attach(sock);
    conn.SetTimeout(5000u);

    auto recvFrame = [&](DStringA& cmdOut, DBuffer& payOut) -> DBool
    {
        payOut = DBuffer();
        DByte hdr[24];
        DStdLib::memset(hdr, 0, sizeof(hdr));
        if (!conn.SyncRecvAll(hdr, 24u)) return false;
        DUInt32 pLen = 0;
        DByte csum[4];
        DStdLib::memset(csum, 0, sizeof(csum));
        if (!DBtcP2p::ParseMessageHeader(hdr, DBTC_NET_MAINNET, cmdOut, pLen, csum) || pLen > 1024u * 1024u)
            return false;
        if (pLen > 0u)
        {
            DBuffer b(pLen);
            if (b.GetSize() != pLen || !conn.SyncRecvAll(b.GetBuf(), pLen)) return false;
            if (!DBtcP2p::VerifyPayloadChecksum(b.GetBuf(), (DInt32)pLen, csum)) return false;
            payOut = b;
        }
        return true;
    };

    DBuffer srvVerPay, srvVerFrame, verackFrame;
    if (!DBtcP2p::BuildVersionPayload(DBTC_P2P_SERVICE_WITNESS | DBTC_P2P_SERVICE_COMPACT_FILTERS, 840000,
                                      "/MockBip157:1.0/", srvVerPay) ||
        !DBtcP2p::BuildMessage(DBTC_NET_MAINNET, "version", srvVerPay.GetBuf(), (DInt32)srvVerPay.GetSize(),
                               srvVerFrame) ||
        !DBtcP2p::BuildMessage(DBTC_NET_MAINNET, "verack", NULL, 0, verackFrame))
    {
        conn.Close();
        return NULL;
    }

    for (DInt32 i = 0; i < 8; ++i)
    {
        DStringA cmd;
        DBuffer pay;
        if (!recvFrame(cmd, pay)) break;
        if (cmd == "version")
        {
            conn.SyncSend(srvVerFrame);
            conn.SyncSend(verackFrame);
        }
        else if (cmd == "getcfheaders")
        {
            conn.SyncSend(ctx->cfheadersFrame);
        }
        else if (cmd == "getcfilters")
        {
            conn.SyncSend(ctx->cfilterFrame);
            break;
        }
    }
    conn.Close();
    return NULL;
}

int main()
{
    Dream::Init();
    ClearResult();
    if (LPSelfTest::BeginSandbox("WBStoreTest").IsEmpty()) return 1;

    WBWallet dummy;
    DEXPECT(!WBStore::Get(-1, &dummy));
    DEXPECT(!WBStore::Get(100, &dummy));
    DEXPECT(!WBStore::Get(0, NULL));
    DEXPECT(!WBStore::GetById("", &dummy));
    DEXPECT(!WBStore::GetById("no-such-id", &dummy));
    DEXPECT(!WBStore::Remove("no-such-id"));
    DEXPECT(!WBStore::HasSecret(""));
    DEXPECT(WBStore::LoadSecret("").IsEmpty());

    // [WB-1] CSPRNG BIP-39 助记词生成 + 公开泄露测试向量拦截
    DStringA badOut;
    DEXPECT(!WBStore::GenerateMnemonic(11, badOut));
    DEXPECT(!WBStore::GenerateMnemonic(0, badOut));

    DStringA gen12, gen24;
    DEXPECT(WBStore::GenerateMnemonic(12, gen12));
    DEXPECT(WBStore::GenerateMnemonic(24, gen24));
    DEXPECT(!(gen12 == gen24));
    DEXPECT(!WBStore::IsKnownCompromisedMnemonic(gen12.GetStr()));
    DEXPECT(!WBStore::IsKnownCompromisedMnemonic(gen24.GetStr()));
    DWeb3DerivedAccount genBtc;
    DEXPECT(DWeb3Engine::DeriveFromMnemonic(DWEB3_FAMILY_BTC, gen12.GetStr(), "", 0, genBtc));
    DEXPECT(!genBtc.address.IsEmpty());
    DSecureZero(genBtc.privateKey, sizeof(genBtc.privateKey));
    gen12.Zero();
    gen12.Empty();
    gen24.Zero();
    gen24.Empty();

    // [WB-2] 原生助记词草稿会话 (draftId) + 随机 3 词备份回填校验 + 防重放 + 销毁擦除
    {
        WBMnemonicDraftInfo draft;
        DStringA draftMnem;
        DEXPECT(WBStore::CreateMnemonicDraft(12, 0, "", draft, draftMnem));
        DEXPECT(draft.draftId.GetDataLength() == 32);
        DEXPECT_EQ_INT(draft.wordCount, 12);
        DEXPECT(!draft.btcAddress.IsEmpty() && !draft.btcTaprootAddress.IsEmpty());
        DEXPECT(draft.challengeIndices[0] >= 1 && draft.challengeIndices[0] < draft.challengeIndices[1] &&
                draft.challengeIndices[1] < draft.challengeIndices[2] && draft.challengeIndices[2] <= 12);

        // 提取 12 个单词用于测试校验逻辑
        DStringA words12[12];
        DInt32 wFound = 0;
        DCStr wp = draftMnem.GetStr();
        while (*wp && wFound < 12)
        {
            while (*wp == ' ')
                ++wp;
            DCStr st = wp;
            while (*wp && *wp != ' ')
                ++wp;
            if (wp > st) words12[wFound++] = DStringA(st, (DInt32)(wp - st));
        }
        DEXPECT_EQ_INT(wFound, 12);

        // 仅凭 draftId 派生不同 index 与 passphrase, 无需回传助记词
        WBWallet derivedPass;
        DEXPECT(WBStore::DeriveMnemonicDraft(draft.draftId, 2, "TREZOR", derivedPass));
        DWeb3DerivedAccount refPassBtc;
        DEXPECT(DWeb3Engine::DeriveFromMnemonic(DWEB3_FAMILY_BTC, draftMnem.GetStr(), "TREZOR", 2, refPassBtc));
        DEXPECT(derivedPass.btcAddress == refPassBtc.address);
        DEXPECT(!(derivedPass.btcAddress == draft.btcAddress));
        DSecureZero(refPassBtc.privateKey, sizeof(refPassBtc.privateKey));

        // 错误单词、重复词位、缺少词位必须拒绝
        DInt32 badPos[3] = { draft.challengeIndices[0], draft.challengeIndices[0], draft.challengeIndices[0] };
        DStringA dupWords[3] = { words12[draft.challengeIndices[0] - 1], words12[draft.challengeIndices[0] - 1],
                                 words12[draft.challengeIndices[0] - 1] };
        DEXPECT(!WBStore::VerifyMnemonicDraftWords(draft.draftId, badPos, dupWords, 3));

        DStringA wrongWords[3] = { DStringA("zzzzzz"), words12[draft.challengeIndices[1] - 1],
                                   words12[draft.challengeIndices[2] - 1] };
        DBool vFailed = false;
        DBool secStored = true;
        DEXPECT(WBStore::SaveWalletFromDraft(draft.draftId, DStringA("MustReject"), 0, "", draft.challengeIndices,
                                             wrongWords, 3, NULL, &secStored, &vFailed)
                    .IsEmpty());
        DEXPECT(vFailed);
        DEXPECT(!secStored);

        // 正确 3 词 (含大小写/首尾空白兼容) 通过校验
        DStringA goodWords[3] = { DStringA("  ") + words12[draft.challengeIndices[0] - 1] + DStringA(" "),
                                  words12[draft.challengeIndices[1] - 1], words12[draft.challengeIndices[2] - 1] };
        DEXPECT(WBStore::VerifyMnemonicDraftWords(draft.draftId, draft.challengeIndices, goodWords, 3));

        if (DSecretStore::IsAvailable())
        {
            WBWallet savedW;
            DBool savedSecOk = false;
            DBool savedVFail = true;
            DStringA savedId =
                WBStore::SaveWalletFromDraft(draft.draftId, DStringA("DraftVerified"), 0, "", draft.challengeIndices,
                                             goodWords, 3, &savedW, &savedSecOk, &savedVFail);
            DEXPECT(!savedId.IsEmpty() && savedSecOk && !savedVFail);
            DEXPECT(savedW.btcAddress == draft.btcAddress);
            // 单次消费防重放: 已保存的 draftId 必须立即失效
            WBWallet replayAddrs;
            DEXPECT(!WBStore::DeriveMnemonicDraft(draft.draftId, 0, "", replayAddrs));
            DEXPECT(WBStore::Remove(savedId));
        }
        else
        {
            WBStore::DiscardMnemonicDraft(draft.draftId);
            WBWallet goneAddrs;
            DEXPECT(!WBStore::DeriveMnemonicDraft(draft.draftId, 0, "", goneAddrs));
        }

        // DiscardMnemonicDraft 立即擦除未保存草稿
        WBMnemonicDraftInfo d2;
        DStringA m2;
        DEXPECT(WBStore::CreateMnemonicDraft(24, 0, "", d2, m2));
        WBStore::DiscardMnemonicDraft(d2.draftId);
        WBWallet afterDiscard;
        DEXPECT(!WBStore::DeriveMnemonicDraft(d2.draftId, 0, "", afterDiscard));
        m2.Zero();
        m2.Empty();

        draftMnem.Zero();
        draftMnem.Empty();
        for (DInt32 i = 0; i < 12; ++i)
        {
            words12[i].Zero();
            words12[i].Empty();
        }
        for (DInt32 i = 0; i < 3; ++i)
        {
            dupWords[i].Zero();
            dupWords[i].Empty();
            goodWords[i].Zero();
            goodWords[i].Empty();
        }
    }

    const DChar* mnemonic =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    DEXPECT(WBStore::IsKnownCompromisedMnemonic(mnemonic));
    DEXPECT(WBStore::IsKnownCompromisedMnemonic(
        "  ABANDON abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ABOUT  "));
    DEXPECT(WBStore::IsKnownCompromisedMnemonic("test test test test test test test test test test test junk"));

    // [WB-4] RPC URL 脱敏校验 (隐藏路径 token、查询串与 userinfo)
    DEXPECT(WBStore::RedactRpcUrl("https://mainnet.infura.io/v3/my_secret_api_key_999") ==
            "https://mainnet.infura.io/<redacted>");
    DEXPECT(WBStore::RedactRpcUrl("https://user:pass123@rpc.example.com:8545/secret?key=abc") ==
            "https://rpc.example.com:8545/<redacted>");
    DEXPECT(WBStore::RedactRpcUrl("https://cloudflare-eth.com/") == "https://cloudflare-eth.com");

    DWeb3DerivedAccount btcFixture;
    DEXPECT(DWeb3Engine::DeriveFromMnemonic(DWEB3_FAMILY_BTC, mnemonic, "", 0, btcFixture));

    WBWallet w;
    w.id = "fixture-wallet";
    w.name = "Primary Bitcoin";
    w.btcAddress = btcFixture.address;
    w.accountIndex = 0;
    DEXPECT(WBStore::Upsert(w, "") == w.id);
    DEXPECT_EQ_INT(WBStore::Count(), 1);

    WBWallet got;
    DEXPECT(WBStore::GetById(w.id, &got));
    DEXPECT(got.name == "Primary Bitcoin");
    DEXPECT(got.btcAddress == "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");

    // [WB-3] DSecretStore::Save failure (>64KB limit) must never persist a keyless wallet
    WBWallet unbacked;
    unbacked.id = "unbacked-wallet";
    unbacked.name = "Must Not Persist";
    unbacked.btcAddress = btcFixture.address;
    DStringA hugeSecret;
    hugeSecret.Reserve(70000);
    for (DInt32 i = 0; i < 66000; ++i)
        hugeSecret.Append("x");
    DBool unbackedSecOk = true;
    DEXPECT(WBStore::Upsert(unbacked, hugeSecret, &unbackedSecOk).IsEmpty());
    DEXPECT(!unbackedSecOk);
    DEXPECT(!WBStore::GetById("unbacked-wallet", &got));
    DEXPECT_EQ_INT(WBStore::Count(), 1);
    hugeSecret.Zero();
    hugeSecret.Empty();

    if (DSecretStore::IsAvailable())
    {
        DBool secOk = false;
        DEXPECT(WBStore::Upsert(w, "{\"btcKey\":\"0x1234\"}", &secOk) == w.id);
        DEXPECT(secOk);
        DEXPECT(WBStore::HasSecret(w.id));
        DEXPECT(WBStore::LoadSecret(w.id) == "{\"btcKey\":\"0x1234\"}");
    }

    WBStore::Reload();
    DEXPECT(WBStore::GetById(w.id, &got) && got.name == "Primary Bitcoin");
    DEXPECT_EQ_INT(WBStore::Count(), 1);

    // Contacts, tx history, custom RPC encrypted persistence round-trip
    WBContact ct;
    ct.id = "ct-1";
    ct.name = "Cold Vault";
    ct.family = "BTC";
    ct.address = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
    ct.note = "Hardware";
    DEXPECT(WBStore::UpsertContact(ct) == "ct-1");
    DEXPECT_EQ_INT(WBStore::ContactCount(), 1);

    WBTxRecord tx;
    tx.txid = "0xabc123";
    tx.chain = "btc";
    tx.fromAddress = w.btcAddress;
    tx.toAddress = ct.address;
    tx.amount = "0.25";
    tx.symbol = "BTC";
    tx.status = "BROADCAST";
    DEXPECT(WBStore::AddOrUpdateTxRecord(tx));
    DEXPECT_EQ_INT(WBStore::TxRecordCount(), 1);

    WBTxRecord txUpd;
    txUpd.txid = "0xabc123";
    txUpd.status = "CONFIRMED";
    DEXPECT(WBStore::AddOrUpdateTxRecord(txUpd));
    DEXPECT_EQ_INT(WBStore::TxRecordCount(), 1);

    const DChar* secretRpc = "https://node.example.com/v3/top_secret_rpc_key_777";
    if (DSecretStore::IsAvailable())
    {
        DEXPECT(WBStore::SetCustomRpc("btc", secretRpc));
        DStringA rawCfgJson = LPStore::ReadTextFile(WBStore::ConfigPath(), 256 * 1024);
        DEXPECT(!rawCfgJson.IsEmpty());
        DEXPECT(DStdLib::strstr(rawCfgJson.GetStr(), "top_secret_rpc_key_777") == NULL);
    }
    else
    {
        DEXPECT(!WBStore::SetCustomRpc("btc", secretRpc));
    }

    WBStore::Reload();
    WBContact gotCt;
    DEXPECT(WBStore::GetContact(0, &gotCt) && gotCt.name == "Cold Vault" && gotCt.address == ct.address);
    WBTxRecord gotTx;
    DEXPECT(WBStore::GetTxRecord(0, &gotTx) && gotTx.status == "CONFIRMED" && gotTx.symbol == "BTC");
    if (DSecretStore::IsAvailable())
    {
        DEXPECT(WBStore::GetCustomRpc("btc") == secretRpc);
        DEXPECT(WBStore::SetCustomRpc("btc", "") && WBStore::GetCustomRpc("btc").IsEmpty());
    }

    DEXPECT(WBStore::RemoveContact("ct-1") && WBStore::ContactCount() == 0);
    DEXPECT(WBStore::ClearTxRecords() && WBStore::TxRecordCount() == 0);

    // [WB-5] BIP-86 Native Taproot (bc1p...) derivation & persistence
    WBWallet tapMnemonicWallet;
    tapMnemonicWallet.id = "taproot-mnemonic-wallet";
    tapMnemonicWallet.name = "Taproot Mnemonic";
    DStringA tapSecJson;
    DEXPECT(WBStore::PopulateDerivedAddresses(tapMnemonicWallet, mnemonic, "", &tapSecJson));
    DEXPECT(DStdLib::strncmp(tapMnemonicWallet.btcTaprootAddress.GetStr(), "bc1p", 4) == 0);
    DEXPECT(!tapSecJson.IsEmpty());
    tapSecJson.Zero();
    tapSecJson.Empty();

    tapMnemonicWallet.btcPreferTaproot = true;
    DEXPECT(WBStore::Upsert(tapMnemonicWallet, "") == tapMnemonicWallet.id);
    WBStore::Reload();
    WBWallet gotTap;
    DEXPECT(WBStore::GetById(tapMnemonicWallet.id, &gotTap));
    DEXPECT(gotTap.btcTaprootAddress == tapMnemonicWallet.btcTaprootAddress);
    DEXPECT(gotTap.btcPreferTaproot);

    const DChar* rawPrivHex = "0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    WBWallet tapKeyWallet;
    tapKeyWallet.id = "taproot-key-wallet";
    tapKeyWallet.name = "Taproot Raw Key";
    DEXPECT(WBStore::PopulateDerivedAddresses(tapKeyWallet, rawPrivHex, "", NULL));
    DEXPECT(DStdLib::strncmp(tapKeyWallet.btcTaprootAddress.GetStr(), "bc1p", 4) == 0);
    DEXPECT(!tapKeyWallet.btcAddress.IsEmpty());
    DSecureZero(btcFixture.privateKey, sizeof(btcFixture.privateKey));

    DEXPECT(WBStore::Clear());
    DEXPECT_EQ_INT(WBStore::Count(), 0);

    // [WB-6] 独立数据目录切换与路径穿越拦截
    DEXPECT(WBStore::DataDirName() == "BTCWitWallet");
    WBStore::SetDataDirName("../evil");
    DEXPECT(WBStore::DataDirName() == "BTCWitWallet");
    WBStore::SetDataDirName("BTCWitTestA");
    DEXPECT(WBStore::DataDirName() == "BTCWitTestA");
    DEXPECT(DStdLib::strstr(WBStore::ConfigPath().GetStr(), "BTCWitTestA") != NULL);
    WBStore::SetDataDirName("BTCWitTestB");
    DEXPECT(WBStore::DataDirName() == "BTCWitTestB");
    WBStore::SetDataDirName("BTCWitTestC");
    DEXPECT(WBStore::DataDirName() == "BTCWitTestC");
    WBStore::SetDataDirName(NULL);
    DEXPECT(WBStore::DataDirName() == "BTCWitWallet");

    // [WB-7] P1 单种子双轨确定性后量子派生与算法敏捷 Hybrid 签名/篡改拦截
    DStringA mnem24;
    DEXPECT(WBStore::GenerateMnemonic(24, mnem24));
    DWeb3PqBundle pq1, pq2, pqIdx1;
    DEXPECT(DWeb3Pqc::DeriveBundleFromSecret(mnem24.GetStr(), "", 0u, pq1, false, NULL));
    DEXPECT(DWeb3Pqc::DeriveBundleFromSecret(mnem24.GetStr(), "", 0u, pq2, false, NULL));
    DEXPECT(DWeb3Pqc::DeriveBundleFromSecret(mnem24.GetStr(), "", 1u, pqIdx1, false, NULL));
    DEXPECT_EQ_INT((DInt32)pq1.mlDsa65.publicKey.GetSize(), DWEB3_PQC_MLDSA65_PK_SIZE);
    DEXPECT_EQ_INT((DInt32)pq1.slhDsa128s.publicKey.GetSize(), DWEB3_PQC_SLHDSA128S_PK_SIZE);
    DEXPECT_EQ_INT((DInt32)pq1.xwingKem.publicKey.GetSize(), DWEB3_PQC_XWING_EK_SIZE);
    DEXPECT(pq1.mlDsa65.fingerprintHex == pq2.mlDsa65.fingerprintHex);
    DEXPECT(pq1.slhDsa128s.fingerprintHex == pq2.slhDsa128s.fingerprintHex);
    DEXPECT(pq1.xwingKem.fingerprintHex == pq2.xwingKem.fingerprintHex);
    DEXPECT(!(pq1.mlDsa65.fingerprintHex == pqIdx1.mlDsa65.fingerprintHex));
    DEXPECT(DStdLib::strncmp(pq1.mlDsa65.bip360PreviewAddr.GetStr(), "bc1z", 4) == 0);

    DWeb3DerivedAccount btc24;
    DEXPECT(DWeb3Engine::DeriveFromMnemonic(DWEB3_FAMILY_BTC, mnem24.GetStr(), "", 0u, btc24));
    DByte classicPub64[DECP256K1_PUBKEY_SIZE];
    DByte classicKh[32];
    DByte classicAddr20[20];
    DEXPECT(DECP256K1::DerivePublicKey(btc24.privateKey, classicPub64));
    DSHA3::Keccak256(classicPub64, DECP256K1_PUBKEY_SIZE, classicKh);
    DStdLib::memcpy(classicAddr20, classicKh + 12, 20);
    DSecureZero(classicPub64, sizeof(classicPub64));
    DSecureZero(classicKh, sizeof(classicKh));
    const DByte testMsg[] = "BTCWitWallet PQC Unified Hybrid Test";
    const DByte testCtx[] = "BTCWitWallet-TestCtx-v1";
    DBuffer hybMlSig, hybSlhSig;
    DEXPECT(DWeb3Pqc::SignUnified(DWEB3_SCHEME_HYBRID_SECP256K1_MLDSA65, btc24.privateKey, pq1.mlDsa65.secretKey,
                                  testMsg, (DInt32)(sizeof(testMsg) - 1), testCtx, (DInt32)(sizeof(testCtx) - 1),
                                  hybMlSig, NULL));
    DEXPECT(DWeb3Pqc::VerifyUnified(DWEB3_SCHEME_HYBRID_SECP256K1_MLDSA65, classicAddr20, pq1.mlDsa65.publicKey,
                                    testMsg, (DInt32)(sizeof(testMsg) - 1), testCtx, (DInt32)(sizeof(testCtx) - 1),
                                    hybMlSig, NULL));
    // Tampering either classical or PQ signature bit must fail closed
    DBuffer badClassic = hybMlSig;
    badClassic.SetAt(12, (DByte)(badClassic.GetAt(12) ^ 0x01));
    DEXPECT(!DWeb3Pqc::VerifyUnified(DWEB3_SCHEME_HYBRID_SECP256K1_MLDSA65, classicAddr20, pq1.mlDsa65.publicKey,
                                     testMsg, (DInt32)(sizeof(testMsg) - 1), testCtx, (DInt32)(sizeof(testCtx) - 1),
                                     badClassic, NULL));
    DBuffer badPq = hybMlSig;
    badPq.SetAt((DInt32)badPq.GetSize() - 5, (DByte)(badPq.GetAt((DInt32)badPq.GetSize() - 5) ^ 0x01));
    DEXPECT(!DWeb3Pqc::VerifyUnified(DWEB3_SCHEME_HYBRID_SECP256K1_MLDSA65, classicAddr20, pq1.mlDsa65.publicKey,
                                     testMsg, (DInt32)(sizeof(testMsg) - 1), testCtx, (DInt32)(sizeof(testCtx) - 1),
                                     badPq, NULL));
    // SLH-DSA-128s Hybrid round-trip
    DEXPECT(DWeb3Pqc::SignUnified(DWEB3_SCHEME_HYBRID_SECP256K1_SLHDSA128S, btc24.privateKey,
                                  pq1.slhDsa128s.secretKey, testMsg, (DInt32)(sizeof(testMsg) - 1), testCtx,
                                  (DInt32)(sizeof(testCtx) - 1), hybSlhSig, NULL));
    DEXPECT(DWeb3Pqc::VerifyUnified(DWEB3_SCHEME_HYBRID_SECP256K1_SLHDSA128S, classicAddr20, pq1.slhDsa128s.publicKey,
                                    testMsg, (DInt32)(sizeof(testMsg) - 1), testCtx, (DInt32)(sizeof(testCtx) - 1),
                                    hybSlhSig, NULL));

    // [WB-8] P0 .btcwitvault v1 混合后量子加密备份 (口令模式 + X-Wing 公钥模式 + 防降级/篡改)
    DWeb3VaultSealOpts fastOpts;
    fastOpts.argon2MemoryKiB = 16384u;
    fastOpts.argon2TimeCost = 1u;
    fastOpts.argon2Lanes = 1u;
    fastOpts.sigScheme = DWEB3_SCHEME_MLDSA65;
    fastOpts.signerPublicKey = pq1.mlDsa65.publicKey;
    fastOpts.signerSecretKey = pq1.mlDsa65.secretKey;

    DStringA vJson, vOpened;
    DWeb3VaultOpenInfo vInfo;
    DEXPECT(DWeb3Pqc::SealVaultWithPassphrase(DStringA("{\"secret\":\"quantum-safe\"}"), "VaultPass#2026", fastOpts,
                                              vJson, NULL));
    DEXPECT(DWeb3Pqc::VerifyVaultSignatureOnly(vJson.GetStr(), vInfo, NULL));
    DEXPECT(vInfo.signatureVerified && vInfo.signerFingerprint == pq1.mlDsa65.fingerprintHex);
    DEXPECT(DWeb3Pqc::OpenVaultWithPassphrase(vJson.GetStr(), "VaultPass#2026", vOpened, &vInfo, NULL));
    DEXPECT(vOpened == "{\"secret\":\"quantum-safe\"}");
    DEXPECT(!DWeb3Pqc::OpenVaultWithPassphrase(vJson.GetStr(), "WrongPass#2026", vOpened, NULL, NULL));

    // 降级 Argon2 参数下界 (< 16 MiB) 必须被拒绝
    DWeb3VaultSealOpts weakOpts = fastOpts;
    weakOpts.argon2MemoryKiB = 4096u;
    DStringA weakJson;
    DEXPECT(!DWeb3Pqc::SealVaultWithPassphrase(DStringA("x"), "VaultPass#2026", weakOpts, weakJson, NULL));

    // 目标设备 X-Wing 公钥模式 (SLH-DSA-128s 签名) 零口令加密与解封
    DWeb3VaultSealOpts pkOpts = fastOpts;
    pkOpts.sigScheme = DWEB3_SCHEME_SLHDSA_SHAKE128S;
    pkOpts.signerPublicKey = pq1.slhDsa128s.publicKey;
    pkOpts.signerSecretKey = pq1.slhDsa128s.secretKey;
    DStringA pkVaultJson, pkOpened;
    DEXPECT(DWeb3Pqc::SealVaultForRecipientPk(DStringA("{\"peer\":\"xwing\"}"), pq2.xwingKem.publicKey, pkOpts,
                                              pkVaultJson, NULL));
    DEXPECT(DWeb3Pqc::OpenVaultWithRecipientDk(pkVaultJson.GetStr(), pq2.xwingKem.secretKey, pkOpened, &vInfo, NULL));
    DEXPECT(pkOpened == "{\"peer\":\"xwing\"}" && vInfo.sigAlg == "SLH-DSA-SHAKE-128s");
    DEXPECT(!DWeb3Pqc::OpenVaultWithRecipientDk(pkVaultJson.GetStr(), pqIdx1.xwingKem.secretKey, pkOpened, NULL, NULL));

    // [WB-9] P0 本地 Argon2id 口令二次锁 + WBStore .btcwitvault 完整导出/清空/恢复往返
    WBWallet pqW;
    pqW.name = "PQC Vault Wallet";
    pqW.btcPreferTaproot = false;
    DStringA pqSecJson;
    DEXPECT(WBStore::PopulateDerivedAddresses(pqW, mnem24.GetStr(), "", &pqSecJson));
    DEXPECT(!pqW.pqMlDsa65Fp.IsEmpty() && !pqW.pqSlhDsa128sFp.IsEmpty() && !pqW.pqXWingFp.IsEmpty());
    if (DSecretStore::IsAvailable())
    {
        DBool pqSecOk = false;
        DStringA pqWid = WBStore::Upsert(pqW, pqSecJson, &pqSecOk);
        pqSecJson.Zero();
        DEXPECT(!pqWid.IsEmpty() && pqSecOk);

        DWeb3LocalLockOpts fastLock;
        fastLock.argon2MemoryKiB = 16384u;
        fastLock.argon2TimeCost = 1u;
        fastLock.argon2Lanes = 1u;
        DEXPECT(WBStore::EnableLocalVaultLock("LocalLock!99", NULL, &fastLock));
        DEXPECT(WBStore::IsLocalVaultLockEnabled() && !WBStore::IsLocalVaultLocked());
        WBStore::Reload();
        DEXPECT(WBStore::IsLocalVaultLockEnabled() && WBStore::IsLocalVaultLocked());
        DEXPECT(WBStore::LoadSecret(pqWid).IsEmpty());  // 锁定态必须 fail-closed 拒读密钥
        DEXPECT(!WBStore::UnlockLocalVault("BadLock!99", NULL));
        DEXPECT(WBStore::UnlockLocalVault("LocalLock!99", NULL));
        DEXPECT(!WBStore::IsLocalVaultLocked() && !WBStore::LoadSecret(pqWid).IsEmpty());
        DEXPECT(WBStore::DisableLocalVaultLock("LocalLock!99", NULL));
        DEXPECT(!WBStore::IsLocalVaultLockEnabled());

        // [WB-10] P0 BTC HD 收款/找零地址轮换 + 找零路由 + BTC/TRON 公钥暴露解析
        DWeb3DerivedAccount recv0, recv1, chg0, chg1;
        DBool isHd0 = false;
        DEXPECT(WBStore::DeriveBtcSlot(pqWid, 0u, 0u, false, false, recv0, &isHd0, NULL) && isHd0);
        DEXPECT(recv0.address == pqW.btcAddress);
        DEXPECT(WBStore::DeriveBtcSlot(pqWid, 0u, 1u, false, false, recv1, NULL, NULL));
        DEXPECT(WBStore::DeriveBtcSlot(pqWid, 1u, 0u, false, false, chg0, NULL, NULL));
        DEXPECT(WBStore::DeriveBtcSlot(pqWid, 1u, 1u, false, false, chg1, NULL, NULL));
        DEXPECT(!(recv0.address == recv1.address) && !(recv0.address == chg0.address) &&
                !(chg0.address == chg1.address));

        DInt32 nextRecvIdx = 0, nextChgIdx = 0;
        DEXPECT(WBStore::AdvanceBtcReceiveIndex(pqWid, &nextRecvIdx) && nextRecvIdx == 1);
        DEXPECT(WBStore::AdvanceBtcChangeIndex(pqWid, &nextChgIdx) && nextChgIdx == 1);

        // 导出 .btcwitvault -> Clear -> Import 必须完整恢复地址、HD 序号与后量子指纹
        DStringA exportedVault, importedWid;
        DEXPECT(WBStore::ExportWalletVault(pqWid, "BackupPass!2026", DWEB3_SCHEME_MLDSA65, NULL, exportedVault, NULL,
                                           &fastOpts));
        DEXPECT(WBStore::Clear());
        DEXPECT_EQ_INT(WBStore::Count(), 0);
        DEXPECT(
            WBStore::ImportWalletVault(exportedVault.GetStr(), "BackupPass!2026", DStringA(), importedWid, NULL, NULL));
        WBWallet restoredW;
        DEXPECT(WBStore::GetById(importedWid, &restoredW));
        DEXPECT(restoredW.btcAddress == pqW.btcAddress && restoredW.btcTaprootAddress == pqW.btcTaprootAddress);
        DEXPECT_EQ_INT(restoredW.btcReceiveIndex, 1);
        DEXPECT_EQ_INT(restoredW.btcChangeIndex, 1);
        DEXPECT(restoredW.pqMlDsa65Fp == pqW.pqMlDsa65Fp);

        // BTC 显式找零地址路由 (离线签名须接受同网找零地址并拒绝跨网找零地址)
        DWeb3TransferReq btcRotReq;
        btcRotReq.family = DWEB3_FAMILY_BTC;
        DStdLib::memcpy(btcRotReq.privateKey, recv0.privateKey, 32);
        btcRotReq.toAddress = recv1.address;
        btcRotReq.humanAmount = "0.001";
        btcRotReq.btcPrevValueSats = 500000ULL;
        btcRotReq.btcFeeRateSatVb = 2ULL;
        btcRotReq.btcChangeAddress = chg0.address;
        DWeb3TransferResult btcRotRes;
        DEXPECT(DWeb3Engine::BuildOfflineTransfer(btcRotReq, btcRotRes) && btcRotRes.ok);
        btcRotReq.btcChangeAddress = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";  // 跨网找零必须 fail-closed
        DEXPECT(!DWeb3Engine::BuildOfflineTransfer(btcRotReq, btcRotRes));
    }
    else
    {
        // 无系统加密凭据库 (如无头 Linux CI) 必须 fail-closed，绝不明文落盘私钥
        DBool pqSecOk = true;
        DEXPECT(WBStore::Upsert(pqW, pqSecJson, &pqSecOk).IsEmpty());
        DEXPECT(!pqSecOk);
        pqSecJson.Zero();
    }

    // BTC on-chain pubkey exposure parser unit test
    DBtcAddressStats btcStats;
    DStringA statsErr;
    DEXPECT(DBtcNode::ParseAddressStats(
        "{\"chain_stats\":{\"funded_txo_count\":2,\"funded_txo_sum\":200000,\"spent_txo_count\":0,\"spent_txo_sum\":0,"
        "\"tx_count\":2},\"mempool_stats\":{\"funded_txo_count\":0,\"funded_txo_sum\":0,\"spent_txo_count\":0,"
        "\"spent_txo_sum\":0,\"tx_count\":0}}",
        btcStats, statsErr));
    DEXPECT(!btcStats.IsPubKeyExposed() && btcStats.totalSats == 200000ULL);
    DEXPECT(DBtcNode::ParseAddressStats(
        "{\"chain_stats\":{\"funded_txo_count\":2,\"funded_txo_sum\":200000,\"spent_txo_count\":1,"
        "\"spent_txo_sum\":50000,\"tx_count\":3}}",
        btcStats, statsErr));
    DEXPECT(btcStats.IsPubKeyExposed() && btcStats.spentTxoCount == 1u);

    // [WB-12] 全局代理 URL 校验、脱敏与加密持久化 (HTTP CONNECT / SOCKS5 / SOCKS4a)
    DStringA proxyErr;
    DEXPECT(DWeb3Engine::ValidateProxyUrl("", &proxyErr));
    DEXPECT(DWeb3Engine::ValidateProxyUrl("http://127.0.0.1:7890", &proxyErr));
    DEXPECT(DWeb3Engine::ValidateProxyUrl("socks5://127.0.0.1:10808", &proxyErr));
    DEXPECT(DWeb3Engine::ValidateProxyUrl("socks5h://alice:secret@proxy.local:1080", &proxyErr));
    DEXPECT(DWeb3Engine::ValidateProxyUrl("socks5://[::1]:10808", &proxyErr));
    DEXPECT(DWeb3Engine::ValidateProxyUrl("socks4a://127.0.0.1:9050", &proxyErr));
    DEXPECT(!DWeb3Engine::ValidateProxyUrl("https://127.0.0.1:7890", &proxyErr));
    DEXPECT(!DWeb3Engine::ValidateProxyUrl("ftp://127.0.0.1:21", &proxyErr));
    DEXPECT(!DWeb3Engine::ValidateProxyUrl("http://127.0.0.1:7890/badpath", &proxyErr));
    DEXPECT(!DWeb3Engine::ValidateProxyUrl("http://127.0.0.1:0", &proxyErr));
    DEXPECT(!DWeb3Engine::ValidateProxyUrl("http://127.0.0.1:70000", &proxyErr));
    DEXPECT(!DWeb3Engine::ValidateProxyUrl("http://127.0.0.1:7890\r\nX: y", &proxyErr));

    DEXPECT(WBStore::RedactProxyUrl("http://127.0.0.1:7890") == "http://127.0.0.1:7890");
    DEXPECT(WBStore::RedactProxyUrl("socks5://alice:s3cr3t@127.0.0.1:10808") == "socks5://***@127.0.0.1:10808");
    DEXPECT(WBStore::RedactProxyUrl("SOCKS5H://u:p@[::1]:1080") == "socks5h://***@[::1]:1080");
    DEXPECT(WBStore::RedactProxyUrl("https://bad:80") == "<redacted-proxy>");

    if (DSecretStore::IsAvailable())
    {
        DEXPECT(WBStore::SetProxyUrl("socks5://user:pw@127.0.0.1:10808", &proxyErr));
        DEXPECT(WBStore::GetProxyUrl() == "socks5://user:pw@127.0.0.1:10808");
        DEXPECT(DWeb3Engine::GetDefaultProxy() == "socks5://user:pw@127.0.0.1:10808");
        // 写入非法代理须 fail-closed 且保留已保存代理
        DEXPECT(!WBStore::SetProxyUrl("https://127.0.0.1:7890", &proxyErr));
        DEXPECT(WBStore::GetProxyUrl() == "socks5://user:pw@127.0.0.1:10808");
        // Reload 后应从加密凭据库重新恢复代理配置
        WBStore::Reload();
        DEXPECT(WBStore::GetProxyUrl() == "socks5://user:pw@127.0.0.1:10808");
        DEXPECT(DWeb3Engine::GetDefaultProxy() == "socks5://user:pw@127.0.0.1:10808");
        // 置空即可恢复直连
        DEXPECT(WBStore::SetProxyUrl("", &proxyErr));
        DEXPECT(WBStore::GetProxyUrl().IsEmpty());
        DEXPECT(DWeb3Engine::GetDefaultProxy().IsEmpty());
        // Clear 须同步擦除持久化代理
        DEXPECT(WBStore::SetProxyUrl("http://127.0.0.1:7890", &proxyErr));
        DEXPECT(!WBStore::GetProxyUrl().IsEmpty());
    }
    else
    {
        DEXPECT(!WBStore::SetProxyUrl("http://127.0.0.1:7890", &proxyErr));
        DEXPECT(WBStore::GetProxyUrl().IsEmpty());
    }

    // [WB-13] 节点 HTTP / JSON-RPC 调用日志追踪、URL/代理脱敏与截断测试
    DEXPECT(DWeb3Engine::RedactLogUrl(
                "https://mempool.space/api/address/bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu/utxo") ==
            "https://mempool.space/api/address/bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu/utxo");
    DEXPECT(DWeb3Engine::RedactLogUrl("https://api.trongrid.io/wallet/broadcasthex") ==
            "https://api.trongrid.io/wallet/broadcasthex");
    DEXPECT(DWeb3Engine::RedactLogUrl(
                "https://user:secret@eth-mainnet.g.alchemy.com/v2/abcdef0123456789abcdef0123456789?apikey=xyz") ==
            "https://***@eth-mainnet.g.alchemy.com/v2/<redacted>?<redacted>");
    DEXPECT(DWeb3Engine::RedactLogUrl("https://my-node.quiknode.pro/0123456789abcdef0123456789abcdef01234567/") ==
            "https://my-node.quiknode.pro/<redacted>/");

    DWeb3Engine::InitNetLog();
    DWeb3Engine::ClearNetLogs();
    DWeb3Engine::RecordNetLog("BTC", "GET", "/v1/fees/recommended", "https://mempool.space/api/v1/fees/recommended",
                              "socks5://alice:pw@127.0.0.1:10808", 200, 128ULL, true, "", 0,
                              "{\"fastestFee\":4,\"halfHourFee\":3}", -1, "");
    DWeb3Engine::RecordNetLog("EVM", "POST", "eth_sendRawTransaction", "http://127.0.0.1:8545",
                              "socks5://alice:pw@127.0.0.1:10808", 500, 42ULL, false,
                              "{\"jsonrpc\":\"2.0\",\"method\":\"eth_sendRawTransaction\"}", -1,
                              "{\"error\":{\"message\":\"insufficient funds\"}}", -1, "insufficient funds");

    DWeb3NetLogEntry logBuf[4];
    DUInt64 logTotal = 0;
    DInt32 logN = DWeb3Engine::GetNetLogs(logBuf, 4, &logTotal);
    DEXPECT(logN == 2 && logTotal == 2ULL);
    // 倒序返回: 最新条目在索引 0, 且 localhost 自动绕过代理显示为空(直连)
    DEXPECT(logBuf[0].seq == 2ULL && logBuf[0].chain == "EVM" && logBuf[0].operation == "eth_sendRawTransaction");
    DEXPECT(logBuf[0].durationMs == 42ULL && !logBuf[0].ok && logBuf[0].statusCode == 500);
    DEXPECT(logBuf[0].proxy.IsEmpty() && logBuf[0].error == "insufficient funds");
    // 较早条目在索引 1, 代理密码须脱敏为 ***@
    DEXPECT(logBuf[1].seq == 1ULL && logBuf[1].chain == "BTC" && logBuf[1].durationMs == 128ULL && logBuf[1].ok);
    DEXPECT(logBuf[1].proxy == "socks5://***@127.0.0.1:10808");
    DWeb3Engine::ClearNetLogs();
    DEXPECT(DWeb3Engine::GetNetLogs(logBuf, 4, &logTotal) == 0 && logTotal == 0ULL);

    // [WB-14] BTC Native SegWit P2WSH 多签 (BIP-48 / BIP-67 / BIP-380 / SLIP-132) + BIP-174 PSBT 协作全流程
    {
        DStringA msMnemA, msMnemB, msMnemC;
        DEXPECT(WBStore::GenerateMnemonic(12, msMnemA));
        DEXPECT(WBStore::GenerateMnemonic(12, msMnemB));
        DEXPECT(WBStore::GenerateMnemonic(12, msMnemC));

        // 1. BIP-48 主网/测试网扩展公钥导出与 SLIP-132 Zpub/Vpub 互转验证
        DBtcCosigner csA, csB, csC, csTestA, csTestB;
        DStringA zpubA, zpubB, zpubC, vpubA, vpubB;
        DEXPECT(DBtcMultisig::ExportBip48CosignerFromMnemonic(msMnemA.GetStr(), "", 0u, false, csA, &zpubA));
        DEXPECT(DBtcMultisig::ExportBip48CosignerFromMnemonic(msMnemB.GetStr(), "", 0u, false, csB, &zpubB));
        DEXPECT(DBtcMultisig::ExportBip48CosignerFromMnemonic(msMnemC.GetStr(), "", 0u, false, csC, &zpubC));
        DEXPECT(DBtcMultisig::ExportBip48CosignerFromMnemonic(msMnemA.GetStr(), "", 0u, true, csTestA, &vpubA));
        DEXPECT(DBtcMultisig::ExportBip48CosignerFromMnemonic(msMnemB.GetStr(), "", 0u, true, csTestB, &vpubB));
        DEXPECT(DStdLib::strncmp(csA.xpub.GetStr(), "xpub", 4) == 0);
        DEXPECT(DStdLib::strncmp(zpubA.GetStr(), "Zpub", 4) == 0);
        DEXPECT(DStdLib::strncmp(csTestA.xpub.GetStr(), "tpub", 4) == 0);
        DEXPECT(DStdLib::strncmp(vpubA.GetStr(), "Vpub", 4) == 0);

        DBtcCosigner parsedFromZpub, parsedFromVpub;
        DEXPECT(DBtcMultisig::ParseCosignerKey(zpubB.GetStr(), parsedFromZpub));
        DEXPECT(!parsedFromZpub.isTestnet && parsedFromZpub.xpub == csB.xpub);
        DEXPECT(DBtcMultisig::ParseCosignerKey(vpubA.GetStr(), parsedFromVpub));
        DEXPECT(parsedFromVpub.isTestnet && parsedFromVpub.xpub == csTestA.xpub);

        // 2. BIP-67 sortedmulti 顺序无关性 & 62 字符 Bech32 P2WSH 地址
        DBtcMultisigPolicy polABC, polCBA;
        polABC.threshold = 2;
        polABC.total = 3;
        polABC.isTestnet = false;
        polABC.cosigners[0] = csA;
        polABC.cosigners[1] = csB;
        polABC.cosigners[2] = csC;

        polCBA.threshold = 2;
        polCBA.total = 3;
        polCBA.isTestnet = false;
        polCBA.cosigners[0] = csC;
        polCBA.cosigners[1] = csB;
        polCBA.cosigners[2] = csA;

        DBtcMultisigAddress addrABC0, addrCBA0, chgABC0;
        DEXPECT(DBtcMultisig::DeriveAddress(polABC, 0u, 0u, addrABC0));
        DEXPECT(DBtcMultisig::DeriveAddress(polCBA, 0u, 0u, addrCBA0));
        DEXPECT(DBtcMultisig::DeriveAddress(polABC, 1u, 0u, chgABC0));
        DEXPECT(addrABC0.address == addrCBA0.address);
        DEXPECT(addrABC0.address.GetDataLength() == 62);
        DEXPECT(DStdLib::strncmp(addrABC0.address.GetStr(), "bc1q", 4) == 0);
        DEXPECT(addrABC0.address != chgABC0.address);
        DEXPECT(DBtcAddress::Validate(addrABC0.address.GetStr()));

        // 测试网 2-of-2 P2WSH 地址应为 62 字符 tb1q...
        DBtcMultisigPolicy polTest;
        polTest.threshold = 2;
        polTest.total = 2;
        polTest.isTestnet = true;
        polTest.cosigners[0] = csTestA;
        polTest.cosigners[1] = csTestB;
        DBtcMultisigAddress testAddr0;
        DEXPECT(DBtcMultisig::DeriveAddress(polTest, 0u, 0u, testAddr0));
        DEXPECT(testAddr0.address.GetDataLength() == 62);
        DEXPECT(DStdLib::strncmp(testAddr0.address.GetStr(), "tb1q", 4) == 0);

        // 3. BIP-380 Output Descriptor 校验和往返与篡改/非法策略 fail-closed 拦截
        DStringA descABC = DBtcMultisig::FormatDescriptor(polABC, true);
        DEXPECT(DStdLib::strncmp(descABC.GetStr(), "wsh(sortedmulti(2,", 18) == 0);
        DEXPECT(DStdLib::strchr(descABC.GetStr(), '#') != NULL);
        DBtcMultisigPolicy parsedPol;
        DEXPECT(DBtcMultisig::ParseDescriptor(descABC.GetStr(), parsedPol));
        DEXPECT_EQ_INT(parsedPol.threshold, 2);
        DEXPECT_EQ_INT(parsedPol.total, 3);
        DBtcMultisigAddress addrParsed0;
        DEXPECT(DBtcMultisig::DeriveAddress(parsedPol, 0u, 0u, addrParsed0));
        DEXPECT(addrParsed0.address == addrABC0.address);

        // 篡改 Descriptor 校验和末位必须拒收
        DStringA badDesc = descABC;
        DInt32 dlen = badDesc.GetDataLength();
        DStringA badDescMut(badDesc.GetStr(), dlen - 1);
        badDescMut.Append(badDesc.GetStr()[dlen - 1] == 'a' ? "b" : "a");
        DBtcMultisigPolicy badPol;
        DEXPECT(!DBtcMultisig::ParseDescriptor(badDescMut.GetStr(), badPol));

        // 重复共签方 / 跨网混用 / 阈值越界 / xprv 私钥泄漏必须 fail-closed 拒绝
        DBtcMultisigPolicy dupPol = polABC;
        dupPol.cosigners[2] = csA;
        DEXPECT(!DBtcMultisig::ValidatePolicy(dupPol));
        DBtcMultisigPolicy mixNetPol = polABC;
        mixNetPol.cosigners[2] = csTestA;
        DEXPECT(!DBtcMultisig::ValidatePolicy(mixNetPol));
        DBtcMultisigPolicy overThrPol = polABC;
        overThrPol.threshold = 4;
        DEXPECT(!DBtcMultisig::ValidatePolicy(overThrPol));
        DBtcCosigner xprvReject;
        DEXPECT(
            !DBtcMultisig::ParseCosignerKey("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWU"
                                            "tg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
                                            xprvReject));

        // 4. BIP-174 PSBT 端到端 2-of-3 离线协作: Create -> Inspect -> SignA -> SignB -> Combine -> Finalize -> InspectSignedP2WSH
        DBtcPsbtDoc* psbtBase = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtDoc* psbtA = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtDoc* psbtB = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtDoc* psbtMerged = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtInspectSummary* sum0 = ::new (DNewNothrow) DBtcPsbtInspectSummary();
        DBtcPsbtInspectSummary* sum1 = ::new (DNewNothrow) DBtcPsbtInspectSummary();
        DBtcPsbtInspectSummary* sum2 = ::new (DNewNothrow) DBtcPsbtInspectSummary();
        DBtcSignedTx* finalTx = ::new (DNewNothrow) DBtcSignedTx();
        DEXPECT(psbtBase && psbtA && psbtB && psbtMerged && sum0 && sum1 && sum2 && finalTx);
        if (psbtBase && psbtA && psbtB && psbtMerged && sum0 && sum1 && sum2 && finalTx)
        {
            DBtcUtxo msUtxo;
            DEXPECT(
                DBtcTx::TxidFromHex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", msUtxo.txid));
            msUtxo.vout = 1u;
            msUtxo.valueSats = 500000ULL;
            DBtcOutput msRecip;
            msRecip.address = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
            msRecip.valueSats = 100000ULL;

            DEXPECT(DBtcPsbt::CreateMultisig(polABC, 0u, 0u, &msUtxo, 1, &msRecip, 1, 5ULL, 0u, *psbtBase));
            DStringA b64Base;
            DEXPECT(DBtcPsbt::ToBase64(*psbtBase, b64Base));
            DEXPECT(DStdLib::strncmp(b64Base.GetStr(), "cHNidP8", 7) == 0);
            DEXPECT(DBtcPsbt::FromBase64(b64Base.GetStr(), *psbtA));
            DEXPECT(DBtcPsbt::FromBase64(b64Base.GetStr(), *psbtB));

            // 核验 0 签状态 + 找零防劫持 (output[1] 必须被识别为本多签找零)
            DEXPECT(DBtcPsbt::Inspect(*psbtBase, &polABC, false, *sum0));
            DEXPECT_EQ_INT(sum0->outputCount, 2);
            DEXPECT(!sum0->outputs[0].isOwnChange && sum0->outputs[1].isOwnChange);
            DEXPECT(sum0->outputs[1].changeBranch == 1u && sum0->outputs[1].changeIndex == 0u);
            DEXPECT_EQ_INT(sum0->minSignedCount, 0);
            DEXPECT(!sum0->readyToFinalize);
            DEXPECT(!DBtcPsbt::Finalize(*psbtBase, *finalTx));

            // Signer A 与 Signer B 分别独立离线签署各自副本
            DInt32 addedA = 0, addedB = 0;
            DEXPECT(DBtcPsbt::SignWithMnemonic(*psbtA, msMnemA.GetStr(), "", 0u, false, addedA) && addedA == 1);
            DEXPECT(DBtcPsbt::Inspect(*psbtA, &polABC, false, *sum1));
            DEXPECT_EQ_INT(sum1->minSignedCount, 1);
            DEXPECT(!sum1->readyToFinalize);
            DEXPECT(!DBtcPsbt::Finalize(*psbtA, *finalTx));

            DEXPECT(DBtcPsbt::SignWithMnemonic(*psbtB, msMnemB.GetStr(), "", 0u, false, addedB) && addedB == 1);

            // 合并两份独立部分签名 PSBT 并完结生成可广播 P2WSH 原始交易
            DEXPECT(DBtcPsbt::Combine(*psbtA, *psbtB, *psbtMerged));
            DEXPECT(DBtcPsbt::Inspect(*psbtMerged, &polABC, false, *sum2));
            DEXPECT_EQ_INT(sum2->minSignedCount, 2);
            DEXPECT(sum2->readyToFinalize);
            DEXPECT(DBtcPsbt::Finalize(*psbtMerged, *finalTx));
            DEXPECT(finalTx->rawLen > 100 && finalTx->txidHex == sum0->txidHex);

            // 经由 DBtcMultisig::InspectSignedP2WSH (即广播前本地门禁) 严格验签通过
            DByte chkTxid[32];
            DInt32 chkIn = 0, chkOut = 0;
            DEXPECT(DBtcMultisig::InspectSignedP2WSH(finalTx->rawBytes, finalTx->rawLen, chkTxid, &chkIn, &chkOut));
            DEXPECT_EQ_INT(chkIn, 1);
            DEXPECT_EQ_INT(chkOut, 2);
            DEXPECT(DBtcTx::TxidToHex(chkTxid) == finalTx->txidHex);

            // 5. WBStore 持久化 + 重载 + 通过 WBStore::SignBtcPsbtWithWallet 端到端签署
            if (DSecretStore::IsAvailable())
            {
                WBWallet localSignerA;
                localSignerA.name = "Local Signer A";
                DStringA secJsonA;
                DEXPECT(WBStore::PopulateDerivedAddresses(localSignerA, msMnemA.GetStr(), "", &secJsonA));
                DStringA idSignerA = WBStore::Upsert(localSignerA, secJsonA);
                secJsonA.Zero();
                DEXPECT(!idSignerA.IsEmpty());

                WBWallet savedMs;
                DBool msSecStored = false;
                DStringA msId =
                    WBStore::CreateBtcMultisigWallet("Corp Treasury 2-of-3", descABC.GetStr(), idSignerA, "", 0, "",
                                                     NULL, NULL, 0, &savedMs, &msSecStored, NULL, NULL);
                DEXPECT(!msId.IsEmpty() && savedMs.btcIsMultisig && savedMs.btcMultisigM == 2 &&
                        savedMs.btcMultisigN == 3);
                DEXPECT(savedMs.btcAddress == addrABC0.address);
                DEXPECT(savedMs.btcMultisigLocalWalletId == idSignerA);

                WBStore::Reload();
                WBWallet reloadedMs;
                DEXPECT(WBStore::GetById(msId, &reloadedMs));
                DEXPECT(reloadedMs.btcIsMultisig && reloadedMs.btcMultisigM == 2 && reloadedMs.btcMultisigN == 3);
                DEXPECT(reloadedMs.btcAddress == addrABC0.address);
                DEXPECT(reloadedMs.btcMultisigDescriptor == descABC);
                DEXPECT(reloadedMs.btcMultisigLocalWalletId == idSignerA);

                DBtcMultisigAddress slot1;
                DEXPECT(WBStore::DeriveBtcMultisigSlot(msId, 0u, 1u, slot1));
                DEXPECT(slot1.address.GetDataLength() == 62 && slot1.address != addrABC0.address);

                DStringA storeSignedB64;
                DInt32 storeAdded = 0;
                DEXPECT(WBStore::SignBtcPsbtWithWallet(msId, false, b64Base.GetStr(), storeSignedB64, &storeAdded));
                DEXPECT_EQ_INT(storeAdded, 1);
                DEXPECT(!storeSignedB64.IsEmpty());
            }
            else
            {
                // 无头 Linux CI 无系统钥匙串: 验证纯观察多签钱包的持久化、重载与槽位派生
                WBWallet savedMs;
                DBool msSecStored = false;
                DStringA msId = WBStore::CreateBtcMultisigWallet("Watch Treasury 2-of-3", descABC.GetStr(), "", "", 0,
                                                                 "", NULL, NULL, 0, &savedMs, &msSecStored, NULL, NULL);
                DEXPECT(!msId.IsEmpty() && savedMs.btcIsMultisig && savedMs.btcAddress == addrABC0.address);
                WBStore::Reload();
                WBWallet reloadedMs;
                DEXPECT(WBStore::GetById(msId, &reloadedMs) && reloadedMs.btcMultisigDescriptor == descABC);
                DBtcMultisigAddress slot1;
                DEXPECT(WBStore::DeriveBtcMultisigSlot(msId, 0u, 1u, slot1));
                DEXPECT(slot1.address.GetDataLength() == 62 && slot1.address != addrABC0.address);
            }
        }
        delete psbtBase;
        delete psbtA;
        delete psbtB;
        delete psbtMerged;
        delete sum0;
        delete sum1;
        delete sum2;
        delete finalTx;

        msMnemA.Zero();
        msMnemB.Zero();
        msMnemC.Zero();
    }

    // [WB-15] DBtcInspector 全类型交易解剖 + 本地 SPV 默克尔验真 + DBtcNode 详情解析
    {
        DByte sk[32];
        DStdLib::memset(sk, 0x22, sizeof(sk));
        DByte h160[20], pub33[33];
        DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(sk, h160, pub33));
        DStringA addrSegwit = DBtcAddress::ToBech32P2WPKH(h160, false);
        DStringA addrLegacy = DBtcAddress::ToBase58P2PKH(h160, false);
        DStringA addrNested = DBtcAddress::ToBase58NestedP2WPKH(h160, false);
        DStringA addrTaproot = DBtcTx::PrivKeyToTaprootAddress(sk, false);
        DStringA addrP2A = DBtcAddress::ToBech32mP2A(false);
        DEXPECT(addrLegacy.GetStr()[0] == '1');
        DEXPECT(addrNested.GetStr()[0] == '3');
        DEXPECT(addrP2A == "bc1pfeessrawgf");

        DBtcUtxo u;
        DStdLib::memset(u.txid, 0x44, 32);
        u.vout = 0;
        u.valueSats = 200000ULL;

        // 构造一笔包含普通输出 + OP_RETURN + v3 TRUC + P2A + nLockTime 的综合 SegWit 交易
        DBtcOutput outs[2];
        outs[0].address = addrTaproot;
        outs[0].valueSats = 50000ULL;
        const DChar* memo = "BTCWitWallet-2026-Proof";
        DEXPECT(DBtcAddress::BuildOpReturnScript((const DByte*)memo, (DInt32)DStdLib::strlen(memo),
                                                 outs[1].scriptPubKey, &outs[1].scriptPubKeyLen));
        outs[1].valueSats = 0ULL;

        DBtcBuildOptions opts;
        opts.spendKind = DBTC_SPEND_P2WPKH;
        opts.txVersion = 3u;
        opts.lockTime = 850000u;
        opts.enableRbf = true;
        opts.appendP2AAnchor = true;
        opts.useExactInputs = true;

        DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
        DBtcDecodedTx* dec = ::new (DNewNothrow) DBtcDecodedTx();
        DEXPECT(stx != NULL && dec != NULL);
        if (stx && dec)
        {
            DEXPECT(DBtcTx::SelectCoinsAndBuildEx(sk, &u, 1, outs, 2, 5ULL, addrSegwit.GetStr(), opts, *stx));
            DEXPECT(DBtcInspector::ValidateForBroadcast(stx->rawBytes, stx->rawLen));
            DEXPECT(DBtcInspector::DecodeRawTx(stx->rawBytes, stx->rawLen, false, *dec));
            DEXPECT(dec->ok && dec->isSegwit && dec->isTrucV3 && dec->rbfSignaled);
            DEXPECT_EQ_INT((DInt32)dec->version, 3);
            DEXPECT_EQ_INT((DInt32)dec->lockTime, 850000);
            DEXPECT(dec->txidHex == stx->txidHex);
            DEXPECT(dec->segwitDiscountPct > 0 && dec->witnessBytes > 0 && dec->segmentCount >= 6);
            DBool sawOpRet = false, sawP2A = false;
            for (DInt32 i = 0; i < dec->outputCount; ++i)
            {
                if (dec->outputs[i].scriptType == "OP_RETURN" && dec->outputs[i].opReturnText == memo) sawOpRet = true;
                if (dec->outputs[i].scriptType == "P2A" && dec->outputs[i].address == "bc1pfeessrawgf") sawP2A = true;
            }
            DEXPECT(sawOpRet && sawP2A);
        }
        delete stx;
        delete dec;

        // 构造真实 4 叶子 2 层 SHA256d 默克尔树验证 SPV 验真与 1-bit 篡改拦截
        DByte leaves[4][32];
        for (DInt32 i = 0; i < 4; ++i)
            DStdLib::memset(leaves[i], (DByte)(0x10 + i), 32);
        DByte pair01[64], pair23[64], node01[32], node23[32], rootPair[64], rootInt[32];
        DStdLib::memcpy(pair01, leaves[0], 32);
        DStdLib::memcpy(pair01 + 32, leaves[1], 32);
        DBtcTx::Hash256(pair01, 64, node01);
        DStdLib::memcpy(pair23, leaves[2], 32);
        DStdLib::memcpy(pair23 + 32, leaves[3], 32);
        DBtcTx::Hash256(pair23, 64, node23);
        DStdLib::memcpy(rootPair, node01, 32);
        DStdLib::memcpy(rootPair + 32, node23, 32);
        DBtcTx::Hash256(rootPair, 64, rootInt);

        // Bitcoin 展示序 = 内部序字节反转
        DByte tx1Disp[32], sib0Disp[32], sib1Disp[32], rootDisp[32];
        for (DInt32 i = 0; i < 32; ++i)
        {
            tx1Disp[i] = leaves[1][31 - i];
            sib0Disp[i] = leaves[0][31 - i];
            sib1Disp[i] = node23[31 - i];
            rootDisp[i] = rootInt[31 - i];
        }
        DStringA mpSibs[2];
        mpSibs[0] = DBtcTx::TxidToHex(sib0Disp);
        mpSibs[1] = DBtcTx::TxidToHex(sib1Disp);
        DStringA compRoot;
        DBtcMerkleStep steps[4];
        DInt32 stepCnt = 0;
        DEXPECT(DBtcInspector::VerifyMerkleProof(DBtcTx::TxidToHex(tx1Disp).GetStr(), 1u, mpSibs, 2,
                                                 DBtcTx::TxidToHex(rootDisp).GetStr(), steps, 4, &stepCnt, &compRoot));
        DEXPECT_EQ_INT(stepCnt, 2);
        DEXPECT(compRoot == DBtcTx::TxidToHex(rootDisp));
        // 篡改 1 bit -> 必须验真失败
        DByte badRootDisp[32];
        DStdLib::memcpy(badRootDisp, rootDisp, 32);
        badRootDisp[0] ^= 0x01;
        DEXPECT(!DBtcInspector::VerifyMerkleProof(DBtcTx::TxidToHex(tx1Disp).GetStr(), 1u, mpSibs, 2,
                                                  DBtcTx::TxidToHex(badRootDisp).GetStr(), NULL, 0, NULL, &compRoot));

        // DBtcNode 纯 JSON 解析单元测试
        DBtcTxFullDetail* det = ::new (DNewNothrow) DBtcTxFullDetail();
        DEXPECT(det != NULL);
        if (det)
        {
            DStringA pErr;
            const DChar* txJson =
                "{\"txid\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
                "\"fee\":550,\"weight\":564,\"status\":{\"confirmed\":true,\"block_height\":840000,"
                "\"block_hash\":\"0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5\","
                "\"block_time\":1713571767},\"vin\":[{\"prevout\":{\"value\":100000,\"scriptpubkey_address\":"
                "\"bc1qtest\"}}],"
                "\"vout\":[{\"value\":99450}]}";
            DEXPECT(DBtcNode::ParseTxSummaryJson(txJson, *det, pErr));
            DEXPECT(det->found && det->confirmed && det->blockHeight == 840000ULL && det->feeSats == 550ULL);
            DEXPECT_EQ_INT(det->inputPrevCount, 1);
            DEXPECT(det->inputPrevValues[0] == 100000ULL);

            DBtcMerkleProofData mpd;
            DEXPECT(
                DBtcNode::ParseMerkleProofJson("{\"block_height\":840000,\"pos\":5,\"merkle\":["
                                               "\"1111111111111111111111111111111111111111111111111111111111111111\"]}",
                                               mpd, pErr));
            DEXPECT(mpd.found && mpd.posInBlock == 5u && mpd.siblingCount == 1);

            DBtcBlockInfo bi;
            DEXPECT(DBtcNode::ParseBlockInfoJson(
                "{\"height\":840000,\"timestamp\":1713571767,\"tx_count\":3050,\"size\":1600000,"
                "\"merkle_root\":\"2222222222222222222222222222222222222222222222222222222222222222\"}",
                bi, pErr));
            DEXPECT(bi.found && bi.txCount == 3050u && bi.merkleRoot.GetDataLength() == 64);

            DBtcOutspend osp[4];
            DInt32 ospN = 0;
            DEXPECT(
                DBtcNode::ParseOutspendsJson("[{\"spent\":false},{\"spent\":true,\"txid\":"
                                             "\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\","
                                             "\"vin\":2,\"status\":{\"confirmed\":true}}]",
                                             osp, 4, ospN, pErr));
            DEXPECT_EQ_INT(ospN, 2);
            DEXPECT(!osp[0].spent && osp[1].spent && osp[1].spentByVin == 2u && osp[1].confirmed);
        }
        delete det;
        DSecureZero(sk, sizeof(sk));
    }

    // [WB-16] Legacy P2PKH / Nested P2SH-P2WPKH / BIP-125 RBF / CPFP / UTXO 冻结与 rawHex 持久化
    {
        DByte sk[32];
        DStdLib::memset(sk, 0x33, sizeof(sk));
        DByte h160[20];
        DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(sk, h160));
        DStringA addrLeg = DBtcAddress::ToBase58P2PKH(h160, false);
        DStringA addrNest = DBtcAddress::ToBase58NestedP2WPKH(h160, false);
        DStringA addrSeg = DBtcAddress::ToBech32P2WPKH(h160, false);

        DBtcUtxo u;
        DStdLib::memset(u.txid, 0x55, 32);
        u.vout = 1;
        u.valueSats = 100000ULL;

        DBtcOutput r;
        r.address = addrSeg;
        r.valueSats = 40000ULL;

        DBtcSignedTx* legTx = ::new (DNewNothrow) DBtcSignedTx();
        DBtcSignedTx* nestTx = ::new (DNewNothrow) DBtcSignedTx();
        DBtcSignedTx* rbfBump = ::new (DNewNothrow) DBtcSignedTx();
        DBtcSignedTx* rbfCancel = ::new (DNewNothrow) DBtcSignedTx();
        DBtcSignedTx* cpfpTx = ::new (DNewNothrow) DBtcSignedTx();
        DBtcDecodedTx* dec = ::new (DNewNothrow) DBtcDecodedTx();
        DEXPECT(legTx && nestTx && rbfBump && rbfCancel && cpfpTx && dec);
        if (legTx && nestTx && rbfBump && rbfCancel && cpfpTx && dec)
        {
            DBtcBuildOptions oLeg;
            oLeg.spendKind = DBTC_SPEND_P2PKH_LEGACY;
            DEXPECT(DBtcTx::SelectCoinsAndBuildEx(sk, &u, 1, &r, 1, 5ULL, addrLeg.GetStr(), oLeg, *legTx));
            DEXPECT(DBtcInspector::ValidateForBroadcast(legTx->rawBytes, legTx->rawLen));
            DEXPECT(DBtcInspector::DecodeRawTx(legTx->rawBytes, legTx->rawLen, false, *dec));
            DEXPECT(!dec->isSegwit && dec->inputs[0].detectedType == "Legacy (P2PKH / P2SH)");

            DBtcBuildOptions oNest;
            oNest.spendKind = DBTC_SPEND_P2SH_P2WPKH;
            DEXPECT(DBtcTx::SelectCoinsAndBuildEx(sk, &u, 1, &r, 1, 5ULL, addrNest.GetStr(), oNest, *nestTx));
            DEXPECT(DBtcInspector::ValidateForBroadcast(nestTx->rawBytes, nestTx->rawLen));
            DEXPECT(DBtcInspector::DecodeRawTx(nestTx->rawBytes, nestTx->rawLen, false, *dec));
            DEXPECT(dec->isSegwit && dec->inputs[0].detectedType == "P2SH-P2WPKH");

            // RBF 加费替换与撤回
            DEXPECT(DBtcTx::BuildRbfReplacement(sk, DBTC_SPEND_P2WPKH, &u, 1, &r, 1, 20ULL, 500ULL, addrSeg.GetStr(),
                                                false, *rbfBump));
            DEXPECT(rbfBump->feeSats >= 500ULL + rbfBump->vsize);
            DEXPECT(DBtcInspector::ValidateForBroadcast(rbfBump->rawBytes, rbfBump->rawLen));

            DEXPECT(DBtcTx::BuildRbfReplacement(sk, DBTC_SPEND_P2WPKH, &u, 1, &r, 1, 25ULL, 500ULL, addrSeg.GetStr(),
                                                true, *rbfCancel));
            DEXPECT_EQ_INT(rbfCancel->finalOutputCount, 1);

            // CPFP 子带父加速: parent 150 vB @ 200 sats -> 目标综合 20 sat/vB
            DEXPECT(DBtcTx::BuildCpfpChild(sk, DBTC_SPEND_P2WPKH, u, 150u, 200ULL, 20ULL, addrSeg.GetStr(), *cpfpTx));
            const DUInt64 pkgFee = 200ULL + cpfpTx->feeSats;
            const DUInt64 pkgVSize = 150ULL + (DUInt64)cpfpTx->vsize;
            DEXPECT(pkgFee >= pkgVSize * 20ULL);
            DEXPECT(DBtcInspector::ValidateForBroadcast(cpfpTx->rawBytes, cpfpTx->rawLen));
        }
        delete legTx;
        delete nestTx;
        delete rbfBump;
        delete rbfCancel;
        delete cpfpTx;
        delete dec;

        // WBStore UTXO 冻结持久化 + Reload
        const DChar* op = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0";
        DEXPECT(WBStore::SetUtxoFrozen(op, true, "Ordinals Inscription #12345"));
        DEXPECT(WBStore::IsUtxoFrozen(op));
        WBStore::Reload();
        DEXPECT(WBStore::IsUtxoFrozen(op));
        DEXPECT(WBStore::SetUtxoFrozen(op, false, ""));
        DEXPECT(!WBStore::IsUtxoFrozen(op));
        DSecureZero(sk, sizeof(sk));
    }

    // [WB-17] Taproot MuSig2 (BIP-327) 3-of-3 聚合地址 + 2 轮签名 + 一次性 Nonce 锁 + 交易装配验签
    {
        DByte sks[3][32];
        DByte pubs[3][33];
        for (DInt32 i = 0; i < 3; ++i)
        {
            DStdLib::memset(sks[i], (DByte)(0x61 + i * 7), 32);
            DByte h160[20];
            DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(sks[i], h160, pubs[i]));
        }
        DBtcMusig2KeyAgg agg1, agg2;
        DEXPECT(DBtcMusig2::AggregateKeys(pubs, 3, false, agg1));
        DEXPECT(DStdLib::strncmp(agg1.taprootAddress.GetStr(), "bc1p", 4) == 0);
        // 打乱顺序 KeySort 结果必须 100% 一致
        DByte revPubs[3][33];
        DStdLib::memcpy(revPubs[0], pubs[2], 33);
        DStdLib::memcpy(revPubs[1], pubs[0], 33);
        DStdLib::memcpy(revPubs[2], pubs[1], 33);
        DEXPECT(DBtcMusig2::AggregateKeys(revPubs, 3, false, agg2));
        DEXPECT(agg1.taprootAddress == agg2.taprootAddress);
        // 拒绝重复公钥
        DByte dupPubs[2][33];
        DStdLib::memcpy(dupPubs[0], pubs[0], 33);
        DStdLib::memcpy(dupPubs[1], pubs[0], 33);
        DBtcMusig2KeyAgg badAgg;
        DEXPECT(!DBtcMusig2::AggregateKeys(dupPubs, 2, false, badAgg));

        // 构造真实 Taproot Key-Path 交易 sighash 并 3 方协作签名
        DBtcUtxo u;
        DStdLib::memset(u.txid, 0x77, 32);
        u.vout = 0;
        u.valueSats = 100000ULL;
        DBtcOutput o;
        o.address = agg1.taprootAddress;
        o.valueSats = 99000ULL;
        DEXPECT(DBtcTx::AddressToScriptPubKey(o.address.GetStr(), o.scriptPubKey, &o.scriptPubKeyLen));
        DByte sighash[32];
        DEXPECT(DBtcTx::ComputeTaprootSighash(2u, &u, 1, 0, agg1.tweakedOutputXOnly, &o, 1, 0u, 0x00, sighash));

        DBtcMusig2SecNonce secNonces[3];
        DByte pubNonces[3][66];
        for (DInt32 i = 0; i < 3; ++i)
            DEXPECT(DBtcMusig2::NonceGen(sks[i], sighash, secNonces[i], pubNonces[i]));
        DByte aggNonce[66];
        DEXPECT(DBtcMusig2::AggregateNonces(pubNonces, 3, aggNonce));

        DByte psigs[3][32];
        for (DInt32 i = 0; i < 3; ++i)
        {
            DEXPECT(DBtcMusig2::PartialSign(secNonces[i], sks[i], agg1, aggNonce, sighash, psigs[i]));
            DEXPECT(DBtcMusig2::PartialSigVerify(psigs[i], pubNonces[i], pubs[i], agg1, aggNonce, sighash));
        }
        // 一次性 secNonce 消费锁: 再次调用 PartialSign 必须失败!
        DByte dummyPsig[32];
        DEXPECT(!DBtcMusig2::PartialSign(secNonces[0], sks[0], agg1, aggNonce, sighash, dummyPsig));

        DByte finalSig[64];
        DEXPECT(DBtcMusig2::PartialSigAggregate(psigs, 3, agg1, aggNonce, sighash, finalSig));
        DEXPECT(DBtcTx::SchnorrVerify(agg1.tweakedOutputXOnly, sighash, finalSig));

        DBtcSignedTx* musigTx = ::new (DNewNothrow) DBtcSignedTx();
        DEXPECT(musigTx != NULL);
        if (musigTx)
        {
            DByte sigsArr[1][64];
            DStdLib::memcpy(sigsArr[0], finalSig, 64);
            DEXPECT(DBtcMusig2::AssembleSignedTaprootTx(&u, 1, &o, 1, sigsArr, 2u, 0u, *musigTx));
            DEXPECT(DBtcInspector::ValidateForBroadcast(musigTx->rawBytes, musigTx->rawLen));
            DBtcUtxo chkIn[2];
            DBtcOutput chkOut[2];
            DInt32 nI = 0, nO = 0;
            DByte chkTxid[32];
            DUInt64 prevVal = u.valueSats;
            DEXPECT(DBtcTx::InspectSignedTaproot(musigTx->rawBytes, musigTx->rawLen, agg1.tweakedOutputXOnly, chkIn, 2,
                                                 nI, chkOut, 2, nO, chkTxid, NULL, &prevVal));
            DEXPECT_EQ_INT(nI, 1);
            DEXPECT_EQ_INT(nO, 1);
        }
        delete musigTx;
        DSecureZero(sks, sizeof(sks));
    }

    // [WB-18] CLTV / CSV / HTLC 可编程脚本金库 + CoinJoin PSBT (BIP-69) + Runes / Ordinals 资产引擎
    {
        DByte skA[32], skB[32], pubA[33], pubB[33], h160A[20], h160B[20];
        DStdLib::memset(skA, 0x81, 32);
        DStdLib::memset(skB, 0x82, 32);
        DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(skA, h160A, pubA));
        DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(skB, h160B, pubB));
        DStringA addrA = DBtcAddress::ToBech32P2WPKH(h160A, false);
        DStringA addrB = DBtcAddress::ToBech32P2WPKH(h160B, false);

        DBtcUtxo u;
        DStdLib::memset(u.txid, 0x99, 32);
        u.vout = 0;
        u.valueSats = 100000ULL;

        DBtcScriptVault* v = ::new (DNewNothrow) DBtcScriptVault();
        DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
        DBtcDecodedTx* dec = ::new (DNewNothrow) DBtcDecodedTx();
        DEXPECT(v && stx && dec);
        if (v && stx && dec)
        {
            // 1. CLTV 绝对时间锁
            DEXPECT(DBtcScripts::BuildCltvVault(pubA, 900000u, false, *v));
            DEXPECT(v->address.GetDataLength() == 62);
            DEXPECT(DBtcScripts::SpendCltvVault(*v, skA, u, addrA.GetStr(), 3ULL, *stx));
            DEXPECT(DBtcInspector::ValidateForBroadcast(stx->rawBytes, stx->rawLen));
            DEXPECT(DBtcInspector::DecodeRawTx(stx->rawBytes, stx->rawLen, false, *dec));
            DEXPECT_EQ_INT((DInt32)dec->lockTime, 900000);

            // 2. CSV 双路径遗产/恢复金库
            DEXPECT(DBtcScripts::BuildCsvRecoveryVault(pubA, pubB, 144u, false, *v));
            DEXPECT(DBtcScripts::SpendCsvRecoveryVault(*v, skA, false, u, addrA.GetStr(), 3ULL, *stx));
            DEXPECT(DBtcInspector::ValidateForBroadcast(stx->rawBytes, stx->rawLen));
            DEXPECT(DBtcScripts::SpendCsvRecoveryVault(*v, skB, true, u, addrB.GetStr(), 3ULL, *stx));
            DEXPECT(DBtcInspector::DecodeRawTx(stx->rawBytes, stx->rawLen, false, *dec));
            DEXPECT(dec->inputs[0].sequence == 144u && dec->inputs[0].hasRelativeTimelock);

            // 3. HTLC 哈希时间锁 (正确原像领款 / 错误原像拒签 / 超时退款)
            const DChar* pre = "btcwitwallet-htlc-atomic-preimage";
            DByte h32[32];
            DDigest::SHA256Span((const DByte*)pre, (DSizeT)DStdLib::strlen(pre), h32);
            DEXPECT(DBtcScripts::BuildHtlcVault(pubA, pubB, h32, 900100u, false, *v));
            DEXPECT(
                !DBtcScripts::SpendHtlcVault(*v, skA, false, (const DByte*)"wrong", 5, u, addrA.GetStr(), 3ULL, *stx));
            DEXPECT(DBtcScripts::SpendHtlcVault(*v, skA, false, (const DByte*)pre, (DInt32)DStdLib::strlen(pre), u,
                                                addrA.GetStr(), 3ULL, *stx));
            DEXPECT(DBtcInspector::ValidateForBroadcast(stx->rawBytes, stx->rawLen));
            DEXPECT(DBtcScripts::SpendHtlcVault(*v, skB, true, NULL, 0, u, addrB.GetStr(), 3ULL, *stx));
            DEXPECT(DBtcInspector::DecodeRawTx(stx->rawBytes, stx->rawLen, false, *dec));
            DEXPECT_EQ_INT((DInt32)dec->lockTime, 900100);
        }
        delete v;

        // 4. 协作式 CoinJoin (2 方 P2WPKH + BIP-69 排序 + 独立签名 + 合并 + 完结)
        DBtcCoinJoinParticipant cj[2];
        DStdLib::memset(cj[0].utxo.txid, 0xa1, 32);
        cj[0].utxo.vout = 0;
        cj[0].utxo.valueSats = 100000ULL;
        DEXPECT(DBtcTx::AddressToScriptPubKey(addrA.GetStr(), cj[0].inputScriptPubKey));
        cj[0].equalOutputAddress = addrA;
        cj[0].changeAddress = addrA;

        DStdLib::memset(cj[1].utxo.txid, 0xa2, 32);
        cj[1].utxo.vout = 1;
        cj[1].utxo.valueSats = 120000ULL;
        DEXPECT(DBtcTx::AddressToScriptPubKey(addrB.GetStr(), cj[1].inputScriptPubKey));
        cj[1].equalOutputAddress = addrB;
        cj[1].changeAddress = addrB;

        DBtcPsbtDoc* cjBase = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtDoc* cjA = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtDoc* cjB = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtDoc* cjMerged = ::new (DNewNothrow) DBtcPsbtDoc();
        DEXPECT(cjBase && cjA && cjB && cjMerged && stx && dec);
        if (cjBase && cjA && cjB && cjMerged && stx && dec)
        {
            DEXPECT(DBtcPsbt::CreateCoinJoin(cj, 2, 50000ULL, 2ULL, *cjBase));
            // BIP-69 校验输出按金额升序排列
            for (DInt32 i = 1; i < cjBase->outputCount; ++i)
                DEXPECT(cjBase->txOutputs[i - 1].valueSats <= cjBase->txOutputs[i].valueSats);

            *cjA = *cjBase;
            *cjB = *cjBase;
            DInt32 addA = 0, addB = 0;
            DEXPECT(DBtcPsbt::SignP2WPKHInputsWithKey(*cjA, skA, addA) && addA == 1);
            DEXPECT(DBtcPsbt::SignP2WPKHInputsWithKey(*cjB, skB, addB) && addB == 1);
            DEXPECT(DBtcPsbt::Combine(*cjA, *cjB, *cjMerged));
            DEXPECT(DBtcPsbt::Finalize(*cjMerged, *stx));
            DEXPECT(DBtcInspector::ValidateForBroadcast(stx->rawBytes, stx->rawLen));
            DEXPECT(DBtcInspector::DecodeRawTx(stx->rawBytes, stx->rawLen, false, *dec));
            DEXPECT_EQ_INT(dec->inputCount, 2);
        }
        delete cjBase;
        delete cjA;
        delete cjB;
        delete cjMerged;
        delete stx;
        delete dec;

        // 5. Runes 符文编解码 (Transfer + Etch + Base-26) 与 Ordinals 铭文信封
        DUInt64 nameVal = 0;
        DEXPECT(DBtcAssets::EncodeRuneName("BTCWIT•GOLD", nameVal));
        DEXPECT(DBtcAssets::DecodeRuneName(nameVal) == "BTCWITGOLD");
        DEXPECT(DBtcAssets::IsLikelyAssetPostageUtxo(546ULL) && !DBtcAssets::IsLikelyAssetPostageUtxo(50000ULL));

        DByte rsBuf[DBTC_MAX_SCRIPT_SIZE];
        DInt32 rsLen = 0;
        DBtcRunestoneInfo rsInfo;
        DEXPECT(DBtcAssets::BuildRunestoneTransfer(840000ULL, 1u, 12345ULL, 0u, 1, rsBuf, rsLen));
        DEXPECT(DBtcAssets::DecodeRunestone(rsBuf, rsLen, rsInfo));
        DEXPECT(rsInfo.ok && rsInfo.edictCount == 1 && rsInfo.edicts[0].blockHeight == 840000ULL &&
                rsInfo.edicts[0].amount == 12345ULL && rsInfo.hasPointer && rsInfo.pointerOutput == 1u);

        DBtcRunestoneInfo etchInfo;
        DEXPECT(DBtcAssets::BuildRunestoneEtch("BTCWITGOLD", "₿", 2u, 1000000ULL, rsBuf, rsLen));
        DEXPECT(DBtcAssets::DecodeRunestone(rsBuf, rsLen, etchInfo));
        DEXPECT(etchInfo.ok && etchInfo.hasEtch && etchInfo.etchName == "BTCWITGOLD" && etchInfo.divisibility == 2u &&
                etchInfo.premine == 1000000ULL);

        DByte ordScript[256];
        DInt32 ordLen = 0;
        const DChar* ordBody = "{\"p\":\"brc-20\",\"op\":\"mint\"}";
        DEXPECT(DBtcAssets::BuildOrdinalsEnvelopeScript("application/json", (const DByte*)ordBody,
                                                        (DInt32)DStdLib::strlen(ordBody), ordScript,
                                                        (DInt32)sizeof(ordScript), ordLen));
        DEXPECT(ordLen > 20 && ordScript[0] == 0x00 && ordScript[1] == 0x63);

        DSecureZero(skA, sizeof(skA));
        DSecureZero(skB, sizeof(skB));
    }

    // ---- [WB-19] 对标 Sparrow: 5 网络 (含 Regtest bcrt1) + ElectrumScriptHash + 三模后端解析器 ----
    {
        DEXPECT(DBtcAddress::IsTestNetwork(DBTC_NET_MAINNET) == false);
        DEXPECT(DBtcAddress::IsTestNetwork(DBTC_NET_TESTNET3) == true);
        DEXPECT(DBtcAddress::IsTestNetwork(DBTC_NET_TESTNET4) == true);
        DEXPECT(DBtcAddress::IsTestNetwork(DBTC_NET_SIGNET) == true);
        DEXPECT(DBtcAddress::IsTestNetwork(DBTC_NET_REGTEST) == true);
        DEXPECT(DWeb3Engine::FindChain("btc-testnet4") != NULL);
        DEXPECT(DWeb3Engine::FindChain("btc-signet") != NULL);
        DEXPECT(DWeb3Engine::FindChain("btc-regtest") != NULL);

        DByte h20[20];
        for (DInt32 i = 0; i < 20; ++i)
            h20[i] = (DByte)(0x10 + i);
        const DStringA regWpkh = DBtcAddress::ToBech32P2WPKHNet(h20, DBTC_NET_REGTEST);
        DEXPECT(regWpkh.GetDataLength() > 40 && DStdLib::strncmp(regWpkh.GetStr(), "bcrt1q", 6) == 0);
        DBtcAddrInfo regInfo;
        DEXPECT(DBtcAddress::ParseAddress(regWpkh.GetStr(), regInfo));
        DEXPECT(regInfo.isRegtest && regInfo.isTestnet && regInfo.type == DBTC_ADDR_P2WPKH);

        DByte x32[32];
        for (DInt32 i = 0; i < 32; ++i)
            x32[i] = (DByte)(0x21 + i);
        const DStringA regTr = DBtcAddress::ToBech32mP2TRNet(x32, DBTC_NET_REGTEST);
        DEXPECT(regTr.GetDataLength() > 58 && DStdLib::strncmp(regTr.GetStr(), "bcrt1p", 6) == 0);
        DBtcAddrInfo regTrInfo;
        DEXPECT(DBtcAddress::ParseAddress(regTr.GetStr(), regTrInfo));
        DEXPECT(regTrInfo.isRegtest && regTrInfo.type == DBTC_ADDR_P2TR);

        // Electrum ScriptHash (SHA256(scriptPubKey) reversed 64-hex)
        const DStringA sh = DBtcAddress::AddressToElectrumScriptHash(regWpkh.GetStr());
        DEXPECT_EQ_INT(sh.GetDataLength(), 64);

        // 三模后端识别与 URL 解析
        DEXPECT(DBtcBackend::DetectKind("https://mempool.space/api") == DBTC_BACKEND_ESPLORA);
        DEXPECT(DBtcBackend::DetectKind("ssl://electrum.blockstream.info:50002") == DBTC_BACKEND_ELECTRUM_TLS);
        DEXPECT(DBtcBackend::DetectKind("tcp://abc123.onion:50001") == DBTC_BACKEND_ELECTRUM_TCP);
        DEXPECT(DBtcBackend::DetectKind("bitcoincore://alice:s3cr3t@127.0.0.1:8332") == DBTC_BACKEND_BITCOIN_CORE_RPC);

        DStringA eHost;
        DUInt16 ePort = 0;
        DBool eTls = false;
        DEXPECT(DBtcBackend::ParseElectrumEndpoint("ssl://electrum.blockstream.info:50002", eHost, ePort, eTls));
        DEXPECT(eHost == "electrum.blockstream.info" && ePort == 50002u && eTls);

        DStringA cUrl, cUser, cPass;
        DEXPECT(DBtcBackend::ParseCoreRpcEndpoint("bitcoincore://rpcu:rpcp@127.0.0.1:8332", cUrl, cUser, cPass));
        DEXPECT(cUrl == "http://127.0.0.1:8332/" && cUser == "rpcu" && cPass == "rpcp");
        cUser.Zero();
        cPass.Zero();

        // RedactRpcUrl 脱敏 Electrum 与 Bitcoin Core 凭据
        const DStringA redCore = WBStore::RedactRpcUrl("bitcoincore://rpcu:secretpass@127.0.0.1:8332");
        DEXPECT(redCore == "bitcoincore://127.0.0.1:8332");
        const DStringA redElec = WBStore::RedactRpcUrl("ssl://electrum.blockstream.info:50002");
        DEXPECT(redElec == "ssl://electrum.blockstream.info:50002");

        // 离线 Electrum / Bitcoin Core JSON 解析器回归
        DUInt64 confSats = 0;
        DInt64 unconfSats = 0;
        DEXPECT(DBtcBackend::ParseElectrumBalanceResult("{\"confirmed\":150000,\"unconfirmed\":-2500}", confSats,
                                                        unconfSats));
        DEXPECT(confSats == 150000ULL && unconfSats == -2500LL);

        DBtcScannedUtxo scU[4];
        DInt32 scCnt = 0;
        const char* elecUnspent =
            "[{\"tx_hash\":\"1111111111111111111111111111111111111111111111111111111111111111\","
            "\"tx_pos\":1,\"value\":90000,\"height\":840000}]";
        DEXPECT(DBtcBackend::ParseElectrumUnspentResult(elecUnspent, 3, scU, 4, scCnt));
        DEXPECT(scCnt == 1 && scU[0].queryIndex == 3 && scU[0].utxo.vout == 1u && scU[0].utxo.valueSats == 90000ULL &&
                scU[0].confirmed);

        DBtcHistoryEntry hist[4];
        DInt32 hCnt = 0;
        const char* elecHist =
            "[{\"tx_hash\":\"2222222222222222222222222222222222222222222222222222222222222222\",\"height\":840001}]";
        DEXPECT(DBtcBackend::ParseElectrumHistoryResult(elecHist, 0, hist, 4, hCnt));
        DEXPECT(hCnt == 1 && hist[0].height == 840001LL);

        DBtcMerkleProofData mpd;
        const char* elecMerkle =
            "{\"merkle\":[\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"],\"pos\":7}";
        DEXPECT(DBtcBackend::ParseElectrumMerkleResult(elecMerkle, 840000ULL, mpd));
        DEXPECT(mpd.found && mpd.posInBlock == 7u && mpd.siblingCount == 1);

        DEXPECT(DBtcBackend::BtcPerKbToSatVb(0.00015) == 15ULL);
        DEXPECT(DBtcBackend::BtcPerKbToSatVb(-1.0) == 0ULL);

        DStringA chainName;
        DUInt64 blkCnt = 0, hdrCnt = 0;
        DBool pruned = false;
        DEXPECT(DBtcBackend::ParseCoreBlockchainInfoResult(
            "{\"chain\":\"main\",\"blocks\":870000,\"headers\":870000,\"pruned\":true}", chainName, blkCnt, hdrCnt,
            pruned));
        DEXPECT(chainName == "main" && blkCnt == 870000ULL && pruned);

        DUInt64 scanTotal = 0;
        DInt32 coreCnt = 0;
        const char* coreScanJson =
            "{\"success\":true,\"total_amount\":0.0025,\"unspents\":[{"
            "\"txid\":\"3333333333333333333333333333333333333333333333333333333333333333\","
            "\"vout\":0,\"amount\":0.0025,\"height\":860000,\"scriptPubKey\":"
            "\"0014101112131415161718191a1b1c1d1e1f20212223\"}]}";
        DEXPECT(DBtcBackend::ParseCoreScanTxOutSetResult(coreScanJson, scU, 4, coreCnt, scanTotal));
        DEXPECT(coreCnt == 1 && scanTotal == 250000ULL && scU[0].utxo.valueSats == 250000ULL);

        DBool accepted = false;
        DStringA rejReason;
        DEXPECT(DBtcBackend::ParseCoreMempoolAcceptResult("[{\"allowed\":true}]", accepted, rejReason));
        DEXPECT(accepted);
        DEXPECT(DBtcBackend::ParseCoreMempoolAcceptResult(
            "[{\"allowed\":false,\"reject-reason\":\"min relay fee not met\"}]", accepted, rejReason));
        DEXPECT(!accepted && rejReason == "min relay fee not met");
    }

    // ---- [WB-20] 对标 Sparrow: BIP-380 单签 Descriptor (4种类型) + Watch-Only Taproot Tweak + 持久化 ----
    {
        const char* testMnem =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        const DBtcInputSpendKind allKinds[4] = { DBTC_SPEND_P2WPKH, DBTC_SPEND_P2TR, DBTC_SPEND_P2SH_P2WPKH,
                                                 DBTC_SPEND_P2PKH_LEGACY };
        for (DInt32 ki = 0; ki < 4; ++ki)
        {
            DBtcSingleDescriptor dExp;
            DEXPECT(DBtcDescriptor::ExportFromMnemonic(testMnem, "", allKinds[ki], 0u, DBTC_NET_MAINNET, dExp));
            DEXPECT(dExp.isValid && dExp.hasMasterFp && !dExp.xpub.IsEmpty());

            const DStringA formatted = DBtcDescriptor::Format(dExp, 2, true);
            DEXPECT(formatted.GetDataLength() > 80);

            DBtcSingleDescriptor dParsed;
            DEXPECT(DBtcDescriptor::Parse(formatted.GetStr(), DBTC_NET_MAINNET, dParsed));
            DEXPECT(dParsed.isValid && dParsed.spendKind == allKinds[ki] && dParsed.xpub == dExp.xpub);

            // 篡改校验和最后 1 字符必须 fail-closed 拒收!
            DStringA badSum = formatted;
            DInt32 bLen = badSum.GetDataLength();
            DChar* rawS = (DChar*)badSum.GetStr();
            DChar orig = rawS[bLen - 1];
            DStringA tampered(badSum.GetStr(), bLen - 1);
            tampered.Append(orig == 'q' ? "p" : "q");
            DBtcSingleDescriptor dBad;
            DEXPECT(!DBtcDescriptor::Parse(tampered.GetStr(), DBTC_NET_MAINNET, dBad));

            // Watch-Only 纯公钥派生地址必须与私钥直接派生地址 100% 一致 (包含 Taproot 公钥 Tweak!)
            DStringA woAddr;
            DEXPECT(DBtcDescriptor::DeriveAddress(dParsed, 0u, 0u, woAddr));
            DEXPECT(!woAddr.IsEmpty());
            if (allKinds[ki] == DBTC_SPEND_P2WPKH)
            {
                DEXPECT(woAddr == "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
                // 同时验证 SLIP-132 zpub 裸导入
                DBtcSingleDescriptor dZpub;
                DEXPECT(DBtcDescriptor::Parse(dExp.slip132Key.GetStr(), DBTC_NET_MAINNET, dZpub));
                DStringA zAddr;
                DEXPECT(DBtcDescriptor::DeriveAddress(dZpub, 0u, 0u, zAddr));
                DEXPECT(zAddr == woAddr);
            }
            else if (allKinds[ki] == DBTC_SPEND_P2TR)
            {
                // BIP-86 官方测试向量首地址 (纯公钥 Tweak 无私钥!)
                DEXPECT(woAddr == "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr");
            }
        }

        // fail-closed 拒绝 xprv 私钥导入观察钱包
        DBtcSingleDescriptor dPrivRej;
        DEXPECT(
            !DBtcDescriptor::Parse("wpkh("
                                   "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vc"
                                   "a1LqdGhUtyoFnCNkfmXRyPXLjbKb/<0;1>/*)",
                                   DBTC_NET_MAINNET, dPrivRej));

        // WBStore Watch-Only 创建 + 落盘重载持久化验证
        DBtcSingleDescriptor trExp;
        DEXPECT(DBtcDescriptor::ExportFromMnemonic(testMnem, "", DBTC_SPEND_P2TR, 0u, DBTC_NET_MAINNET, trExp));
        const DStringA trDescStr = DBtcDescriptor::Format(trExp, 2, true);
        WBWallet woSaved;
        const DStringA woId =
            WBStore::CreateBtcWatchOnlyWallet("Taproot Watch Vault", trDescStr.GetStr(), DBTC_NET_MAINNET, &woSaved);
        DEXPECT(!woId.IsEmpty() && woSaved.btcIsWatchOnly && !WBStore::HasSecret(woId));
        DEXPECT(woSaved.btcAddress == "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr");
        WBStore::Reload();
        WBWallet woReloaded;
        DEXPECT(WBStore::GetById(woId, &woReloaded) && woReloaded.btcIsWatchOnly &&
                woReloaded.btcAddress == woSaved.btcAddress && woReloaded.btcSingleDescriptor == trDescStr);
    }

    // ---- [WB-21] 对标 Sparrow: BIP-370 PSBT v2 + 全类型单签 PSBT (P2TR/P2WPKH/P2SH/P2PKH) + 跨地址多私钥签名 ----
    {
        const char* testMnem =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        const DStringA toAddr("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq");
        const DBtcInputSpendKind psbtKinds[4] = { DBTC_SPEND_P2TR, DBTC_SPEND_P2WPKH, DBTC_SPEND_P2SH_P2WPKH,
                                                  DBTC_SPEND_P2PKH_LEGACY };
        const DUInt32 psbtVers[4] = { 2u, 2u, 2u, 0u };

        DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtDoc* docRt = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtInspectSummary* sum = ::new (DNewNothrow) DBtcPsbtInspectSummary();
        DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
        DEXPECT(doc && docRt && sum && stx);
        if (doc && docRt && sum && stx)
        {
            for (DInt32 k = 0; k < 4; ++k)
            {
                DBtcSingleDescriptor sdesc;
                DEXPECT(DBtcDescriptor::ExportFromMnemonic(testMnem, "", psbtKinds[k], 0u, DBTC_NET_MAINNET, sdesc));

                DBtcUtxo u;
                DStdLib::memset(u.txid, (int)(0x41 + k), 32);
                u.vout = (DUInt32)k;
                u.valueSats = 150000ULL;
                DUInt32 br = 0u, idx = 2u;
                DBtcSignedTx* legPrevTx = NULL;
                if (psbtKinds[k] == DBTC_SPEND_P2PKH_LEGACY)
                {
                    // B5-P0-4: Legacy P2PKH 必须提供经双 SHA-256 验真的完整 nonWitnessUtxo
                    DStringA legAddr;
                    DEXPECT(DBtcDescriptor::DeriveAddress(sdesc, br, idx, legAddr));
                    legPrevTx = ::new (DNewNothrow) DBtcSignedTx();
                    DEXPECT(legPrevTx != NULL);
                    if (legPrevTx)
                    {
                        DByte fundSk[1][DBTC_PRIVKEY_SIZE];
                        DStdLib::memset(fundSk[0], 0x29, 32);
                        const DBtcInputSpendKind fundKind[1] = { DBTC_SPEND_P2WPKH };
                        DBtcUtxo fundU;
                        DStdLib::memset(fundU.txid, 0x55, 32);
                        fundU.vout = 0u;
                        fundU.valueSats = 180000ULL;
                        DBtcOutput fundOut;
                        fundOut.address = legAddr;
                        fundOut.valueSats = 150000ULL;
                        DEXPECT(
                            DBtcTx::BuildAndSignMultiKey(&fundU, fundKind, fundSk, 1, &fundOut, 1, 2u, 0u, *legPrevTx));
                        DSecureZero(fundSk, sizeof(fundSk));
                        DEXPECT(DBtcTx::TxidFromHex(legPrevTx->txidHex.GetStr(), u.txid));
                        u.vout = 0u;
                    }
                }
                DBtcOutput recip;
                recip.address = toAddr;
                recip.valueSats = 50000ULL;

                DEXPECT(DBtcPsbt::CreateSingleSig(sdesc, &u, &br, &idx, 1, &recip, 1, 3ULL, 1u, psbtVers[k], *doc));
                DEXPECT(doc->psbtVersion == psbtVers[k]);

                DStringA b64;
                DEXPECT(DBtcPsbt::ToBase64(*doc, b64));
                DEXPECT(DBtcPsbt::FromBase64(b64.GetStr(), *docRt));
                DEXPECT(docRt->psbtVersion == psbtVers[k]);

                DEXPECT(DBtcPsbt::InspectWithSingleDesc(*docRt, &sdesc, DBTC_NET_MAINNET, *sum));
                DEXPECT(sum->ok && sum->psbtVersion == psbtVers[k] && !sum->readyToFinalize && sum->outputCount == 2);
                DEXPECT(sum->outputs[1].isOwnChange && sum->outputs[1].changeBranch == 1u &&
                        sum->outputs[1].changeIndex == 1u);

                DInt32 added = 0;
                if (psbtKinds[k] == DBTC_SPEND_P2PKH_LEGACY)
                {
                    // 缺失 nonWitnessUtxo 时必须拒签 (防御 CVE-2020-14199)
                    DEXPECT(!DBtcPsbt::SignWithMnemonic(*docRt, testMnem, "", 0u, false, added));
                    DEXPECT(legPrevTx != NULL &&
                            DBtcPsbt::AttachNonWitnessUtxo(*docRt, 0, legPrevTx->rawBytes, legPrevTx->rawLen));
                }
                delete legPrevTx;

                DEXPECT(DBtcPsbt::SignWithMnemonic(*docRt, testMnem, "", 0u, false, added) && added == 1);
                DEXPECT(DBtcPsbt::InspectWithSingleDesc(*docRt, &sdesc, DBTC_NET_MAINNET, *sum));
                DEXPECT(sum->ok && sum->readyToFinalize);

                DEXPECT(DBtcPsbt::Finalize(*docRt, *stx));
                DEXPECT(DBtcInspector::ValidateForBroadcast(stx->rawBytes, stx->rawLen));
            }

            // 跨地址多私钥混合签名 (同一笔交易同时花 4 个不同私钥的 P2WPKH + P2TR + P2SH-P2WPKH + P2PKH UTXO!)
            DBtcUtxo mUtxos[4];
            DBtcInputSpendKind mKinds[4] = { DBTC_SPEND_P2WPKH, DBTC_SPEND_P2TR, DBTC_SPEND_P2SH_P2WPKH,
                                             DBTC_SPEND_P2PKH_LEGACY };
            DByte mKeys[4][DBTC_PRIVKEY_SIZE];
            for (DInt32 i = 0; i < 4; ++i)
            {
                DStdLib::memset(mUtxos[i].txid, (int)(0x71 + i), 32);
                mUtxos[i].vout = (DUInt32)i;
                mUtxos[i].valueSats = 40000ULL;
                DStdLib::memset(mKeys[i], (int)(0x31 + i), 32);
            }
            DBtcOutput mOut;
            mOut.address = toAddr;
            mOut.valueSats = 150000ULL;
            DEXPECT(DBtcTx::BuildAndSignMultiKey(mUtxos, mKinds, mKeys, 4, &mOut, 1, 2u, 0u, *stx));
            DEXPECT(DBtcInspector::ValidateForBroadcast(stx->rawBytes, stx->rawLen));
            DSecureZero(mKeys, sizeof(mKeys));
        }
        delete doc;
        delete docRt;
        delete sum;
        delete stx;
    }

    // ---- [WB-22] 对标 Sparrow: BIP-137 + BIP-322 (含 Taproot) + BIP-21 + BIP-329 + BBQr + WIF + BIP-85 官方向量 ----
    {
        DByte sk[32];
        DStdLib::memset(sk, 0x5c, 32);
        const char* msg = "BTCWitWallet Sparrow Parity Verification 2026";

        // 1. BIP-137 (P2WPKH + P2PKH) 签验与篡改拒绝
        DStringA sig137;
        const DStringA wpkhAddr = DBtcAddress::FromPrivateKey(sk, false, false);
        DEXPECT(DBtcTools::SignMessageBip137(sk, DBTC_SPEND_P2WPKH, msg, sig137));
        DEXPECT(DBtcTools::VerifyMessageBip137(wpkhAddr.GetStr(), msg, sig137.GetStr()));
        DEXPECT(!DBtcTools::VerifyMessageBip137(wpkhAddr.GetStr(), "tampered msg", sig137.GetStr()));

        // 2. BIP-322 Simple (P2WPKH + P2SH-P2WPKH + Taproot P2TR Schnorr!) 签验与篡改拒绝
        const DStringA trAddr = DBtcTx::PrivKeyToTaprootAddress(sk, false);
        DBtcAddrInfo wpkhInfo;
        DEXPECT(DBtcAddress::ParseAddress(wpkhAddr.GetStr(), wpkhInfo) && wpkhInfo.programLen == 20);
        const DStringA nestedAddr = DBtcAddress::ToBase58NestedP2WPKH(wpkhInfo.program, false);
        DStringA sig322W, sig322N, sig322T;
        DEXPECT(DBtcTools::SignMessageBip322Simple(sk, DBTC_SPEND_P2WPKH, msg, sig322W));
        DEXPECT(DBtcTools::VerifyMessageBip322Simple(wpkhAddr.GetStr(), msg, sig322W.GetStr()));
        DEXPECT(!DBtcTools::VerifyMessageBip322Simple(wpkhAddr.GetStr(), "tampered", sig322W.GetStr()));

        DEXPECT(DBtcTools::SignMessageBip322Simple(sk, DBTC_SPEND_P2SH_P2WPKH, msg, sig322N));
        DEXPECT(DBtcTools::VerifyMessageBip322Simple(nestedAddr.GetStr(), msg, sig322N.GetStr()));

        DEXPECT(DBtcTools::SignMessageBip322Simple(sk, DBTC_SPEND_P2TR, msg, sig322T));
        DEXPECT(DBtcTools::VerifyMessageBip322Simple(trAddr.GetStr(), msg, sig322T.GetStr()));
        DEXPECT(!DBtcTools::VerifyMessageBip322Simple(trAddr.GetStr(), "wrong-taproot-msg", sig322T.GetStr()));

        // 3. BIP-21 支付 URI 编解码
        const DStringA uri = DBtcTools::BuildBip21Uri(trAddr.GetStr(), 12345678ULL, "Cold Vault", "Invoice #42");
        DBtcBip21Uri parsedUri;
        DEXPECT(DBtcTools::ParseBip21Uri(uri.GetStr(), parsedUri));
        DEXPECT(parsedUri.valid && parsedUri.address == trAddr && parsedUri.hasAmount &&
                parsedUri.amountSats == 12345678ULL && parsedUri.label == "Cold Vault" &&
                parsedUri.message == "Invoice #42");
        DEXPECT(!DBtcTools::ParseBip21Uri("bitcoin:not-a-valid-addr?amount=1", parsedUri));

        // 4. BIP-329 标准标签 + WBStore 落盘重载 + 冻结 UTXO spendable:false 联动
        DEXPECT(WBStore::SetLabel("addr", trAddr.GetStr(), "Primary Taproot Vault"));
        DEXPECT(WBStore::SetUtxoFrozen("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0", true,
                                       "Ordinals Protection"));
        const DStringA jsonl = WBStore::ExportBip329Jsonl();
        DEXPECT(DStdLib::strstr(jsonl.GetStr(), "\"spendable\":false") != NULL);
        DEXPECT(DStdLib::strstr(jsonl.GetStr(), "Primary Taproot Vault") != NULL);
        WBStore::Reload();
        DEXPECT(WBStore::GetLabelByRef("addr", trAddr.GetStr()) == "Primary Taproot Vault");
        DInt32 impCnt = 0;
        DEXPECT(WBStore::ImportBip329Jsonl(
            "{\"type\":\"tx\",\"ref\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\","
            "\"label\":\"Exchange Withdrawal\"}\n",
            &impCnt));
        DEXPECT(impCnt == 1 &&
                WBStore::GetLabelByRef("tx", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") ==
                    "Exchange Withdrawal");

        // 5. BBQr 多帧动画二维码编解码 (Base32 与 Hex 双编码 + 乱序重组!)
        DByte payload[420];
        for (DInt32 i = 0; i < 420; ++i)
            payload[i] = (DByte)((i * 37 + 13) & 0xFF);
        DStringA bbParts[16];
        DInt32 bbCnt = 0;
        DEXPECT(DBtcTools::EncodeBbqr(payload, 420, 'P', '2', 160, bbParts, 16, bbCnt));
        DEXPECT(bbCnt >= 3);
        // 故意倒序输入验证乱序重组
        DStringA revParts[16];
        for (DInt32 i = 0; i < bbCnt; ++i)
            revParts[i] = bbParts[bbCnt - 1 - i];
        DBuffer bbDec;
        char bbFt = 0;
        DEXPECT(DBtcTools::DecodeBbqr(revParts, bbCnt, bbDec, &bbFt));
        DEXPECT(bbFt == 'P' && bbDec.GetSize() == 420u && DStdLib::memcmp(bbDec.GetBuf(), payload, 420) == 0);

        DInt32 bbHexCnt = 0;
        DEXPECT(DBtcTools::EncodeBbqr(payload, 100, 'T', 'H', 120, bbParts, 16, bbHexCnt));
        DEXPECT(bbHexCnt >= 2 && DBtcTools::DecodeBbqr(bbParts, bbHexCnt, bbDec, &bbFt));
        DEXPECT(bbFt == 'T' && bbDec.GetSize() == 100u && DStdLib::memcmp(bbDec.GetBuf(), payload, 100) == 0);

        // 6. WIF 纸钱包私钥检测 (主网压缩 L1aW... 与非压缩 5Hue... 经典测试向量)
        DBtcWifInfo wifComp, wifUncomp;
        DByte wifSk[32];
        DEXPECT(DBtcTools::InspectWifKey("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn", DBTC_NET_MAINNET,
                                         wifComp, wifSk));
        DEXPECT(wifComp.ok && !wifComp.isTestnet && wifComp.compressed && !wifComp.p2wpkhAddress.IsEmpty() &&
                !wifComp.p2trAddress.IsEmpty() && wifComp.p2pkhAddress == "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
        DSecureZero(wifSk, sizeof(wifSk));

        DEXPECT(DBtcTools::InspectWifKey("5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf", DBTC_NET_MAINNET,
                                         wifUncomp, wifSk));
        DEXPECT(wifUncomp.ok && !wifUncomp.isTestnet && !wifUncomp.compressed && wifUncomp.p2wpkhAddress.IsEmpty() &&
                wifUncomp.p2pkhAddress == "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm");
        DSecureZero(wifSk, sizeof(wifSk));

        // 7. BIP-85 官方规范测试向量 (xprv9s21ZrQH143K2LBW... -> 12 词 & 24 词逐字精确断言!)
        const DByte kBip85Chain[32] = { 0x1b, 0x67, 0x96, 0x9d, 0x1e, 0xc6, 0x9b, 0xdf, 0xee, 0xae, 0x43,
                                        0x21, 0x3d, 0xa8, 0x46, 0x0b, 0xa3, 0x4b, 0x92, 0xd0, 0x78, 0x8c,
                                        0x8f, 0x7b, 0xfc, 0xfa, 0x44, 0x90, 0x6e, 0x8a, 0x58, 0x9c };
        const DByte kBip85Priv[32] = { 0x3f, 0x15, 0xe5, 0xd8, 0x52, 0xdc, 0x2e, 0x9b, 0xa5, 0xe9, 0xfe,
                                       0x18, 0x9a, 0x8d, 0xd2, 0xe1, 0x54, 0x7b, 0xad, 0xef, 0x5b, 0x56,
                                       0x3b, 0xbe, 0x65, 0x79, 0xfc, 0x68, 0x07, 0xd8, 0x0e, 0xd9 };
        DStringA child12, child24;
        DEXPECT(DBtcTools::DeriveBip85MnemonicFromMaster(kBip85Priv, kBip85Chain, 12, 0u, child12));
        DEXPECT(child12 == "girl mad pet galaxy egg matter matrix prison refuse sense ordinary nose");
        DEXPECT(DBtcTools::DeriveBip85MnemonicFromMaster(kBip85Priv, kBip85Chain, 24, 0u, child24));
        DEXPECT(child24 ==
                "puppy ocean match cereal symbol another shed magic wrap hammer bulb intact "
                "gadget divorce twin tonight reason outdoor destroy simple truth cigar social volcano");
        child12.Zero();
        child24.Zero();
        DSecureZero(sk, sizeof(sk));
    }

    // ---- [WB-23] 借鉴比太钱包 XRandom: 多源物理熵混合 (只增不降、确定性、敏感性、12/24 词草稿) ----
    {
        DByte osEnt[32], mixed0[32], mixedA[32], mixedA2[32], mixedB[32];
        for (DInt32 i = 0; i < 32; ++i)
            osEnt[i] = (DByte)(0xA0u + i);

        // 无附加熵时保持 osEntropy32 原样透传
        DEXPECT(DBtcTools::MixExtraEntropy32(osEnt, NULL, 0, mixed0));
        DEXPECT(DStdLib::memcmp(mixed0, osEnt, 32) == 0);

        const DByte physA[] = { 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0 };
        const DByte physB[] = { 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1 };  // 仅末位 1 bit 不同
        DEXPECT(DBtcTools::MixExtraEntropy32(osEnt, physA, (DInt32)sizeof(physA), mixedA));
        DEXPECT(DBtcTools::MixExtraEntropy32(osEnt, physA, (DInt32)sizeof(physA), mixedA2));
        DEXPECT(DBtcTools::MixExtraEntropy32(osEnt, physB, (DInt32)sizeof(physB), mixedB));
        DEXPECT(DStdLib::memcmp(mixedA, mixedA2, 32) == 0);
        DEXPECT(DStdLib::memcmp(mixedA, osEnt, 32) != 0);
        DEXPECT(DStdLib::memcmp(mixedA, mixedB, 32) != 0);

        DStringA xr12, xr24;
        DEXPECT(DBtcTools::GenerateMnemonicWithXRandom(12, physA, (DInt32)sizeof(physA), xr12));
        DEXPECT(DBtcTools::GenerateMnemonicWithXRandom(24, physB, (DInt32)sizeof(physB), xr24));
        DEXPECT(!xr12.IsEmpty() && !xr24.IsEmpty() && xr12 != xr24);
        xr12.Zero();
        xr24.Zero();

        WBMnemonicDraftInfo xDraft;
        DStringA xMnem;
        DEXPECT(WBStore::CreateMnemonicDraft(12, 0, "", xDraft, xMnem, physA, (DInt32)sizeof(physA)));
        DEXPECT(!xDraft.draftId.IsEmpty() && !xDraft.btcAddress.IsEmpty() && !xDraft.btcTaprootAddress.IsEmpty());
        WBStore::DiscardMnemonicDraft(xDraft.draftId);
        xMnem.Zero();
        DSecureZero(osEnt, sizeof(osEnt));
        DSecureZero(mixed0, sizeof(mixed0));
        DSecureZero(mixedA, sizeof(mixedA));
        DSecureZero(mixedA2, sizeof(mixedA2));
        DSecureZero(mixedB, sizeof(mixedB));
    }

    // ---- [WB-24] BIP-38 密码加密纸钱包官方标准测试向量 (Scrypt N=16384 r=8 p=8 + AES-256) ----
    {
        const char* kBip38Uncomp = "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg";
        const char* kBip38Comp = "6PYNKZ1EAgYgmQfmNVamxyXVWHzK5s6DGhwP4J5o44cvXdoY7sRzhtpUeo";
        DEXPECT(DBtcTools::IsBip38EncryptedKey(kBip38Uncomp));
        DEXPECT(DBtcTools::IsBip38EncryptedKey(kBip38Comp));
        DEXPECT(!DBtcTools::IsBip38EncryptedKey("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"));

        DBtcWifInfo uInfo, cInfo;
        DByte uSk[32], cSk[32];
        DEXPECT(DBtcTools::DecryptBip38(kBip38Uncomp, "TestingOneTwoThree", DBTC_NET_MAINNET, uInfo, uSk));
        DEXPECT(uInfo.ok && !uInfo.compressed);
        DStringA uWif = DBtcTools::EncodeWif(uSk, false, false);
        DEXPECT(uWif == "5KN7MzqK5wt2TP1fQCYyHBtDrXdJuXbUzm4A9rKAteGu3Qi5CVR");
        DStringA uReEnc;
        DEXPECT(DBtcTools::EncryptBip38(uSk, false, "TestingOneTwoThree", uReEnc));
        DEXPECT(uReEnc == kBip38Uncomp);

        DEXPECT(DBtcTools::DecryptBip38(kBip38Comp, "TestingOneTwoThree", DBTC_NET_MAINNET, cInfo, cSk));
        DEXPECT(cInfo.ok && cInfo.compressed && !cInfo.p2wpkhAddress.IsEmpty() && !cInfo.p2trAddress.IsEmpty());
        DStringA cWif = DBtcTools::EncodeWif(cSk, true, false);
        DEXPECT(cWif == "L44B5gGEpqEDRS9vVPz7QT35jcBG2r3CZwSwQ4fCewXAhAhqGVpP");
        DStringA cReEnc;
        DEXPECT(DBtcTools::EncryptBip38(cSk, true, "TestingOneTwoThree", cReEnc));
        DEXPECT(cReEnc == kBip38Comp);

        // 错误口令与篡改密文必须 fail-closed
        DBtcWifInfo badInfo;
        DByte badSk[32];
        DEXPECT(!DBtcTools::DecryptBip38(kBip38Comp, "WrongPassphrase", DBTC_NET_MAINNET, badInfo, badSk));
        DStringA tampered(kBip38Comp);
        tampered.GetStr()[10] = (tampered.GetStr()[10] == 'A') ? 'B' : 'A';
        DEXPECT(!DBtcTools::DecryptBip38(tampered.GetStr(), "TestingOneTwoThree", DBTC_NET_MAINNET, badInfo, badSk));

        uWif.Zero();
        cWif.Zero();
        DSecureZero(uSk, sizeof(uSk));
        DSecureZero(cSk, sizeof(cSk));
        DSecureZero(badSk, sizeof(badSk));
    }

    // ---- [WB-25] BC-UR 2.0 动画二维码编解码 (BCR-2020-005/010/012 单帧/多帧乱序重组/CRC-32 防篡改) ----
    {
        // 1. 单帧 ur:crypto-psbt
        DByte smallBuf[36];
        for (DInt32 i = 0; i < 36; ++i)
            smallBuf[i] = (DByte)(0x21u + i);
        DStringA singlePart[4];
        DInt32 singleCnt = 0;
        DEXPECT(DBtcTools::EncodeBcUr("crypto-psbt", smallBuf, 36, 120, singlePart, 4, singleCnt));
        DEXPECT(singleCnt == 1 && DStdLib::strncmp(singlePart[0].GetStr(), "UR:CRYPTO-PSBT/", 15) == 0);
        DBuffer singleOut;
        DStringA singleType;
        DEXPECT(DBtcTools::DecodeBcUr(singlePart, singleCnt, singleOut, &singleType));
        DEXPECT(singleType == "crypto-psbt" && singleOut.GetSize() == 36u &&
                DStdLib::memcmp(singleOut.GetBuf(), smallBuf, 36) == 0);

        // 2. 多帧 ur:crypto-psbt 乱序 + 重复帧去重重组
        DByte bigBuf[460];
        for (DInt32 i = 0; i < 460; ++i)
            bigBuf[i] = (DByte)((i * 53 + 7) & 0xFF);
        DStringA urParts[16];
        DInt32 urCnt = 0;
        DEXPECT(DBtcTools::EncodeBcUr("crypto-psbt", bigBuf, 460, 100, urParts, 16, urCnt));
        DEXPECT(urCnt == 5);
        DStringA shuffled[16];
        for (DInt32 i = 0; i < urCnt; ++i)
            shuffled[i] = urParts[urCnt - 1 - i];
        shuffled[urCnt] = urParts[2];  // 故意插入重复帧
        DBuffer bigOut;
        DStringA bigType;
        DEXPECT(DBtcTools::DecodeBcUr(shuffled, urCnt + 1, bigOut, &bigType));
        DEXPECT(bigType == "crypto-psbt" && bigOut.GetSize() == 460u &&
                DStdLib::memcmp(bigOut.GetBuf(), bigBuf, 460) == 0);

        // 3. 缺帧必须 fail-closed
        DEXPECT(!DBtcTools::DecodeBcUr(shuffled, urCnt - 1, bigOut, &bigType));

        // 4. 篡改任意 1 字符必须被 Bytewords CRC-32 拦截
        DStringA badUr = singlePart[0];
        const DInt32 lastPos = badUr.GetDataLength() - 1;
        badUr.GetStr()[lastPos] = (badUr.GetStr()[lastPos] == 'A') ? 'B' : 'A';
        DEXPECT(!DBtcTools::DecodeBcUr(&badUr, 1, singleOut, &singleType));
    }

    // ---- [WB-26] Air-Gap 纯离线模式持久化 + 网卡探测 + 一键私钥体检 + 纸质备份盲测演练 ----
    {
        // 1. Air-Gap 状态持久化 & 探测结构校验
        DEXPECT(!WBStore::IsAirGapMode());
        DEXPECT(WBStore::SetAirGapMode(true));
        DEXPECT(WBStore::IsAirGapMode());
        WBStore::Reload();
        DEXPECT(WBStore::IsAirGapMode());
        const WBAirGapStatus ag = WBStore::ProbeAirGapStatus();
        DEXPECT(ag.airGapMode && ag.activeAdapterCount >= 0);
        DEXPECT(WBStore::SetAirGapMode(false));
        WBStore::Reload();
        DEXPECT(!WBStore::IsAirGapMode());

        // 2. Watch-Only 观察钱包：一键体检 + 盲测演练 (全平台无 DSecretStore 依赖，Headless CI 必过)
        const char* kDrillMnem = "legal winner thank year wave sausage worth useful legal winner thank yellow";
        DBtcSingleDescriptor sdDrill;
        DEXPECT(DBtcDescriptor::ExportFromMnemonic(kDrillMnem, "", DBTC_SPEND_P2WPKH, 0u, DBTC_NET_MAINNET, sdDrill));
        const DStringA sdStr = DBtcDescriptor::Format(sdDrill, true);
        WBWallet woW;
        const DStringA woId =
            WBStore::CreateBtcWatchOnlyWallet("BlindDrill-WO", sdStr.GetStr(), DBTC_NET_MAINNET, &woW);
        DEXPECT(!woId.IsEmpty());

        WBWalletHealthReport woRpt;
        DEXPECT(WBStore::RunWalletHealthCheck(woId, woRpt));
        DEXPECT(woRpt.ok && woRpt.walletKind == "watch-only" && woRpt.descriptorValid && woRpt.addressesMatched &&
                woRpt.secretReadable && !woRpt.masterFingerprint.IsEmpty());

        WBBackupDrillResult drOk, drWrongPass, drBadSum;
        DEXPECT(WBStore::VerifyBackupBlindDrill(woId, kDrillMnem, "", drOk));
        DEXPECT(drOk.bip39Valid && drOk.matched && drOk.matchMode == "watch-only-desc" &&
                drOk.derivedFingerprint == woRpt.masterFingerprint);
        DEXPECT(!WBStore::VerifyBackupBlindDrill(woId, kDrillMnem, "wrong25thWord", drWrongPass));
        DEXPECT(drWrongPass.bip39Valid && !drWrongPass.matched && drWrongPass.matchMode == "mismatch");
        DEXPECT(!WBStore::VerifyBackupBlindDrill(woId, "abandon abandon abandon badword", "", drBadSum));
        DEXPECT(!drBadSum.bip39Valid && !drBadSum.matched);

        // 3. 多签钱包：一键体检 + 盲测匹配合法共签方
        const char* kMsMnem2 = "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
        DBtcCosigner cs1, cs2;
        DEXPECT(DBtcMultisig::ExportBip48CosignerFromMnemonic(kDrillMnem, "", 0u, false, cs1));
        DEXPECT(DBtcMultisig::ExportBip48CosignerFromMnemonic(kMsMnem2, "", 0u, false, cs2));
        DBtcMultisigPolicy msPol;
        msPol.threshold = 2;
        msPol.total = 2;
        msPol.isTestnet = false;
        msPol.cosigners[0] = cs1;
        msPol.cosigners[1] = cs2;
        const DStringA msDesc = DBtcMultisig::FormatDescriptor(msPol, true);
        const DStringA msId =
            WBStore::CreateBtcMultisigWallet("Drill-MS", msDesc.GetStr(), DStringA(), DStringA(), 0, "", NULL, NULL, 0);
        DEXPECT(!msId.IsEmpty());

        WBWalletHealthReport msRpt;
        DEXPECT(WBStore::RunWalletHealthCheck(msId, msRpt));
        DEXPECT(msRpt.ok && msRpt.walletKind == "multisig" && msRpt.descriptorValid && msRpt.addressesMatched);
        WBBackupDrillResult drMsOk, drMsWrong;
        DEXPECT(WBStore::VerifyBackupBlindDrill(msId, kMsMnem2, "", drMsOk));
        DEXPECT(drMsOk.bip39Valid && drMsOk.matched && drMsOk.matchMode == "multisig-cosigner");
        DEXPECT(!WBStore::VerifyBackupBlindDrill(msId, kMsMnem2, "otherpass", drMsWrong));
        DEXPECT(drMsWrong.bip39Valid && !drMsWrong.matched);

        // 4. 热钱包 (有加密凭据库时)：完整 4 项私钥体检 + 热钱包盲测演练
        if (DSecretStore::IsAvailable())
        {
            WBWallet hotW;
            hotW.name = "Drill-HotHD";
            DStringA hotSec;
            DEXPECT(WBStore::PopulateDerivedAddresses(hotW, kDrillMnem, "", &hotSec));
            DBool storedOk = false;
            const DStringA hotId = WBStore::Upsert(hotW, hotSec, &storedOk);
            hotSec.Zero();
            DEXPECT(!hotId.IsEmpty() && storedOk);

            WBWalletHealthReport hotRpt;
            DEXPECT(WBStore::RunWalletHealthCheck(hotId, hotRpt));
            DEXPECT(hotRpt.ok && hotRpt.walletKind == "hot-hd" && hotRpt.secretReadable && hotRpt.addressesMatched &&
                    hotRpt.descriptorValid && hotRpt.pqcMatched && !hotRpt.masterFingerprint.IsEmpty());

            WBBackupDrillResult drHotOk, drHotBad;
            DEXPECT(WBStore::VerifyBackupBlindDrill(hotId, kDrillMnem, "", drHotOk));
            DEXPECT(drHotOk.bip39Valid && drHotOk.matched && drHotOk.matchMode == "hot-address");
            DEXPECT(!WBStore::VerifyBackupBlindDrill(hotId, kMsMnem2, "", drHotBad));
            DEXPECT(drHotBad.bip39Valid && !drHotBad.matched);
        }
    }

    // ---- [WB-27] PSBT NON_WITNESS_UTXO (0x00) 防伪校验 + BIP-371 Taproot 派生字段 (0x16/0x05/0x07) ----
    {
        const char* kTapMnem =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        DBtcSingleDescriptor sdLeg, sdTr;
        DEXPECT(DBtcDescriptor::ExportFromMnemonic(kTapMnem, "", DBTC_SPEND_P2PKH_LEGACY, 0u, DBTC_NET_MAINNET, sdLeg));
        DEXPECT(DBtcDescriptor::ExportFromMnemonic(kTapMnem, "", DBTC_SPEND_P2TR, 0u, DBTC_NET_MAINNET, sdTr));
        DStringA legAddr0, trAddr0;
        DEXPECT(DBtcDescriptor::DeriveAddress(sdLeg, 0u, 0u, legAddr0));
        DEXPECT(DBtcDescriptor::DeriveAddress(sdTr, 0u, 0u, trAddr0));

        // 1. 构造一笔真实的 prevTx 付给 legAddr0 (vout=0, 120000 sats)
        DBtcSignedTx* prevTx = ::new (DNewNothrow) DBtcSignedTx();
        DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtDoc* docRt = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtInspectSummary* sum = ::new (DNewNothrow) DBtcPsbtInspectSummary();
        DBtcSignedTx* finalTx = ::new (DNewNothrow) DBtcSignedTx();
        DEXPECT(prevTx && doc && docRt && sum && finalTx);
        if (prevTx && doc && docRt && sum && finalTx)
        {
            DByte fundSk[1][DBTC_PRIVKEY_SIZE];
            DStdLib::memset(fundSk[0], 0x22, 32);
            const DBtcInputSpendKind fundKind[1] = { DBTC_SPEND_P2WPKH };
            DBtcUtxo fundU;
            DStdLib::memset(fundU.txid, 0x44, 32);
            fundU.vout = 0;
            fundU.valueSats = 150000ULL;
            DBtcOutput fundOut;
            fundOut.address = legAddr0;
            fundOut.valueSats = 120000ULL;
            DEXPECT(DBtcTx::BuildAndSignMultiKey(&fundU, fundKind, fundSk, 1, &fundOut, 1, 2u, 0u, *prevTx));
            DSecureZero(fundSk, sizeof(fundSk));

            DBtcUtxo spendU;
            DEXPECT(DBtcTx::TxidFromHex(prevTx->txidHex.GetStr(), spendU.txid));
            spendU.vout = 0;
            spendU.valueSats = 120000ULL;
            DUInt32 br = 0u, idx = 0u;
            DBtcOutput recip;
            recip.address = trAddr0;
            recip.valueSats = 50000ULL;
            DEXPECT(DBtcPsbt::CreateSingleSig(sdLeg, &spendU, &br, &idx, 1, &recip, 1, 5ULL, 0u, 0u, *doc));

            // 附加正确前置交易 0x00 成功; 篡改 1 字节必须 fail-closed 拦截!
            DEXPECT(DBtcPsbt::AttachNonWitnessUtxo(*doc, 0, prevTx->rawBytes, prevTx->rawLen));
            DEXPECT(doc->inputs[0].nonWitnessUtxo.GetSize() == (DUInt32)prevTx->rawLen);

            DBuffer badPrev(prevTx->rawBytes, (DUInt32)prevTx->rawLen);
            badPrev.GetBuf()[badPrev.GetSize() - 1] ^= 0x01u;
            DEXPECT(!DBtcPsbt::AttachNonWitnessUtxo(*doc, 0, badPrev.GetBuf(), (DInt32)badPrev.GetSize()));

            // 清除 witnessUtxo 仅留 0x00, 序列化/解析回读并完成签名与完结!
            doc->inputs[0].hasWitnessUtxo = false;
            DStringA b64;
            DEXPECT(DBtcPsbt::ToBase64(*doc, b64));
            DEXPECT(DBtcPsbt::FromBase64(b64.GetStr(), *docRt));
            DEXPECT(docRt->inputs[0].nonWitnessUtxo.GetSize() == (DUInt32)prevTx->rawLen &&
                    docRt->inputs[0].witnessUtxoAmount == 120000ULL);
            DInt32 added = 0;
            DEXPECT(DBtcPsbt::SignWithMnemonic(*docRt, kTapMnem, "", 0u, false, added) && added == 1);
            DEXPECT(DBtcPsbt::Finalize(*docRt, *finalTx));
            DEXPECT(DBtcInspector::ValidateForBroadcast(finalTx->rawBytes, finalTx->rawLen));

            // 2. BIP-371 Taproot PSBT: 验证 0x16 / 0x05 / 0x07 序列化回读 & 仅凭 0x16 完成 Schnorr 签名!
            DBtcUtxo trU;
            DStdLib::memset(trU.txid, 0x77, 32);
            trU.vout = 1;
            trU.valueSats = 200000ULL;
            DEXPECT(DBtcPsbt::CreateSingleSig(sdTr, &trU, &br, &idx, 1, &recip, 1, 3ULL, 2u, 0u, *doc));
            DEXPECT(doc->inputs[0].hasTapBip32Deriv && doc->inputs[0].hasTapInternalKey);
            DEXPECT(doc->outputs[1].hasTapInternalKey && doc->outputs[1].hasTapBip32Deriv);

            DEXPECT(DBtcPsbt::ToBase64(*doc, b64));
            DEXPECT(DBtcPsbt::FromBase64(b64.GetStr(), *docRt));
            DEXPECT(docRt->inputs[0].hasTapBip32Deriv && docRt->outputs[1].hasTapInternalKey &&
                    docRt->outputs[1].hasTapBip32Deriv);
            // 清空传统 bip32Deriv, 验证仅靠 BIP-371 0x16 即可精确匹配助记词并完成 Taproot 签名!
            docRt->inputs[0].bip32DerivCount = 0;
            added = 0;
            DEXPECT(DBtcPsbt::SignWithMnemonic(*docRt, kTapMnem, "", 0u, false, added) && added == 1);
            DEXPECT(DBtcPsbt::Finalize(*docRt, *finalTx));
            DEXPECT(DBtcInspector::ValidateForBroadcast(finalTx->rawBytes, finalTx->rawLen));
        }
        delete prevTx;
        delete doc;
        delete docRt;
        delete sum;
        delete finalTx;
    }

    // ---- [WB-28] BC-UR 2.0 喷泉码 (GF(2) 高斯消元丢帧无损恢复) + SeedQR / Compact SeedQR ----
    {
        // 1. 900B 载荷 (含 3B CBOR 头 = 903B -> 7 个系统帧 + 6 个 Fountain 校验帧 = 13 帧), 丢弃 3 个系统帧后仅凭剩余 10 帧无损恢复!
        DByte payload[900];
        for (DInt32 i = 0; i < 900; ++i)
            payload[i] = (DByte)((i * 53 + 19) & 0xFF);
        DStringA fParts[24];
        DInt32 fCnt = 0;
        DEXPECT(DBtcTools::EncodeBcUrFountain("crypto-psbt", payload, 900, 150, 6, fParts, 24, fCnt));
        DEXPECT(fCnt == 13);

        DStringA dropped[16];
        DInt32 dCnt = 0;
        // 故意丢弃系统帧 #2 (idx 1), #4 (idx 3), #6 (idx 5)
        for (DInt32 i = 0; i < fCnt; ++i)
        {
            if (i == 1 || i == 3 || i == 5) continue;
            dropped[dCnt++] = fParts[i];
        }
        DEXPECT(dCnt == 10);
        DBuffer fOut;
        DStringA fType;
        DEXPECT(DBtcTools::DecodeBcUr(dropped, dCnt, fOut, &fType));
        DEXPECT(fType == "crypto-psbt" && fOut.GetSize() == 900u && DStdLib::memcmp(fOut.GetBuf(), payload, 900) == 0);

        // 2. Standard SeedQR (48/96位数字) + Compact SeedQR (16/32B) 双模式编解码与防篡改
        const char* kM12 =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        const char* kM24 =
            "legal winner thank year wave sausage worth useful legal winner thank year "
            "wave sausage worth useful legal winner thank year wave sausage worth title";
        DBuffer std12Buf, cmp12Buf, std24Buf, cmp24Buf;
        DStringA std12Dig, std24Dig, decM;
        DBool wasCmp = false;

        DEXPECT(DBtcTools::EncodeSeedQr(kM12, false, std12Buf, &std12Dig));
        DEXPECT(std12Dig.GetDataLength() == 48 && std12Dig == "000000000000000000000000000000000000000000000003");
        DEXPECT(DBtcTools::DecodeSeedQr(std12Buf.GetBuf(), (DInt32)std12Buf.GetSize(), decM, &wasCmp));
        DEXPECT(!wasCmp && decM == kM12);

        DEXPECT(DBtcTools::EncodeSeedQr(kM12, true, cmp12Buf, NULL));
        DEXPECT(cmp12Buf.GetSize() == 16u);
        DEXPECT(DBtcTools::DecodeSeedQr(cmp12Buf.GetBuf(), (DInt32)cmp12Buf.GetSize(), decM, &wasCmp));
        DEXPECT(wasCmp && decM == kM12);

        DEXPECT(DBtcTools::EncodeSeedQr(kM24, false, std24Buf, &std24Dig));
        DEXPECT(std24Dig.GetDataLength() == 96);
        DEXPECT(DBtcTools::DecodeSeedQr(std24Buf.GetBuf(), (DInt32)std24Buf.GetSize(), decM, &wasCmp));
        DEXPECT(!wasCmp && decM == kM24);

        DEXPECT(DBtcTools::EncodeSeedQr(kM24, true, cmp24Buf, NULL));
        DEXPECT(cmp24Buf.GetSize() == 32u);
        DEXPECT(DBtcTools::DecodeSeedQr(cmp24Buf.GetBuf(), (DInt32)cmp24Buf.GetSize(), decM, &wasCmp));
        DEXPECT(wasCmp && decM == kM24);

        // 篡改 Standard SeedQR 校验词必须失败
        std12Dig.GetStr()[47] = '4';
        DEXPECT(!DBtcTools::DecodeSeedQr((const DByte*)std12Dig.GetStr(), 48, decM, &wasCmp));
        decM.Zero();
    }

    // ---- [WB-29] BIP-38 EC-Multiplied (0x01 0x43) 官方规范向量 (无 Lot/Seq & 含 Lot/Seq) ----
    {
        DBtcWifInfo wi1, wi2, wiBad;
        DByte sk1[32], sk2[32];
        // 官方向量 1: 无 Lot/Sequence, 非压缩
        DEXPECT(DBtcTools::DecryptBip38("6PfQu77ygVyJLZjfvMLyhLMQbYnu5uguoJJ4kMCLqWwPEdfpwANVS76gTX",
                                        "TestingOneTwoThree", DBTC_NET_MAINNET, wi1, sk1));
        DEXPECT(wi1.ok && !wi1.compressed && wi1.p2pkhAddress == "1PE6TQi6HTVNz5DLwB1LcpMBALubfuN2z2");
        DEXPECT(DBtcTools::EncodeWif(sk1, false, false) == "5K4caxezwjGCGfnoPTZ8tMcJBLB7Jvyjv4xxeacadhq8nLisLR2");
        DSecureZero(sk1, sizeof(sk1));

        // 官方向量 2: 含 Lot/Sequence, 非压缩 (注意官方大小写 6PgNBNN...)
        DEXPECT(DBtcTools::DecryptBip38("6PgNBNNzDkKdhkT6uJntUXwwzQV8Rr2tZcbkDcuC9DZRsS6AtHts4Ypo1j", "MOLON LABE",
                                        DBTC_NET_MAINNET, wi2, sk2));
        DEXPECT(wi2.ok && !wi2.compressed && wi2.p2pkhAddress == "1Jscj8ALrYu2y9TD8NrpvDBugPedmbj4Yh");
        DEXPECT(DBtcTools::EncodeWif(sk2, false, false) == "5JLdxTtcTHcfYcmJsNVy1v2PMDx432JPoYcBTVVRHpPaxUrdtf8");
        DSecureZero(sk2, sizeof(sk2));

        // 错口令必须被 addresshash fail-closed 拦截
        DEXPECT(!DBtcTools::DecryptBip38("6PfQu77ygVyJLZjfvMLyhLMQbYnu5uguoJJ4kMCLqWwPEdfpwANVS76gTX", "WrongPass",
                                         DBTC_NET_MAINNET, wiBad, sk1));
        DSecureZero(sk1, sizeof(sk1));
    }

    // ---- [WB-30] BIP-352 Silent Payments (静默支付 ECDH 端到端闭环) + Stonewall 单人模拟 CoinJoin ----
    {
        // 1. BIP-352 静默支付码编解码 & 篡改拒收 & 发送端派生 -> 接收端扫描精确 Tweak 匹配!
        DByte spSeed[64];
        for (DInt32 i = 0; i < 64; ++i)
            spSeed[i] = (DByte)(0x11u + i * 3u);
        DBtcSilentPaymentIdentity spMain, spTest;
        DEXPECT(DBtcPrivacy::DeriveSilentPaymentIdentity(spSeed, 0u, DBTC_NET_MAINNET, spMain));
        DEXPECT(DBtcPrivacy::DeriveSilentPaymentIdentity(spSeed, 0u, DBTC_NET_TESTNET3, spTest));
        DSecureZero(spSeed, sizeof(spSeed));

        DEXPECT(DStdLib::strncmp(spMain.spAddress.GetStr(), "sp1q", 4) == 0);
        DEXPECT(DStdLib::strncmp(spTest.spAddress.GetStr(), "tsp1q", 5) == 0);

        DByte pScan[33], pSpend[33];
        DBool pIsTest = false;
        DEXPECT(DBtcPrivacy::ParseSilentPaymentAddress(spMain.spAddress.GetStr(), pScan, pSpend, &pIsTest));
        DEXPECT(!pIsTest && DStdLib::memcmp(pScan, spMain.scanPubKey, 33) == 0 &&
                DStdLib::memcmp(pSpend, spMain.spendPubKey, 33) == 0);
        const char lastCh = spMain.spAddress.GetStr()[spMain.spAddress.GetDataLength() - 1];
        DStringA badSp(spMain.spAddress.GetStr(), spMain.spAddress.GetDataLength() - 1);
        badSp.Append(lastCh == 'q' ? "p" : "q");
        DEXPECT(!DBtcPrivacy::ParseSilentPaymentAddress(badSp.GetStr(), pScan, pSpend, &pIsTest));

        // 发送方 2 笔输入 (1 个 P2WPKH + 1 个 P2TR) 推导 k=0 与 k=1 两个一次性 Taproot 输出
        DByte senderPrivs[2][32];
        DByte senderPubs[2][33];
        DStdLib::memset(senderPrivs[0], 0x33, 32);
        DStdLib::memset(senderPrivs[1], 0x55, 32);
        DByte p64[64];
        DEXPECT(DECP256K1::DerivePublicKey(senderPrivs[0], p64));
        senderPubs[0][0] = (p64[63] & 1u) ? 0x03u : 0x02u;
        DStdLib::memcpy(senderPubs[0] + 1, p64, 32);
        DEXPECT(DECP256K1::DerivePublicKey(senderPrivs[1], p64));
        // P2TR 输入按 BIP-341 对齐偶 Y 公钥前缀 (0x02)
        senderPubs[1][0] = 0x02u;
        DStdLib::memcpy(senderPubs[1] + 1, p64, 32);
        DBtcUtxo spUtxos[2];
        DStdLib::memset(spUtxos[0].txid, 0x91, 32);
        spUtxos[0].vout = 2;
        DStdLib::memset(spUtxos[1].txid, 0x12, 32);
        spUtxos[1].vout = 0;
        const DBool spIsTr[2] = { false, true };

        DBtcSilentPaymentOutput out0, out1;
        DEXPECT(DBtcPrivacy::CreateSilentPaymentOutput(senderPrivs, spUtxos, spIsTr, 2, spMain.spAddress.GetStr(), 0u,
                                                       DBTC_NET_MAINNET, out0));
        DEXPECT(DBtcPrivacy::CreateSilentPaymentOutput(senderPrivs, spUtxos, spIsTr, 2, spMain.spAddress.GetStr(), 1u,
                                                       DBTC_NET_MAINNET, out1));
        DSecureZero(senderPrivs, sizeof(senderPrivs));
        DEXPECT(DStdLib::strncmp(out0.taprootAddress.GetStr(), "bc1p", 4) == 0);
        DEXPECT(out0.taprootAddress != out1.taprootAddress);

        // 收款方仅凭 scanPrivKey + spendPubKey 扫描匹配, 验证 tweakScalar 逐字节完全相等!
        DByte recTweak0[32], recTweak1[32];
        DUInt32 matchedK = 99u;
        DEXPECT(DBtcPrivacy::ScanSilentPaymentOutput(spMain.scanPrivKey, spMain.spendPubKey, senderPubs, spUtxos, 2,
                                                     out0.outputXOnly, 4u, recTweak0, &matchedK));
        DEXPECT(matchedK == 0u && DStdLib::memcmp(recTweak0, out0.tweakScalar, 32) == 0);
        DEXPECT(DBtcPrivacy::ScanSilentPaymentOutput(spMain.scanPrivKey, spMain.spendPubKey, senderPubs, spUtxos, 2,
                                                     out1.outputXOnly, 4u, recTweak1, &matchedK));
        DEXPECT(matchedK == 1u && DStdLib::memcmp(recTweak1, out1.tweakScalar, 32) == 0);
        DByte fakeOutX[32];
        DStdLib::memset(fakeOutX, 0xFE, 32);
        DEXPECT(!DBtcPrivacy::ScanSilentPaymentOutput(spMain.scanPrivKey, spMain.spendPubKey, senderPubs, spUtxos, 2,
                                                      fakeOutX, 4u, recTweak0, &matchedK));
        spMain.WipeSecrets();
        spTest.WipeSecrets();

        // 2. Stonewall 单人模拟 CoinJoin: 4 笔 UTXO -> 双等额输出 + 双找零 + Boltzmann 熵 >= 1.0 bit!
        DBtcUtxo swU[4];
        DBtcInputSpendKind swK[4] = { DBTC_SPEND_P2WPKH, DBTC_SPEND_P2WPKH, DBTC_SPEND_P2TR, DBTC_SPEND_P2WPKH };
        DByte swSk[4][32];
        DStringA ownAddr[4];
        for (DInt32 i = 0; i < 4; ++i)
        {
            DStdLib::memset(swU[i].txid, (int)(0xA1 + i), 32);
            swU[i].vout = (DUInt32)i;
            swU[i].valueSats = 120000ULL + (DUInt64)i * 15000ULL;
            DStdLib::memset(swSk[i], (int)(0x41 + i), 32);
            ownAddr[i] = DBtcAddress::FromPrivateKey(swSk[i], false, false);
        }
        DBtcStonewallResult* swRes = ::new (DNewNothrow) DBtcStonewallResult();
        DEXPECT(swRes != NULL);
        if (swRes)
        {
            DEXPECT(DBtcPrivacy::BuildStonewall(swU, swK, swSk, 4, ownAddr[0].GetStr(), 80000ULL, ownAddr[1].GetStr(),
                                                ownAddr[2].GetStr(), ownAddr[3].GetStr(), 3ULL, *swRes));
            DEXPECT(swRes->ok && swRes->paymentSats == 80000ULL && swRes->decoyEqualSats == 80000ULL &&
                    swRes->outputCount == 4 && swRes->entropyMilliBits >= 1000);
            DEXPECT(DBtcInspector::ValidateForBroadcast(swRes->signedTx.rawBytes, swRes->signedTx.rawLen));

            // 仅 1 笔 UTXO 时必须拒绝构造 Stonewall (无法模拟双人输入独立性)
            DBtcStonewallResult* swFail = ::new (DNewNothrow) DBtcStonewallResult();
            DEXPECT(swFail &&
                    !DBtcPrivacy::BuildStonewall(swU, swK, swSk, 1, ownAddr[0].GetStr(), 50000ULL, ownAddr[1].GetStr(),
                                                 ownAddr[2].GetStr(), ownAddr[3].GetStr(), 3ULL, *swFail));
            delete swFail;
            delete swRes;
        }
        DSecureZero(swSk, sizeof(swSk));
    }

    // ---- [WB-31] USB 硬件钱包原生协议引擎 (Coldcard CKCC / Trezor Protobuf-HID / Ledger APDU-HID Mock) ----
    {
        DBtcHwiVendor v = DBTC_HWI_UNKNOWN;
        DStringA vn, mn;
        DBool sup = false;
        DEXPECT(DBtcHwi::IdentifyUsbDevice(0xD13Eu, 0xCC10u, v, vn, mn, sup) && v == DBTC_HWI_COLDCARD && sup);
        DEXPECT(DBtcHwi::IdentifyUsbDevice(0x1209u, 0x53C1u, v, vn, mn, sup) && v == DBTC_HWI_TREZOR);
        DEXPECT(DBtcHwi::IdentifyUsbDevice(0x2C97u, 0x5011u, v, vn, mn, sup) && v == DBTC_HWI_LEDGER);
        DEXPECT(DBtcHwi::IdentifyUsbDevice(0x03EBu, 0x2403u, v, vn, mn, sup) && v == DBTC_HWI_BITBOX02);
        DEXPECT(!DBtcHwi::IdentifyUsbDevice(0x046Du, 0xC52Bu, v, vn, mn, sup));  // 普通鼠标必须忽略

        // 确定性内存 Mock HID 传输 (同时覆盖 Coldcard / Trezor / Ledger 完整帧交互 + SHA256 篡改拦截)
        class MockHwiTransport : public IDBtcHidTransport
        {
        public:
            DBool tamperColdcardSha;
            DBuffer rxQueue[32];
            DInt32 rxHead;
            DInt32 rxTail;
            DBuffer uploadedPsbt;
            DBuffer curCkccReq;

            MockHwiTransport() : tamperColdcardSha(false), rxHead(0), rxTail(0) {}

            DVoid PushPackets(const DBuffer& pkts)
            {
                const DInt32 n = (DInt32)(pkts.GetSize() / 64u);
                for (DInt32 i = 0; i < n && rxTail < 32; ++i)
                    rxQueue[rxTail++] = DBuffer(pkts.GetBuf() + i * 64, 64u);
            }

            virtual DInt32 Enumerate(DBtcHwiDeviceInfo* outDevs, DInt32 maxDevs) override
            {
                if (!outDevs || maxDevs < 3) return 0;
                outDevs[0].vid = 0xD13Eu;
                outDevs[0].pid = 0xCC10u;
                outDevs[0].devicePath = "mock://coldcard";
                outDevs[1].vid = 0x1209u;
                outDevs[1].pid = 0x53C1u;
                outDevs[1].devicePath = "mock://trezor";
                outDevs[2].vid = 0x2C97u;
                outDevs[2].pid = 0x5011u;
                outDevs[2].devicePath = "mock://ledger";
                return 3;
            }
            virtual DVoid* Open(DCStr path) override
            {
                rxHead = rxTail = 0;
                curCkccReq = DBuffer();
                if (DStdLib::strcmp(path, "mock://coldcard") == 0) return (DVoid*)1;
                if (DStdLib::strcmp(path, "mock://trezor") == 0) return (DVoid*)2;
                if (DStdLib::strcmp(path, "mock://ledger") == 0) return (DVoid*)3;
                return NULL;
            }
            virtual DBool WritePacket64(DVoid* h, const DByte pkt[64]) override
            {
                if (h == (DVoid*)1)
                {
                    DByte chunk[63];
                    DInt32 clen = 0;
                    DBool isLast = false;
                    if (!DBtcHwi::ParseCkccPacketChunk(pkt, chunk, clen, isLast)) return false;
                    curCkccReq.Append(chunk, (DUInt32)clen);
                    if (!isLast) return true;
                    const DByte* b = curCkccReq.GetBuf();
                    const DInt32 len = (DInt32)curCkccReq.GetSize();
                    DBuffer resp;
                    if (len >= 4 && DStdLib::memcmp(b, "xpub", 4) == 0)
                    {
                        const char* xp =
                            "asci"
                            "xpub6ColdcardMockKey11111111111111111111111111111";
                        resp.Append((const DByte*)xp, (DUInt32)DStdLib::strlen(xp));
                    }
                    else if (len >= 4 && DStdLib::memcmp(b, "show", 4) == 0)
                    {
                        const char* ad =
                            "asci"
                            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
                        resp.Append((const DByte*)ad, (DUInt32)DStdLib::strlen(ad));
                    }
                    else if (len >= 12 && DStdLib::memcmp(b, "upld", 4) == 0)
                    {
                        const DUInt32 off =
                            (DUInt32)b[4] | ((DUInt32)b[5] << 8) | ((DUInt32)b[6] << 16) | ((DUInt32)b[7] << 24);
                        if (off == 0u) uploadedPsbt = DBuffer();
                        uploadedPsbt.Append(b + 12, (DUInt32)(len - 12));
                        resp.Append((const DByte*)"okay", 4u);
                    }
                    else if (len >= 4 && DStdLib::memcmp(b, "stxn", 4) == 0)
                    {
                        resp.Append((const DByte*)"okay", 4u);
                    }
                    else if (len >= 4 && DStdLib::memcmp(b, "getx", 4) == 0)
                    {
                        DByte h32[32];
                        DDigest::SHA256Span(uploadedPsbt.GetBuf(), uploadedPsbt.GetSize(), h32);
                        if (tamperColdcardSha) h32[0] ^= 0xFFu;
                        DByte r[4 + 4 + 32];
                        DStdLib::memcpy(r, "strx", 4);
                        const DUInt32 sl = uploadedPsbt.GetSize();
                        r[4] = (DByte)(sl & 0xFFu);
                        r[5] = (DByte)((sl >> 8) & 0xFFu);
                        r[6] = (DByte)((sl >> 16) & 0xFFu);
                        r[7] = (DByte)((sl >> 24) & 0xFFu);
                        DStdLib::memcpy(r + 8, h32, 32);
                        resp.Append(r, 40u);
                    }
                    else if (len >= 12 && DStdLib::memcmp(b, "dwld", 4) == 0)
                    {
                        const DUInt32 off =
                            (DUInt32)b[4] | ((DUInt32)b[5] << 8) | ((DUInt32)b[6] << 16) | ((DUInt32)b[7] << 24);
                        const DUInt32 reqL =
                            (DUInt32)b[8] | ((DUInt32)b[9] << 8) | ((DUInt32)b[10] << 16) | ((DUInt32)b[11] << 24);
                        const DUInt32 avail = (off < uploadedPsbt.GetSize()) ? (uploadedPsbt.GetSize() - off) : 0u;
                        const DUInt32 take = reqL < avail ? reqL : avail;
                        resp.Append((const DByte*)"biny", 4u);
                        if (take > 0u) resp.Append(uploadedPsbt.GetBuf() + off, take);
                    }
                    curCkccReq = DBuffer();
                    DBuffer pkts;
                    DBtcHwi::BuildCkccPackets(resp.GetBuf(), (DInt32)resp.GetSize(), pkts);
                    PushPackets(pkts);
                    return true;
                }
                if (h == (DVoid*)2)
                {
                    DUInt16 msgType = 0;
                    DUInt32 totalLen = 0;
                    DByte fChunk[55];
                    DInt32 fLen = 0;
                    if (!DBtcHwi::ParseTrezorFirstPacket(pkt, msgType, totalLen, fChunk, fLen)) return true;
                    DBuffer proto, pkts;
                    if (msgType == 11u)  // GetPublicKey -> PublicKey (12), field 2 = xpub
                    {
                        const char* xp = "xpub6TrezorMockKey2222222222222222222222222222222";
                        const DUInt32 xl = (DUInt32)DStdLib::strlen(xp);
                        DByte tag = 0x12u;
                        DByte lbyte = (DByte)xl;
                        proto.Append(&tag, 1u);
                        proto.Append(&lbyte, 1u);
                        proto.Append((const DByte*)xp, xl);
                        DBtcHwi::BuildTrezorPackets(12u, proto.GetBuf(), (DInt32)proto.GetSize(), pkts);
                        PushPackets(pkts);
                    }
                    else if (msgType == 29u)  // GetAddress -> Address (30), field 1 = address
                    {
                        const char* ad = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
                        const DUInt32 al = (DUInt32)DStdLib::strlen(ad);
                        DByte tag = 0x0Au;
                        DByte lbyte = (DByte)al;
                        proto.Append(&tag, 1u);
                        proto.Append(&lbyte, 1u);
                        proto.Append((const DByte*)ad, al);
                        DBtcHwi::BuildTrezorPackets(30u, proto.GetBuf(), (DInt32)proto.GetSize(), pkts);
                        PushPackets(pkts);
                    }
                    return true;
                }
                if (h == (DVoid*)3)
                {
                    DUInt32 totalLen = 0;
                    DByte chunk[57];
                    DInt32 cLen = 0;
                    if (!DBtcHwi::ParseLedgerHidFirstPacket(pkt, totalLen, chunk, cLen)) return true;
                    if (cLen < 5) return false;
                    const DByte ins = chunk[1];
                    DBuffer apduResp, pkts;
                    if (ins == 0x05u)  // GET_MASTER_FINGERPRINT
                    {
                        const DByte fp[6] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x90, 0x00 };
                        apduResp.Append(fp, 6u);
                    }
                    else if (ins == 0x00u)  // GET_EXTENDED_PUBKEY
                    {
                        const char* xp = "xpub6LedgerMockKey3333333333333333333333333333333";
                        apduResp.Append((const DByte*)xp, (DUInt32)DStdLib::strlen(xp));
                        const DByte sw[2] = { 0x90, 0x00 };
                        apduResp.Append(sw, 2u);
                    }
                    DBtcHwi::BuildLedgerHidPackets(apduResp.GetBuf(), (DInt32)apduResp.GetSize(), pkts);
                    PushPackets(pkts);
                    return true;
                }
                return false;
            }
            virtual DBool ReadPacket64(DVoid*, DByte outPkt[64], DUInt32) override
            {
                if (rxHead >= rxTail) return false;
                DStdLib::memcpy(outPkt, rxQueue[rxHead++].GetBuf(), 64);
                return true;
            }
            virtual DVoid Close(DVoid*) override {}
        };

        MockHwiTransport mockTr;
        DBtcHwiDeviceInfo devs[8];
        const DInt32 devN = DBtcHwi::EnumerateHardwareWallets(&mockTr, devs, 8);
        DEXPECT(devN == 3 && devs[0].vendor == DBTC_HWI_COLDCARD && devs[1].vendor == DBTC_HWI_TREZOR &&
                devs[2].vendor == DBTC_HWI_LEDGER);

        DBtcHwiXpubResult xr0, xr1, xr2;
        DEXPECT(DBtcHwi::GetXpub(&mockTr, devs[0], "m/84'/0'/0'", DBTC_NET_MAINNET, xr0));
        DEXPECT(xr0.ok && xr0.xpub == "xpub6ColdcardMockKey11111111111111111111111111111");
        DEXPECT(DBtcHwi::GetXpub(&mockTr, devs[1], "m/84'/0'/0'", DBTC_NET_MAINNET, xr1));
        DEXPECT(xr1.ok && xr1.xpub == "xpub6TrezorMockKey2222222222222222222222222222222");
        DEXPECT(DBtcHwi::GetXpub(&mockTr, devs[2], "m/84'/0'/0'", DBTC_NET_MAINNET, xr2));
        DEXPECT(xr2.ok && xr2.fingerprintHex == "deadbeef" &&
                xr2.xpub == "xpub6LedgerMockKey3333333333333333333333333333333");

        DBtcHwiAddressResult ar0, ar1;
        DEXPECT(DBtcHwi::VerifyAddressOnDevice(&mockTr, devs[0], "m/84'/0'/0'/0/0", DBTC_SPEND_P2WPKH, DBTC_NET_MAINNET,
                                               ar0));
        DEXPECT(ar0.ok && ar0.displayedOnDevice && ar0.address == "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
        DEXPECT(DBtcHwi::VerifyAddressOnDevice(&mockTr, devs[1], "m/86'/0'/0'/0/0", DBTC_SPEND_P2TR, DBTC_NET_MAINNET,
                                               ar1));
        DEXPECT(ar1.ok && ar1.displayedOnDevice &&
                ar1.address == "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr");

        const DByte samplePsbt[] = { 0x70, 0x73, 0x62, 0x74, 0xFF, 0x01, 0x02, 0x03, 0x04, 0x05 };
        DBuffer signedPsbt;
        DEXPECT(DBtcHwi::SignPsbtOverUsb(&mockTr, devs[0], samplePsbt, (DInt32)sizeof(samplePsbt), signedPsbt));
        DEXPECT(signedPsbt.GetSize() == sizeof(samplePsbt) &&
                DStdLib::memcmp(signedPsbt.GetBuf(), samplePsbt, sizeof(samplePsbt)) == 0);
        // 篡改硬件回传 SHA-256 校验和必须被 fail-closed 拒收!
        mockTr.tamperColdcardSha = true;
        DEXPECT(!DBtcHwi::SignPsbtOverUsb(&mockTr, devs[0], samplePsbt, (DInt32)sizeof(samplePsbt), signedPsbt));
    }

    // ---- [WB-32] SPV 80B 区块头 PoW (创世块 #0 + 块 #1 真实主网链) + 持久化缓存 + 同种子多账户 ----
    {
        const char* kGenesisHex =
            "010000000000000000000000000000000000000000000000000000000000000000000000"
            "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
            "29ab5f49ffff001d1dac2b7c";
        const char* kBlock1Hex =
            "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000"
            "982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e"
            "61bc6649ffff001d01e36299";

        DBtcBlockHeaderInfo gInfo, b1Info;
        DEXPECT(DBtcSpv::VerifyHeaderHex(kGenesisHex, gInfo));
        DEXPECT(gInfo.valid && gInfo.powValid &&
                gInfo.blockHashHex == DBtcSpv::GetMainnetGenesisCheckpoint().blockHashHex);

        DEXPECT(DBtcSpv::VerifyHeaderHex(kBlock1Hex, b1Info));
        DEXPECT(b1Info.valid && b1Info.powValid &&
                b1Info.blockHashHex == "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048" &&
                b1Info.prevBlockHashHex == gInfo.blockHashHex);

        // 连续 2 块头链验证 (Genesis #0 -> Block #1)
        DByte chain160[160];
        for (DInt32 i = 0; i < 80; ++i)
        {
            auto hexVal = [](char c) -> DByte
            { return (c >= '0' && c <= '9') ? (DByte)(c - '0') : (DByte)(c - 'a' + 10); };
            chain160[i] = (DByte)((hexVal(kGenesisHex[2 * i]) << 4) | hexVal(kGenesisHex[2 * i + 1]));
            chain160[80 + i] = (DByte)((hexVal(kBlock1Hex[2 * i]) << 4) | hexVal(kBlock1Hex[2 * i + 1]));
        }
        DStringA tipH;
        DEXPECT(DBtcSpv::VerifyHeaderChain(chain160, 2, NULL, &tipH));
        DEXPECT(tipH == b1Info.blockHashHex);

        // 篡改块 #1 nonce 1 位必须被 PoW 难度门禁拒绝!
        DByte badB1[80];
        DStdLib::memcpy(badB1, chain160 + 80, 80);
        badB1[79] ^= 0x01u;
        DBtcBlockHeaderInfo badInfo;
        DEXPECT(!DBtcSpv::VerifyHeader80(badB1, badInfo));

        // 真正无信任 SPV 交易入块证明 (Block #1 单笔 Coinbase txid == merkleRoot)
        DEXPECT(DBtcSpv::VerifyTxInclusionWithHeader80(
            "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098", 0u, NULL, 0, chain160 + 80));
        DEXPECT(!DBtcSpv::VerifyTxInclusionWithHeader80(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 0u, NULL, 0, chain160 + 80));

        // WBStore 持久化扫描缓存 + 路径穿越拒绝 + SPV 链顶区块头持久化
        const DStringA cachePayload("{\"ok\":true,\"totalSats\":\"123456\",\"utxos\":[]}");
        DEXPECT(WBStore::SaveWalletScanCacheJson("w_cache_test", "btc", cachePayload));
        DStringA loadedCache;
        DEXPECT(WBStore::LoadWalletScanCacheJson("w_cache_test", "btc", loadedCache) && loadedCache == cachePayload);
        DEXPECT(!WBStore::SaveWalletScanCacheJson("../evil", "btc", cachePayload));

        DEXPECT(WBStore::SaveSpvTipHeader("btc", 1ULL, kBlock1Hex));
        DEXPECT(!WBStore::SaveSpvTipHeader("btc", 1ULL, "00000000"));  // 无效头拒绝落盘
        WBStore::Reload();
        DUInt64 savedH = 0;
        DStringA savedHdr, savedHash;
        DEXPECT(WBStore::LoadSpvTipHeader("btc", savedH, savedHdr, &savedHash));
        DEXPECT(savedH == 1ULL && savedHash == b1Info.blockHashHex);

        // 同助记词多账户派生 (#0 -> #1) + 钱包级 Silent Payment & SeedQR 导出 (有加密凭据库时执行)
        if (DSecretStore::IsAvailable())
        {
            const char* kAcctMnem = "legal winner thank year wave sausage worth useful legal winner thank yellow";
            WBWallet srcW;
            srcW.name = "AcctZero";
            srcW.accountIndex = 0;
            DStringA srcSec;
            DEXPECT(WBStore::PopulateDerivedAddresses(srcW, kAcctMnem, "", &srcSec));
            DBool okS = false;
            const DStringA id0 = WBStore::Upsert(srcW, srcSec, &okS);
            srcSec.Zero();
            DEXPECT(!id0.IsEmpty() && okS);

            WBWallet w1;
            const DStringA id1 = WBStore::CreateDerivedAccountWallet(id0, 1, "AcctOne", &w1);
            DEXPECT(!id1.IsEmpty() && w1.accountIndex == 1 && w1.btcAddress != srcW.btcAddress &&
                    w1.btcTaprootAddress != srcW.btcTaprootAddress);

            DBtcSilentPaymentIdentity wSp0, wSp1;
            DEXPECT(WBStore::DeriveWalletSilentPayment(id0, DBTC_NET_MAINNET, wSp0));
            DEXPECT(WBStore::DeriveWalletSilentPayment(id1, DBTC_NET_MAINNET, wSp1));
            DEXPECT(DStdLib::strncmp(wSp0.spAddress.GetStr(), "sp1q", 4) == 0 && wSp0.spAddress != wSp1.spAddress);
            wSp0.WipeSecrets();
            wSp1.WipeSecrets();

            DBuffer sqBuf;
            DStringA sqDig, sqDec;
            DEXPECT(WBStore::ExportWalletSeedQr(id0, false, sqBuf, &sqDig));
            DEXPECT(DBtcTools::DecodeSeedQr(sqBuf.GetBuf(), (DInt32)sqBuf.GetSize(), sqDec) && sqDec == kAcctMnem);
            sqDec.Zero();
        }
    }

    // ---- [WB-33] 全系 USB 硬件钱包交互式直签 (Trezor SignTx / Ledger Merkle SIGN_PSBT / BitBox02 Noise_XX) ----
    {
        // 构造真实 P2WPKH 单签待签 PSBT (含 bip32Derivs)
        DByte skA[32], h160A[20], pub33A[33];
        DStdLib::memset(skA, 0x27, 32);
        DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(skA, h160A, pub33A));
        const DStringA addrA = DBtcAddress::ToBech32P2WPKH(h160A, false);
        DBtcAddrInfo aiA;
        DEXPECT(DBtcAddress::ParseAddress(addrA.GetStr(), aiA));

        DBtcPsbtDoc* baseDoc = ::new (DNewNothrow) DBtcPsbtDoc();
        DEXPECT(baseDoc != NULL);
        if (baseDoc)
        {
            baseDoc->txVersion = 2u;
            baseDoc->lockTime = 0u;
            baseDoc->inputCount = 1;
            DStdLib::memset(baseDoc->txInputs[0].txid, 0x5A, 32);
            baseDoc->txInputs[0].vout = 0u;
            baseDoc->txInputs[0].valueSats = 100000ULL;
            baseDoc->inputs[0].hasWitnessUtxo = true;
            baseDoc->inputs[0].witnessUtxoAmount = 100000ULL;
            DStdLib::memcpy(baseDoc->inputs[0].witnessUtxoScript, aiA.scriptPubKey, (DSizeT)aiA.scriptPubKeyLen);
            baseDoc->inputs[0].witnessUtxoScriptLen = aiA.scriptPubKeyLen;
            baseDoc->inputs[0].bip32DerivCount = 1;
            DStdLib::memcpy(baseDoc->inputs[0].bip32Derivs[0].pubKey, pub33A, 33);
            baseDoc->inputs[0].bip32Derivs[0].pathLen = 5;
            baseDoc->inputs[0].bip32Derivs[0].path[0] = 0x80000054u;
            baseDoc->inputs[0].bip32Derivs[0].path[1] = 0x80000000u;
            baseDoc->inputs[0].bip32Derivs[0].path[2] = 0x80000000u;
            baseDoc->inputs[0].bip32Derivs[0].path[3] = 0u;
            baseDoc->inputs[0].bip32Derivs[0].path[4] = 0u;

            baseDoc->outputCount = 1;
            baseDoc->txOutputs[0].valueSats = 98500ULL;
            baseDoc->txOutputs[0].address = addrA;
            DStdLib::memcpy(baseDoc->txOutputs[0].scriptPubKey, aiA.scriptPubKey, (DSizeT)aiA.scriptPubKeyLen);
            baseDoc->txOutputs[0].scriptPubKeyLen = aiA.scriptPubKeyLen;

            DBuffer basePsbt;
            DEXPECT(DBtcPsbt::Serialize(*baseDoc, basePsbt));

            // 合成合法格式 DER ECDSA 签名样本 (0x30 0x44 0x02 0x20 r 0x02 0x20 s -> 70B)
            DByte mockDer[70];
            mockDer[0] = 0x30u;
            mockDer[1] = 0x44u;
            mockDer[2] = 0x02u;
            mockDer[3] = 0x20u;
            DStdLib::memset(mockDer + 4, 0x22, 32);
            mockDer[36] = 0x02u;
            mockDer[37] = 0x20u;
            DStdLib::memset(mockDer + 38, 0x33, 32);

            // 验证 Ledger Merkle 根算法 (0x00 || leaf, 0x01 || L || R)
            DByte lLeaves[2][32];
            DStdLib::memset(lLeaves[0], 0x11, 32);
            DStdLib::memset(lLeaves[1], 0x22, 32);
            DByte lRoot[32], lExpect[32], lCat[65];
            lCat[0] = 0x01u;
            DStdLib::memcpy(lCat + 1, lLeaves[0], 32);
            DStdLib::memcpy(lCat + 33, lLeaves[1], 32);
            DDigest::SHA256Span(lCat, 65u, lExpect);
            DBtcHwi::ComputeLedgerMerkleRoot(lLeaves, 2, lRoot);
            DEXPECT(DStdLib::memcmp(lRoot, lExpect, 32) == 0);

            // 全系多厂商 USB Mock 传输 (Trezor SignTx + Ledger Merkle SIGN_PSBT + BitBox02 真实 Noise_XX 响应器!)
            class MultiVendorSignMock : public IDBtcHidTransport
            {
            public:
                DByte pub33[33];
                DByte der70[70];
                DStringA addrStr;
                DBuffer rxQueue[64];
                DInt32 rxHead;
                DInt32 rxTail;

                // Trezor state
                DInt32 trezorStage;
                DBool trezorUseShortDer;
                DBool trezorUseBadDer;
                // Ledger state
                DBuffer ledgerReq;
                DInt32 ledgerReqNeed;
                DInt32 ledgerStage;
                DBool ledgerYieldBadPkLen;
                DByte ledgerInRoot[32];
                DByte ledgerLeafHash[32];
                // BitBox02 real Noise_XX responder state
                DBuffer bbReq;
                DUInt32 bbCid;
                DByte bbCmd;
                DUInt16 bbNeed;
                DInt32 bbNoiseStage;  // 0=init, 1=waitM1, 2=waitM3, 3=transport
                DByte bbCk[32], bbH[32], bbK[32];
                DBool bbHasKey;
                DUInt64 bbNonce;
                DByte bbRePriv[32], bbRePub[32], bbRsPriv[32], bbRsPub[32];
                DByte bbDecKey[32], bbEncKey[32];
                DUInt64 bbDecNonce, bbEncNonce;
                DInt32 bbSignStep;

                MultiVendorSignMock(const DByte p33[33], const DByte d70[70], const DStringA& addr)
                    : addrStr(addr),
                      rxHead(0),
                      rxTail(0),
                      trezorStage(0),
                      trezorUseShortDer(false),
                      trezorUseBadDer(false),
                      ledgerReqNeed(0),
                      ledgerStage(0),
                      ledgerYieldBadPkLen(false),
                      bbCid(0),
                      bbCmd(0),
                      bbNeed(0),
                      bbNoiseStage(0),
                      bbHasKey(false),
                      bbNonce(0),
                      bbDecNonce(0),
                      bbEncNonce(0),
                      bbSignStep(0)
                {
                    DStdLib::memcpy(pub33, p33, 33);
                    DStdLib::memcpy(der70, d70, 70);
                    DStdLib::memset(ledgerInRoot, 0, sizeof(ledgerInRoot));
                    DStdLib::memset(ledgerLeafHash, 0, sizeof(ledgerLeafHash));
                    DStdLib::memset(bbCk, 0, sizeof(bbCk));
                    DStdLib::memset(bbH, 0, sizeof(bbH));
                    DStdLib::memset(bbK, 0, sizeof(bbK));
                    DStdLib::memset(bbRePriv, 0x61, 32);
                    DStdLib::memset(bbRsPriv, 0x73, 32);
                    DCurve25519::DerivePublicKey(bbRePriv, bbRePub);
                    DCurve25519::DerivePublicKey(bbRsPriv, bbRsPub);
                    DStdLib::memset(bbDecKey, 0, sizeof(bbDecKey));
                    DStdLib::memset(bbEncKey, 0, sizeof(bbEncKey));
                }

                static DVoid _Hmac256(const DByte* key, DInt32 kLen, const DByte* msg, DInt32 mLen, DByte out[32])
                {
                    DHMAC_ctx32 c;
                    DHMAC::HMAC_SHA256_Init(&c, key, kLen);
                    if (msg && mLen > 0) DHMAC::HMAC_Update32(&c, msg, mLen);
                    DHMAC::HMAC_SHA256_Final(&c, out);
                }

                static DVoid _Hkdf2(const DByte ck[32], const DByte* ikm, DInt32 ikmLen, DByte o1[32], DByte o2[32])
                {
                    DByte tk[32], m2[33];
                    _Hmac256(ck, 32, ikm, ikmLen, tk);
                    const DByte one = 1u;
                    _Hmac256(tk, 32, &one, 1, o1);
                    DStdLib::memcpy(m2, o1, 32);
                    m2[32] = 2u;
                    _Hmac256(tk, 32, m2, 33, o2);
                }

                static DVoid _Nonce12(DUInt64 ctr, DByte n12[12])
                {
                    DStdLib::memset(n12, 0, 12);
                    for (DInt32 i = 0; i < 8; ++i)
                        n12[4 + i] = (DByte)((ctr >> (i * 8)) & 0xFFu);
                }

                DVoid BbMixHash(const DByte* d, DInt32 len)
                {
                    DBuffer cat;
                    cat.Append(bbH, 32u);
                    if (d && len > 0) cat.Append(d, (DUInt32)len);
                    DDigest::SHA256Span(cat.GetBuf(), cat.GetSize(), bbH);
                }

                DVoid BbMixKey(const DByte* ikm, DInt32 len)
                {
                    DByte nCk[32], nK[32];
                    _Hkdf2(bbCk, ikm, len, nCk, nK);
                    DStdLib::memcpy(bbCk, nCk, 32);
                    DStdLib::memcpy(bbK, nK, 32);
                    bbHasKey = true;
                    bbNonce = 0;
                }

                DBool BbEncHash(const DByte* pt, DInt32 len, DBuffer& out)
                {
                    DByte n12[12], tag[16];
                    _Nonce12(bbNonce++, n12);
                    DBuffer ct(len > 0 ? (DUInt32)len : 0u);
                    DChaChaPoly::Seal(bbK, n12, bbH, 32, pt, len, len > 0 ? ct.GetBuf() : NULL, tag);
                    out = DBuffer();
                    if (len > 0) out.Append(ct.GetBuf(), (DUInt32)len);
                    out.Append(tag, 16u);
                    BbMixHash(out.GetBuf(), (DInt32)out.GetSize());
                    return true;
                }

                DBool BbDecHash(const DByte* ct, DInt32 len, DBuffer& out)
                {
                    if (len < 16) return false;
                    const DInt32 ptLen = len - 16;
                    DByte n12[12];
                    _Nonce12(bbNonce++, n12);
                    DBuffer pt(ptLen > 0 ? (DUInt32)ptLen : 0u);
                    if (!DChaChaPoly::Open(bbK, n12, bbH, 32, ct, ptLen, ct + ptLen, ptLen > 0 ? pt.GetBuf() : NULL))
                        return false;
                    BbMixHash(ct, len);
                    out = pt;
                    return true;
                }

                DVoid PushPackets(const DBuffer& pkts)
                {
                    const DInt32 n = (DInt32)(pkts.GetSize() / 64u);
                    for (DInt32 i = 0; i < n && rxTail < 64; ++i)
                        rxQueue[rxTail++] = DBuffer(pkts.GetBuf() + i * 64, 64u);
                }

                static DVoid PbVarint(DBuffer& b, DUInt64 v)
                {
                    do
                    {
                        DByte x = (DByte)(v & 0x7Fu);
                        v >>= 7;
                        if (v) x |= 0x80u;
                        b.Append(&x, 1u);
                    } while (v);
                }

                static DVoid PbUint(DBuffer& b, DUInt32 f, DUInt64 v)
                {
                    PbVarint(b, ((DUInt64)f << 3));
                    PbVarint(b, v);
                }

                static DVoid PbBytes(DBuffer& b, DUInt32 f, const DByte* d, DInt32 n)
                {
                    PbVarint(b, ((DUInt64)f << 3) | 2ULL);
                    PbVarint(b, (DUInt64)n);
                    if (n > 0) b.Append(d, (DUInt32)n);
                }

                virtual DInt32 Enumerate(DBtcHwiDeviceInfo*, DInt32) override
                {
                    return 0;
                }

                virtual DVoid* Open(DCStr path) override
                {
                    rxHead = rxTail = 0;
                    trezorStage = 0;
                    ledgerReq = DBuffer();
                    ledgerReqNeed = 0;
                    ledgerStage = 0;
                    bbReq = DBuffer();
                    bbNeed = 0;
                    bbNoiseStage = 0;
                    bbSignStep = 0;
                    if (DStdLib::strcmp(path, "mock://trezor-sign") == 0) return (DVoid*)2;
                    if (DStdLib::strcmp(path, "mock://ledger-sign") == 0) return (DVoid*)3;
                    if (DStdLib::strcmp(path, "mock://bitbox-noise") == 0) return (DVoid*)4;
                    return NULL;
                }

                virtual DBool WritePacket64(DVoid* h, const DByte pkt[64]) override
                {
                    if (h == (DVoid*)2)  // Trezor SignTx state machine
                    {
                        if (pkt[0] != '?' || pkt[1] != '#' || pkt[2] != '#') return true;
                        const DUInt16 mType = (DUInt16)(((DUInt16)pkt[3] << 8) | pkt[4]);
                        DBuffer respPb, pkts;
                        if (mType == 15u)  // SignTx -> ButtonRequest (26)
                        {
                            trezorStage = 1;
                            DBtcHwi::BuildTrezorPackets(26u, NULL, 0, pkts);
                            PushPackets(pkts);
                        }
                        else if (mType == 27u)  // ButtonAck -> TxRequest (TXINPUT idx 0)
                        {
                            trezorStage = 2;
                            PbUint(respPb, 1u, 0ULL);  // TXINPUT
                            DBuffer det;
                            PbUint(det, 1u, 0ULL);
                            PbBytes(respPb, 2u, det.GetBuf(), (DInt32)det.GetSize());
                            DBtcHwi::BuildTrezorPackets(21u, respPb.GetBuf(), (DInt32)respPb.GetSize(), pkts);
                            PushPackets(pkts);
                        }
                        else if (mType == 22u && trezorStage == 2)  // TxAck(in0) -> TxRequest (TXOUTPUT idx 0)
                        {
                            trezorStage = 3;
                            PbUint(respPb, 1u, 1ULL);  // TXOUTPUT
                            DBuffer det;
                            PbUint(det, 1u, 0ULL);
                            PbBytes(respPb, 2u, det.GetBuf(), (DInt32)det.GetSize());
                            DBtcHwi::BuildTrezorPackets(21u, respPb.GetBuf(), (DInt32)respPb.GetSize(), pkts);
                            PushPackets(pkts);
                        }
                        else if (mType == 22u && trezorStage == 3)  // TxAck(out0) -> TxRequest (TXFINISHED + sig!)
                        {
                            trezorStage = 4;
                            PbUint(respPb, 1u, 4ULL);  // TXFINISHED
                            DBuffer ser;
                            PbUint(ser, 1u, 0ULL);  // signature_index = 0
                            if (trezorUseShortDer)
                            {
                                // 合法 62B 短 DER ECDSA 签名 (< 64B, r/s 各 28B)
                                DByte shortDer[62];
                                shortDer[0] = 0x30u;
                                shortDer[1] = 0x3Cu;
                                shortDer[2] = 0x02u;
                                shortDer[3] = 0x1Cu;
                                DStdLib::memset(shortDer + 4, 0x22, 28);
                                shortDer[32] = 0x02u;
                                shortDer[33] = 0x1Cu;
                                DStdLib::memset(shortDer + 34, 0x33, 28);
                                PbBytes(ser, 2u, shortDer, 62);
                            }
                            else if (trezorUseBadDer)
                            {
                                DByte badDer[74];
                                DStdLib::memset(badDer, 0x30, sizeof(badDer));
                                PbBytes(ser, 2u, badDer, 74);
                            }
                            else
                            {
                                PbBytes(ser, 2u, der70, 70);
                            }
                            PbBytes(respPb, 3u, ser.GetBuf(), (DInt32)ser.GetSize());
                            DBtcHwi::BuildTrezorPackets(21u, respPb.GetBuf(), (DInt32)respPb.GetSize(), pkts);
                            PushPackets(pkts);
                        }
                        return true;
                    }
                    if (h == (DVoid*)3)  // Ledger APDU-over-HID
                    {
                        const DUInt16 seq = (DUInt16)(((DUInt16)pkt[3] << 8) | pkt[4]);
                        if (seq == 0)
                        {
                            ledgerReq = DBuffer();
                            ledgerReqNeed = (DInt32)(((DUInt16)pkt[5] << 8) | pkt[6]);
                            const DInt32 take = (ledgerReqNeed < 57) ? ledgerReqNeed : 57;
                            ledgerReq.Append(pkt + 7, (DUInt32)take);
                        }
                        else
                        {
                            const DInt32 rem = ledgerReqNeed - (DInt32)ledgerReq.GetSize();
                            const DInt32 take = (rem < 59) ? rem : 59;
                            if (take > 0) ledgerReq.Append(pkt + 5, (DUInt32)take);
                        }
                        if ((DInt32)ledgerReq.GetSize() < ledgerReqNeed) return true;

                        const DByte cla = ledgerReq.GetBuf()[0];
                        const DByte ins = ledgerReq.GetBuf()[1];
                        DBuffer apduResp, pkts;
                        if (cla == 0xE1u && ins == 0x01u)  // GET_WALLET_ADDRESS
                        {
                            apduResp.Append((const DByte*)addrStr.GetStr(), (DUInt32)addrStr.GetDataLength());
                            const DByte swOk[2] = { 0x90u, 0x00u };
                            apduResp.Append(swOk, 2u);
                        }
                        else if (cla == 0xE1u && ins == 0x04u)  // SIGN_PSBT -> SW=0xE000 GET_MERKLE_LEAF_PROOF
                        {
                            // reqData at offset 5: gCommit[65] + n_in[1] + inRoot[32]
                            DStdLib::memcpy(ledgerInRoot, ledgerReq.GetBuf() + 5 + 66, 32);
                            ledgerStage = 1;
                            const DByte cmd = 0x01u;
                            apduResp.Append(&cmd, 1u);
                            apduResp.Append(ledgerInRoot, 32u);
                            const DByte szIdx[2] = { 1u, 0u };
                            apduResp.Append(szIdx, 2u);
                            const DByte swInt[2] = { 0xE0u, 0x00u };
                            apduResp.Append(swInt, 2u);
                        }
                        else if (cla == 0xF8u && ins == 0x01u && ledgerStage == 1)  // got leaf hash -> GET_PREIMAGE
                        {
                            DStdLib::memcpy(ledgerLeafHash, ledgerReq.GetBuf() + 5, 32);
                            ledgerStage = 2;
                            const DByte hdr2[2] = { 0x00u, 0x00u };
                            apduResp.Append(hdr2, 2u);
                            apduResp.Append(ledgerLeafHash, 32u);
                            const DByte swInt[2] = { 0xE0u, 0x00u };
                            apduResp.Append(swInt, 2u);
                        }
                        else if (cla == 0xF8u && ins == 0x01u && ledgerStage == 2)  // got preimage -> YIELD sig!
                        {
                            ledgerStage = 3;
                            if (ledgerYieldBadPkLen)
                            {
                                // B5-P0-10: 恶意 pkLen = 0xFFFFFFFF 触发有符号下溢攻击包
                                const DByte badYield[7] = { 0xA0u, 0x00u, 0xFEu, 0xFFu, 0xFFu, 0xFFu, 0xFFu };
                                apduResp.Append(badYield, 7u);
                            }
                            else
                            {
                                const DByte yHdr[3] = { 0xA0u, 0x00u, 33u };  // cmd=0xA0, inIdx=0, pkLen=33
                                apduResp.Append(yHdr, 3u);
                                apduResp.Append(pub33, 33u);
                                apduResp.Append(der70, 70u);
                            }
                            const DByte swInt[2] = { 0xE0u, 0x00u };
                            apduResp.Append(swInt, 2u);
                        }
                        else  // Final CONTINUE_INTERRUPTED -> SW=0x9000
                        {
                            const DByte swOk[2] = { 0x90u, 0x00u };
                            apduResp.Append(swOk, 2u);
                        }
                        DBtcHwi::BuildLedgerHidPackets(apduResp.GetBuf(), (DInt32)apduResp.GetSize(), pkts);
                        PushPackets(pkts);
                        return true;
                    }
                    if (h == (DVoid*)4)  // BitBox02 U2F-HID + real Noise_XX_25519_ChaChaPoly_SHA256
                    {
                        if ((pkt[4] & 0x80u) != 0u)
                        {
                            DByte first[64];
                            DInt32 fLen = 0;
                            if (!DBtcHwi::ParseBitBoxHidFirstPacket(pkt, bbCid, bbCmd, bbNeed, first, fLen))
                                return false;
                            bbReq = DBuffer();
                            if (fLen > 0) bbReq.Append(first, (DUInt32)fLen);
                        }
                        else
                        {
                            const DUInt32 rem = (DUInt32)bbNeed - bbReq.GetSize();
                            const DUInt32 take = (rem < 59u) ? rem : 59u;
                            if (take > 0) bbReq.Append(pkt + 5, take);
                        }
                        if (bbReq.GetSize() < bbNeed) return true;

                        const DByte op = bbReq.GetBuf()[0];
                        DBuffer wireResp, pkts;
                        if (op == (DByte)'h')  // Handshake init
                        {
                            static const char kP[] = "Noise_XX_25519_ChaChaPoly_SHA256";
                            DStdLib::memcpy(bbH, kP, 32);
                            DStdLib::memcpy(bbCk, kP, 32);
                            bbHasKey = false;
                            bbNonce = 0;
                            BbMixHash((const DByte*)kP, 32);
                            bbNoiseStage = 1;
                            const DByte ok0 = 0x00u;
                            wireResp.Append(&ok0, 1u);
                        }
                        else if (op == (DByte)'H' && bbNoiseStage == 1 && bbReq.GetSize() == 33u)  // Msg 1 -> Msg 2
                        {
                            const DByte* ie = bbReq.GetBuf() + 1;
                            BbMixHash(ie, 32);
                            BbMixHash(bbRePub, 32);
                            DByte ee[32], es[32];
                            DCurve25519::ComputeShared(bbRePriv, ie, ee);
                            BbMixKey(ee, 32);
                            DBuffer encRs, encPay;
                            BbEncHash(bbRsPub, 32, encRs);
                            DCurve25519::ComputeShared(bbRsPriv, ie, es);
                            BbMixKey(es, 32);
                            BbEncHash(NULL, 0, encPay);
                            wireResp.Append(bbRePub, 32u);
                            wireResp.Append(encRs.GetBuf(), encRs.GetSize());
                            wireResp.Append(encPay.GetBuf(), encPay.GetSize());
                            bbNoiseStage = 2;
                        }
                        else if (op == (DByte)'H' && bbNoiseStage == 2 && bbReq.GetSize() >= 65u)  // Msg 3 -> Split
                        {
                            DBuffer isPlain, pay3;
                            if (!BbDecHash(bbReq.GetBuf() + 1, 48, isPlain) || isPlain.GetSize() != 32u) return false;
                            DByte se[32];
                            DCurve25519::ComputeShared(bbRePriv, isPlain.GetBuf(), se);
                            BbMixKey(se, 32);
                            if (!BbDecHash(bbReq.GetBuf() + 49, (DInt32)bbReq.GetSize() - 49, pay3)) return false;
                            _Hkdf2(bbCk, NULL, 0, bbDecKey, bbEncKey);
                            bbDecNonce = 0;
                            bbEncNonce = 0;
                            bbNoiseStage = 3;
                            const DByte ok0 = 0x00u;
                            wireResp.Append(&ok0, 1u);
                        }
                        else if (op == (DByte)'n' && bbNoiseStage == 3 && bbReq.GetSize() >= 17u)  // Encrypted RPC
                        {
                            const DByte* ct = bbReq.GetBuf() + 1;
                            const DInt32 ctLen = (DInt32)bbReq.GetSize() - 1;
                            const DInt32 ptLen = ctLen - 16;
                            DByte n12[12];
                            _Nonce12(bbDecNonce++, n12);
                            DBuffer pt(ptLen > 0 ? (DUInt32)ptLen : 0u);
                            if (!DChaChaPoly::Open(bbDecKey, n12, NULL, 0, ct, ptLen, ct + ptLen,
                                                   ptLen > 0 ? pt.GetBuf() : NULL))
                                return false;

                            // 根据明文 Protobuf 请求返回相应响应 (GetXpub / VerifyAddr / SignInit / SignInput)
                            DBuffer plainResp;
                            if (ptLen > 0 && pt.GetBuf()[0] == 0x10u && ptLen >= 6 && pt.GetBuf()[2] == 0x18u)
                            {
                                // BTCSignInitRequest (field 2 = version, field 3 = num_inputs)
                                bbSignStep = 1;
                                PbUint(plainResp, 1u, 0ULL);
                            }
                            else if (bbSignStep == 1)
                            {
                                // BTCSignInputRequest -> return field 2 = der70
                                PbBytes(plainResp, 2u, der70, 70);
                                bbSignStep = 0;
                            }
                            else if (ptLen >= 4 && pt.GetBuf()[ptLen - 4] == 0x18u && pt.GetBuf()[ptLen - 3] == 0x01u)
                            {
                                // VerifyAddress (display=true field 3, spendKind field 5) -> field 1 = address
                                PbBytes(plainResp, 1u, (const DByte*)addrStr.GetStr(), addrStr.GetDataLength());
                            }
                            else
                            {
                                // GetXpub -> field 1 = xpub string
                                const char* xp = "xpub6BitBox02NoiseVerified11111111111111111111111";
                                PbBytes(plainResp, 1u, (const DByte*)xp, (DInt32)DStdLib::strlen(xp));
                            }

                            DByte eN12[12], eTag[16];
                            _Nonce12(bbEncNonce++, eN12);
                            DBuffer eCt(plainResp.GetSize());
                            DChaChaPoly::Seal(bbEncKey, eN12, NULL, 0, plainResp.GetBuf(), (DInt32)plainResp.GetSize(),
                                              eCt.GetBuf(), eTag);
                            const DByte ok0 = 0x00u;
                            wireResp.Append(&ok0, 1u);
                            wireResp.Append(eCt.GetBuf(), eCt.GetSize());
                            wireResp.Append(eTag, 16u);
                        }
                        DBtcHwi::BuildBitBoxHidPackets(bbCid, bbCmd, wireResp.GetBuf(), (DInt32)wireResp.GetSize(),
                                                       pkts);
                        PushPackets(pkts);
                        return true;
                    }
                    return false;
                }

                virtual DBool ReadPacket64(DVoid*, DByte outPkt[64], DUInt32) override
                {
                    if (rxHead >= rxTail) return false;
                    DStdLib::memcpy(outPkt, rxQueue[rxHead++].GetBuf(), 64);
                    return true;
                }
                virtual DVoid Close(DVoid*) override {}
            };

            MultiVendorSignMock mvMock(pub33A, mockDer, addrA);

            // 1) Trezor 交互式 SignTx USB 直签
            DBtcHwiDeviceInfo tDev;
            tDev.vendor = DBTC_HWI_TREZOR;
            tDev.devicePath = "mock://trezor-sign";
            DBuffer tSigned;
            DEXPECT(DBtcHwi::SignPsbtOverUsb(&mvMock, tDev, basePsbt.GetBuf(), (DInt32)basePsbt.GetSize(), tSigned));
            DBtcPsbtDoc* tDoc = ::new (DNewNothrow) DBtcPsbtDoc();
            DEXPECT(tDoc && DBtcPsbt::Parse(tSigned.GetBuf(), (DInt32)tSigned.GetSize(), *tDoc) &&
                    tDoc->inputs[0].partialSigCount == 1 && tDoc->inputs[0].partialSigs[0].derSigLen == 71);
            delete tDoc;

            // B5-P1-14: Trezor 合法 62B 短 DER ECDSA 签名 (< 64B) 须正常接纳，畸形 74B DER 须拒收
            mvMock.trezorUseShortDer = true;
            DBuffer tShortSigned;
            DEXPECT(
                DBtcHwi::SignPsbtOverUsb(&mvMock, tDev, basePsbt.GetBuf(), (DInt32)basePsbt.GetSize(), tShortSigned));
            DBtcPsbtDoc* tShortDoc = ::new (DNewNothrow) DBtcPsbtDoc();
            DEXPECT(tShortDoc && DBtcPsbt::Parse(tShortSigned.GetBuf(), (DInt32)tShortSigned.GetSize(), *tShortDoc) &&
                    tShortDoc->inputs[0].partialSigCount == 1 && tShortDoc->inputs[0].partialSigs[0].derSigLen == 63);
            delete tShortDoc;
            mvMock.trezorUseShortDer = false;

            mvMock.trezorUseBadDer = true;
            DBuffer tBadSigned;
            DEXPECT(
                !DBtcHwi::SignPsbtOverUsb(&mvMock, tDev, basePsbt.GetBuf(), (DInt32)basePsbt.GetSize(), tBadSigned));
            mvMock.trezorUseBadDer = false;

            // 2) Ledger Bitcoin App v2 地址核验 (INS=0x01) + Merkleized SIGN_PSBT (INS=0x04 + SW=0xE000 回调)
            DBtcHwiDeviceInfo lDev;
            lDev.vendor = DBTC_HWI_LEDGER;
            lDev.devicePath = "mock://ledger-sign";
            DBtcHwiAddressResult lAddrRes;
            DEXPECT(DBtcHwi::VerifyAddressOnDevice(&mvMock, lDev, "m/84'/0'/0'/0/0", DBTC_SPEND_P2WPKH,
                                                   DBTC_NET_MAINNET, lAddrRes));
            DEXPECT(lAddrRes.ok && lAddrRes.address == addrA && lAddrRes.displayedOnDevice);

            DBuffer lSigned;
            DEXPECT(DBtcHwi::SignPsbtOverUsb(&mvMock, lDev, basePsbt.GetBuf(), (DInt32)basePsbt.GetSize(), lSigned));
            DBtcPsbtDoc* lDoc = ::new (DNewNothrow) DBtcPsbtDoc();
            DEXPECT(lDoc && DBtcPsbt::Parse(lSigned.GetBuf(), (DInt32)lSigned.GetSize(), *lDoc) &&
                    lDoc->inputs[0].partialSigCount == 1 && lDoc->inputs[0].partialSigs[0].derSigLen == 71);
            delete lDoc;

            // B5-P0-10: Ledger YIELD 报文携带超大 pkLen (0xFFFFFFFF) 必须安全拦截防有符号下溢与越界读
            mvMock.ledgerYieldBadPkLen = true;
            DBuffer lBadSigned;
            DEXPECT(
                !DBtcHwi::SignPsbtOverUsb(&mvMock, lDev, basePsbt.GetBuf(), (DInt32)basePsbt.GetSize(), lBadSigned));
            mvMock.ledgerYieldBadPkLen = false;

            // 3) BitBox02 完整 Noise_XX_25519_ChaChaPoly_SHA256 加密通道 GetXpub + VerifyAddress + SignPsbt!
            DBtcHwiDeviceInfo bDev;
            bDev.vendor = DBTC_HWI_BITBOX02;
            bDev.devicePath = "mock://bitbox-noise";
            DBtcHwiXpubResult bXp;
            DEXPECT(DBtcHwi::GetXpub(&mvMock, bDev, "m/84'/0'/0'", DBTC_NET_MAINNET, bXp));
            DEXPECT(bXp.ok && bXp.xpub == "xpub6BitBox02NoiseVerified11111111111111111111111");

            DBtcHwiAddressResult bAddrRes;
            DEXPECT(DBtcHwi::VerifyAddressOnDevice(&mvMock, bDev, "m/84'/0'/0'/0/0", DBTC_SPEND_P2WPKH,
                                                   DBTC_NET_MAINNET, bAddrRes));
            DEXPECT(bAddrRes.ok && bAddrRes.address == addrA && bAddrRes.displayedOnDevice);

            DBuffer bSigned;
            DEXPECT(DBtcHwi::SignPsbtOverUsb(&mvMock, bDev, basePsbt.GetBuf(), (DInt32)basePsbt.GetSize(), bSigned));
            DBtcPsbtDoc* bDoc = ::new (DNewNothrow) DBtcPsbtDoc();
            DEXPECT(bDoc && DBtcPsbt::Parse(bSigned.GetBuf(), (DInt32)bSigned.GetSize(), *bDoc) &&
                    bDoc->inputs[0].partialSigCount == 1 && bDoc->inputs[0].partialSigs[0].derSigLen == 71);
            delete bDoc;

            delete baseDoc;
        }
        DSecureZero(skA, sizeof(skA));
    }

    // ---- [WB-34] 比特币原生 P2P 线协议 + headers 批量 PoW 链验真 + BIP-158 GCS 紧致区块过滤器 ----
    {
        DEXPECT(DBtcP2p::GetNetworkMagic(DBTC_NET_MAINNET) == 0xD9B4BEF9u);
        DEXPECT(DBtcP2p::GetNetworkMagic(DBTC_NET_TESTNET4) == 0x283F161Cu);
        DEXPECT(DBtcP2p::GetDefaultPort(DBTC_NET_MAINNET) == 8333u);
        DEXPECT(DBtcP2p::GetDefaultPort(DBTC_NET_TESTNET4) == 48333u);
        DEXPECT(DBtcP2p::GetDefaultPort(DBTC_NET_SIGNET) == 38333u);

        // 1. version (70016, NODE_WITNESS | NODE_COMPACT_FILTERS) 线帧构建、解析与校验和篡改拒收
        DBuffer verPay, verFrame;
        DEXPECT(DBtcP2p::BuildVersionPayload(DBTC_P2P_SERVICE_WITNESS | DBTC_P2P_SERVICE_COMPACT_FILTERS, 840000,
                                             "/BTCWitWallet:Test/", verPay));
        DEXPECT(
            DBtcP2p::BuildMessage(DBTC_NET_MAINNET, "version", verPay.GetBuf(), (DInt32)verPay.GetSize(), verFrame));
        DStringA cmd;
        DUInt32 payLen = 0;
        DByte csum[4];
        DEXPECT(DBtcP2p::ParseMessageHeader(verFrame.GetBuf(), DBTC_NET_MAINNET, cmd, payLen, csum));
        DEXPECT(cmd == "version" && payLen == verPay.GetSize());
        DEXPECT(DBtcP2p::VerifyPayloadChecksum(verFrame.GetBuf() + DBTC_P2P_HEADER_SIZE, (DInt32)payLen, csum));
        // 错网络魔数必须拒绝
        DEXPECT(!DBtcP2p::ParseMessageHeader(verFrame.GetBuf(), DBTC_NET_TESTNET4, cmd, payLen, csum));
        // 载荷篡改 1 bit 必须被校验和拦截
        verFrame.GetBuf()[DBTC_P2P_HEADER_SIZE] ^= 0x01u;
        DEXPECT(!DBtcP2p::VerifyPayloadChecksum(verFrame.GetBuf() + DBTC_P2P_HEADER_SIZE, (DInt32)payLen, csum));

        DBtcP2pPeerInfo pi;
        DEXPECT(DBtcP2p::ParseVersionPayload(verPay.GetBuf(), (DInt32)verPay.GetSize(), pi));
        DEXPECT(pi.protocolVersion == DBTC_P2P_PROTOCOL_VERSION && pi.supportsWitness && pi.supportsCompactFilters &&
                pi.startHeight == 840000 && pi.userAgent == "/BTCWitWallet:Test/");

        // 2. getheaders & headers 解析 -> 衔接真实 Mainnet Genesis #0 + Block #1 区块头并过 PoW 链验真!
        DByte loc[1][32];
        DStdLib::memset(loc[0], 0xAA, 32);
        DBuffer ghPay;
        DEXPECT(DBtcP2p::BuildGetHeadersPayload(loc, 1, ghPay) && ghPay.GetSize() == 4u + 1u + 32u + 32u);

        static const char* kGenHexP2p =
            "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f61"
            "7fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
        static const char* kBlk1HexP2p =
            "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee1467"
            "7ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299";
        DByte h0[80], h1[80];
        auto hex2b = [](DCStr hex, DByte* out, DInt32 n)
        {
            for (DInt32 i = 0; i < n; ++i)
            {
                auto hv = [](char c) -> DInt32
                {
                    if (c >= '0' && c <= '9') return c - '0';
                    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                    return c - 'A' + 10;
                };
                out[i] = (DByte)((hv(hex[2 * i]) << 4) | hv(hex[2 * i + 1]));
            }
        };
        hex2b(kGenHexP2p, h0, 80);
        hex2b(kBlk1HexP2p, h1, 80);
        DBuffer hdrsMsg;
        const DByte cnt2 = 2u;
        const DByte zeroTx = 0u;
        hdrsMsg.Append(&cnt2, 1u);
        hdrsMsg.Append(h0, 80u);
        hdrsMsg.Append(&zeroTx, 1u);
        hdrsMsg.Append(h1, 80u);
        hdrsMsg.Append(&zeroTx, 1u);

        DBuffer parsedConcat;
        DInt32 parsedCount = 0;
        DEXPECT(DBtcP2p::ParseHeadersPayload(hdrsMsg.GetBuf(), (DInt32)hdrsMsg.GetSize(), parsedConcat, parsedCount));
        DEXPECT(parsedCount == 2 && parsedConcat.GetSize() == 160u);
        DStringA p2pTipH;
        DEXPECT(DBtcSpv::VerifyHeaderChain(parsedConcat.GetBuf(), 2, NULL, &p2pTipH) &&
                p2pTipH == "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048");

        // 3. BIP-158 Golomb-Coded Sets (GCS) 紧致区块过滤器: 20 个脚本编码 + 命中/未命中 O(N) 线性匹配
        DByte blkHash[32];
        for (DInt32 i = 0; i < 32; ++i)
            blkHash[i] = (DByte)(0x30u + i);
        DBuffer blkScripts[20];
        for (DInt32 i = 0; i < 20; ++i)
        {
            DByte spk[22];
            spk[0] = 0x00u;
            spk[1] = 0x14u;
            DStdLib::memset(spk + 2, (int)(0x10 + i), 20);
            spk[21] = (DByte)(i * 7 + 3);
            blkScripts[i].Append(spk, 22u);
        }
        DBuffer gcs;
        DEXPECT(DBtcP2p::BuildCompactBlockFilter(blkHash, blkScripts, 20, gcs) && gcs.GetSize() > 10u);

        DBool matched = false;
        DEXPECT(DBtcP2p::MatchCompactBlockFilter(blkHash, gcs.GetBuf(), (DInt32)gcs.GetSize(), &blkScripts[0], 1,
                                                 matched) &&
                matched);
        DEXPECT(DBtcP2p::MatchCompactBlockFilter(blkHash, gcs.GetBuf(), (DInt32)gcs.GetSize(), &blkScripts[19], 1,
                                                 matched) &&
                matched);
        DBuffer missScript;
        DByte missSpk[22];
        missSpk[0] = 0x00u;
        missSpk[1] = 0x14u;
        DStdLib::memset(missSpk + 2, 0xEE, 20);
        missScript.Append(missSpk, 22u);
        DEXPECT(
            DBtcP2p::MatchCompactBlockFilter(blkHash, gcs.GetBuf(), (DInt32)gcs.GetSize(), &missScript, 1, matched) &&
            !matched);
    }

    // ---- [WB-35] BIP-78 PayJoin (P2EP) 收发双端协议闭环与 4 大安全攻击拦截 ----
    {
        // 1. PayJoin URI 编解码与安全校验 (放行 https:// 与 .onion, 拦截非安全 http://evil.com)
        DByte skSend[32], skRecv[32], hSend[20], hRecv[20];
        DStdLib::memset(skSend, 0x31, 32);
        DStdLib::memset(skRecv, 0x42, 32);
        DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(skSend, hSend));
        DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(skRecv, hRecv));
        const DStringA sendAddr = DBtcAddress::ToBech32P2WPKH(hSend, false);
        const DStringA recvAddr = DBtcAddress::ToBech32P2WPKH(hRecv, false);

        const DStringA pjUri =
            DBtcPrivacy::BuildPayJoinUri(recvAddr.GetStr(), 50000ULL, "https://payjoin.example.com/pj", false);
        DEXPECT(!pjUri.IsEmpty() && pjUri.Find("pjos=0") >= 0);
        DBtcPrivacy::PayJoinUri parsedUri;
        DEXPECT(DBtcPrivacy::ParsePayJoinUri(pjUri.GetStr(), parsedUri));
        DEXPECT(parsedUri.valid && parsedUri.address == recvAddr && parsedUri.hasAmount &&
                parsedUri.amountSats == 50000ULL && parsedUri.pjEndpoint == "https://payjoin.example.com/pj" &&
                parsedUri.disableOutputSubstitution);
        // .onion 允许 HTTP
        const DStringA onionUri =
            DBtcPrivacy::BuildPayJoinUri(recvAddr.GetStr(), 25000ULL, "http://abcdef1234567890.onion/pj", true);
        DEXPECT(DBtcPrivacy::ParsePayJoinUri(onionUri.GetStr(), parsedUri) && !parsedUri.disableOutputSubstitution);
        // 明网 HTTP 必须被安全门禁拦截!
        DEXPECT(DBtcPrivacy::BuildPayJoinUri(recvAddr.GetStr(), 25000ULL, "http://evil.com/pj", true).IsEmpty());

        // 2. 付款方构造 Fallback PSBT (付款 50,000 sats + 找零 149,000 sats) -> 签名
        DBtcAddrInfo aiS, aiR;
        DEXPECT(DBtcAddress::ParseAddress(sendAddr.GetStr(), aiS) && DBtcAddress::ParseAddress(recvAddr.GetStr(), aiR));
        DBtcPsbtDoc* fbDoc = ::new (DNewNothrow) DBtcPsbtDoc();
        DEXPECT(fbDoc != NULL);
        if (fbDoc)
        {
            fbDoc->txVersion = 2u;
            fbDoc->lockTime = 0u;
            fbDoc->inputCount = 1;
            DStdLib::memset(fbDoc->txInputs[0].txid, 0x81, 32);
            fbDoc->txInputs[0].vout = 0u;
            fbDoc->txInputs[0].valueSats = 200000ULL;
            fbDoc->inputs[0].hasWitnessUtxo = true;
            fbDoc->inputs[0].witnessUtxoAmount = 200000ULL;
            DStdLib::memcpy(fbDoc->inputs[0].witnessUtxoScript, aiS.scriptPubKey, (DSizeT)aiS.scriptPubKeyLen);
            fbDoc->inputs[0].witnessUtxoScriptLen = aiS.scriptPubKeyLen;

            fbDoc->outputCount = 2;
            fbDoc->txOutputs[0].valueSats = 50000ULL;
            fbDoc->txOutputs[0].address = recvAddr;
            DStdLib::memcpy(fbDoc->txOutputs[0].scriptPubKey, aiR.scriptPubKey, (DSizeT)aiR.scriptPubKeyLen);
            fbDoc->txOutputs[0].scriptPubKeyLen = aiR.scriptPubKeyLen;
            fbDoc->txOutputs[1].valueSats = 149000ULL;
            fbDoc->txOutputs[1].address = sendAddr;
            DStdLib::memcpy(fbDoc->txOutputs[1].scriptPubKey, aiS.scriptPubKey, (DSizeT)aiS.scriptPubKeyLen);
            fbDoc->txOutputs[1].scriptPubKeyLen = aiS.scriptPubKeyLen;

            DInt32 added0 = 0;
            DEXPECT(DBtcPsbt::SignP2WPKHInputsWithKey(*fbDoc, skSend, added0) && added0 == 1);
            DStringA fbB64;
            DEXPECT(DBtcPsbt::ToBase64(*fbDoc, fbB64));
            delete fbDoc;

            // 3. 收款方注入自己 80,000 sats UTXO 并输出已签收款方输入的 Proposal PSBT
            DBtcUtxo rUtxo;
            DStdLib::memset(rUtxo.txid, 0x92, 32);
            rUtxo.vout = 1u;
            rUtxo.valueSats = 80000ULL;
            DStringA propB64;
            DEXPECT(DBtcPrivacy::BuildPayJoinProposal(fbB64.GetStr(), recvAddr.GetStr(), rUtxo, DBTC_SPEND_P2WPKH,
                                                      skRecv, 3ULL, propB64));

            // 4. 付款方安全门禁校验 PASS -> 重签付款方输入 -> Finalize -> 可广播验真!
            DBtcPrivacy::PayJoinCheckResult chk;
            DEXPECT(DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), propB64.GetStr(), sendAddr.GetStr(), 5000ULL,
                                                         true, chk));
            DEXPECT(chk.ok && chk.addedReceiverInputs == 1 && chk.receiverAddedSats == 80000ULL);

            DBtcPsbtDoc* propDoc = ::new (DNewNothrow) DBtcPsbtDoc();
            DBtcSignedTx* pjTx = ::new (DNewNothrow) DBtcSignedTx();
            DEXPECT(propDoc != NULL && pjTx != NULL);
            if (propDoc && pjTx)
            {
                DInt32 addedS = 0;
                DEXPECT(DBtcPsbt::FromBase64(propB64.GetStr(), *propDoc));
                DEXPECT(DBtcPsbt::SignP2WPKHInputsWithKey(*propDoc, skSend, addedS) && addedS == 1);
                DEXPECT(DBtcPsbt::Finalize(*propDoc, *pjTx));
                DEXPECT(DBtcInspector::ValidateForBroadcast(pjTx->rawBytes, pjTx->rawLen));

                // 5. 四大 BIP-78 安全攻击测试 (必须全部 fail-closed 拦截!)
                // (a) 找零盗扣攻击: 恶意收款方从付款方找零中偷扣 50,000 sats
                DBtcPsbtDoc* atkDoc = ::new (DNewNothrow) DBtcPsbtDoc();
                DEXPECT(atkDoc && DBtcPsbt::FromBase64(propB64.GetStr(), *atkDoc));
                if (atkDoc)
                {
                    atkDoc->txOutputs[1].valueSats -= 50000ULL;
                    atkDoc->txOutputs[0].valueSats += 50000ULL;
                    DStringA bad1;
                    DEXPECT(DBtcPsbt::ToBase64(*atkDoc, bad1));
                    DEXPECT(!DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), bad1.GetStr(), sendAddr.GetStr(),
                                                                  5000ULL, true, chk));

                    // (b) 恶意注入付款方见证数据攻击
                    DEXPECT(DBtcPsbt::FromBase64(propB64.GetStr(), *atkDoc));
                    const DByte fakeWit[2] = { 0x01u, 0x00u };
                    atkDoc->inputs[0].finalScriptWitness.Append(fakeWit, 2u);
                    DStringA bad2;
                    DEXPECT(DBtcPsbt::ToBase64(*atkDoc, bad2));
                    DEXPECT(!DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), bad2.GetStr(), sendAddr.GetStr(),
                                                                  5000ULL, true, chk));

                    // (c) 删改付款方输入攻击
                    DEXPECT(DBtcPsbt::FromBase64(propB64.GetStr(), *atkDoc));
                    atkDoc->txInputs[0].txid[0] ^= 0xFFu;
                    DStringA bad3;
                    DEXPECT(DBtcPsbt::ToBase64(*atkDoc, bad3));
                    DEXPECT(!DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), bad3.GetStr(), sendAddr.GetStr(),
                                                                  5000ULL, true, chk));

                    // (d) pjos=0 禁止输出替换被违反攻击
                    DEXPECT(DBtcPsbt::FromBase64(propB64.GetStr(), *atkDoc));
                    atkDoc->txOutputs[0].scriptPubKey[5] ^= 0x01u;
                    DStringA bad4;
                    DEXPECT(DBtcPsbt::ToBase64(*atkDoc, bad4));
                    DEXPECT(!DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), bad4.GetStr(), sendAddr.GetStr(),
                                                                  5000ULL, true, chk));
                    delete atkDoc;
                }
            }
            delete propDoc;
            delete pjTx;
        }
        DSecureZero(skSend, sizeof(skSend));
        DSecureZero(skRecv, sizeof(skRecv));
    }

    // ---- [WB-36] 通用 Miniscript 编译器 + 多叶 BIP-341 Tapscript Merkle 树 & BIP-342 真实 Schnorr 花费 ----
    {
        DByte sk1[32], sk2[32], sk3[32], pk1_33[33], pk2_33[33], pk3_33[33], dummyH[20];
        DStdLib::memset(sk1, 0x15, 32);
        DStdLib::memset(sk2, 0x26, 32);
        DStdLib::memset(sk3, 0x37, 32);
        DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(sk1, dummyH, pk1_33));
        DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(sk2, dummyH, pk2_33));
        DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(sk3, dummyH, pk3_33));

        auto toHex = [](const DByte* b, DInt32 n) -> DStringA
        {
            static const char kH[] = "0123456789abcdef";
            DStringA s;
            for (DInt32 i = 0; i < n; ++i)
            {
                char pair[3] = { kH[(b[i] >> 4) & 0xFu], kH[b[i] & 0xFu], 0 };
                s.Append(pair);
            }
            return s;
        };
        const DStringA p1Hex = toHex(pk1_33, 33);
        const DStringA p2Hex = toHex(pk2_33, 33);
        const DStringA p3Hex = toHex(pk3_33, 33);
        const DStringA x1Hex = toHex(pk1_33 + 1, 32);
        const DStringA x2Hex = toHex(pk2_33 + 1, 32);
        const DStringA x3Hex = toHex(pk3_33 + 1, 32);

        // 1. 遗产继承模板 P2WSH (or_d(pk(K1), and_v(v:pk(K2), older(52560))))
        const DStringA inheritExpr = DBtcMiniscript::BuildInheritancePolicy(p1Hex.GetStr(), p2Hex.GetStr(), 52560u);
        DBtcMiniscriptResult rInh;
        DEXPECT(DBtcMiniscript::Compile(inheritExpr.GetStr(), false, DBTC_NET_MAINNET, rInh));
        DEXPECT(rInh.ok && DStdLib::strncmp(rInh.p2wshAddress.GetStr(), "bc1q", 4) == 0 && rInh.keyCount == 2 &&
                rInh.branchCount == 2 && rInh.hasRelativeTimelock && rInh.maxRelativeTimelock == 52560u);

        // 2. 2-of-3 降级 1-of-3 容灾多签: P2WSH (OP_CHECKMULTISIG) 与 Tapscript (multi_a -> OP_CHECKSIGADD)
        const DStringA degWsh =
            DBtcMiniscript::BuildDegradingMultisigPolicy(p1Hex.GetStr(), p2Hex.GetStr(), p3Hex.GetStr(), 4320u, false);
        const DStringA degTap =
            DBtcMiniscript::BuildDegradingMultisigPolicy(x1Hex.GetStr(), x2Hex.GetStr(), x3Hex.GetStr(), 4320u, true);
        DBtcMiniscriptResult rDegW, rDegT;
        DEXPECT(DBtcMiniscript::Compile(degWsh.GetStr(), false, DBTC_NET_MAINNET, rDegW) &&
                rDegW.scriptAsm.Find("OP_CHECKMULTISIG") >= 0);
        DEXPECT(DBtcMiniscript::Compile(degTap.GetStr(), true, DBTC_NET_MAINNET, rDegT) &&
                rDegT.scriptAsm.Find("OP_CHECKSIGADD") >= 0 && rDegT.tapLeafHashHex.GetDataLength() == 64);

        // 3. 哈希锁 + 绝对时间锁编译 + 违规语境/深度炸弹拒收
        const DStringA hashExpr = DStringA("and_v(v:pk(") + p1Hex +
                                  "),and_v(v:sha256(00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff),"
                                  "after(900000)))";
        DBtcMiniscriptResult rHash, rBad;
        DEXPECT(DBtcMiniscript::Compile(hashExpr.GetStr(), false, DBTC_NET_MAINNET, rHash) && rHash.hasHashlock &&
                rHash.hasAbsoluteTimelock && rHash.maxAbsoluteTimelock == 900000u);
        DEXPECT(!DBtcMiniscript::Compile(degWsh.GetStr(), true, DBTC_NET_MAINNET, rBad));   // multi() 禁用于 Tapscript
        DEXPECT(!DBtcMiniscript::Compile(degTap.GetStr(), false, DBTC_NET_MAINNET, rBad));  // multi_a() 禁用于 P2WSH
        DStringA deepBomb;
        for (DInt32 d = 0; d < 40; ++d)
            deepBomb.Append("v:");
        deepBomb.Append("pk(");
        deepBomb.Append(p1Hex);
        deepBomb.Append(")");
        DEXPECT(!DBtcMiniscript::Compile(deepBomb.GetStr(), false, DBTC_NET_MAINNET, rBad));  // 防递归炸弹

        // 4. 3 叶 BIP-341 Tapscript Merkle 树 + 真实 BIP-342 Tapscript Sighash & BIP-340 Schnorr 花费!
        DStringA leaves[3];
        leaves[0] = DStringA("pk(") + x1Hex + ")";
        leaves[1] = DStringA("and_v(v:pk(") + x2Hex + "),older(144))";
        leaves[2] = DStringA("multi_a(2,") + x1Hex + "," + x2Hex + "," + x3Hex + ")";
        DStringA labels[3] = { "Daily", "Heir144", "Multi2of3" };

        DBtcTapscriptTree* tree = ::new (DNewNothrow) DBtcTapscriptTree();
        DEXPECT(tree != NULL);
        if (tree)
        {
            DEXPECT(DBtcMiniscript::BuildTapscriptTree(pk3_33 + 1, leaves, labels, 3, DBTC_NET_MAINNET, *tree));
            DEXPECT(tree->ok && tree->leafCount == 3 &&
                    DStdLib::strncmp(tree->taprootAddress.GetStr(), "bc1p", 4) == 0);
            // 3 叶平衡树 [0,1) + [1,3): Leaf 0 深度=1 (CB=1+32+32=65B), Leaf 1 & 2 深度=2 (CB=1+32+64=97B)
            DEXPECT(tree->leaves[0].controlBlock.GetSize() == 65u && tree->leaves[1].controlBlock.GetSize() == 97u &&
                    tree->leaves[2].controlBlock.GetSize() == 97u);

            DBtcUtxo tapUtxo;
            DStdLib::memset(tapUtxo.txid, 0xC4, 32);
            tapUtxo.vout = 0u;
            tapUtxo.valueSats = 150000ULL;
            const DStringA destAddr = DBtcAddress::ToBech32P2WPKH(dummyH, false);

            DBtcSignedTx* spend0 = ::new (DNewNothrow) DBtcSignedTx();
            DBtcSignedTx* spend1 = ::new (DNewNothrow) DBtcSignedTx();
            DEXPECT(spend0 != NULL && spend1 != NULL);
            if (spend0 && spend1)
            {
                DByte s0Keys[1][32], s1Keys[1][32];
                DStdLib::memcpy(s0Keys[0], sk1, 32);
                DStdLib::memcpy(s1Keys[0], sk2, 32);
                DEXPECT(DBtcMiniscript::BuildAndSignTapscriptSpend(*tree, 0, tapUtxo, destAddr.GetStr(), 600ULL,
                                                                   0xFFFFFFFDu, 0u, s0Keys, 1, NULL, 0, *spend0));
                DEXPECT(DBtcInspector::ValidateForBroadcast(spend0->rawBytes, spend0->rawLen));

                DEXPECT(DBtcMiniscript::BuildAndSignTapscriptSpend(*tree, 1, tapUtxo, destAddr.GetStr(), 600ULL, 144u,
                                                                   0u, s1Keys, 1, NULL, 0, *spend1));
                DEXPECT(DBtcInspector::ValidateForBroadcast(spend1->rawBytes, spend1->rawLen));
                DEXPECT(spend0->txidHex != spend1->txidHex);
                DSecureZero(s0Keys, sizeof(s0Keys));
                DSecureZero(s1Keys, sizeof(s1Keys));
            }
            delete spend0;
            delete spend1;
            delete tree;
        }
        DSecureZero(sk1, sizeof(sk1));
        DSecureZero(sk2, sizeof(sk2));
        DSecureZero(sk3, sizeof(sk3));
    }

    // ---- [WB-37] 持久化历史余额曲线账本 & 托管 Tor 隔离数据目录 ----
    {
        DEXPECT(
            WBStore::RecordWalletBalancePoint("w_hist_1", "btc", 1700000000ULL, 840000ULL, 100000ULL, 1, "Esplora"));
        DEXPECT(
            WBStore::RecordWalletBalancePoint("w_hist_1", "btc", 1700086400ULL, 840144ULL, 250000ULL, 2, "Electrum"));
        DEXPECT(
            WBStore::RecordWalletBalancePoint("w_hist_1", "btc", 1700172800ULL, 840288ULL, 400000ULL, 3, "CoreRPC"));
        DEXPECT(!WBStore::RecordWalletBalancePoint("../evil", "btc", 1700000000ULL, 0ULL, 100ULL, 1, "bad"));

        DStringA histJson;
        DEXPECT(WBStore::LoadWalletBalanceHistoryJson("w_hist_1", "btc", histJson));
        DEXPECT(histJson.Find("100000") >= 0 && histJson.Find("250000") >= 0 && histJson.Find("400000") >= 0 &&
                histJson.Find("Electrum") >= 0);

        const DStringA torDir = WBStore::TorDataDir();
        DEXPECT(!torDir.IsEmpty() && torDir.Find("tor_data") >= 0);

        // [WB-38] 全 5 网官方创世检查点 + BIP-158 重复脚本去重一致 + Tor 二进制路径安全持久化
        DEXPECT(DStdLib::strcmp(DBtcSpv::GetGenesisCheckpoint(DBTC_NET_MAINNET).blockHashHex,
                                "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f") == 0);
        DEXPECT(DStdLib::strcmp(DBtcSpv::GetGenesisCheckpoint(DBTC_NET_TESTNET3).blockHashHex,
                                "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943") == 0);
        DEXPECT(DStdLib::strcmp(DBtcSpv::GetGenesisCheckpoint(DBTC_NET_TESTNET4).blockHashHex,
                                "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043") == 0);
        DEXPECT(DStdLib::strcmp(DBtcSpv::GetGenesisCheckpoint(DBTC_NET_SIGNET).blockHashHex,
                                "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6") == 0);
        DEXPECT(DStdLib::strcmp(DBtcSpv::GetGenesisCheckpoint(DBTC_NET_REGTEST).blockHashHex,
                                "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206") == 0);

        // BIP-158 重复脚本输入必须先去重再算 F = N * M, 保证与去重前列表生成逐字节一致的 GCS 过滤器
        DByte dupBlk[32];
        DStdLib::memset(dupBlk, 0x77, 32);
        DBuffer sUniq[2], sDup[4];
        const DByte sp1[22] = { 0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20 };
        const DByte sp2[22] = { 0x00, 0x14, 21, 22, 23, 24, 25, 26, 27, 28, 29,
                                30,   31,   32, 33, 34, 35, 36, 37, 38, 39, 40 };
        sUniq[0].Append(sp1, 22u);
        sUniq[1].Append(sp2, 22u);
        sDup[0].Append(sp1, 22u);
        sDup[1].Append(sp1, 22u);
        sDup[2].Append(sp2, 22u);
        sDup[3].Append(sp2, 22u);
        DBuffer gcsU, gcsD;
        DEXPECT(DBtcP2p::BuildCompactBlockFilter(dupBlk, sUniq, 2, gcsU));
        DEXPECT(DBtcP2p::BuildCompactBlockFilter(dupBlk, sDup, 4, gcsD));
        DEXPECT(gcsU.GetSize() == gcsD.GetSize() && DStdLib::memcmp(gcsU.GetBuf(), gcsD.GetBuf(), gcsU.GetSize()) == 0);
        DBool dupHit = false;
        DEXPECT(DBtcP2p::MatchCompactBlockFilter(dupBlk, gcsD.GetBuf(), (DInt32)gcsD.GetSize(), &sUniq[1], 1, dupHit) &&
                dupHit);

        // Tor 自定义二进制路径安全持久化 + 拦截 UNC / 路径穿越
        DEXPECT(!WBStore::SetTorBinaryPath("\\\\evil\\share\\tor.exe"));
        DEXPECT(!WBStore::SetTorBinaryPath("C:\\a\\..\\tor.exe"));
        DEXPECT(WBStore::SetTorBinaryPath("C:\\Tor\\tor.exe"));
        DEXPECT(WBStore::GetTorBinaryPath() == "C:\\Tor\\tor.exe");
        DEXPECT(WBStore::SetTorBinaryPath(""));
        DEXPECT(WBStore::GetTorBinaryPath().IsEmpty());
    }

    // ---- [WB-39] Batch-5 工业级 A+ 全仓审计安全回归 (PayJoin / PSBT / BIP-32 / MuSig2 / RBF / Miniscript / Scripts / Vault / SPV) ----
    {
        const char* kAuditMnem =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        // (A) B5-P0-2: ValidatePayJoinProposal 无找零强费率上限 + 原输入元数据防篡改 + 空见证栈拒收
        {
            DByte skS[32], skR[32], hS[20], hR[20];
            DStdLib::memset(skS, 0x41, 32);
            DStdLib::memset(skR, 0x52, 32);
            DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(skS, hS, NULL));
            DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(skR, hR, NULL));
            const DStringA addrS = DBtcAddress::ToBech32P2WPKH(hS, false);
            const DStringA addrR = DBtcAddress::ToBech32P2WPKH(hR, false);
            DBtcAddrInfo aiS, aiR;
            DEXPECT(DBtcAddress::ParseAddress(addrS.GetStr(), aiS) && DBtcAddress::ParseAddress(addrR.GetStr(), aiR));

            DBtcPsbtDoc* fb = ::new (DNewNothrow) DBtcPsbtDoc();
            DBtcPsbtDoc* mutDoc = ::new (DNewNothrow) DBtcPsbtDoc();
            DEXPECT(fb && mutDoc);
            if (fb && mutDoc)
            {
                // 构造无找零输出的 Fallback PSBT (!hasOrigChg)
                fb->txVersion = 2u;
                fb->lockTime = 0u;
                fb->inputCount = 1;
                DStdLib::memset(fb->txInputs[0].txid, 0x31, 32);
                fb->txInputs[0].vout = 0u;
                fb->txInputs[0].valueSats = 200000ULL;
                fb->txInputs[0].sequence = DBTC_DEFAULT_SEQUENCE;
                fb->inputs[0].hasWitnessUtxo = true;
                fb->inputs[0].witnessUtxoAmount = 200000ULL;
                DStdLib::memcpy(fb->inputs[0].witnessUtxoScript, aiS.scriptPubKey, (DSizeT)aiS.scriptPubKeyLen);
                fb->inputs[0].witnessUtxoScriptLen = aiS.scriptPubKeyLen;

                fb->outputCount = 1;
                fb->txOutputs[0].valueSats = 199000ULL;
                fb->txOutputs[0].address = addrR;
                DStdLib::memcpy(fb->txOutputs[0].scriptPubKey, aiR.scriptPubKey, (DSizeT)aiR.scriptPubKeyLen);
                fb->txOutputs[0].scriptPubKeyLen = aiR.scriptPubKeyLen;

                DInt32 add0 = 0;
                DEXPECT(DBtcPsbt::SignP2WPKHInputsWithKey(*fb, skS, add0) && add0 == 1);
                DStringA fbB64;
                DEXPECT(DBtcPsbt::ToBase64(*fb, fbB64));

                DBtcUtxo rU;
                DStdLib::memset(rU.txid, 0x32, 32);
                rU.vout = 0u;
                rU.valueSats = 90000ULL;
                DStringA propB64;
                DEXPECT(DBtcPrivacy::BuildPayJoinProposal(fbB64.GetStr(), addrR.GetStr(), rU, DBTC_SPEND_P2WPKH, skR,
                                                          3ULL, propB64));
                DBtcPrivacy::PayJoinCheckResult chk;
                DEXPECT(DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), propB64.GetStr(), "", 5000ULL, true, chk));

                // 1) 无找零场景恶意抬高矿工费 (+20,000 sats > 5,000 maxAddFee) 必须无条件拦截
                DEXPECT(DBtcPsbt::FromBase64(propB64.GetStr(), *mutDoc));
                mutDoc->txOutputs[0].valueSats -= 20000ULL;
                DStringA badB64;
                DEXPECT(DBtcPsbt::ToBase64(*mutDoc, badB64));
                DEXPECT(
                    !DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), badB64.GetStr(), "", 5000ULL, false, chk));

                // 2) 篡改 txVersion / lockTime / sequence / witnessUtxoAmount / sighashType 必须逐项拦截
                DEXPECT(DBtcPsbt::FromBase64(propB64.GetStr(), *mutDoc));
                mutDoc->txVersion = 1u;
                DEXPECT(DBtcPsbt::ToBase64(*mutDoc, badB64));
                DEXPECT(!DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), badB64.GetStr(), "", 5000ULL, true, chk));

                DEXPECT(DBtcPsbt::FromBase64(propB64.GetStr(), *mutDoc));
                mutDoc->lockTime = 500u;
                DEXPECT(DBtcPsbt::ToBase64(*mutDoc, badB64));
                DEXPECT(!DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), badB64.GetStr(), "", 5000ULL, true, chk));

                DEXPECT(DBtcPsbt::FromBase64(propB64.GetStr(), *mutDoc));
                mutDoc->txInputs[0].sequence = 0xFFFFFFFFu;
                DEXPECT(DBtcPsbt::ToBase64(*mutDoc, badB64));
                DEXPECT(!DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), badB64.GetStr(), "", 5000ULL, true, chk));

                DEXPECT(DBtcPsbt::FromBase64(propB64.GetStr(), *mutDoc));
                mutDoc->inputs[0].witnessUtxoAmount = 200001ULL;
                DEXPECT(DBtcPsbt::ToBase64(*mutDoc, badB64));
                DEXPECT(!DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), badB64.GetStr(), "", 5000ULL, true, chk));

                DEXPECT(DBtcPsbt::FromBase64(propB64.GetStr(), *mutDoc));
                mutDoc->inputs[0].hasSighashType = true;
                mutDoc->inputs[0].sighashType = 0x81u;
                DEXPECT(DBtcPsbt::ToBase64(*mutDoc, badB64));
                DEXPECT(!DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), badB64.GetStr(), "", 5000ULL, true, chk));

                // 3) 收款方新增输入仅填 {0x00} 空见证栈必须被拒
                DEXPECT(DBtcPsbt::FromBase64(propB64.GetStr(), *mutDoc));
                mutDoc->inputs[1].finalScriptWitness = DBuffer();
                const DByte zeroWit = 0x00u;
                mutDoc->inputs[1].finalScriptWitness.Append(&zeroWit, 1u);
                DEXPECT(DBtcPsbt::ToBase64(*mutDoc, badB64));
                DEXPECT(!DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), badB64.GetStr(), "", 5000ULL, true, chk));
            }
            delete fb;
            delete mutDoc;

            // (B) B5-P0-3: BuildPayJoinProposal 支持真实 P2TR (BIP-341) 与 P2SH-P2WPKH (BIP-143), 拒收不支持脚本 & 溢出
            const DStringA addrRTr = DBtcTx::PrivKeyToTaprootAddress(skR, false);
            const DStringA addrRSh = DBtcAddress::ToBase58NestedP2WPKH(hR, false);
            DBtcAddrInfo aiRTr, aiRSh;
            DEXPECT(DBtcAddress::ParseAddress(addrRTr.GetStr(), aiRTr) &&
                    DBtcAddress::ParseAddress(addrRSh.GetStr(), aiRSh));

            for (DInt32 mode = 0; mode < 2; ++mode)
            {
                const DBtcInputSpendKind rk = (mode == 0) ? DBTC_SPEND_P2TR : DBTC_SPEND_P2SH_P2WPKH;
                const DStringA& rAddr = (mode == 0) ? addrRTr : addrRSh;
                const DBtcAddrInfo& aiTarget = (mode == 0) ? aiRTr : aiRSh;

                DBtcPsbtDoc* fb2 = ::new (DNewNothrow) DBtcPsbtDoc();
                DBtcPsbtDoc* pDoc = ::new (DNewNothrow) DBtcPsbtDoc();
                DBtcSignedTx* fin = ::new (DNewNothrow) DBtcSignedTx();
                DEXPECT(fb2 && pDoc && fin);
                if (fb2 && pDoc && fin)
                {
                    fb2->txVersion = 2u;
                    fb2->inputCount = 1;
                    DStdLib::memset(fb2->txInputs[0].txid, (int)(0x60 + mode), 32);
                    fb2->txInputs[0].vout = 0u;
                    fb2->txInputs[0].valueSats = 200000ULL;
                    fb2->inputs[0].hasWitnessUtxo = true;
                    fb2->inputs[0].witnessUtxoAmount = 200000ULL;
                    DStdLib::memcpy(fb2->inputs[0].witnessUtxoScript, aiS.scriptPubKey, (DSizeT)aiS.scriptPubKeyLen);
                    fb2->inputs[0].witnessUtxoScriptLen = aiS.scriptPubKeyLen;

                    fb2->outputCount = 2;
                    fb2->txOutputs[0].valueSats = 50000ULL;
                    fb2->txOutputs[0].address = rAddr;
                    DStdLib::memcpy(fb2->txOutputs[0].scriptPubKey, aiTarget.scriptPubKey,
                                    (DSizeT)aiTarget.scriptPubKeyLen);
                    fb2->txOutputs[0].scriptPubKeyLen = aiTarget.scriptPubKeyLen;
                    fb2->txOutputs[1].valueSats = 149000ULL;
                    fb2->txOutputs[1].address = addrS;
                    DStdLib::memcpy(fb2->txOutputs[1].scriptPubKey, aiS.scriptPubKey, (DSizeT)aiS.scriptPubKeyLen);
                    fb2->txOutputs[1].scriptPubKeyLen = aiS.scriptPubKeyLen;

                    DInt32 addS0 = 0;
                    DEXPECT(DBtcPsbt::SignP2WPKHInputsWithKey(*fb2, skS, addS0) && addS0 == 1);
                    DStringA fb2B64;
                    DEXPECT(DBtcPsbt::ToBase64(*fb2, fb2B64));

                    DBtcUtxo rU;
                    DStdLib::memset(rU.txid, (int)(0x70 + mode), 32);
                    rU.vout = 1u;
                    rU.valueSats = 75000ULL;
                    DStringA prop2B64;
                    DEXPECT(DBtcPrivacy::BuildPayJoinProposal(fb2B64.GetStr(), rAddr.GetStr(), rU, rk, skR, 3ULL,
                                                              prop2B64));
                    DBtcPrivacy::PayJoinCheckResult chk2;
                    DEXPECT(DBtcPrivacy::ValidatePayJoinProposal(fb2B64.GetStr(), prop2B64.GetStr(), addrS.GetStr(),
                                                                 5000ULL, true, chk2));
                    DEXPECT(DBtcPsbt::FromBase64(prop2B64.GetStr(), *pDoc));
                    DInt32 addS1 = 0;
                    DEXPECT(DBtcPsbt::SignP2WPKHInputsWithKey(*pDoc, skS, addS1) && addS1 == 1);
                    DEXPECT(DBtcPsbt::Finalize(*pDoc, *fin));
                    DEXPECT(DBtcInspector::ValidateForBroadcast(fin->rawBytes, fin->rawLen));

                    // 拒收不支持的收款方脚本类型 (Legacy P2PKH) 与金额累加溢出
                    DStringA badProp;
                    DEXPECT(!DBtcPrivacy::BuildPayJoinProposal(fb2B64.GetStr(), rAddr.GetStr(), rU,
                                                               DBTC_SPEND_P2PKH_LEGACY, skR, 3ULL, badProp));
                    DBtcUtxo ovU = rU;
                    ovU.valueSats = ~0ULL - 10ULL;
                    DEXPECT(!DBtcPrivacy::BuildPayJoinProposal(fb2B64.GetStr(), rAddr.GetStr(), ovU, rk, skR, 3ULL,
                                                               badProp));
                }
                delete fb2;
                delete pDoc;
                delete fin;
            }
            DSecureZero(skS, sizeof(skS));
            DSecureZero(skR, sizeof(skR));
        }

        // (C) B5-P0-4 & B5-P1-12: PSBT 路径白名单 / 公钥匹配 / P2SH redeemScript 哈希 / sighash / Combine / Finalize / v2 重复键 / 0-sat OP_RETURN
        {
            DBtcSingleDescriptor sdWpkh, sdSh;
            DEXPECT(
                DBtcDescriptor::ExportFromMnemonic(kAuditMnem, "", DBTC_SPEND_P2WPKH, 0u, DBTC_NET_MAINNET, sdWpkh));
            DEXPECT(
                DBtcDescriptor::ExportFromMnemonic(kAuditMnem, "", DBTC_SPEND_P2SH_P2WPKH, 0u, DBTC_NET_MAINNET, sdSh));

            DBtcPsbtDoc* d1 = ::new (DNewNothrow) DBtcPsbtDoc();
            DBtcPsbtDoc* d2 = ::new (DNewNothrow) DBtcPsbtDoc();
            DBtcPsbtDoc* dM = ::new (DNewNothrow) DBtcPsbtDoc();
            DBtcSignedTx* ftx = ::new (DNewNothrow) DBtcSignedTx();
            DEXPECT(d1 && d2 && dM && ftx);
            if (d1 && d2 && dM && ftx)
            {
                DBtcUtxo u;
                DStdLib::memset(u.txid, 0x88, 32);
                u.vout = 0u;
                u.valueSats = 100000ULL;
                DUInt32 br = 0u, idx = 0u;
                DBtcOutput recip;
                recip.address = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
                recip.valueSats = 40000ULL;

                DEXPECT(DBtcPsbt::CreateSingleSig(sdWpkh, &u, &br, &idx, 1, &recip, 1, 2ULL, 0u, 0u, *d1));

                // 1) 攻击者替换 BIP-32 路径为 ETH m/44'/60'/0'/0/0 -> 绝不得签名
                *d2 = *d1;
                d2->inputs[0].bip32Derivs[0].path[0] = 0x8000002Cu;  // 44'
                d2->inputs[0].bip32Derivs[0].path[1] = 0x8000003Cu;  // 60' (ETH!)
                DInt32 added = 0;
                const DBool ethPathRes = DBtcPsbt::SignWithMnemonic(*d2, kAuditMnem, "", 0u, false, added);
                DEXPECT(!ethPathRes || added == 0);
                DEXPECT(d2->inputs[0].partialSigCount == 0);

                // 2) 公钥与 witnessUtxoScript 不匹配 -> 拒签
                *d2 = *d1;
                d2->inputs[0].witnessUtxoScript[5] ^= 0xFFu;
                added = 0;
                const DBool misKeyRes = DBtcPsbt::SignWithMnemonic(*d2, kAuditMnem, "", 0u, false, added);
                DEXPECT(!misKeyRes || added == 0);
                DEXPECT(d2->inputs[0].partialSigCount == 0);

                // 3) 危险 sighashType (SIGHASH_NONE=0x02 / SIGHASH_ALL|ANYONECANPAY=0x81) -> 拒签
                *d2 = *d1;
                d2->inputs[0].hasSighashType = true;
                d2->inputs[0].sighashType = 0x02u;
                DEXPECT(!DBtcPsbt::SignWithMnemonic(*d2, kAuditMnem, "", 0u, false, added));

                DWeb3DerivedAccount slot0;
                DEXPECT(DWeb3Engine::DeriveBtcAccountEx(kAuditMnem, "", 0u, 0u, false, false, slot0, 0u));
                DEXPECT(!DBtcPsbt::SignP2WPKHInputsWithKey(*d2, slot0.privateKey, added));

                // 4) 已完结输入在 SignP2WPKHInputsWithKey 中必须跳过
                *d2 = *d1;
                const DByte dummyFin[2] = { 0x01u, 0x00u };
                d2->inputs[0].finalScriptWitness.Append(dummyFin, 2u);
                added = 0;
                DEXPECT(DBtcPsbt::SignP2WPKHInputsWithKey(*d2, slot0.privateKey, added) && added == 0);
                DSecureZero(slot0.privateKey, sizeof(slot0.privateKey));

                // 5) P2SH-P2WPKH 篡改 redeemScript 导致 Hash160 不匹配 -> 拒签
                DEXPECT(DBtcPsbt::CreateSingleSig(sdSh, &u, &br, &idx, 1, &recip, 1, 2ULL, 0u, 0u, *d2));
                d2->inputs[0].redeemScript[5] ^= 0x01u;
                DEXPECT(!DBtcPsbt::SignWithMnemonic(*d2, kAuditMnem, "", 0u, false, added));

                // 6) B5-P1-12: Combine 拒绝冲突的 witnessUtxo / sighashType
                DEXPECT(DBtcPsbt::CreateSingleSig(sdWpkh, &u, &br, &idx, 1, &recip, 1, 2ULL, 0u, 0u, *d1));
                *d2 = *d1;
                d2->inputs[0].witnessUtxoAmount += 1ULL;
                DEXPECT(!DBtcPsbt::Combine(*d1, *d2, *dM));

                *d2 = *d1;
                d1->inputs[0].hasSighashType = true;
                d1->inputs[0].sighashType = 1u;
                d2->inputs[0].hasSighashType = true;
                d2->inputs[0].sighashType = 0x81u;
                DEXPECT(!DBtcPsbt::Combine(*d1, *d2, *dM));

                // 7) B5-P1-12: Finalize 拒绝截断畸形 finalScriptWitness
                DEXPECT(DBtcPsbt::CreateSingleSig(sdWpkh, &u, &br, &idx, 1, &recip, 1, 2ULL, 0u, 0u, *d1));
                const DByte badWit[3] = { 0x02u, 0x20u, 0xAAu };
                d1->inputs[0].finalScriptWitness.Append(badWit, 3u);
                DEXPECT(!DBtcPsbt::Finalize(*d1, *ftx));

                // 8) B5-P1-12: Parse 拒绝 PSBT v2 重复全局键 (TX_VERSION 0x02 出现两次)
                const DByte dupV2[] = {
                    0x70, 0x73, 0x62, 0x74, 0xFF,              // magic
                    0x01, 0xFB, 0x04, 0x02, 0x00, 0x00, 0x00,  // PSBT_GLOBAL_VERSION = 2
                    0x01, 0x02, 0x04, 0x02, 0x00, 0x00, 0x00,  // TX_VERSION = 2
                    0x01, 0x02, 0x04, 0x02, 0x00, 0x00, 0x00,  // DUPLICATE TX_VERSION!
                    0x01, 0x04, 0x01, 0x00,                    // INPUT_COUNT = 0
                    0x01, 0x05, 0x01, 0x00,                    // OUTPUT_COUNT = 0
                    0x00                                       // end global map
                };
                DEXPECT(!DBtcPsbt::Parse(dupV2, (DInt32)sizeof(dupV2), *d2));

                // 9) B5-P1-12: _SerializeUnsignedTx 允许 0-sat OP_RETURN 输出
                DEXPECT(DBtcPsbt::CreateSingleSig(sdWpkh, &u, &br, &idx, 1, &recip, 1, 2ULL, 0u, 0u, *d1));
                DByte opRet[DBTC_MAX_SCRIPT_SIZE];
                DInt32 opRetLen = 0;
                const DByte msgTag[4] = { 'R', 'U', 'N', 'E' };
                DEXPECT(DBtcAddress::BuildOpReturnScript(msgTag, 4, opRet, &opRetLen));
                d1->txOutputs[d1->outputCount].valueSats = 0ULL;
                DStdLib::memcpy(d1->txOutputs[d1->outputCount].scriptPubKey, opRet, (DSizeT)opRetLen);
                d1->txOutputs[d1->outputCount].scriptPubKeyLen = opRetLen;
                d1->outputCount++;
                DBuffer serOpRet;
                DEXPECT(DBtcPsbt::Serialize(*d1, serOpRet));
                DEXPECT(DBtcPsbt::Parse(serOpRet.GetBuf(), (DInt32)serOpRet.GetSize(), *d2));
                DEXPECT(d2->outputCount == d1->outputCount && d2->txOutputs[d2->outputCount - 1].valueSats == 0ULL);
            }
            delete d1;
            delete d2;
            delete dM;
            delete ftx;
        }

        // (D) B5-P0-6: MuSig2 AssembleSignedTaprootTx 脚本长度越界 & 总额溢出防护
        {
            DBtcUtxo mIns[2];
            DStdLib::memset(mIns[0].txid, 0x11, 32);
            mIns[0].vout = 0u;
            mIns[0].valueSats = ~0ULL - 10ULL;
            DStdLib::memset(mIns[1].txid, 0x22, 32);
            mIns[1].vout = 0u;
            mIns[1].valueSats = 100ULL;
            DBtcOutput mOut;
            mOut.address = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
            mOut.valueSats = 1000ULL;
            DByte sigs2[2][64];
            DStdLib::memset(sigs2, 0x44, sizeof(sigs2));
            DBtcSignedTx* mTx = ::new (DNewNothrow) DBtcSignedTx();
            DEXPECT(mTx != NULL);
            if (mTx)
            {
                DEXPECT(!DBtcMusig2::AssembleSignedTaprootTx(mIns, 2, &mOut, 1, sigs2, 2u, 0u, *mTx));
                mIns[0].valueSats = 50000ULL;
                mOut.scriptPubKeyLen = DBTC_MAX_SCRIPT_SIZE + 1;
                DEXPECT(!DBtcMusig2::AssembleSignedTaprootTx(mIns, 1, &mOut, 1, sigs2, 2u, 0u, *mTx));
                mOut.scriptPubKeyLen = -1;
                DEXPECT(!DBtcMusig2::AssembleSignedTaprootTx(mIns, 1, &mOut, 1, sigs2, 2u, 0u, *mTx));
                delete mTx;
            }
        }

        // (E) B5-P0-7 & B5-P1-13: BuildRbfReplacement 完整保留 0-sat OP_RETURN (Runes) 输出
        {
            DByte rSk[32], rH[20];
            DStdLib::memset(rSk, 0x66, 32);
            DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(rSk, rH, NULL));
            const DStringA rChg = DBtcAddress::ToBech32P2WPKH(rH, false);
            DBtcUtxo rIn;
            DStdLib::memset(rIn.txid, 0x77, 32);
            rIn.vout = 0u;
            rIn.valueSats = 100000ULL;
            DBtcOutput rOuts[2];
            rOuts[0].address = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
            rOuts[0].valueSats = 30000ULL;
            rOuts[1].valueSats = 0ULL;
            const DByte runePayload[6] = { 'R', 'U', 'N', 'E', 'S', '!' };
            DEXPECT(DBtcAddress::BuildOpReturnScript(runePayload, 6, rOuts[1].scriptPubKey, &rOuts[1].scriptPubKeyLen));

            DBtcSignedTx* rTx = ::new (DNewNothrow) DBtcSignedTx();
            DBtcDecodedTx* rDec = ::new (DNewNothrow) DBtcDecodedTx();
            DEXPECT(rTx && rDec);
            if (rTx && rDec)
            {
                DEXPECT(DBtcTx::BuildRbfReplacement(rSk, DBTC_SPEND_P2WPKH, &rIn, 1, rOuts, 2, 15ULL, 500ULL,
                                                    rChg.GetStr(), false, *rTx, 0u));
                DEXPECT(DBtcInspector::DecodeRawTx(rTx->rawBytes, rTx->rawLen, false, *rDec));
                DBool foundOpRet = false;
                for (DInt32 oi = 0; oi < rDec->outputCount; ++oi)
                {
                    if (rDec->outputs[oi].scriptType == "OP_RETURN" && rDec->outputs[oi].valueSats == 0ULL)
                        foundOpRet = true;
                }
                DEXPECT(foundOpRet);
            }
            delete rTx;
            delete rDec;
            DSecureZero(rSk, sizeof(rSk));
        }

        // (F) B5-P0-8: Miniscript 校验和 / 曲线点 / BIP-68 older(n) / v:pk_k 末字节 0xAC 防篡改 / TapscriptSpend ok & 溢出
        {
            // 寻找末字节为 0xAC 的合法 secp256k1 压缩公钥，验证 v:pk_k(...) 绝不会把公钥末字节 0xAC 改写成 0xAD!
            DByte skAc[32], pubAc33[33], pubAc64[64];
            DBool foundAc = false;
            DStdLib::memset(skAc, 0, sizeof(skAc));
            for (DUInt32 k = 1; k < 4096u; ++k)
            {
                skAc[30] = (DByte)((k >> 8) & 0xFFu);
                skAc[31] = (DByte)(k & 0xFFu);
                if (DECP256K1::DerivePublicKey(skAc, pubAc64))
                {
                    pubAc33[0] = (DByte)((pubAc64[63] & 1u) ? 0x03u : 0x02u);
                    DStdLib::memcpy(pubAc33 + 1, pubAc64, 32);
                    if (pubAc33[32] == 0xACu)
                    {
                        foundAc = true;
                        break;
                    }
                }
            }
            DEXPECT(foundAc);
            DStringA pubAcHex;
            static const char kHexC[] = "0123456789abcdef";
            for (DInt32 i = 0; i < 33; ++i)
            {
                char pair[3] = { kHexC[(pubAc33[i] >> 4) & 0xFu], kHexC[pubAc33[i] & 0xFu], 0 };
                pubAcHex.Append(pair);
            }
            const DStringA vPkKExpr = DStringA("v:pk_k(") + pubAcHex + ")";
            DBtcMiniscriptResult rAc;
            DEXPECT(DBtcMiniscript::Compile(vPkKExpr.GetStr(), false, DBTC_NET_MAINNET, rAc));
            // 正确字节序列必须为: 0x21 (PUSH33) || pubAc33 (末字节仍为 0xAC!) || 0x69 (OP_VERIFY)
            DEXPECT(rAc.scriptBytes.GetSize() == 35u && rAc.scriptBytes.GetBuf()[0] == 0x21u &&
                    rAc.scriptBytes.GetBuf()[33] == 0xACu && rAc.scriptBytes.GetBuf()[34] == 0x69u);

            // BIP-380 校验和校验：正确 #checksum 通过，篡改 1 字符必拒
            const DStringA baseMs = DStringA("pk(") + pubAcHex + ")";
            const DStringA goodCsum = DBtcMultisig::DescriptorChecksum(baseMs.GetStr());
            DEXPECT(goodCsum.GetDataLength() == 8);
            const DStringA goodWithCsum = baseMs + "#" + goodCsum;
            DStringA badWithCsum = goodWithCsum;
            const DChar flippedCh = (badWithCsum.GetStr()[badWithCsum.GetDataLength() - 1] == 'q') ? 'p' : 'q';
            badWithCsum.SetAt(badWithCsum.GetDataLength() - 1, flippedCh);
            DBtcMiniscriptResult rCs;
            DEXPECT(DBtcMiniscript::Compile(goodWithCsum.GetStr(), false, DBTC_NET_MAINNET, rCs));
            DEXPECT(!DBtcMiniscript::Compile(badWithCsum.GetStr(), false, DBTC_NET_MAINNET, rCs));

            // 非法曲线点公钥必拒
            DEXPECT(!DBtcMiniscript::Compile("pk(020000000000000000000000000000000000000000000000000000000000000000)",
                                             false, DBTC_NET_MAINNET, rCs));

            // BIP-68 older(n) 掩码严格校验
            DEXPECT(!DBtcMiniscript::Compile("older(2147483649)", false, DBTC_NET_MAINNET, rCs));  // 0x80000001
            DEXPECT(!DBtcMiniscript::Compile("older(65536)", false, DBTC_NET_MAINNET, rCs));       // 0x00010000
            DEXPECT(!DBtcMiniscript::Compile("older(4194304)", false, DBTC_NET_MAINNET, rCs));  // 0x00400000 (low16=0)
            DEXPECT(DBtcMiniscript::Compile("older(4194305)", false, DBTC_NET_MAINNET, rCs));   // 0x00400001 (valid)

            // BuildAndSignTapscriptSpend 成功置 outTx.ok == true 且拦截 feeSats + 546 溢出
            DStringA xAcHex = pubAcHex.Mid(2, 64);
            DStringA leafExprs[1] = { DStringA("pk(") + xAcHex + ")" };
            DStringA leafLbls[1] = { "L0" };
            DBtcTapscriptTree* tt = ::new (DNewNothrow) DBtcTapscriptTree();
            DBtcSignedTx* tsOk = ::new (DNewNothrow) DBtcSignedTx();
            DBtcSignedTx* tsBad = ::new (DNewNothrow) DBtcSignedTx();
            DEXPECT(tt && tsOk && tsBad);
            if (tt && tsOk && tsBad)
            {
                DEXPECT(DBtcMiniscript::BuildTapscriptTree(pubAc33 + 1, leafExprs, leafLbls, 1, DBTC_NET_MAINNET, *tt));
                DBtcUtxo tu;
                DStdLib::memset(tu.txid, 0xD1, 32);
                tu.vout = 0u;
                tu.valueSats = 100000ULL;
                DByte sKeys[1][32];
                DStdLib::memcpy(sKeys[0], skAc, 32);
                DEXPECT(DBtcMiniscript::BuildAndSignTapscriptSpend(*tt, 0, tu,
                                                                   "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", 600ULL,
                                                                   0xFFFFFFFDu, 0u, sKeys, 1, NULL, 0, *tsOk) &&
                        tsOk->ok);
                DEXPECT(!DBtcMiniscript::BuildAndSignTapscriptSpend(
                    *tt, 0, tu, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", ~0ULL - 100ULL, 0xFFFFFFFDu, 0u, sKeys, 1,
                    NULL, 0, *tsBad));
                DSecureZero(sKeys, sizeof(sKeys));
            }
            delete tt;
            delete tsOk;
            delete tsBad;
            DSecureZero(skAc, sizeof(skAc));
        }

        // (G) B5-P0-9 & B5-P1-11: DBtcScripts 费率上限 / 错私钥拒签 / 跨网拒收 + Stonewall & CoinJoin 费率上限
        {
            DByte sk1[32], sk2[32], pub1[33], h1[20];
            DStdLib::memset(sk1, 0x19, 32);
            DStdLib::memset(sk2, 0x2A, 32);
            DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(sk1, h1, pub1));
            const DStringA mainDest = DBtcAddress::ToBech32P2WPKH(h1, false);
            const DStringA testDest = DBtcAddress::ToBech32P2WPKH(h1, true);
            DBtcScriptVault* cltv = ::new (DNewNothrow) DBtcScriptVault();
            DBtcSignedTx* scTx = ::new (DNewNothrow) DBtcSignedTx();
            DEXPECT(cltv && scTx);
            if (cltv && scTx)
            {
                DEXPECT(DBtcScripts::BuildCltvVault(pub1, 900000u, false, *cltv));
                DBtcUtxo vu;
                DStdLib::memset(vu.txid, 0xE1, 32);
                vu.vout = 0u;
                vu.valueSats = 100000ULL;
                DEXPECT(!DBtcScripts::SpendCltvVault(*cltv, sk1, vu, mainDest.GetStr(), 1000001ULL, *scTx));
                DEXPECT(!DBtcScripts::SpendCltvVault(*cltv, sk2, vu, mainDest.GetStr(), 5ULL, *scTx));  // 错私钥
                DEXPECT(!DBtcScripts::SpendCltvVault(*cltv, sk1, vu, testDest.GetStr(), 5ULL, *scTx));  // 跨网
                DEXPECT(DBtcScripts::SpendCltvVault(*cltv, sk1, vu, mainDest.GetStr(), 5ULL, *scTx));   // 合法
            }
            delete cltv;
            delete scTx;

            DBtcUtxo swU[2];
            DStdLib::memset(swU[0].txid, 0xF1, 32);
            swU[0].valueSats = 100000ULL;
            DStdLib::memset(swU[1].txid, 0xF2, 32);
            swU[1].valueSats = 100000ULL;
            const DBtcInputSpendKind swK[2] = { DBTC_SPEND_P2WPKH, DBTC_SPEND_P2WPKH };
            DByte swSk[2][32];
            DStdLib::memcpy(swSk[0], sk1, 32);
            DStdLib::memcpy(swSk[1], sk1, 32);
            DBtcStonewallResult swRes;
            DEXPECT(!DBtcPrivacy::BuildStonewall(swU, swK, swSk, 2, mainDest.GetStr(), 50000ULL, mainDest.GetStr(),
                                                 mainDest.GetStr(), mainDest.GetStr(), 1000001ULL, swRes));
            DSecureZero(swSk, sizeof(swSk));

            DBtcCoinJoinParticipant cjP[2];
            cjP[0].utxo = swU[0];
            cjP[1].utxo = swU[1];
            DEXPECT(DBtcTx::AddressToScriptPubKey(mainDest.GetStr(), cjP[0].inputScriptPubKey));
            DEXPECT(DBtcTx::AddressToScriptPubKey(mainDest.GetStr(), cjP[1].inputScriptPubKey));
            cjP[0].equalOutputAddress = mainDest;
            cjP[1].equalOutputAddress = mainDest;
            DBtcPsbtDoc* cjBad = ::new (DNewNothrow) DBtcPsbtDoc();
            DEXPECT(cjBad && !DBtcPsbt::CreateCoinJoin(cjP, 2, 50000ULL, 1000001ULL, *cjBad));
            delete cjBad;
            DSecureZero(sk1, sizeof(sk1));
            DSecureZero(sk2, sizeof(sk2));
        }

        // (H) B5-P0-5 / B5-P1-3 / B5-P1-9: Account #1 盲测演练、Vault 转义口令往返、MuSig2 跨钱包绑定与最老槽淘汰
        if (DSecretStore::IsAvailable())
        {
            const char* kEscPass = "pass\"quote\\slash\nline";
            WBWallet wEsc;
            wEsc.name = "EscAcct1";
            wEsc.accountIndex = 1;
            DStringA secEsc;
            DEXPECT(WBStore::PopulateDerivedAddresses(wEsc, kAuditMnem, kEscPass, &secEsc));
            DBool okS = false;
            const DStringA idEsc = WBStore::Upsert(wEsc, secEsc, &okS);
            secEsc.Zero();
            DEXPECT(!idEsc.IsEmpty() && okS);

            // B5-P0-5: Account #1 盲测演练必须匹配 (验证 DeriveFromMnemonic 与 DBtcDescriptor 路径 100% 一致!)
            WBBackupDrillResult drillRes;
            DEXPECT(WBStore::VerifyBackupBlindDrill(idEsc, kAuditMnem, kEscPass, drillRes) && drillRes.matched);

            // B5-P0-5: DeriveWalletBtcPubKey33 区分 Mainnet vs Testnet (coin_type 0' vs 1')
            DByte pubMain[33], pubTest[33];
            DEXPECT(WBStore::DeriveWalletBtcPubKey33(idEsc, DBTC_SPEND_P2TR, 0u, 0u, pubMain, NULL, false));
            DEXPECT(WBStore::DeriveWalletBtcPubKey33(idEsc, DBTC_SPEND_P2TR, 0u, 0u, pubTest, NULL, true));
            DEXPECT(DStdLib::memcmp(pubMain, pubTest, 33) != 0);

            // B5-P1-3: Vault 导出与导入支持含 \" \\ \n 转义字符的 BIP-39 口令往返，且派生的地址与原钱包一致
            DStringA vEscJson, impEscId;
            DWeb3VaultOpenInfo vEscInfo;
            DEXPECT(WBStore::ExportWalletVault(idEsc, "VaultPass!2026", DWEB3_SCHEME_MLDSA65, NULL, vEscJson, NULL,
                                               &fastOpts));
            DEXPECT(WBStore::ImportWalletVault(vEscJson.GetStr(), "VaultPass!2026", DStringA(), impEscId, &vEscInfo));
            WBWallet wImp;
            DEXPECT(WBStore::GetById(impEscId, &wImp) && wImp.btcAddress == wEsc.btcAddress &&
                    wImp.btcTaprootAddress == wEsc.btcTaprootAddress && wImp.accountIndex == 1);

            // B5-P1-9: MuSig2 会话严格绑定 walletId，且超过 16 个会话时淘汰最老槽位而非反复覆写槽 0
            WBWallet wOther;
            wOther.name = "MusigOther";
            wOther.accountIndex = 2;
            DStringA secOther;
            DEXPECT(WBStore::PopulateDerivedAddresses(wOther, kAuditMnem, "", &secOther));
            const DStringA idOther = WBStore::Upsert(wOther, secOther, NULL);
            secOther.Zero();
            DEXPECT(!idOther.IsEmpty());

            DByte mMsg[32];
            DStdLib::memset(mMsg, 0x55, sizeof(mMsg));
            DByte pnA[66], pn3[66], pnB[66], aggN[66], psOut[32];
            DStringA sIds[18];
            for (DInt32 si = 0; si < 18; ++si)
            {
                DEXPECT(WBStore::CreateMusig2NonceSession(idEsc, mMsg, sIds[si], pnA));
                if (si == 3) DStdLib::memcpy(pn3, pnA, 66);
            }
            DByte pubs2[2][33], nonces2[2][66];
            DEXPECT(WBStore::DeriveWalletBtcPubKey33(idEsc, DBTC_SPEND_P2TR, 0u, 0u, pubs2[0], NULL, false));
            DEXPECT(WBStore::DeriveWalletBtcPubKey33(idOther, DBTC_SPEND_P2TR, 0u, 0u, pubs2[1], NULL, false));
            DBtcMusig2KeyAgg kAgg;
            DEXPECT(DBtcMusig2::AggregateKeys(pubs2, 2, false, kAgg));
            DStringA sOther;
            DEXPECT(WBStore::CreateMusig2NonceSession(idOther, mMsg, sOther, pnB));
            DStdLib::memcpy(nonces2[0], pn3, 66);
            DStdLib::memcpy(nonces2[1], pnB, 66);
            DEXPECT(DBtcMusig2::AggregateNonces(nonces2, 2, aggN));

            // 1) sIds[0] 与 sIds[1] (最老的 2 个会话) 已被淘汰，sIds[17] (最新) 仍在
            DEXPECT(!WBStore::PartialSignMusig2Session(sIds[0], idEsc, kAgg, aggN, mMsg, psOut));
            // 2) 用错误 walletId (idOther) 调用属于 idEsc 的 sIds[17] 必须被拒!
            DEXPECT(!WBStore::PartialSignMusig2Session(sIds[17], idOther, kAgg, aggN, mMsg, psOut));
            // 3) 用正确 walletId (idEsc) 调用仍存在的较老会话 sIds[3] 成功 (证明没有只覆写 slot 0 导致新会话错乱)
            DEXPECT(WBStore::PartialSignMusig2Session(sIds[3], idEsc, kAgg, aggN, mMsg, psOut));
        }
    }

    // ---- [WB-40] 链上历史交易净变动解析 & 完整余额曲线重建 (DBtcNode + DBtcBackend) ----
    {
        const DCStr myAddr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        const DCStr sampleTxsJson =
            "["
            "{\"txid\":\"3333333333333333333333333333333333333333333333333333333333333333\","
            "\"status\":{\"confirmed\":true,\"block_height\":840200,\"block_time\":1713700000},"
            "\"vin\":[{\"prevout\":{\"scriptpubkey_address\":\"bc1qother0000000000000000000000000000000000\",\"value\":"
            "80000}}],"
            "\"vout\":[{\"scriptpubkey_address\":\"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\",\"value\":50000}]},"
            "{\"txid\":\"2222222222222222222222222222222222222222222222222222222222222222\","
            "\"status\":{\"confirmed\":true,\"block_height\":840100,\"block_time\":1713650000},"
            "\"vin\":[{\"prevout\":{\"scriptpubkey_address\":\"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\",\"value\":"
            "100000}}],"
            "\"vout\":[{\"scriptpubkey_address\":\"bc1qmerchant0000000000000000000000000000000\",\"value\":35000},"
            "{\"scriptpubkey_address\":\"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\",\"value\":64000}]},"
            "{\"txid\":\"1111111111111111111111111111111111111111111111111111111111111111\","
            "\"status\":{\"confirmed\":true,\"block_height\":840001,\"block_time\":1713600000},"
            "\"vin\":[{\"prevout\":{\"scriptpubkey_address\":\"bc1qexchange0000000000000000000000000000000\",\"value\":"
            "120000}}],"
            "\"vout\":[{\"scriptpubkey_address\":\"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\",\"value\":100000}]}"
            "]";
        DBtcAddrTxItem items[8];
        DInt32 cnt = 0;
        DStringA pErr;
        DEXPECT(DBtcNode::ParseAddressTxsJson(sampleTxsJson, myAddr, items, 8, cnt, &pErr));
        DEXPECT(cnt == 3);
        DEXPECT(items[0].netDeltaSats == 50000LL);
        DEXPECT(items[1].netDeltaSats == -36000LL);
        DEXPECT(items[2].netDeltaSats == 100000LL);

        DBtcHistoryEntry hist[3];
        for (DInt32 i = 0; i < 3; ++i)
        {
            hist[i].txidHex = items[i].txidHex;
            hist[i].height = items[i].blockHeight;
            hist[i].blockTime = items[i].blockTime;
            hist[i].netDeltaSats = items[i].netDeltaSats;
        }
        DBtcBalanceTimelinePoint tl[8];
        DInt32 tlCnt = 0;
        DEXPECT(DBtcBackend::BuildBalanceTimelineFromHistory(hist, 3, tl, 8, tlCnt));
        DEXPECT(tlCnt == 3);
        DEXPECT(tl[0].blockHeight == 840001LL && tl[0].balanceSats == 100000ULL);
        DEXPECT(tl[1].blockHeight == 840100LL && tl[1].balanceSats == 64000ULL);
        DEXPECT(tl[2].blockHeight == 840200LL && tl[2].balanceSats == 114000ULL);
    }

    // ---- [WB-40b] 一等 Miniscript & 多叶 Tapscript 策略钱包持久化与重建 ----
    {
        const DCStr pkA33 = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        const DCStr pkB33 = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
        const DCStr xA = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        const DCStr xB = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
        const DCStr xC = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

        DStringA inhExpr = DBtcMiniscript::BuildInheritancePolicy(pkA33, pkB33, 52560u);
        WBWallet wP2wsh;
        DStringA wErr;
        DStringA idP2wsh = WBStore::CreateBtcMiniscriptWallet("Inheritance Policy Vault", false, inhExpr.GetStr(), NULL,
                                                              DBTC_NET_MAINNET, &wP2wsh, &wErr);
        DEXPECT(!idP2wsh.IsEmpty() && wP2wsh.btcIsMiniscript && !wP2wsh.btcMiniscriptIsTapscript);
        DEXPECT(wP2wsh.btcAddress.StartsWith("bc1q"));

        DStringA tapLeaves;
        tapLeaves.Append("Daily Single-Sig|pk(");
        tapLeaves.Append(xA);
        tapLeaves.Append(")\nInheritance Delay|and_v(v:pk(");
        tapLeaves.Append(xB);
        tapLeaves.Append("),older(144))\n2of3 Recovery|multi_a(2,");
        tapLeaves.Append(xA);
        tapLeaves.Append(",");
        tapLeaves.Append(xB);
        tapLeaves.Append(",");
        tapLeaves.Append(xC);
        tapLeaves.Append(")");

        WBWallet wTap;
        DStringA idTap = WBStore::CreateBtcMiniscriptWallet("3-Leaf Tapscript Vault", true, tapLeaves.GetStr(), xA,
                                                            DBTC_NET_MAINNET, &wTap, &wErr);
        DEXPECT(!idTap.IsEmpty() && wTap.btcIsMiniscript && wTap.btcMiniscriptIsTapscript);
        DEXPECT(wTap.btcAddress.StartsWith("bc1p"));

        // 重载磁盘档案后验证持久化完整性与树精确还原
        WBStore::Reload();
        WBWallet loadedTap;
        DEXPECT(WBStore::GetById(idTap, &loadedTap));
        DEXPECT(loadedTap.btcIsMiniscript && loadedTap.btcMiniscriptIsTapscript &&
                loadedTap.btcAddress == wTap.btcAddress);
        DBtcTapscriptTree* rebuilt = ::new (DNewNothrow) DBtcTapscriptTree();
        DEXPECT(rebuilt != NULL);
        if (rebuilt)
        {
            DEXPECT(WBStore::RebuildWalletTapscriptTree(idTap, *rebuilt, &wErr));
            DEXPECT(rebuilt->ok && rebuilt->leafCount == 3 && rebuilt->taprootAddress == wTap.btcAddress);
            delete rebuilt;
        }
        DEXPECT(WBStore::Remove(idP2wsh));
        DEXPECT(WBStore::Remove(idTap));
    }

    // ---- [WB-41] BIP-371 多方 Tapscript PSBT (multi_a 2-of-3: 创建 -> 分签 -> Combine -> Inspect -> Finalize) ----
    {
        DByte sk1[32], sk2[32], sk3[32];
        DStdLib::memset(sk1, 0, 32);
        DStdLib::memset(sk2, 0, 32);
        DStdLib::memset(sk3, 0, 32);
        sk1[31] = 0x11u;
        sk2[31] = 0x22u;
        sk3[31] = 0x33u;
        DByte p1[32], p2[32], p3[32];
        DEXPECT(DECP256K1::SchnorrXOnlyPubKey(sk1, p1) && DECP256K1::SchnorrXOnlyPubKey(sk2, p2) &&
                DECP256K1::SchnorrXOnlyPubKey(sk3, p3));
        auto toHex32 = [](const DByte b[32]) -> DStringA
        {
            static const char kH[] = "0123456789abcdef";
            DStringA s;
            for (DInt32 i = 0; i < 32; ++i)
            {
                char h[3] = { kH[(b[i] >> 4) & 0x0Fu], kH[b[i] & 0x0Fu], 0 };
                s.Append(h);
            }
            return s;
        };
        const DStringA x1 = toHex32(p1), x2 = toHex32(p2), x3 = toHex32(p3);
        DStringA leaves[2], labels[2];
        labels[0] = "SingleFast";
        leaves[0] = DStringA("pk(") + x1 + DStringA(")");
        labels[1] = "MultiA2of3";
        leaves[1] = DStringA("multi_a(2,") + x1 + DStringA(",") + x2 + DStringA(",") + x3 + DStringA(")");

        DBtcTapscriptTree* tree = ::new (DNewNothrow) DBtcTapscriptTree();
        DBtcPsbtDoc* psbt0 = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtDoc* psbtA = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtDoc* psbtC = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtDoc* psbtMerged = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtInspectSummary* sum = ::new (DNewNothrow) DBtcPsbtInspectSummary();
        DBtcSignedTx* finalTx = ::new (DNewNothrow) DBtcSignedTx();
        DEXPECT(tree && psbt0 && psbtA && psbtC && psbtMerged && sum && finalTx);
        if (tree && psbt0 && psbtA && psbtC && psbtMerged && sum && finalTx)
        {
            DStringA err;
            DEXPECT(DBtcMiniscript::BuildTapscriptTree(p1, leaves, labels, 2, DBTC_NET_MAINNET, *tree, &err));

            DBtcUtxo utxo;
            DStdLib::memset(utxo.txid, 0xAB, 32);
            utxo.vout = 1u;
            utxo.valueSats = 100000ULL;
            const DCStr dest = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

            DEXPECT(DBtcPsbt::CreateTapscriptPsbt(*tree, 1, utxo, dest, 800ULL, 0xFFFFFFFDu, 0u, *psbt0, &err));
            DStringA b64Orig;
            DEXPECT(DBtcPsbt::ToBase64(*psbt0, b64Orig, &err));
            DEXPECT(DBtcPsbt::FromBase64(b64Orig.GetStr(), *psbtA, &err));
            DEXPECT(DBtcPsbt::FromBase64(b64Orig.GetStr(), *psbtC, &err));

            // 共签人 1 与共签人 3 分别离线签名 (故意跳过共签人 2 验证 BIP-342 multi_a 空见证槽位!)
            DEXPECT(DBtcPsbt::SignTapscriptInputWithKey(*psbtA, 0, -1, sk1, &err));
            DEXPECT(DBtcPsbt::SignTapscriptInputWithKey(*psbtC, 0, -1, sk3, &err));

            // 单方签完时应仅 1/2 不可完结
            DEXPECT(DBtcPsbt::Inspect(*psbtA, NULL, false, *sum));
            DEXPECT(sum->ok && sum->threshold == 2 && sum->minSignedCount == 1 && !sum->readyToFinalize);

            // Base64 传输后再 Combine 合并
            DStringA b64A, b64C;
            DEXPECT(DBtcPsbt::ToBase64(*psbtA, b64A, &err) && DBtcPsbt::ToBase64(*psbtC, b64C, &err));
            DBtcPsbtDoc* decA = ::new (DNewNothrow) DBtcPsbtDoc();
            DBtcPsbtDoc* decC = ::new (DNewNothrow) DBtcPsbtDoc();
            DEXPECT(decA && decC && DBtcPsbt::FromBase64(b64A.GetStr(), *decA, &err) &&
                    DBtcPsbt::FromBase64(b64C.GetStr(), *decC, &err));
            DEXPECT(DBtcPsbt::Combine(*decA, *decC, *psbtMerged, &err));
            delete decA;
            delete decC;

            DEXPECT(DBtcPsbt::Inspect(*psbtMerged, NULL, false, *sum));
            DEXPECT(sum->ok && sum->threshold == 2 && sum->totalCosigners == 3 && sum->minSignedCount == 2 &&
                    sum->readyToFinalize);
            DEXPECT(DBtcPsbt::Finalize(*psbtMerged, *finalTx, &err));
            DEXPECT(finalTx->ok && DBtcInspector::ValidateForBroadcast(finalTx->rawBytes, finalTx->rawLen));
        }
        delete tree;
        delete psbt0;
        delete psbtA;
        delete psbtC;
        delete psbtMerged;
        delete sum;
        delete finalTx;
        DSecureZero(sk1, sizeof(sk1));
        DSecureZero(sk2, sizeof(sk2));
        DSecureZero(sk3, sizeof(sk3));
    }

    // ---- [WB-42] Neutrino headers.bin 安全持久化 + BIP-157 getcfheaders/cfheaders/getcfilters/cfilter 链验证 ----
    {
        const DStringA testDir = DPath::Join(DPath::GetAppDataDir(), WBStore::DataDirName());
        DByte fakeHdrs[160];
        for (DInt32 i = 0; i < 160; ++i)
            fakeHdrs[i] = (DByte)(i ^ 0x5Au);
        DStringA fErr;
        // 拦截路径穿越、UNC 与 Windows 保留设备名
        DEXPECT(!DBtcP2p::SaveHeaderChainFile("\\\\evil\\share", "headers.bin", fakeHdrs, 2, 840001ULL, &fErr));
        DEXPECT(!DBtcP2p::SaveHeaderChainFile(testDir.GetStr(), "../escape.bin", fakeHdrs, 2, 840001ULL, &fErr));
        DEXPECT(!DBtcP2p::SaveHeaderChainFile(testDir.GetStr(), "CON.bin", fakeHdrs, 2, 840001ULL, &fErr));
        DEXPECT(!DBtcP2p::SaveHeaderChainFile(testDir.GetStr(), "NUL", fakeHdrs, 2, 840001ULL, &fErr));

        DEXPECT(DBtcP2p::SaveHeaderChainFile(testDir.GetStr(), "headers_test.bin", fakeHdrs, 2, 840001ULL, &fErr));
        DBuffer loadedHdrs;
        DInt32 loadedCnt = 0;
        DUInt64 loadedStart = 0;
        DEXPECT(DBtcP2p::LoadHeaderChainFile(testDir.GetStr(), "headers_test.bin", loadedHdrs, loadedCnt, loadedStart,
                                             &fErr));
        DEXPECT(loadedCnt == 2 && loadedStart == 840001ULL && loadedHdrs.GetSize() == 160u &&
                DStdLib::memcmp(loadedHdrs.GetBuf(), fakeHdrs, 160) == 0);

        // BIP-157 getcfheaders / cfheaders / cfilter 编解码与过滤器头链验真
        DByte stopH[32], prevFH[32], blkH[32];
        DStdLib::memset(stopH, 0x12, 32);
        DStdLib::memset(prevFH, 0x34, 32);
        DStdLib::memset(blkH, 0x56, 32);
        DBuffer gcfhPay, gcfPay;
        DEXPECT(DBtcP2p::BuildGetCFHeadersPayload(0x00u, 840000u, stopH, gcfhPay) && gcfhPay.GetSize() == 37u);
        DEXPECT(DBtcP2p::BuildGetCFiltersPayload(0x00u, 840000u, stopH, gcfPay) && gcfPay.GetSize() == 37u);

        DBuffer spk;
        const DByte p2wpkh[22] = { 0x00, 0x14, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
        spk.Append(p2wpkh, 22u);
        DBuffer gcs;
        DEXPECT(DBtcP2p::BuildCompactBlockFilter(blkH, &spk, 1, gcs));

        // 组装并解析 cfilter 报文
        DBuffer cfilterPay;
        const DByte ft0 = 0x00u;
        cfilterPay.Append(&ft0, 1u);
        for (DInt32 b = 0; b < 32; ++b)
            cfilterPay.Append(&blkH[31 - b], 1u);
        const DByte fLenByte = (DByte)gcs.GetSize();
        cfilterPay.Append(&fLenByte, 1u);
        cfilterPay.Append(gcs.GetBuf(), gcs.GetSize());

        DByte outFt = 99u;
        DByte outBlk[32];
        DBuffer outGcs;
        DEXPECT(DBtcP2p::ParseCFilterPayload(cfilterPay.GetBuf(), (DInt32)cfilterPay.GetSize(), outFt, outBlk, outGcs));
        DEXPECT(outFt == 0x00u && DStdLib::memcmp(outBlk, blkH, 32) == 0 && outGcs.GetSize() == gcs.GetSize());

        // 校验 ComputeNextFilterHeader 与 ComputeNextFilterHeaderFromHash 逐字节一致
        DByte nextFH1[32], nextFH2[32], fHashWire[32], fHashBE[32], t1[32];
        DDigest::SHA256Span(gcs.GetBuf(), gcs.GetSize(), t1);
        DDigest::SHA256Span(t1, 32u, fHashWire);
        for (DInt32 b = 0; b < 32; ++b)
            fHashBE[b] = fHashWire[31 - b];
        DEXPECT(DBtcP2p::ComputeNextFilterHeader(prevFH, gcs.GetBuf(), (DInt32)gcs.GetSize(), nextFH1));
        DEXPECT(DBtcP2p::ComputeNextFilterHeaderFromHash(prevFH, fHashBE, nextFH2));
        DEXPECT(DStdLib::memcmp(nextFH1, nextFH2, 32) == 0);

        // 构造并解析 cfheaders 报文
        DBuffer cfhPay;
        cfhPay.Append(&ft0, 1u);
        for (DInt32 b = 0; b < 32; ++b)
            cfhPay.Append(&stopH[31 - b], 1u);
        for (DInt32 b = 0; b < 32; ++b)
            cfhPay.Append(&prevFH[31 - b], 1u);
        const DByte one = 1u;
        cfhPay.Append(&one, 1u);
        cfhPay.Append(fHashWire, 32u);
        DByte pFt = 99u, pStop[32], pPrev[32];
        DBuffer pHashes;
        DInt32 pCnt = 0;
        DEXPECT(DBtcP2p::ParseCFHeadersPayload(cfhPay.GetBuf(), (DInt32)cfhPay.GetSize(), pFt, pStop, pPrev, pHashes,
                                               pCnt));
        DEXPECT(pFt == 0x00u && pCnt == 1 && DStdLib::memcmp(pStop, stopH, 32) == 0 &&
                DStdLib::memcmp(pPrev, prevFH, 32) == 0 && pHashes.GetSize() == 32u &&
                DStdLib::memcmp(pHashes.GetBuf(), fHashBE, 32) == 0);
    }

    // ---- [WB-43] BIP-77 Async PayJoin v2 URI & RFC 9458 OHTTP HPKE 往返与篡改拦截 ----
    {
        DByte recvPriv[32], recvPub[32];
        for (DInt32 i = 0; i < 32; ++i)
            recvPriv[i] = (DByte)(0x41 + i);
        DCurve25519::DerivePublicKey(recvPriv, recvPub);

        const DStringA v2Str = DBtcPrivacy::BuildPayJoinV2Uri(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", 50000ULL, "https://payjo.in/dir/mailbox1",
            "https://ohttp.payjo.in/relay", 0x07u, recvPub, 1893456000ULL, true);
        DEXPECT(!v2Str.IsEmpty() && v2Str.Find("#v=2&ohttp=") >= 0);

        DBtcPrivacy::PayJoinV2Uri parsedV2;
        DStringA v2Err;
        DEXPECT(DBtcPrivacy::ParsePayJoinV2Uri(v2Str.GetStr(), parsedV2, &v2Err));
        DEXPECT(parsedV2.valid && parsedV2.hasOhttpKey && parsedV2.ohttpKeyId == 0x07u &&
                parsedV2.ohttpRelayUrl == "https://ohttp.payjo.in/relay" && parsedV2.amountSats == 50000ULL &&
                parsedV2.expiresAtUnix == 1893456000ULL &&
                DStdLib::memcmp(parsedV2.ohttpReceiverPub, recvPub, 32) == 0);

        const DCStr reqPlain = "cHNidP8BAFICAAAAFallbackPsbtPayloadV2==";
        DBuffer encReq, decReq;
        DByte cliExp[32], cliEncPub[32], srvExp[32], srvEncPub[32];
        DEXPECT(DBtcPrivacy::OhttpEncapsulateRequest(0x07u, recvPub, (const DByte*)reqPlain,
                                                     (DInt32)DStdLib::strlen(reqPlain), encReq, cliExp, cliEncPub,
                                                     &v2Err));
        DEXPECT(DBtcPrivacy::OhttpDecapsulateRequest(recvPriv, encReq.GetBuf(), (DInt32)encReq.GetSize(), decReq,
                                                     srvExp, srvEncPub, &v2Err));
        DEXPECT(decReq.GetSize() == (DUInt32)DStdLib::strlen(reqPlain) &&
                DStdLib::memcmp(decReq.GetBuf(), reqPlain, decReq.GetSize()) == 0);
        DEXPECT(DStdLib::memcmp(cliExp, srvExp, 32) == 0 && DStdLib::memcmp(cliEncPub, srvEncPub, 32) == 0);

        // 篡改 1 bit 必须被 ChaCha20Poly1305 AEAD 严格拒收 (且 fail-closed 清零输出密钥)
        DBuffer badReq = encReq;
        badReq.GetBuf()[badReq.GetSize() - 1] ^= 0x01u;
        DBuffer badDec;
        DByte badExp[32], badEncPub[32];
        DStdLib::memset(badExp, 0xAA, 32);
        DEXPECT(!DBtcPrivacy::OhttpDecapsulateRequest(recvPriv, badReq.GetBuf(), (DInt32)badReq.GetSize(), badDec,
                                                      badExp, badEncPub, &v2Err));
        DByte zeros32[32];
        DStdLib::memset(zeros32, 0, 32);
        DEXPECT(DStdLib::memcmp(badExp, zeros32, 32) == 0);

        // 响应封装 & 解封往返 + 篡改拒收
        const DCStr respPlain = "cHNidP8BAFICAAAAProposalPsbtResponseV2==";
        DBuffer encResp, decResp;
        DEXPECT(DBtcPrivacy::OhttpEncapsulateResponse(srvExp, srvEncPub, (const DByte*)respPlain,
                                                      (DInt32)DStdLib::strlen(respPlain), encResp, &v2Err));
        DEXPECT(DBtcPrivacy::OhttpDecapsulateResponse(cliExp, cliEncPub, encResp.GetBuf(), (DInt32)encResp.GetSize(),
                                                      decResp, &v2Err));
        DEXPECT(decResp.GetSize() == (DUInt32)DStdLib::strlen(respPlain) &&
                DStdLib::memcmp(decResp.GetBuf(), respPlain, decResp.GetSize()) == 0);
        DBuffer badResp = encResp;
        badResp.GetBuf()[40] ^= 0x80u;
        DEXPECT(!DBtcPrivacy::OhttpDecapsulateResponse(cliExp, cliEncPub, badResp.GetBuf(), (DInt32)badResp.GetSize(),
                                                       badDec, &v2Err));
        DSecureZero(recvPriv, sizeof(recvPriv));
        DSecureZero(cliExp, sizeof(cliExp));
        DSecureZero(srvExp, sizeof(srvExp));
    }

    // ---- [WB-44] 硬件钱包固件细节 (Jade 识别 / BitBox02 配对码 / Ledger REGISTER_WALLET 回调协议) ----
    {
        DBtcHwiVendor vJade = DBTC_HWI_UNKNOWN;
        DStringA vn, mn;
        DBool usbSign = true;
        DEXPECT(DBtcHwi::IdentifyUsbDevice(0x10C4u, 0xEA60u, vJade, vn, mn, usbSign));
        DEXPECT(vJade == DBTC_HWI_JADE && vn == "Blockstream");
        DEXPECT(DBtcHwi::IdentifyUsbDevice(0x303Au, 0x4001u, vJade, vn, mn, usbSign));
        DEXPECT(vJade == DBTC_HWI_JADE && mn == "Blockstream Jade Plus");

        DByte chHash[32];
        for (DInt32 i = 0; i < 32; ++i)
            chHash[i] = (DByte)(i * 7 + 3);
        DStringA pairCode;
        DEXPECT(DBtcHwi::ComputeBitBoxPairingCode(chHash, pairCode));
        DEXPECT(pairCode.GetDataLength() == 23 && pairCode.GetStr()[5] == ' ' && pairCode.GetStr()[11] == '\n' &&
                pairCode.GetStr()[17] == ' ');

        // Ledger REGISTER_WALLET (CLA=0xE1 INS=0x02) + SW=0xE000 回调 Mock 端到端测试
        class _MockLedgerRegTransport : public IDBtcHidTransport
        {
        public:
            DInt32 step;
            DByte expectWid[32];
            DByte expectHmac[32];
            DBuffer rxQueue;
            DInt32 rxOffset;

            _MockLedgerRegTransport() : step(0), rxOffset(0)
            {
                DStdLib::memset(expectWid, 0xCA, 32);
                DStdLib::memset(expectHmac, 0xFE, 32);
            }
            DInt32 Enumerate(DBtcHwiDeviceInfo*, DInt32) override
            {
                return 0;
            }
            DVoid* Open(DCStr) override
            {
                return (DVoid*)1;
            }
            DVoid Close(DVoid*) override {}
            DBool WritePacket64(DVoid*, const DByte pkt[64]) override
            {
                // 只在首个 APDU 包 (seq == 0) 触发一次响应排队
                const DUInt16 seq = (DUInt16)(((DUInt16)pkt[3] << 8) | pkt[4]);
                if (seq != 0u) return true;
                rxQueue = DBuffer();
                rxOffset = 0;
                DBuffer apduResp;
                if (step == 0)
                {
                    // 首包收到 CLA=0xE1 INS=0x02, 返回 SW=0xE000 请求第 0 号密钥的 Merkle Proof (0x01)
                    DByte cb[35];
                    DStdLib::memset(cb, 0, sizeof(cb));
                    cb[0] = 0x01u;
                    cb[33] = 2u;  // treeSize = 2
                    cb[34] = 0u;  // leafIdx = 0
                    apduResp.Append(cb, 35u);
                    const DByte swE000[2] = { 0xE0u, 0x00u };
                    apduResp.Append(swE000, 2u);
                    ++step;
                }
                else
                {
                    // 二包收到 CONTINUE_INTERRUPTED (CLA=0xF8), 返回 walletId[32] || hmac[32] || SW=0x9000
                    apduResp.Append(expectWid, 32u);
                    apduResp.Append(expectHmac, 32u);
                    const DByte sw9000[2] = { 0x90u, 0x00u };
                    apduResp.Append(sw9000, 2u);
                    ++step;
                }
                DBtcHwi::BuildLedgerHidPackets(apduResp.GetBuf(), (DInt32)apduResp.GetSize(), rxQueue);
                return true;
            }
            DBool ReadPacket64(DVoid*, DByte outPkt[64], DUInt32) override
            {
                if (rxOffset + 64 > (DInt32)rxQueue.GetSize()) return false;
                DStdLib::memcpy(outPkt, rxQueue.GetBuf() + rxOffset, 64);
                rxOffset += 64;
                return true;
            }
        };

        _MockLedgerRegTransport mockLed;
        DBtcHwiDeviceInfo lDev;
        lDev.vendor = DBTC_HWI_LEDGER;
        lDev.devicePath = "mock://ledger-nano-s-plus";
        DStringA kLines[2] = {
            "[11111111/48'/0'/0'/"
            "2']"
            "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZ"
            "vRcEL",
            "[22222222/48'/0'/0'/"
            "2']"
            "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZ"
            "vRcEL"
        };
        DByte outWid[32], outHmac[32];
        DStringA lErr;
        DEXPECT(DBtcHwi::RegisterLedgerMultisigWallet(&mockLed, lDev, "Vault2of2", "wsh(sortedmulti(2,@0/**,@1/**))",
                                                      kLines, 2, outWid, outHmac, &lErr));
        DEXPECT(DStdLib::memcmp(outWid, mockLed.expectWid, 32) == 0 &&
                DStdLib::memcmp(outHmac, mockLed.expectHmac, 32) == 0);
    }

    // ---- [WB-45] Incremental Audit e7d23151b P0/P1/P2 Regression Suite ----
    {
        // 1. P0-1: Taproot Silent Payment tweaked key roundtrip (tweaked key matches on-chain Q_x, untweaked fails!)
        {
            DByte spSeed[64];
            for (DInt32 i = 0; i < 64; ++i)
                spSeed[i] = (DByte)(0xA1u + i);
            DBtcSilentPaymentIdentity spId;
            DEXPECT(DBtcPrivacy::DeriveSilentPaymentIdentity(spSeed, 0u, DBTC_NET_MAINNET, spId));
            DSecureZero(spSeed, sizeof(spSeed));

            DByte rawSk[32], tweakedSk[32], tweakedX[32];
            DStdLib::memset(rawSk, 0, sizeof(rawSk));
            DStdLib::memset(tweakedSk, 0, sizeof(tweakedSk));
            DStdLib::memset(tweakedX, 0, sizeof(tweakedX));
            rawSk[31] = 0x37u;
            rawSk[0] = 0x19u;
            DEXPECT(DBtcTx::DeriveTaprootOutputKey(rawSk, tweakedSk, tweakedX, NULL));

            DBtcUtxo trUtxo;
            DStdLib::memset(trUtxo.txid, 0x7Au, 32);
            trUtxo.vout = 2u;
            trUtxo.valueSats = 120000ULL;

            DByte privArr[1][32];
            DStdLib::memcpy(privArr[0], tweakedSk, 32);
            const DBool isTrArr[1] = { true };
            DBtcSilentPaymentOutput spOut;
            DEXPECT(DBtcPrivacy::CreateSilentPaymentOutput(privArr, &trUtxo, isTrArr, 1, spId.spAddress.GetStr(), 0u,
                                                           DBTC_NET_MAINNET, spOut));

            // 链上仅暴露 even-Y Taproot 输出公钥 0x02 || tweakedX; 用 tweakedSk 派生的输出必可扫出!
            DByte onChainPub33[1][33];
            onChainPub33[0][0] = 0x02u;
            DStdLib::memcpy(onChainPub33[0] + 1, tweakedX, 32);
            DByte scanTweak[32];
            DStdLib::memset(scanTweak, 0, sizeof(scanTweak));
            DUInt32 matchedK = 99u;
            DEXPECT(DBtcPrivacy::ScanSilentPaymentOutput(spId.scanPrivKey, spId.spendPubKey, onChainPub33, &trUtxo, 1,
                                                         spOut.outputXOnly, 4u, scanTweak, &matchedK));
            DEXPECT(matchedK == 0u && DStdLib::memcmp(scanTweak, spOut.tweakScalar, 32) == 0);

            // 回归对照: 若误传未 Tweak 的 rawSk, 收款方按链上 Q_x 扫描绝对无法匹配 (防永久丢币)
            DStdLib::memcpy(privArr[0], rawSk, 32);
            DBtcSilentPaymentOutput badSpOut;
            DEXPECT(DBtcPrivacy::CreateSilentPaymentOutput(privArr, &trUtxo, isTrArr, 1, spId.spAddress.GetStr(), 0u,
                                                           DBTC_NET_MAINNET, badSpOut));
            DEXPECT(!DBtcPrivacy::ScanSilentPaymentOutput(spId.scanPrivKey, spId.spendPubKey, onChainPub33, &trUtxo, 1,
                                                          badSpOut.outputXOnly, 4u, scanTweak, &matchedK));

            // P1-6: Silent Payment 标量 0 与 >= n 必须 fail-closed 拒收
            DByte zeroSk[1][32];
            DStdLib::memset(zeroSk, 0, sizeof(zeroSk));
            DEXPECT(!DBtcPrivacy::CreateSilentPaymentOutput(zeroSk, &trUtxo, NULL, 1, spId.spAddress.GetStr(), 0u,
                                                            DBTC_NET_MAINNET, badSpOut));
            const DByte secpN[32] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
                                      0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFEu, 0xBAu, 0xAEu, 0xDCu, 0xE6u, 0xAFu, 0x48u,
                                      0xA0u, 0x3Bu, 0xBFu, 0xD2u, 0x5Eu, 0x8Cu, 0xD0u, 0x36u, 0x41u, 0x41u };
            DByte geNSk[1][32];
            DStdLib::memcpy(geNSk[0], secpN, 32);
            DEXPECT(!DBtcPrivacy::CreateSilentPaymentOutput(geNSk, &trUtxo, NULL, 1, spId.spAddress.GetStr(), 0u,
                                                            DBTC_NET_MAINNET, badSpOut));
            DEXPECT(!DBtcPrivacy::ScanSilentPaymentOutput(zeroSk[0], spId.spendPubKey, onChainPub33, &trUtxo, 1,
                                                          spOut.outputXOnly, 4u, scanTweak, &matchedK));
            DEXPECT(!DBtcPrivacy::ScanSilentPaymentOutput(secpN, spId.spendPubKey, onChainPub33, &trUtxo, 1,
                                                          spOut.outputXOnly, 4u, scanTweak, &matchedK));

            DSecureZero(rawSk, sizeof(rawSk));
            DSecureZero(tweakedSk, sizeof(tweakedSk));
            DSecureZero(privArr, sizeof(privArr));
            DSecureZero(scanTweak, sizeof(scanTweak));
            spId.WipeSecrets();
        }

        // 2. P0-5, P1-1, P1-2, P1-3, P1-4, P2-2: DBtcPsbt Tapscript / Schnorr 65B 0x00 / Tapleaf / MINIMALDATA / Combine
        {
            DByte sk1[32], sk2[32], p1[32], p2[32];
            DStdLib::memset(sk1, 0, sizeof(sk1));
            DStdLib::memset(sk2, 0, sizeof(sk2));
            DStdLib::memset(p1, 0, sizeof(p1));
            DStdLib::memset(p2, 0, sizeof(p2));
            sk1[31] = 0x15u;
            sk2[31] = 0x26u;
            DEXPECT(DECP256K1::SchnorrXOnlyPubKey(sk1, p1) && DECP256K1::SchnorrXOnlyPubKey(sk2, p2));
            auto hex32 = [](const DByte b[32]) -> DStringA
            {
                static const char kH[] = "0123456789abcdef";
                DStringA s;
                for (DInt32 i = 0; i < 32; ++i)
                {
                    char p[3] = { kH[(b[i] >> 4) & 0x0Fu], kH[b[i] & 0x0Fu], 0 };
                    s.Append(p);
                }
                return s;
            };
            DStringA lExprs[1] = { DStringA("multi_a(2,") + hex32(p1) + DStringA(",") + hex32(p2) + DStringA(")") };
            DStringA lLbls[1] = { "M2of2" };
            DBtcTapscriptTree* tr = ::new (DNewNothrow) DBtcTapscriptTree();
            DBtcPsbtDoc* d0 = ::new (DNewNothrow) DBtcPsbtDoc();
            DBtcPsbtDoc* d1 = ::new (DNewNothrow) DBtcPsbtDoc();
            DBtcPsbtDoc* d2 = ::new (DNewNothrow) DBtcPsbtDoc();
            DBtcPsbtDoc* dM = ::new (DNewNothrow) DBtcPsbtDoc();
            DBtcPsbtInspectSummary* sum = ::new (DNewNothrow) DBtcPsbtInspectSummary();
            DBtcSignedTx* ftx = ::new (DNewNothrow) DBtcSignedTx();
            DEXPECT(tr && d0 && d1 && d2 && dM && sum && ftx);
            if (tr && d0 && d1 && d2 && dM && sum && ftx)
            {
                DEXPECT(DBtcMiniscript::BuildTapscriptTree(p1, lExprs, lLbls, 1, DBTC_NET_MAINNET, *tr));
                DBtcUtxo u;
                DStdLib::memset(u.txid, 0xCC, 32);
                u.vout = 0u;
                u.valueSats = 100000ULL;
                const DCStr mainDest = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
                const DCStr testDest = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";

                // P0-5: UINT64_MAX 矿工费溢出 & 粉尘边界必须拒绝
                DEXPECT(!DBtcPsbt::CreateTapscriptPsbt(*tr, 0, u, mainDest, ~0ULL, 0xFFFFFFFDu, 0u, *d0));
                DEXPECT(!DBtcPsbt::CreateTapscriptPsbt(*tr, 0, u, mainDest, ~0ULL - 100ULL, 0xFFFFFFFDu, 0u, *d0));
                DEXPECT(!DBtcPsbt::CreateTapscriptPsbt(*tr, 0, u, mainDest, u.valueSats - DBTC_DUST_THRESHOLD_SATS,
                                                       0xFFFFFFFDu, 0u, *d0));
                // P2-2: 跨网地址 (Mainnet 树配 Testnet 地址) 必须拒绝
                DEXPECT(!DBtcPsbt::CreateTapscriptPsbt(*tr, 0, u, testDest, 600ULL, 0xFFFFFFFDu, 0u, *d0));

                // 正常构造 + 双方签名
                DEXPECT(DBtcPsbt::CreateTapscriptPsbt(*tr, 0, u, mainDest, 600ULL, 0xFFFFFFFDu, 0u, *d0));
                *d1 = *d0;
                *d2 = *d0;
                DEXPECT(DBtcPsbt::SignTapscriptInputWithKey(*d1, 0, -1, sk1));
                DEXPECT(DBtcPsbt::SignTapscriptInputWithKey(*d2, 0, -1, sk2));

                // P1-4: SignTapscriptInputWithKey 拒绝非法 sighashType (0x02 SIGHASH_NONE), 接受 0x01 (SIGHASH_ALL -> 65B)
                DBtcPsbtDoc* dSh = ::new (DNewNothrow) DBtcPsbtDoc();
                DEXPECT(dSh != NULL);
                if (dSh)
                {
                    *dSh = *d0;
                    dSh->inputs[0].hasSighashType = true;
                    dSh->inputs[0].sighashType = 0x02u;
                    DEXPECT(!DBtcPsbt::SignTapscriptInputWithKey(*dSh, 0, -1, sk1));
                    dSh->inputs[0].sighashType = 0x01u;
                    DEXPECT(DBtcPsbt::SignTapscriptInputWithKey(*dSh, 0, -1, sk1));
                    DEXPECT(dSh->inputs[0].tapScriptSigCount == 1 && dSh->inputs[0].tapScriptSigs[0].sigLen == 65 &&
                            dSh->inputs[0].tapScriptSigs[0].sig[64] == 0x01u);
                    delete dSh;
                }

                // P1-1: 65 字节尾字节 0x00 的 Schnorr 签名必须在 Parse / Inspect / Combine / Finalize 全部拒收
                DBtcPsbtDoc* dBadSig = ::new (DNewNothrow) DBtcPsbtDoc();
                DEXPECT(dBadSig != NULL);
                if (dBadSig)
                {
                    // (a) Tapscript sig 65B ending in 0x00
                    DEXPECT(DBtcPsbt::Combine(*d1, *d2, *dBadSig));
                    dBadSig->inputs[0].tapScriptSigs[0].sig[64] = 0x00u;
                    dBadSig->inputs[0].tapScriptSigs[0].sigLen = 65;
                    DBuffer serBadTs;
                    DEXPECT(DBtcPsbt::Serialize(*dBadSig, serBadTs));
                    DBtcPsbtDoc* parsedTmp = ::new (DNewNothrow) DBtcPsbtDoc();
                    DEXPECT(parsedTmp != NULL);
                    if (parsedTmp)
                    {
                        DEXPECT(!DBtcPsbt::Parse(serBadTs.GetBuf(), (DInt32)serBadTs.GetSize(), *parsedTmp));
                        delete parsedTmp;
                    }
                    DEXPECT(!DBtcPsbt::Inspect(*dBadSig, NULL, false, *sum));
                    DEXPECT(!DBtcPsbt::Combine(*d0, *dBadSig, *dM));
                    DEXPECT(!DBtcPsbt::Combine(*dBadSig, *d0, *dM));
                    DEXPECT(!DBtcPsbt::Finalize(*dBadSig, *ftx));

                    // (b) Taproot key-path tapKeySig 65B ending in 0x00
                    *dBadSig = *d0;
                    DStdLib::memset(dBadSig->inputs[0].tapKeySig, 0x11, 64);
                    dBadSig->inputs[0].tapKeySig[64] = 0x00u;
                    dBadSig->inputs[0].tapKeySigLen = 65;
                    DBuffer serBadKey;
                    DEXPECT(DBtcPsbt::Serialize(*dBadSig, serBadKey));
                    DBtcPsbtDoc* parsedKey = ::new (DNewNothrow) DBtcPsbtDoc();
                    DEXPECT(parsedKey != NULL);
                    if (parsedKey)
                    {
                        DEXPECT(!DBtcPsbt::Parse(serBadKey.GetBuf(), (DInt32)serBadKey.GetSize(), *parsedKey));
                        delete parsedKey;
                    }
                    DEXPECT(!DBtcPsbt::Inspect(*dBadSig, NULL, false, *sum));
                    DEXPECT(!DBtcPsbt::Combine(*d0, *dBadSig, *dM));
                    DEXPECT(!DBtcPsbt::Finalize(*dBadSig, *ftx));
                    delete dBadSig;
                }

                // P1-2: Tapleaf version 0xC1 / Merkle depth 129 / 重复 controlBlock 键必须被 Parse 拒收
                {
                    DBuffer rawOk;
                    DEXPECT(DBtcPsbt::Serialize(*d0, rawOk));
                    // 构造最小带非法 Tapleaf 的原始 PSBT: 从 rawOk (以 input map 结尾 0x00 + output map 0x00 结束) 提取并替换
                    // 更直接: 序列化一个修改了 leafVersion=0xC1 的文档再 Parse
                    DBtcPsbtDoc* dVer = ::new (DNewNothrow) DBtcPsbtDoc();
                    DBtcPsbtDoc* dParsed = ::new (DNewNothrow) DBtcPsbtDoc();
                    DEXPECT(dVer && dParsed);
                    if (dVer && dParsed)
                    {
                        *dVer = *d0;
                        dVer->inputs[0].tapLeafScripts[0].leafVersion = 0xC1u;
                        DEXPECT(dVer->inputs[0].tapLeafScripts[0].controlBlock.CopyBeforeWrite());
                        dVer->inputs[0].tapLeafScripts[0].controlBlock.GetBuf()[0] = 0xC1u;
                        DBuffer rawVer;
                        DEXPECT(DBtcPsbt::Serialize(*dVer, rawVer));
                        DEXPECT(!DBtcPsbt::Parse(rawVer.GetBuf(), (DInt32)rawVer.GetSize(), *dParsed));
                        // 内存中 _VerifyTapLeafControlBlock 也必须拒绝 0xC2 版本
                        dVer->inputs[0].tapLeafScripts[0].leafVersion = 0xC2u;
                        DEXPECT(dVer->inputs[0].tapLeafScripts[0].controlBlock.CopyBeforeWrite());
                        dVer->inputs[0].tapLeafScripts[0].controlBlock.GetBuf()[0] = 0xC2u;
                        DEXPECT(!DBtcPsbt::SignTapscriptInputWithKey(*dVer, 0, 0, sk1));

                        // Merkle depth 129 (cbLen = 33 + 129*32 = 4161) 必须被 Parse 拒收
                        *dVer = *d0;
                        DByte extraPath[129 * 32];
                        DStdLib::memset(extraPath, 0x55, sizeof(extraPath));
                        dVer->inputs[0].tapLeafScripts[0].controlBlock.Append(extraPath, (DUInt32)sizeof(extraPath));
                        DBuffer rawDeep;
                        DEXPECT(DBtcPsbt::Serialize(*dVer, rawDeep));
                        DEXPECT(!DBtcPsbt::Parse(rawDeep.GetBuf(), (DInt32)rawDeep.GetSize(), *dParsed));

                        // 重复 controlBlock 键必须被 Parse 拒收
                        *dVer = *d0;
                        dVer->inputs[0].tapLeafScriptCount = 2;
                        dVer->inputs[0].tapLeafScripts[1] = dVer->inputs[0].tapLeafScripts[0];
                        DBuffer rawDup;
                        DEXPECT(DBtcPsbt::Serialize(*dVer, rawDup));
                        DEXPECT(!DBtcPsbt::Parse(rawDup.GetBuf(), (DInt32)rawDup.GetSize(), *dParsed));

                        // P1-4: Combine 拒绝冲突 tapLeafScript (同 controlBlock, 不同 script) 与缺 witnessUtxo 的 Tapscript 签名
                        *dVer = *d0;
                        DEXPECT(dVer->inputs[0].tapLeafScripts[0].script.CopyBeforeWrite());
                        dVer->inputs[0].tapLeafScripts[0].script.GetBuf()[0] ^= 0x01u;
                        DEXPECT(!DBtcPsbt::Combine(*d0, *dVer, *dM));

                        DBtcPsbtDoc* dNoUtxoA = ::new (DNewNothrow) DBtcPsbtDoc();
                        DBtcPsbtDoc* dNoUtxoB = ::new (DNewNothrow) DBtcPsbtDoc();
                        DEXPECT(dNoUtxoA && dNoUtxoB);
                        if (dNoUtxoA && dNoUtxoB)
                        {
                            *dNoUtxoA = *d0;
                            *dNoUtxoB = *d1;
                            dNoUtxoA->inputs[0].hasWitnessUtxo = false;
                            dNoUtxoB->inputs[0].hasWitnessUtxo = false;
                            DEXPECT(!DBtcPsbt::Combine(*dNoUtxoA, *dNoUtxoB, *dM));
                            delete dNoUtxoA;
                            delete dNoUtxoB;
                        }

                        // P1-3: 真实 Taproot 承诺下测试 _ParseTapLeafPolicy (拒绝尾随 OP_DROP 与非最小化 0x01 0x02, 放行合法 timelock)
                        auto setupCommittedSingleLeaf = [&](DBtcPsbtDoc& target, DByte leafVer, const DByte* scBytes,
                                                            DInt32 scLen) -> DBool
                        {
                            DBuffer pre;
                            const DByte scLenB = (DByte)scLen;
                            if (!pre.Append(&leafVer, 1u) || !pre.Append(&scLenB, 1u) ||
                                !pre.Append(scBytes, (DUInt32)scLen))
                                return false;
                            DByte lHash[32], twkIn[64], twk[32], intPub33[33], intPub64[64], outPub64[64];
                            DStdLib::memset(lHash, 0, sizeof(lHash));
                            DStdLib::memset(twkIn, 0, sizeof(twkIn));
                            DStdLib::memset(twk, 0, sizeof(twk));
                            DStdLib::memset(intPub33, 0, sizeof(intPub33));
                            DStdLib::memset(intPub64, 0, sizeof(intPub64));
                            DStdLib::memset(outPub64, 0, sizeof(outPub64));
                            DECP256K1::TaggedHash("TapLeaf", pre.GetBuf(), (DInt32)pre.GetSize(), lHash);
                            intPub33[0] = 0x02u;
                            DStdLib::memcpy(intPub33 + 1, p1, 32);
                            if (!DECP256K1::DecompressPubKey(intPub33, intPub64)) return false;
                            DStdLib::memcpy(twkIn, p1, 32);
                            DStdLib::memcpy(twkIn + 32, lHash, 32);
                            DECP256K1::TaggedHash("TapTweak", twkIn, 64, twk);
                            if (!DECP256K1::PointAddScalarG(twk, intPub64, outPub64)) return false;
                            target = *d0;
                            target.inputs[0].witnessUtxoScript[0] = 0x51u;
                            target.inputs[0].witnessUtxoScript[1] = 0x20u;
                            DStdLib::memcpy(target.inputs[0].witnessUtxoScript + 2, outPub64, 32);
                            target.inputs[0].witnessUtxoScriptLen = 34;
                            target.inputs[0].tapLeafScriptCount = 1;
                            target.inputs[0].tapLeafScripts[0].leafVersion = leafVer;
                            target.inputs[0].tapLeafScripts[0].controlBlock = DBuffer();
                            const DByte cb0 = (DByte)((leafVer & 0xFEu) | (outPub64[63] & 1u));
                            if (!target.inputs[0].tapLeafScripts[0].controlBlock.Append(&cb0, 1u) ||
                                !target.inputs[0].tapLeafScripts[0].controlBlock.Append(p1, 32u))
                                return false;
                            target.inputs[0].tapLeafScripts[0].script = DBuffer();
                            return target.inputs[0].tapLeafScripts[0].script.Append(scBytes, (DUInt32)scLen);
                        };

                        // 正例: 合法 and_v(v:pk(p1), older(1)) -> 0x20 <p1> OP_CHECKSIGVERIFY OP_1 OP_CSV
                        DByte scValidTl[36];
                        scValidTl[0] = 0x20u;
                        DStdLib::memcpy(scValidTl + 1, p1, 32);
                        scValidTl[33] = 0xADu;
                        scValidTl[34] = 0x51u;
                        scValidTl[35] = 0xB2u;
                        DEXPECT(setupCommittedSingleLeaf(*dVer, 0xC0u, scValidTl, 36));
                        DEXPECT(DBtcPsbt::SignTapscriptInputWithKey(*dVer, 0, -1, sk1));

                        // 反例 1 (P1-2): 真实承诺但 leafVersion = 0xC2 -> _VerifyTapLeafControlBlock 必须拒绝!
                        DEXPECT(setupCommittedSingleLeaf(*dVer, 0xC2u, scValidTl, 36));
                        DEXPECT(!DBtcPsbt::SignTapscriptInputWithKey(*dVer, 0, 0, sk1));

                        // 反例 2 (P1-3): 真实承诺但末尾追加 OP_DROP (0x75) -> _ParseTapLeafPolicy 必须拒绝!
                        DByte scDropTl[37];
                        DStdLib::memcpy(scDropTl, scValidTl, 36);
                        scDropTl[36] = 0x75u;
                        DEXPECT(setupCommittedSingleLeaf(*dVer, 0xC0u, scDropTl, 37));
                        DEXPECT(!DBtcPsbt::SignTapscriptInputWithKey(*dVer, 0, -1, sk1));

                        // 反例 3 (P1-3): 真实承诺但 multi_a 门槛用非最小化 0x01 0x02 -> _ParseTapLeafPolicy 必须拒绝!
                        DByte scNonMin[71];
                        scNonMin[0] = 0x20u;
                        DStdLib::memcpy(scNonMin + 1, p1, 32);
                        scNonMin[33] = 0xACu;
                        scNonMin[34] = 0x20u;
                        DStdLib::memcpy(scNonMin + 35, p2, 32);
                        scNonMin[67] = 0xBAu;
                        scNonMin[68] = 0x01u;
                        scNonMin[69] = 0x02u;
                        scNonMin[70] = 0x9Cu;
                        DEXPECT(setupCommittedSingleLeaf(*dVer, 0xC0u, scNonMin, 71));
                        DEXPECT(!DBtcPsbt::SignTapscriptInputWithKey(*dVer, 0, -1, sk1));

                        delete dVer;
                        delete dParsed;
                    }
                }
            }
            delete tr;
            delete d0;
            delete d1;
            delete d2;
            delete dM;
            delete sum;
            delete ftx;
            DSecureZero(sk1, sizeof(sk1));
            DSecureZero(sk2, sizeof(sk2));
        }

        // 3. P0-4 & P0-3 & P2-8 & P1-5: PayJoin 找零窃取 / tapScriptSig / 元数据篡改 / 重复输出折叠 / pjos=0#v=2 / BIP-77 SSRF / OHTTP 超长
        {
            // (a) ParsePayJoinUri 必须剥离 #fragment, 正确保留 pjos=0
            DBtcPrivacy::PayJoinUri pjFrag;
            DEXPECT(DBtcPrivacy::ParsePayJoinUri(
                "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.001&pj=https%3A%2F%2Fpayjo.in%2Fpj&pjos=0#"
                "v=2&ohttp=https%3A%2F%2Fohttp.payjo.in",
                pjFrag));
            DEXPECT(pjFrag.valid && pjFrag.disableOutputSubstitution);

            // (b) P0-3 & P2-8: BIP-77 SSRF / 明文 HTTP / CRLF / NUL / @ / \ / 非法 oh= / 非法 e= 全部拒收
            DByte pub32[32];
            DStdLib::memset(pub32, 0x33, sizeof(pub32));
            DEXPECT(DBtcPrivacy::BuildPayJoinV2Uri("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", 50000ULL,
                                                   "https://payjo.in/dir/mb", "http://evil.com/relay", 1u, pub32)
                        .IsEmpty());
            DEXPECT(DBtcPrivacy::BuildPayJoinV2Uri("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", 50000ULL,
                                                   "https://payjo.in/dir/mb", "http://169.254.169.254/latest", 1u,
                                                   pub32)
                        .IsEmpty());
            DEXPECT(DBtcPrivacy::BuildPayJoinV2Uri("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", 50000ULL,
                                                   "https://payjo.in/dir/mb", "https://good.com@evil.com/relay", 1u,
                                                   pub32)
                        .IsEmpty());
            DEXPECT(DBtcPrivacy::BuildPayJoinV2Uri("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", 50000ULL,
                                                   "https://payjo.in/dir/mb", "https://ohttp.payjo.in/r\r\nX:1", 1u,
                                                   pub32)
                        .IsEmpty());

            DBtcPrivacy::PayJoinV2Uri v2Bad;
            DEXPECT(!DBtcPrivacy::ParsePayJoinV2Uri(
                "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?pj=https%3A%2F%2Fpayjo.in%2Fmb#v=2&ohttp="
                "http%3A%2F%2Fevil.com%2Frelay",
                v2Bad));
            DEXPECT(!DBtcPrivacy::ParsePayJoinV2Uri(
                "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?pj=https%3A%2F%2Fpayjo.in%2Fmb#v=2&ohttp="
                "http%3A%2F%2F169.254.169.254%2Flatest",
                v2Bad));
            DEXPECT(!DBtcPrivacy::ParsePayJoinV2Uri(
                "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?pj=https%3A%2F%2Fpayjo.in%2Fmb#v=2&ohttp="
                "https%3A%2F%2Fohttp.payjo.in%2Fr%0d%0aX%3A1",
                v2Bad));
            DEXPECT(!DBtcPrivacy::ParsePayJoinV2Uri(
                "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?pj=https%3A%2F%2Fpayjo.in%2Fmb#v=2&ohttp="
                "https%3A%2F%2Fohttp.payjo.in%2Fr%00evil",
                v2Bad));
            DEXPECT(!DBtcPrivacy::ParsePayJoinV2Uri(
                "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?pj=https%3A%2F%2Fpayjo.in%2Fmb#v=2&ohttp="
                "https%3A%2F%2Fgood.com%40evil.com%2Frelay",
                v2Bad));
            DEXPECT(!DBtcPrivacy::ParsePayJoinV2Uri(
                "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?pj=https%3A%2F%2Fpayjo.in%2Fmb#v=2&ohttp="
                "https%3A%2F%2Fohttp.payjo.in%2Frelay&oh=zzzz",
                v2Bad));
            DEXPECT(!DBtcPrivacy::ParsePayJoinV2Uri(
                "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?pj=https%3A%2F%2Fpayjo.in%2Fmb#v=2&ohttp="
                "https%3A%2F%2Fohttp.payjo.in%2Frelay&e=123abc",
                v2Bad));

            // DBtcNode::PostPayJoinV2Ohttp 对非安全明文/IMDS URL 必在发包前 fail-closed 拦截
            DByte dummyReq[64];
            DStdLib::memset(dummyReq, 0x01, sizeof(dummyReq));
            DBuffer dummyResp;
            DStringA postErr;
            DEXPECT(
                !DBtcNode::PostPayJoinV2Ohttp("http://169.254.169.254/latest", "", dummyReq, 64, dummyResp, &postErr));

            // (c) P0-4: PayJoin 找零窃取 (chgLoss > feeIncrease), tapScriptSigCount, tapInternalKey 篡改, 重复输出折叠
            DByte skS[32], skR[32], hS[20], hR[20];
            DStdLib::memset(skS, 0x61, 32);
            DStdLib::memset(skR, 0x72, 32);
            DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(skS, hS, NULL));
            DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(skR, hR, NULL));
            const DStringA addrS = DBtcAddress::ToBech32P2WPKH(hS, false);
            const DStringA addrR = DBtcAddress::ToBech32P2WPKH(hR, false);
            DBtcAddrInfo aiS, aiR;
            DEXPECT(DBtcAddress::ParseAddress(addrS.GetStr(), aiS) && DBtcAddress::ParseAddress(addrR.GetStr(), aiR));

            DBtcPsbtDoc* fb = ::new (DNewNothrow) DBtcPsbtDoc();
            DBtcPsbtDoc* mutP = ::new (DNewNothrow) DBtcPsbtDoc();
            DEXPECT(fb && mutP);
            if (fb && mutP)
            {
                fb->txVersion = 2u;
                fb->inputCount = 1;
                DStdLib::memset(fb->txInputs[0].txid, 0x91, 32);
                fb->txInputs[0].vout = 0u;
                fb->txInputs[0].valueSats = 200000ULL;
                fb->inputs[0].hasWitnessUtxo = true;
                fb->inputs[0].witnessUtxoAmount = 200000ULL;
                DStdLib::memcpy(fb->inputs[0].witnessUtxoScript, aiS.scriptPubKey, (DSizeT)aiS.scriptPubKeyLen);
                fb->inputs[0].witnessUtxoScriptLen = aiS.scriptPubKeyLen;

                fb->outputCount = 2;
                fb->txOutputs[0].valueSats = 50000ULL;
                fb->txOutputs[0].address = addrR;
                DStdLib::memcpy(fb->txOutputs[0].scriptPubKey, aiR.scriptPubKey, (DSizeT)aiR.scriptPubKeyLen);
                fb->txOutputs[0].scriptPubKeyLen = aiR.scriptPubKeyLen;
                fb->txOutputs[1].valueSats = 149000ULL;
                fb->txOutputs[1].address = addrS;
                DStdLib::memcpy(fb->txOutputs[1].scriptPubKey, aiS.scriptPubKey, (DSizeT)aiS.scriptPubKeyLen);
                fb->txOutputs[1].scriptPubKeyLen = aiS.scriptPubKeyLen;

                DInt32 add0 = 0;
                DEXPECT(DBtcPsbt::SignP2WPKHInputsWithKey(*fb, skS, add0) && add0 == 1);
                DStringA fbB64, propB64, badB64;
                DEXPECT(DBtcPsbt::ToBase64(*fb, fbB64));

                DBtcUtxo rU;
                DStdLib::memset(rU.txid, 0x92, 32);
                rU.vout = 0u;
                rU.valueSats = 80000ULL;
                DEXPECT(DBtcPrivacy::BuildPayJoinProposal(fbB64.GetStr(), addrR.GetStr(), rU, DBTC_SPEND_P2WPKH, skR,
                                                          2ULL, propB64));
                DBtcPrivacy::PayJoinCheckResult chk;
                DEXPECT(DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), propB64.GetStr(), addrS.GetStr(), 5000ULL,
                                                             true, chk));

                // 攻击 1: 收款方把付款方找零偷走 4000 sats 加进收款方自己输出 (feeIncrease 不变, chgLoss=4000 > feeIncrease!)
                DEXPECT(DBtcPsbt::FromBase64(propB64.GetStr(), *mutP));
                mutP->txOutputs[1].valueSats -= 4000ULL;
                mutP->txOutputs[0].valueSats += 4000ULL;
                DEXPECT(DBtcPsbt::ToBase64(*mutP, badB64));
                DEXPECT(!DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), badB64.GetStr(), addrS.GetStr(), 5000ULL,
                                                              true, chk));

                // 攻击 2: 收款方往付款方输入注入 tapScriptSig
                DEXPECT(DBtcPsbt::FromBase64(propB64.GetStr(), *mutP));
                mutP->inputs[0].tapScriptSigCount = 1;
                DStdLib::memset(mutP->inputs[0].tapScriptSigs[0].xonlyPubKey, 0x11, 32);
                DStdLib::memset(mutP->inputs[0].tapScriptSigs[0].leafHash, 0x22, 32);
                DStdLib::memset(mutP->inputs[0].tapScriptSigs[0].sig, 0x33, 64);
                mutP->inputs[0].tapScriptSigs[0].sigLen = 64;
                DEXPECT(DBtcPsbt::ToBase64(*mutP, badB64));
                DEXPECT(!DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), badB64.GetStr(), addrS.GetStr(), 5000ULL,
                                                              true, chk));

                // 攻击 3: 收款方往付款方输入注入 tapInternalKey
                DEXPECT(DBtcPsbt::FromBase64(propB64.GetStr(), *mutP));
                mutP->inputs[0].hasTapInternalKey = true;
                DStdLib::memset(mutP->inputs[0].tapInternalKey, 0x44, 32);
                DEXPECT(DBtcPsbt::ToBase64(*mutP, badB64));
                DEXPECT(!DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), badB64.GetStr(), addrS.GetStr(), 5000ULL,
                                                              true, chk));

                // 攻击 4: pjos=0 下将原交易两笔相同地址输出折叠成一笔输出必须拒收
                fb->outputCount = 3;
                fb->txOutputs[0].valueSats = 25000ULL;
                fb->txOutputs[1].valueSats = 25000ULL;
                fb->txOutputs[1].address = addrR;
                DStdLib::memcpy(fb->txOutputs[1].scriptPubKey, aiR.scriptPubKey, (DSizeT)aiR.scriptPubKeyLen);
                fb->txOutputs[1].scriptPubKeyLen = aiR.scriptPubKeyLen;
                fb->txOutputs[2].valueSats = 149000ULL;
                fb->txOutputs[2].address = addrS;
                DStdLib::memcpy(fb->txOutputs[2].scriptPubKey, aiS.scriptPubKey, (DSizeT)aiS.scriptPubKeyLen);
                fb->txOutputs[2].scriptPubKeyLen = aiS.scriptPubKeyLen;
                fb->inputs[0].partialSigCount = 0;
                DEXPECT(DBtcPsbt::SignP2WPKHInputsWithKey(*fb, skS, add0));
                DEXPECT(DBtcPsbt::ToBase64(*fb, fbB64));
                DEXPECT(DBtcPrivacy::BuildPayJoinProposal(fbB64.GetStr(), addrR.GetStr(), rU, DBTC_SPEND_P2WPKH, skR,
                                                          2ULL, propB64));
                DEXPECT(DBtcPsbt::FromBase64(propB64.GetStr(), *mutP));
                // 删除第 2 笔重复收款输出并将其金额并入第 1 笔输出 -> pjos=0 必须拒收!
                mutP->txOutputs[0].valueSats += mutP->txOutputs[1].valueSats;
                mutP->txOutputs[1] = mutP->txOutputs[2];
                mutP->outputCount = 2;
                DEXPECT(DBtcPsbt::ToBase64(*mutP, badB64));
                DEXPECT(!DBtcPrivacy::ValidatePayJoinProposal(fbB64.GetStr(), badB64.GetStr(), addrS.GetStr(), 5000ULL,
                                                              true, chk));
            }
            delete fb;
            delete mutP;
            DSecureZero(skS, sizeof(skS));
            DSecureZero(skR, sizeof(skR));

            // (d) P1-5: OHTTP 超长密文 (> 256KB+55 / > 256KB+48) 必须直接拒绝并清零 exporterSecret
            const DUInt32 overReqLen = 256u * 1024u + 56u;
            DBuffer overReq(overReqLen);
            DEXPECT(overReq.GetSize() == overReqLen);
            if (overReq.GetSize() == overReqLen)
            {
                DStdLib::memset(overReq.GetBuf(), 0, overReqLen);
                DByte rPriv[32], expOut[32], encPOut[32], zeros32[32];
                DStdLib::memset(rPriv, 0x21, 32);
                DStdLib::memset(expOut, 0xBB, 32);
                DStdLib::memset(zeros32, 0, 32);
                DBuffer ptOut;
                DEXPECT(!DBtcPrivacy::OhttpDecapsulateRequest(rPriv, overReq.GetBuf(), (DInt32)overReqLen, ptOut,
                                                              expOut, encPOut));
                DEXPECT(DStdLib::memcmp(expOut, zeros32, 32) == 0);
                DEXPECT(!DBtcPrivacy::OhttpDecapsulateResponse(rPriv, rPriv, overReq.GetBuf(),
                                                               (DInt32)(256u * 1024u + 49u), ptOut));
                DSecureZero(rPriv, sizeof(rPriv));
            }
        }

        // 4. P1-7 & P0-6: headers.bin 路径防逃逸 (前导 '.' / "CON .bin") + 尾随垃圾拒收 + BIP-157 环回对端全链验真与篡改/损坏拦截
        {
            const DStringA testDir = DPath::Join(DPath::GetAppDataDir(), WBStore::DataDirName());
            DByte hdr80[80];
            DStdLib::memset(hdr80, 0x22, sizeof(hdr80));
            DEXPECT(!DBtcP2p::SaveHeaderChainFile(testDir.GetStr(), ".hidden.bin", hdr80, 1, 1ULL));
            DEXPECT(!DBtcP2p::SaveHeaderChainFile(testDir.GetStr(), "CON .bin", hdr80, 1, 1ULL));
            DEXPECT(!DBtcP2p::SaveHeaderChainFile(testDir.GetStr(), "NUL   .dat", hdr80, 1, 1ULL));
            DBuffer tmpL;
            DInt32 tmpC = 0;
            DUInt64 tmpH = 0;
            DEXPECT(!DBtcP2p::LoadHeaderChainFile(testDir.GetStr(), ".hidden.bin", tmpL, tmpC, tmpH));

            // BIP-157 ParseCFHeadersPayload / ParseCFilterPayload 拒绝尾随垃圾字节
            DByte blkH[32], prevFH[32];
            DStdLib::memset(blkH, 0x67, 32);
            DStdLib::memset(prevFH, 0x89, 32);
            DBuffer watchSpk;
            const DByte wp2[22] = { 0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20 };
            DEXPECT(watchSpk.Append(wp2, 22u));
            DBuffer validGcs;
            DEXPECT(DBtcP2p::BuildCompactBlockFilter(blkH, &watchSpk, 1, validGcs));

            auto makeCFilterPayload = [&](const DByte bHash[32], const DByte* gcsBytes, DInt32 gcsLen) -> DBuffer
            {
                DBuffer p;
                const DByte ft = 0x00u;
                p.Append(&ft, 1u);
                for (DInt32 b = 0; b < 32; ++b)
                    p.Append(&bHash[31 - b], 1u);
                const DByte lB = (DByte)gcsLen;
                p.Append(&lB, 1u);
                if (gcsLen > 0) p.Append(gcsBytes, (DUInt32)gcsLen);
                return p;
            };
            auto makeCFHeadersPayload = [&](const DByte stopH[32], const DByte prevH[32], const DByte* gcsBytes,
                                            DInt32 gcsLen) -> DBuffer
            {
                DByte h1[32], fHashWire[32];
                DDigest::SHA256Span(gcsBytes, (DSizeT)gcsLen, h1);
                DDigest::SHA256Span(h1, 32u, fHashWire);
                DBuffer p;
                const DByte ft = 0x00u;
                const DByte one = 1u;
                p.Append(&ft, 1u);
                for (DInt32 b = 0; b < 32; ++b)
                    p.Append(&stopH[31 - b], 1u);
                for (DInt32 b = 0; b < 32; ++b)
                    p.Append(&prevH[31 - b], 1u);
                p.Append(&one, 1u);
                p.Append(fHashWire, 32u);
                return p;
            };

            DBuffer cfPay = makeCFilterPayload(blkH, validGcs.GetBuf(), (DInt32)validGcs.GetSize());
            DBuffer cfhPay = makeCFHeadersPayload(blkH, prevFH, validGcs.GetBuf(), (DInt32)validGcs.GetSize());
            const DByte junkByte = 0xEEu;
            DBuffer cfPayJunk = cfPay;
            cfPayJunk.Append(&junkByte, 1u);
            DBuffer cfhPayJunk = cfhPay;
            cfhPayJunk.Append(&junkByte, 1u);
            DByte oFt = 0, oStop[32], oPrev[32], oBlk[32];
            DStdLib::memset(oStop, 0, sizeof(oStop));
            DStdLib::memset(oPrev, 0, sizeof(oPrev));
            DStdLib::memset(oBlk, 0, sizeof(oBlk));
            DBuffer oHs, oGcs;
            DInt32 oCnt = 0;
            DEXPECT(!DBtcP2p::ParseCFilterPayload(cfPayJunk.GetBuf(), (DInt32)cfPayJunk.GetSize(), oFt, oBlk, oGcs));
            DEXPECT(!DBtcP2p::ParseCFHeadersPayload(cfhPayJunk.GetBuf(), (DInt32)cfhPayJunk.GetSize(), oFt, oStop,
                                                    oPrev, oHs, oCnt));

            // watchCount > 4096 立即 fail-closed
            DBtcP2pFilterScanResult overWatchRes;
            DEXPECT(!DBtcP2p::ScanCompactFiltersFromPeer("127.0.0.1:8333", DBTC_NET_MAINNET, 840000u, blkH, &watchSpk,
                                                         4097, "", 2000u, overWatchRes));

            // 环回本地 Mock BIP-157 P2P 节点测试 (a) 合法 cfheaders+cfilter 命中; (b) 篡改 cfilter 拦截; (c) 损坏 GCS 拦截
            DNet::Init();
            auto runMockBip157 = [&](const DBuffer& cfhP, const DBuffer& cfP, DBtcP2pFilterScanResult& outScan) -> DBool
            {
                DTCPSocket srv;
                if (!srv.Create(false) || !srv.SetReuseAddr(true) || !srv.SetTimeout(5000u) ||
                    !srv.Bind("127.0.0.1", 0) || !srv.Listen(4))
                    return false;
                DSockAddr localAddr;
                if (!DNetAPI::GetLocalAddr(srv.GetSocket(), &localAddr) || localAddr.Port() == 0u)
                {
                    srv.Close();
                    return false;
                }
                _MockBip157PeerCtx ctx;
                ctx.srv = &srv;
                if (!DBtcP2p::BuildMessage(DBTC_NET_MAINNET, "cfheaders", cfhP.GetBuf(), (DInt32)cfhP.GetSize(),
                                           ctx.cfheadersFrame) ||
                    !DBtcP2p::BuildMessage(DBTC_NET_MAINNET, "cfilter", cfP.GetBuf(), (DInt32)cfP.GetSize(),
                                           ctx.cfilterFrame))
                {
                    srv.Close();
                    return false;
                }
                DUInt32 tid = 0;
                if (!DThread::Create(_MockBip157PeerThread, &ctx, &tid))
                {
                    srv.Close();
                    return false;
                }
                DChar ep[32];
                DStdLib::snprintf(ep, (DInt32)sizeof(ep), "127.0.0.1:%u", (unsigned)localAddr.Port());
                const DBool ok = DBtcP2p::ScanCompactFiltersFromPeer(ep, DBTC_NET_MAINNET, 840000u, blkH, &watchSpk, 1,
                                                                     "", 5000u, outScan);
                srv.ShutdownBoth();
                srv.Close();
                DThread::WaitFinish(tid, 10000u);
                return ok;
            };

            // (a) 合法 cfheaders + 匹配 cfilter -> 通过认证且命中
            DBtcP2pFilterScanResult scanOk;
            DEXPECT(runMockBip157(cfhPay, cfPay, scanOk));
            DEXPECT(scanOk.ok && scanOk.filtersScanned == 1 && scanOk.matchedCount == 1);

            // (b) 篡改 cfilter 1 字节但 cfheaders 仍承诺原过滤器 -> 必须 fail-closed 拒收!
            DBuffer tamperedGcs = validGcs;
            DEXPECT(tamperedGcs.CopyBeforeWrite());
            tamperedGcs.GetBuf()[tamperedGcs.GetSize() - 1] ^= 0x01u;
            DBuffer tamperedCfPay = makeCFilterPayload(blkH, tamperedGcs.GetBuf(), (DInt32)tamperedGcs.GetSize());
            DBtcP2pFilterScanResult scanTamper;
            DEXPECT(!runMockBip157(cfhPay, tamperedCfPay, scanTamper));

            // (c) 损坏截断的 GCS 过滤器 (即使 cfheaders 承诺了该损坏载荷的哈希) -> MatchCompactBlockFilter 失败必须 fail-closed!
            const DByte corruptGcs[2] = { 0x05u, 0xFFu };  // 声明 N=5 但仅 1 字节 -> 码流截断!
            DBuffer corruptCfPay = makeCFilterPayload(blkH, corruptGcs, 2);
            DBuffer corruptCfhPay = makeCFHeadersPayload(blkH, prevFH, corruptGcs, 2);
            DBtcP2pFilterScanResult scanCorrupt;
            DEXPECT(!runMockBip157(corruptCfhPay, corruptCfPay, scanCorrupt));
        }

        // 5. P1-8 & P2-9: Esplora >21M BTC 金额拒收 + 路径穿越地址拒收 + 余额曲线饱和防有符号溢出
        {
            const DCStr addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
            const DCStr badVoutJson =
                "[{\"txid\":\"4444444444444444444444444444444444444444444444444444444444444444\","
                "\"status\":{\"confirmed\":true,\"block_height\":840001,\"block_time\":1713600000},"
                "\"vin\":[],\"vout\":[{\"scriptpubkey_address\":\"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\","
                "\"value\":2100000000000001}]}]";
            const DCStr badVinJson =
                "[{\"txid\":\"5555555555555555555555555555555555555555555555555555555555555555\","
                "\"status\":{\"confirmed\":true,\"block_height\":840001,\"block_time\":1713600000},"
                "\"vin\":[{\"prevout\":{\"scriptpubkey_address\":\"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\","
                "\"value\":9999999999999999999}}],\"vout\":[]}]";
            DBtcAddrTxItem txs[4];
            DInt32 tCnt = 0;
            DStringA tErr;
            DEXPECT(!DBtcNode::ParseAddressTxsJson(badVoutJson, addr, txs, 4, tCnt, &tErr));
            DEXPECT(!DBtcNode::ParseAddressTxsJson(badVinJson, addr, txs, 4, tCnt, &tErr));

            DBtcNodeConfig dummyCfg;
            dummyCfg.baseUrl = "https://mempool.space/api";
            DEXPECT(!DBtcNode::GetAddressTxs(dummyCfg, "../tx/evil", txs, 4, tCnt, &tErr));

            // 极端 INT64_MAX 增量饱和累加不触发 UBSan 有符号溢出
            DBtcHistoryEntry extHist[2];
            extHist[0].txidHex = "6666666666666666666666666666666666666666666666666666666666666666";
            extHist[0].height = 100;
            extHist[0].blockTime = 1700000001ULL;
            extHist[0].netDeltaSats = 0x7FFFFFFFFFFFFFFFLL;
            extHist[1].txidHex = "7777777777777777777777777777777777777777777777777777777777777777";
            extHist[1].height = 101;
            extHist[1].blockTime = 1700000002ULL;
            extHist[1].netDeltaSats = 0x7FFFFFFFFFFFFFFFLL;
            DBtcBalanceTimelinePoint extPts[4];
            DInt32 extCnt = 0;
            DEXPECT(DBtcBackend::BuildBalanceTimelineFromHistory(extHist, 2, extPts, 4, extCnt) && extCnt == 2 &&
                    extPts[1].balanceSats == 0x7FFFFFFFFFFFFFFFULL);
        }

        // 6. P1-9: Ledger REGISTER_WALLET 真实 Merkle 兄弟证明路径 (3 密钥 -> 2 兄弟哈希) 与 64 位 lIdx 截断越界拦截
        {
            class _MockLedgerMerkleProofTransport : public IDBtcHidTransport
            {
            public:
                DInt32 step;
                DBool sendBad64Idx;
                DBuffer capturedCont;
                DBuffer reqBuf;
                DUInt32 reqNeed;
                DBuffer rxQueue;
                DInt32 rxOffset;
                DByte expectWid[32];
                DByte expectHmac[32];

                _MockLedgerMerkleProofTransport() : step(0), sendBad64Idx(false), reqNeed(0), rxOffset(0)
                {
                    DStdLib::memset(expectWid, 0xAB, 32);
                    DStdLib::memset(expectHmac, 0xCD, 32);
                }
                DInt32 Enumerate(DBtcHwiDeviceInfo*, DInt32) override
                {
                    return 0;
                }
                DVoid* Open(DCStr) override
                {
                    return (DVoid*)1;
                }
                DVoid Close(DVoid*) override {}
                DBool WritePacket64(DVoid*, const DByte pkt[64]) override
                {
                    const DUInt16 seq = (DUInt16)(((DUInt16)pkt[3] << 8) | pkt[4]);
                    if (seq == 0u)
                    {
                        DByte chunk[57];
                        DStdLib::memset(chunk, 0, sizeof(chunk));
                        DInt32 cLen = 0;
                        if (!DBtcHwi::ParseLedgerHidFirstPacket(pkt, reqNeed, chunk, cLen)) return false;
                        reqBuf = DBuffer();
                        if (cLen > 0) reqBuf.Append(chunk, (DUInt32)cLen);
                    }
                    else
                    {
                        const DUInt32 rem = (reqNeed > reqBuf.GetSize()) ? (reqNeed - reqBuf.GetSize()) : 0u;
                        const DUInt32 take = (rem < 59u) ? rem : 59u;
                        if (take > 0u) reqBuf.Append(pkt + 5, take);
                    }
                    if (reqBuf.GetSize() < reqNeed) return true;

                    rxQueue = DBuffer();
                    rxOffset = 0;
                    DBuffer apduResp;
                    if (step == 0)
                    {
                        if (sendBad64Idx)
                        {
                            // treeSize = 3, leafIdx = 0x0000000100000000ULL (CompactSize 0xFF + 8B LE) -> 32 位截断会变成 0!
                            DByte cb[43];
                            DStdLib::memset(cb, 0, sizeof(cb));
                            cb[0] = 0x01u;
                            cb[33] = 3u;     // treeSize = 3
                            cb[34] = 0xFFu;  // 8-byte CompactSize tag
                            cb[39] = 0x01u;  // 0x0000000100000000ULL
                            apduResp.Append(cb, 43u);
                        }
                        else
                        {
                            DByte cb[35];
                            DStdLib::memset(cb, 0, sizeof(cb));
                            cb[0] = 0x01u;
                            cb[33] = 3u;  // treeSize = 3
                            cb[34] = 0u;  // leafIdx = 0
                            apduResp.Append(cb, 35u);
                        }
                        const DByte swE000[2] = { 0xE0u, 0x00u };
                        apduResp.Append(swE000, 2u);
                        ++step;
                    }
                    else
                    {
                        // 捕获 CONTINUE_INTERRUPTED 的 data 部分 (跳过 5B APDU 头)
                        if (reqBuf.GetSize() > 5u) capturedCont.Append(reqBuf.GetBuf() + 5, reqBuf.GetSize() - 5u);
                        apduResp.Append(expectWid, 32u);
                        apduResp.Append(expectHmac, 32u);
                        const DByte sw9000[2] = { 0x90u, 0x00u };
                        apduResp.Append(sw9000, 2u);
                        ++step;
                    }
                    DBtcHwi::BuildLedgerHidPackets(apduResp.GetBuf(), (DInt32)apduResp.GetSize(), rxQueue);
                    return true;
                }
                DBool ReadPacket64(DVoid*, DByte outPkt[64], DUInt32) override
                {
                    if (rxOffset + 64 > (DInt32)rxQueue.GetSize()) return false;
                    DStdLib::memcpy(outPkt, rxQueue.GetBuf() + rxOffset, 64);
                    rxOffset += 64;
                    return true;
                }
            };

            DStringA k3[3] = {
                "[11111111/48'/0'/0'/"
                "2']"
                "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvL"
                "JuZZvRcEL",
                "[22222222/48'/0'/0'/"
                "2']"
                "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvL"
                "JuZZvRcEL",
                "[33333333/48'/0'/0'/"
                "2']"
                "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvL"
                "JuZZvRcEL"
            };
            DByte hLeaf[3][32];
            DStdLib::memset(hLeaf, 0, sizeof(hLeaf));
            for (DInt32 i = 0; i < 3; ++i)
            {
                DBuffer pre;
                const DByte tag0 = 0x00u;
                pre.Append(&tag0, 1u);
                pre.Append((const DByte*)k3[i].GetStr(), (DUInt32)k3[i].GetDataLength());
                DDigest::SHA256Span(pre.GetBuf(), pre.GetSize(), hLeaf[i]);
            }

            DBtcHwiDeviceInfo lDev3;
            lDev3.vendor = DBTC_HWI_LEDGER;
            lDev3.devicePath = "mock://ledger-3of3";
            DByte wid3[32], hmac3[32];
            DStdLib::memset(wid3, 0, sizeof(wid3));
            DStdLib::memset(hmac3, 0, sizeof(hmac3));
            DStringA l3Err;
            _MockLedgerMerkleProofTransport mt3;
            DEXPECT(DBtcHwi::RegisterLedgerMultisigWallet(
                &mt3, lDev3, "Vault2of3", "wsh(sortedmulti(2,@0/**,@1/**,@2/**))", k3, 3, wid3, hmac3, &l3Err));
            // 3 个叶子的 Merkle 树中 leafIdx=0 必须包含 2 个真实兄弟哈希: hLeaf[1] 与 hLeaf[2]!
            DEXPECT(mt3.capturedCont.GetSize() == 32u + 1u + 64u);
            if (mt3.capturedCont.GetSize() == 97u)
            {
                DEXPECT(DStdLib::memcmp(mt3.capturedCont.GetBuf(), hLeaf[0], 32) == 0);
                DEXPECT(mt3.capturedCont.GetBuf()[32] == 2u);
                DEXPECT(DStdLib::memcmp(mt3.capturedCont.GetBuf() + 33, hLeaf[1], 32) == 0);
                DEXPECT(DStdLib::memcmp(mt3.capturedCont.GetBuf() + 65, hLeaf[2], 32) == 0);
            }

            // 64 位 leafIdx = 0x100000000ULL (防 64->32 截断为 0) 必须被拒绝!
            _MockLedgerMerkleProofTransport mtBad;
            mtBad.sendBad64Idx = true;
            DEXPECT(!DBtcHwi::RegisterLedgerMultisigWallet(
                &mtBad, lDev3, "Vault2of3", "wsh(sortedmulti(2,@0/**,@1/**,@2/**))", k3, 3, wid3, hmac3, &l3Err));
        }
    }

    // ---- [WB-45b] BIP-352 Silent Payments 闭环花费 (DeriveSpendKey + BuildAndSignSilentPaymentSpend + 验签 + 门禁) ----
    {
        DByte recvSeed64[64];
        for (DInt32 i = 0; i < 64; ++i)
            recvSeed64[i] = (DByte)(0x1A + i);

        DBtcSilentPaymentIdentity spId;
        DEXPECT(DBtcPrivacy::DeriveSilentPaymentIdentity(recvSeed64, 0u, DBTC_NET_MAINNET, spId));
        DEXPECT(spId.spAddress.StartsWith("sp1q"));

        // 付款方构造 1 个输入并向 sp1q... 生成一次性 Taproot 输出
        DByte senderSk[1][32];
        for (DInt32 i = 0; i < 32; ++i)
            senderSk[0][i] = (DByte)(0x31 + i);
        DByte senderPub64[64], senderPub33[1][33];
        DEXPECT(DECP256K1::DerivePublicKey(senderSk[0], senderPub64));
        DECP256K1::CompressPubKey(senderPub64, senderPub33[0]);
        DBtcUtxo senderIn[1];
        for (DInt32 i = 0; i < 32; ++i)
            senderIn[0].txid[i] = (DByte)(0xA0 + i);
        senderIn[0].vout = 2u;
        senderIn[0].valueSats = 200000ULL;

        DBtcSilentPaymentOutput spOut;
        DEXPECT(DBtcPrivacy::CreateSilentPaymentOutput(senderSk, senderIn, NULL, 1, spId.spAddress.GetStr(), 0u,
                                                       DBTC_NET_MAINNET, spOut));
        DEXPECT(spOut.taprootAddress.StartsWith("bc1p"));

        // 收款方仅凭 b_scan 扫描命中并恢复 tweakScalar
        DByte scannedTweak[1][32];
        DUInt32 matchedK = 99u;
        DEXPECT(DBtcPrivacy::ScanSilentPaymentOutput(spId.scanPrivKey, spId.spendPubKey, senderPub33, senderIn, 1,
                                                     spOut.outputXOnly, 8u, scannedTweak[0], &matchedK));
        DEXPECT(matchedK == 0u);
        DEXPECT(DStdLib::memcmp(scannedTweak[0], spOut.tweakScalar, 32) == 0);

        // 收款方派生花费私钥并直接签名花费该静默 UTXO
        DByte spendSk[32], spendXOnly[32];
        DEXPECT(DBtcPrivacy::DeriveSilentPaymentSpendKey(recvSeed64, 0u, DBTC_NET_MAINNET, scannedTweak[0], spendSk,
                                                         spendXOnly));
        DEXPECT(DStdLib::memcmp(spendXOnly, spOut.outputXOnly, 32) == 0);
        DSecureZero(spendSk, sizeof(spendSk));

        DBtcUtxo spUtxo;
        for (DInt32 i = 0; i < 32; ++i)
            spUtxo.txid[i] = (DByte)(0x55 + i);
        spUtxo.vout = 0u;
        spUtxo.valueSats = 150000ULL;
        const char* dstAddr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        DBtcSignedTx* spSigned = ::new (DNewNothrow) DBtcSignedTx();
        DEXPECT(spSigned != NULL);
        if (spSigned)
        {
            DEXPECT(DBtcPrivacy::BuildAndSignSilentPaymentSpend(recvSeed64, 0u, DBTC_NET_MAINNET, &spUtxo, scannedTweak,
                                                                1, dstAddr, 0ULL, NULL, 500ULL, 0u, *spSigned));
            DEXPECT(spSigned->ok && spSigned->rawLen > 100 && spSigned->totalOutSats == 149500ULL &&
                    spSigned->feeSats == 500ULL);
            // 用独立 BIP-341/340 Taproot 验签器校验签名完全合法!
            DBtcUtxo chkIn[2];
            DBtcOutput chkOut[2];
            DInt32 chkInN = 0, chkOutN = 0;
            DByte chkTxid[32];
            DUInt64 prevVals[1] = { spUtxo.valueSats };
            DEXPECT(DBtcTx::InspectSignedTaproot(spSigned->rawBytes, spSigned->rawLen, spOut.outputXOnly, chkIn, 2,
                                                 chkInN, chkOut, 2, chkOutN, chkTxid, NULL, prevVals));
            DEXPECT(chkInN == 1 && chkOutN == 1 && chkOut[0].valueSats == 149500ULL);

            // 部分花费产生非粉尘找零但未给找零地址必须 fail-closed (防止烧毁找零为矿工费!)
            DBtcSignedTx* spBadChg = ::new (DNewNothrow) DBtcSignedTx();
            DEXPECT(spBadChg != NULL);
            if (spBadChg)
            {
                DEXPECT(!DBtcPrivacy::BuildAndSignSilentPaymentSpend(recvSeed64, 0u, DBTC_NET_MAINNET, &spUtxo,
                                                                     scannedTweak, 1, dstAddr, 50000ULL, NULL, 500ULL,
                                                                     0u, *spBadChg));
                // 提供合法找零地址后成功生成 2 输出交易
                DEXPECT(DBtcPrivacy::BuildAndSignSilentPaymentSpend(recvSeed64, 0u, DBTC_NET_MAINNET, &spUtxo,
                                                                    scannedTweak, 1, dstAddr, 50000ULL, dstAddr, 500ULL,
                                                                    0u, *spBadChg));
                DEXPECT(spBadChg->ok && spBadChg->finalOutputCount == 2 && spBadChg->changeSats == 99500ULL);
                delete spBadChg;
            }
            delete spSigned;
        }
        DSecureZero(senderSk, sizeof(senderSk));
        DSecureZero(scannedTweak, sizeof(scannedTweak));
        DSecureZero(recvSeed64, sizeof(recvSeed64));
        spId.WipeSecrets();
    }

    // ---- [WB-45c] Neutrino P2P getdata (MSG_WITNESS_BLOCK) 与原始区块 PoW/Merkle 验真 + UTXO/花费提取 ----
    {
        DByte reqH[1][32];
        for (DInt32 i = 0; i < 32; ++i)
            reqH[0][i] = (DByte)(0x10 + i);
        DBuffer gdPay;
        DEXPECT(DBtcP2p::BuildGetDataPayload(DBTC_P2P_INV_WITNESS_BLOCK, reqH, 1, gdPay));
        DEXPECT(gdPay.GetSize() == 37u && gdPay.GetBuf()[0] == 1u && gdPay.GetBuf()[1] == 0x02u &&
                gdPay.GetBuf()[4] == 0x40u && gdPay.GetBuf()[5] == reqH[0][31]);

        // 构造真实可验真 Regtest 区块: 1 笔 Coinbase(付款到监听脚本) + 1 笔 SegWit 交易(花费该 Coinbase 输出并转回另一监听脚本)
        DByte skA[32];
        for (DInt32 i = 0; i < 32; ++i)
            skA[i] = (DByte)(0x41 + i);
        DByte h160A[20];
        DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(skA, h160A, NULL));
        const DStringA regAddrA = DBtcAddress::ToBech32P2WPKHNet(h160A, DBTC_NET_REGTEST);
        DBtcAddrInfo aiA;
        DEXPECT(DBtcAddress::ParseAddress(regAddrA.GetStr(), aiA));
        DBuffer watchArr[1];
        DEXPECT(watchArr[0].Append(aiA.scriptPubKey, (DUInt32)aiA.scriptPubKeyLen));

        // Tx0: 最小合法非 SegWit Coinbase 交易, 支付 500000 sats 给 watchArr[0]
        DBuffer tx0;
        const DByte v2[4] = { 2, 0, 0, 0 };
        const DByte z32[32] = { 0 };
        const DByte f4[4] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu };
        const DByte cbSig[4] = { 3, 1, 1, 0 };
        DByte val500k[8] = { 0 };
        DUInt64 v500 = 500000ULL;
        for (DInt32 k = 0; k < 8; ++k)
            val500k[k] = (DByte)((v500 >> (k * 8)) & 0xFFu);
        const DByte one = 1u, zero4[4] = { 0, 0, 0, 0 };
        const DByte spkLenB = (DByte)aiA.scriptPubKeyLen;
        DEXPECT(tx0.Append(v2, 4u) && tx0.Append(&one, 1u) && tx0.Append(z32, 32u) && tx0.Append(f4, 4u) &&
                tx0.Append(cbSig, 4u) && tx0.Append(f4, 4u) && tx0.Append(&one, 1u) && tx0.Append(val500k, 8u) &&
                tx0.Append(&spkLenB, 1u) && tx0.Append(aiA.scriptPubKey, (DUInt32)aiA.scriptPubKeyLen) &&
                tx0.Append(zero4, 4u));
        DByte tx0IdLe[32], tx0IdBe[32];
        DBtcTx::Hash256(tx0.GetBuf(), (DInt32)tx0.GetSize(), tx0IdLe);
        for (DInt32 b = 0; b < 32; ++b)
            tx0IdBe[b] = tx0IdLe[31 - b];

        // Tx1: 真实 SegWit v0 P2WPKH 交易, 花费 Tx0:0 并将 499000 sats 再次付给 regAddrA (测试块内同块花费检测!)
        DBtcUtxo u0;
        DStdLib::memcpy(u0.txid, tx0IdBe, 32);
        u0.vout = 0u;
        u0.valueSats = 500000ULL;
        DBtcOutput o1;
        o1.address = regAddrA;
        o1.valueSats = 499000ULL;
        DBtcSignedTx* tx1Signed = ::new (DNewNothrow) DBtcSignedTx();
        DEXPECT(tx1Signed != NULL && DBtcTx::BuildAndSignP2WPKH(skA, &u0, 1, &o1, 1, *tx1Signed));
        DSecureZero(skA, sizeof(skA));

        DByte tx1IdLe[32];
        for (DInt32 b = 0; b < 32; ++b)
            tx1IdLe[b] = tx1Signed->txid[31 - b];

        // 计算精确 2-tx Merkle Root (wire LE)
        DByte mPair[64], merkleLe[32];
        DStdLib::memcpy(mPair, tx0IdLe, 32);
        DStdLib::memcpy(mPair + 32, tx1IdLe, 32);
        DBtcTx::Hash256(mPair, 64, merkleLe);

        // 构造 Regtest 80B 区块头 (nBits = 0x207fffff 极易出块, 循环 nonce 几步即可满足真实 PoW!)
        DByte hdr80[80];
        DStdLib::memset(hdr80, 0, sizeof(hdr80));
        hdr80[0] = 1u;  // version
        DStdLib::memcpy(hdr80 + 36, merkleLe, 32);
        hdr80[68] = 0x00u;
        hdr80[69] = 0x10u;
        hdr80[70] = 0x20u;
        hdr80[71] = 0x67u;  // timestamp
        hdr80[72] = 0xFFu;
        hdr80[73] = 0xFFu;
        hdr80[74] = 0x7Fu;
        hdr80[75] = 0x20u;  // nBits = 0x207fffff (Regtest)
        DBtcBlockHeaderInfo minedHdr;
        DBool minedOk = false;
        for (DUInt32 nonce = 0; nonce < 1024u; ++nonce)
        {
            hdr80[76] = (DByte)(nonce & 0xFFu);
            hdr80[77] = (DByte)((nonce >> 8) & 0xFFu);
            hdr80[78] = (DByte)((nonce >> 16) & 0xFFu);
            hdr80[79] = (DByte)((nonce >> 24) & 0xFFu);
            if (DBtcSpv::VerifyHeader80(hdr80, minedHdr, NULL, DBTC_NET_REGTEST) && minedHdr.powValid)
            {
                minedOk = true;
                break;
            }
        }
        DEXPECT(minedOk);

        DByte blkHashLe[32], blkHashBe[32];
        DBtcTx::Hash256(hdr80, 80, blkHashLe);
        for (DInt32 b = 0; b < 32; ++b)
            blkHashBe[b] = blkHashLe[31 - b];

        DBuffer rawBlock;
        const DByte two = 2u;
        DEXPECT(rawBlock.Append(hdr80, 80u) && rawBlock.Append(&two, 1u) &&
                rawBlock.Append(tx0.GetBuf(), tx0.GetSize()) &&
                rawBlock.Append(tx1Signed->rawBytes, (DUInt32)tx1Signed->rawLen));

        DBtcP2pBlockParseResult* bRes = ::new (DNewNothrow) DBtcP2pBlockParseResult();
        DEXPECT(bRes != NULL);
        if (bRes)
        {
            DEXPECT(DBtcP2p::ParseBlockAndExtractWalletUtxos(rawBlock.GetBuf(), (DInt32)rawBlock.GetSize(),
                                                             DBTC_NET_REGTEST, blkHashBe, watchArr, 1, NULL, 0, *bRes));
            DEXPECT(bRes->ok && bRes->blocksFetched == 1 && bRes->txCount == 2 && bRes->utxoCount == 2 &&
                    bRes->spentCount == 1 && bRes->totalReceivedSats == 999000ULL);
            DEXPECT(bRes->spents[0].prevVout == 0u && bRes->spents[0].spendingTxidHex == tx1Signed->txidHex);

            // 篡改区块内交易 1 字节 -> Merkle Root 校验必须 fail-closed 拒收!
            DBuffer tampered = rawBlock;
            tampered.GetBuf()[80 + 1 + 4 + 1 + 36] ^= 0x01u;
            DBtcP2pBlockParseResult* bBad = ::new (DNewNothrow) DBtcP2pBlockParseResult();
            DEXPECT(bBad != NULL);
            if (bBad)
            {
                DEXPECT(!DBtcP2p::ParseBlockAndExtractWalletUtxos(tampered.GetBuf(), (DInt32)tampered.GetSize(),
                                                                  DBTC_NET_REGTEST, blkHashBe, watchArr, 1, NULL, 0,
                                                                  *bBad));
                delete bBad;
            }
            delete bRes;
        }
        delete tx1Signed;
    }

    // ---- [WB-46] P2WSH Miniscript AST 自动最小见证满足器与 BIP-143 离线签名 (遗产继承 / 降级多签 / 哈希锁) ----
    {
        DByte skOwn[32], skHeir[32], sk3[32];
        for (DInt32 i = 0; i < 32; ++i)
        {
            skOwn[i] = (DByte)(0x11 + i);
            skHeir[i] = (DByte)(0x22 + i);
            sk3[i] = (DByte)(0x33 + i);
        }
        DByte p64[64], pubOwn33[33], pubHeir33[33], pub33_3[33];
        DEXPECT(DECP256K1::DerivePublicKey(skOwn, p64));
        DECP256K1::CompressPubKey(p64, pubOwn33);
        DEXPECT(DECP256K1::DerivePublicKey(skHeir, p64));
        DECP256K1::CompressPubKey(p64, pubHeir33);
        DEXPECT(DECP256K1::DerivePublicKey(sk3, p64));
        DECP256K1::CompressPubKey(p64, pub33_3);

        auto toHex33 = [](const DByte b[33]) -> DStringA
        {
            static const char kH[] = "0123456789abcdef";
            DStringA s;
            for (DInt32 i = 0; i < 33; ++i)
            {
                char p[3] = { kH[(b[i] >> 4) & 0xF], kH[b[i] & 0xF], 0 };
                s.Append(p);
            }
            return s;
        };
        const DStringA ownHex = toHex33(pubOwn33);
        const DStringA heirHex = toHex33(pubHeir33);
        const DStringA k3Hex = toHex33(pub33_3);

        // 1) 遗产继承策略: or_d(pk(owner),and_v(v:pk(heir),older(52560)))
        const DStringA inhExpr = DBtcMiniscript::BuildInheritancePolicy(ownHex.GetStr(), heirHex.GetStr(), 52560u);
        DBtcUtxo msUtxo;
        for (DInt32 i = 0; i < 32; ++i)
            msUtxo.txid[i] = (DByte)(0x70 + i);
        msUtxo.vout = 1u;
        msUtxo.valueSats = 120000ULL;
        const char* dstMain = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

        DBtcSignedTx* msTx = ::new (DNewNothrow) DBtcSignedTx();
        DEXPECT(msTx != NULL);
        if (msTx)
        {
            DByte onlyOwn[1][32], onlyHeir[1][32];
            DStdLib::memcpy(onlyOwn[0], skOwn, 32);
            DStdLib::memcpy(onlyHeir[0], skHeir, 32);

            // Owner 主密钥即时花费 (nSequence = 0xFFFFFFFD) -> 应产出 2 项见证 [sig(owner), witnessScript]
            DStringA witSum;
            DEXPECT(DBtcMiniscript::BuildAndSignP2wshSpend(inhExpr.GetStr(), DBTC_NET_MAINNET, msUtxo, dstMain, 600ULL,
                                                           0xFFFFFFFDu, 0u, onlyOwn, 1, NULL, 0, *msTx, &witSum));
            DEXPECT(msTx->ok && msTx->totalOutSats == 119400ULL);
            DBtcDecodedTx* decOwn = ::new (DNewNothrow) DBtcDecodedTx();
            DEXPECT(decOwn != NULL && DBtcInspector::DecodeRawTx(msTx->rawBytes, msTx->rawLen, false, *decOwn, NULL) &&
                    decOwn->inputs[0].witnessCount == 2);
            delete decOwn;

            // Heir 继承人密钥但 nSequence=0xFFFFFFFD (未启用 BIP-68 相对时间锁) -> 必须 fail-closed 拒签!
            DEXPECT(!DBtcMiniscript::BuildAndSignP2wshSpend(inhExpr.GetStr(), DBTC_NET_MAINNET, msUtxo, dstMain, 600ULL,
                                                            0xFFFFFFFDu, 0u, onlyHeir, 1, NULL, 0, *msTx));

            // Heir 继承人密钥且 nSequence=52560 (满足 older(52560)) -> 产出 3 项见证 [sig(heir), "", witnessScript]!
            DEXPECT(DBtcMiniscript::BuildAndSignP2wshSpend(inhExpr.GetStr(), DBTC_NET_MAINNET, msUtxo, dstMain, 600ULL,
                                                           52560u, 0u, onlyHeir, 1, NULL, 0, *msTx));
            DBtcDecodedTx* decHeir = ::new (DNewNothrow) DBtcDecodedTx();
            DEXPECT(decHeir != NULL &&
                    DBtcInspector::DecodeRawTx(msTx->rawBytes, msTx->rawLen, false, *decHeir, NULL) &&
                    decHeir->inputs[0].witnessCount == 3 && decHeir->inputs[0].witnessItems[1].byteLen == 0);
            delete decHeir;

            // 2) 2-of-3 降级 1-of-3 定时容灾多签: or_i(multi(2,...),and_v(v:multi(1,...),older(52560)))
            const DStringA degExpr = DBtcMiniscript::BuildDegradingMultisigPolicy(ownHex.GetStr(), heirHex.GetStr(),
                                                                                  k3Hex.GetStr(), 52560u, false);
            DByte twoKeys[2][32];
            DStdLib::memcpy(twoKeys[0], skOwn, 32);
            DStdLib::memcpy(twoKeys[1], sk3, 32);
            DEXPECT(DBtcMiniscript::BuildAndSignP2wshSpend(degExpr.GetStr(), DBTC_NET_MAINNET, msUtxo, dstMain, 800ULL,
                                                           0xFFFFFFFDu, 0u, twoKeys, 2, NULL, 0, *msTx));
            DBtcDecodedTx* decDeg2 = ::new (DNewNothrow) DBtcDecodedTx();
            // 2-of-3 分支: ["", sig1, sig3, 0x01, witnessScript] = 5 项见证
            DEXPECT(decDeg2 != NULL &&
                    DBtcInspector::DecodeRawTx(msTx->rawBytes, msTx->rawLen, false, *decDeg2, NULL) &&
                    decDeg2->inputs[0].witnessCount == 5 && decDeg2->inputs[0].witnessItems[3].hexPreview == "01");
            delete decDeg2;

            // 仅 1 把密钥 + older(52560) 降级恢复分支: ["", sigHeir, "", witnessScript] = 4 项见证
            DEXPECT(DBtcMiniscript::BuildAndSignP2wshSpend(degExpr.GetStr(), DBTC_NET_MAINNET, msUtxo, dstMain, 800ULL,
                                                           52560u, 0u, onlyHeir, 1, NULL, 0, *msTx));
            DBtcDecodedTx* decDeg1 = ::new (DNewNothrow) DBtcDecodedTx();
            DEXPECT(decDeg1 != NULL &&
                    DBtcInspector::DecodeRawTx(msTx->rawBytes, msTx->rawLen, false, *decDeg1, NULL) &&
                    decDeg1->inputs[0].witnessCount == 4 && decDeg1->inputs[0].witnessItems[2].byteLen == 0);
            delete decDeg1;

            // 3) 哈希时间锁策略: and_v(v:pk(owner),sha256(H))
            DByte pre[1][32], preHash[32];
            for (DInt32 i = 0; i < 32; ++i)
                pre[0][i] = (DByte)(0x90 + i);
            DDigest::SHA256Span(pre[0], 32u, preHash);
            static const char kH[] = "0123456789abcdef";
            DStringA hHex;
            for (DInt32 i = 0; i < 32; ++i)
            {
                char p[3] = { kH[(preHash[i] >> 4) & 0xF], kH[preHash[i] & 0xF], 0 };
                hHex.Append(p);
            }
            DStringA htlcExpr("and_v(v:pk(");
            htlcExpr.Append(ownHex);
            htlcExpr.Append("),sha256(");
            htlcExpr.Append(hHex);
            htlcExpr.Append("))");
            DEXPECT(!DBtcMiniscript::BuildAndSignP2wshSpend(htlcExpr.GetStr(), DBTC_NET_MAINNET, msUtxo, dstMain,
                                                            600ULL, 0xFFFFFFFDu, 0u, onlyOwn, 1, NULL, 0, *msTx));
            DEXPECT(DBtcMiniscript::BuildAndSignP2wshSpend(htlcExpr.GetStr(), DBTC_NET_MAINNET, msUtxo, dstMain, 600ULL,
                                                           0xFFFFFFFDu, 0u, onlyOwn, 1, pre, 1, *msTx));
            DSecureZero(onlyOwn, sizeof(onlyOwn));
            DSecureZero(onlyHeir, sizeof(onlyHeir));
            DSecureZero(twoKeys, sizeof(twoKeys));
            DSecureZero(pre, sizeof(pre));
            delete msTx;
        }
        DSecureZero(skOwn, sizeof(skOwn));
        DSecureZero(skHeir, sizeof(skHeir));
        DSecureZero(sk3, sizeof(sk3));
    }

    // ---- [WB-47] 4类默认地址持久化 (Legacy/Nested) + Ledger HMAC 持久化 + 平台 USB HID 路径白名单 ----
    {
        WBMnemonicDraftInfo dInfo;
        DStringA dMnem;
        DEXPECT(WBStore::CreateMnemonicDraft(12, 0, "", dInfo, dMnem));
        DStringA nMain, nTest, lMain, lTest;
        DEXPECT(WBStore::DeriveBtcNestedLegacyPreview(dMnem.GetStr(), "", 0, nMain, nTest, lMain, lTest));
        DEXPECT(nMain.StartsWith("3") && nTest.StartsWith("2") && lMain.StartsWith("1") &&
                (lTest.StartsWith("m") || lTest.StartsWith("n")));

        // 切分助记词提取校验词并以 Legacy (kind=2) 保存
        DStringA wList[12];
        DInt32 wCnt = 0;
        DCStr mp = dMnem.GetStr();
        while (*mp && wCnt < 12)
        {
            while (*mp == ' ')
                ++mp;
            DCStr st = mp;
            while (*mp && *mp != ' ')
                ++mp;
            if (mp > st) wList[wCnt++] = DStringA(st, (DInt32)(mp - st));
        }
        dMnem.Zero();
        dMnem.Empty();
        DStringA ans[kWBMnemonicQuizCount];
        for (DInt32 i = 0; i < kWBMnemonicQuizCount; ++i)
            ans[i] = wList[dInfo.challengeIndices[i] - 1];
        if (DSecretStore::IsAvailable())
        {
            WBWallet savedLegacy;
            DBool secOk = false;
            const DStringA legId =
                WBStore::SaveWalletFromDraft(dInfo.draftId, "LegacyPrefWallet", 0, "", dInfo.challengeIndices, ans,
                                             kWBMnemonicQuizCount, &savedLegacy, &secOk, NULL, false, 2);
            DEXPECT(!legId.IsEmpty() && secOk && savedLegacy.btcDefaultAddrKind == 2 && !savedLegacy.btcPreferTaproot);

            WBStore::Reload();
            WBWallet reloaded;
            DEXPECT(WBStore::GetById(legId, &reloaded) && reloaded.btcDefaultAddrKind == 2 &&
                    !reloaded.btcPreferTaproot);

            DEXPECT(WBStore::SetWalletDefaultAddrKind(legId, 3));
            const char* fakeWid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            const char* fakeHmac = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
            DEXPECT(WBStore::SaveWalletLedgerHmac(legId, fakeWid, fakeHmac));
            WBStore::Reload();
            DEXPECT(WBStore::GetById(legId, &reloaded) && reloaded.btcDefaultAddrKind == 3 &&
                    reloaded.btcLedgerWalletIdHex == fakeWid && reloaded.btcLedgerHmacHex == fakeHmac);
            DEXPECT(WBStore::Remove(legId));
        }
        else
        {
            WBStore::DiscardMnemonicDraft(dInfo.draftId);
            // Headless CI without OS keyring: verify defaultAddrKind & Ledger HMAC persistence on a Watch-Only wallet
            WBWallet wo;
            wo.name = "HeadlessAddrPrefWatchOnly";
            wo.btcIsWatchOnly = true;
            wo.btcDefaultAddrKind = 2;
            wo.btcPreferTaproot = false;
            wo.btcAddress = lMain;
            const DStringA woId = WBStore::Upsert(wo, "", NULL);
            DEXPECT(!woId.IsEmpty());
            WBStore::Reload();
            WBWallet woRel;
            DEXPECT(WBStore::GetById(woId, &woRel) && woRel.btcDefaultAddrKind == 2 && !woRel.btcPreferTaproot);
            DEXPECT(WBStore::SetWalletDefaultAddrKind(woId, 3));
            const char* fakeWid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            const char* fakeHmac = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
            DEXPECT(WBStore::SaveWalletLedgerHmac(woId, fakeWid, fakeHmac));
            WBStore::Reload();
            DEXPECT(WBStore::GetById(woId, &woRel) && woRel.btcDefaultAddrKind == 3 &&
                    woRel.btcLedgerWalletIdHex == fakeWid && woRel.btcLedgerHmacHex == fakeHmac);
            DEXPECT(WBStore::Remove(woId));
        }

#if defined(_WIN32) || defined(__APPLE__) || defined(__linux__)
        IDBtcHidTransport* platTr = WBGetPlatformHidTransport();
        DEXPECT(platTr != NULL);
        if (platTr)
        {
            // 非法/穿越路径必须被 HID 路径白名单拦截
            DEXPECT(platTr->Open("/etc/passwd") == NULL);
            DEXPECT(platTr->Open("/dev/hidraw0/../sda") == NULL);
            DEXPECT(platTr->Open("C:\\Windows\\System32\\cmd.exe") == NULL);
        }
#endif
    }

    // ---- [WB-48] Electrum / 原始交易离线历史余额曲线重建 (ReconstructHistoryDeltasFromRawTxs) ----
    {
        DByte skW[32];
        for (DInt32 i = 0; i < 32; ++i)
            skW[i] = (DByte)(0x61 + i);
        DByte h160W[20];
        DEXPECT(DBtcAddress::PubKeyHashFromPrivateKey(skW, h160W, NULL));
        const DStringA addrW = DBtcAddress::ToBech32P2WPKH(h160W, false);
        DBtcAddrInfo aiW;
        DEXPECT(DBtcAddress::ParseAddress(addrW.GetStr(), aiW));
        DBuffer wScripts[1];
        DEXPECT(wScripts[0].Append(aiW.scriptPubKey, (DUInt32)aiW.scriptPubKeyLen));

        // TxA: 外部资金入账 100,000 sats 到 addrW
        DBtcUtxo extIn;
        for (DInt32 i = 0; i < 32; ++i)
            extIn.txid[i] = (DByte)(0xB1 + i);
        extIn.vout = 0u;
        extIn.valueSats = 101000ULL;
        DByte skExt[32];
        for (DInt32 i = 0; i < 32; ++i)
            skExt[i] = (DByte)(0x71 + i);
        DBtcOutput outA;
        outA.address = addrW;
        outA.valueSats = 100000ULL;
        DBtcSignedTx* txA = ::new (DNewNothrow) DBtcSignedTx();
        DEXPECT(txA != NULL && DBtcTx::BuildAndSignP2WPKH(skExt, &extIn, 1, &outA, 1, *txA));
        DSecureZero(skExt, sizeof(skExt));

        // TxB: 花费 TxA:0, 付给外部地址 69,000 sats + 找零 30,000 sats 回 addrW (净变动 = -70,000 sats)
        DBtcUtxo wIn;
        DStdLib::memcpy(wIn.txid, txA->txid, 32);
        wIn.vout = 0u;
        wIn.valueSats = 100000ULL;
        DBtcOutput outB[2];
        outB[0].address = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        outB[0].valueSats = 69000ULL;
        outB[1].address = addrW;
        outB[1].valueSats = 30000ULL;
        DBtcSignedTx* txB = ::new (DNewNothrow) DBtcSignedTx();
        DEXPECT(txB != NULL && DBtcTx::BuildAndSignP2WPKH(skW, &wIn, 1, outB, 2, *txB));
        DSecureZero(skW, sizeof(skW));

        auto bytesToHex = [](const DByte* b, DInt32 n) -> DStringA
        {
            static const char kH[] = "0123456789abcdef";
            DStringA s;
            for (DInt32 i = 0; i < n; ++i)
            {
                char p[3] = { kH[(b[i] >> 4) & 0xF], kH[b[i] & 0xF], 0 };
                s.Append(p);
            }
            return s;
        };
        DStringA rawHexes[2] = { bytesToHex(txA->rawBytes, txA->rawLen), bytesToHex(txB->rawBytes, txB->rawLen) };
        DInt64 heights[2] = { 850000LL, 850010LL };
        DUInt64 times[2] = { 1720000000ULL, 1720006000ULL };
        DBtcHistoryEntry histOut[4];
        DInt32 hCnt = 0;
        DEXPECT(DBtcBackend::ReconstructHistoryDeltasFromRawTxs(rawHexes, heights, times, 2, wScripts, 1, histOut, 4,
                                                                hCnt));
        DEXPECT(hCnt == 2 && histOut[0].netDeltaSats == 100000LL && histOut[1].netDeltaSats == -70000LL);

        DBtcBalanceTimelinePoint pts[4];
        DInt32 ptCnt = 0;
        DEXPECT(DBtcBackend::BuildBalanceTimelineFromHistory(histOut, hCnt, pts, 4, ptCnt));
        DEXPECT(ptCnt == 2 && pts[0].balanceSats == 100000ULL && pts[1].balanceSats == 30000ULL);
        delete txA;
        delete txB;
    }

    // ---- [WB-49] BIP-353 人类可读比特币地址 (user@domain.com) QNAME 构造 + DNSSEC AD=true 强制门禁 ----
    {
        DStringA normH, qname;
        DEXPECT(
            DBtcTools::BuildBip353QueryName("\xE2\x82\xBF"
                                            "Alice@Example.COM",
                                            normH, qname));
        DEXPECT(normH == "alice@example.com" && qname == "alice.user._bitcoin-payment.example.com");

        // 拦截本地域名 / IP 字面量 / 非法用户名
        DEXPECT(!DBtcTools::BuildBip353QueryName("alice@localhost", normH, qname));
        DEXPECT(!DBtcTools::BuildBip353QueryName("alice@127.0.0.1", normH, qname));
        DEXPECT(!DBtcTools::BuildBip353QueryName(".alice@example.com", normH, qname));
        DEXPECT(!DBtcTools::BuildBip353QueryName("noatsign.com", normH, qname));

        // 构造一个合法的 sp1q... 静默地址用于测试 BIP-353 多分片 TXT (bc1q + sp=sp1q + amount + label)
        DByte dummySeed[64];
        for (DInt32 i = 0; i < 64; ++i)
            dummySeed[i] = (DByte)(0x12 + i);
        DBtcSilentPaymentIdentity spDemo;
        DEXPECT(DBtcPrivacy::DeriveSilentPaymentIdentity(dummySeed, 0u, DBTC_NET_MAINNET, spDemo));
        DSecureZero(dummySeed, sizeof(dummySeed));

        DStringA dohOkJson(
            "{\"Status\":0,\"AD\":true,\"Answer\":[{\"type\":16,\"data\":\"\\\"bitcoin:"
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.01&label=Alice&sp=\\\" \\\"");
        dohOkJson.Append(spDemo.spAddress);
        dohOkJson.Append("\\\"\"}]}");
        DBtcBip353Result r353;
        DEXPECT(DBtcTools::ParseBip353DohJson(dohOkJson.GetStr(), "alice@example.com",
                                              "alice.user._bitcoin-payment.example.com", r353));
        DEXPECT(r353.ok && r353.dnssecValidated && r353.address == "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" &&
                r353.silentPaymentAddress == spDemo.spAddress && r353.hasAmount && r353.amountSats == 1000000ULL &&
                r353.label == "Alice");

        // DNSSEC 未验签 (AD=false) 必须 fail-closed 拒绝!
        const char* dohNoDnssec =
            "{\"Status\":0,\"AD\":false,\"Answer\":[{\"type\":16,\"data\":\"\\\"bitcoin:"
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\\\"\"}]}";
        DEXPECT(!DBtcTools::ParseBip353DohJson(dohNoDnssec, "alice@example.com",
                                               "alice.user._bitcoin-payment.example.com", r353));

        // 多条冲突 bitcoin: TXT 记录必须 fail-closed 拒绝!
        const char* dohDupTxt =
            "{\"Status\":0,\"AD\":true,\"Answer\":["
            "{\"type\":16,\"data\":\"\\\"bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\\\"\"},"
            "{\"type\":16,\"data\":\"\\\"bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\\\"\"}]}";
        DEXPECT(!DBtcTools::ParseBip353DohJson(dohDupTxt, "alice@example.com",
                                               "alice.user._bitcoin-payment.example.com", r353));
        spDemo.WipeSecrets();
    }

    // ---- [WB-50] Phase 4 Comprehensive Security & Regression Suite ----
    {
        // 50a. wallets.json v3 object-array persistence & legacy parallel-array migration
        DEXPECT(WBStore::Clear());
        WBWallet v3w;
        v3w.id = "v3-obj-wallet";
        v3w.name = "V3 Object Schema";
        v3w.btcAddress = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
        v3w.btcDefaultAddrKind = 1;
        v3w.btcPreferTaproot = true;
        DEXPECT(WBStore::Upsert(v3w, "") == v3w.id);
        DStringA savedV3Json = LPStore::ReadTextFile(WBStore::ConfigPath(), 256 * 1024);
        DEXPECT(DStdLib::strstr(savedV3Json.GetStr(), "\"configSchemaVersion\":3") != NULL);
        DEXPECT(DStdLib::strstr(savedV3Json.GetStr(), "\"wallets\":[{") != NULL);
        WBStore::Reload();
        WBWallet v3Loaded;
        DEXPECT(WBStore::GetById(v3w.id, &v3Loaded) && v3Loaded.name == "V3 Object Schema" &&
                v3Loaded.btcDefaultAddrKind == 1 && v3Loaded.btcPreferTaproot);

        // Write a legacy v2 parallel-array wallets.json and verify seamless reload + v3 upgrade on next save
        const char* legacyJson =
            "{\"lang\":\"en\",\"airGapMode\":true,"
            "\"ids\":[\"legacy-w1\"],\"names\":[\"Legacy Migrated\"],"
            "\"btcAddresses\":[\"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu\"],"
            "\"btcTaprootAddresses\":[\"bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr\"],"
            "\"accountIndices\":[2],\"btcReceiveIndices\":[4],\"btcChangeIndices\":[3],"
            "\"contactIds\":[\"leg-ct1\"],\"contactNames\":[\"Legacy Peer\"],"
            "\"contactFamilies\":[\"BTC\"],\"contactAddresses\":[\"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\"],"
            "\"contactNotes\":[\"Migrated\"]}";
        DEXPECT(LPStore::WriteTextAtomic(WBStore::ConfigPath(), DStringA(legacyJson)));
        WBStore::Reload();
        WBWallet legW;
        WBContact legC;
        DEXPECT(WBStore::GetById("legacy-w1", &legW) && legW.name == "Legacy Migrated" &&
                legW.accountIndex == 2 && legW.btcReceiveIndex == 4 && legW.btcChangeIndex == 3);
        DEXPECT(WBStore::IsAirGapMode() && WBStore::LangTag() == "en");
        DEXPECT(WBStore::ContactCount() == 1 && WBStore::GetContact(0, &legC) && legC.name == "Legacy Peer");
        DEXPECT(WBStore::SetAirGapMode(false));
        DStringA upgradedJson = LPStore::ReadTextFile(WBStore::ConfigPath(), 256 * 1024);
        DEXPECT(DStdLib::strstr(upgradedJson.GetStr(), "\"configSchemaVersion\":3") != NULL);
        DEXPECT(DStdLib::strstr(upgradedJson.GetStr(), "\"wallets\":[{") != NULL);
        DEXPECT(WBStore::Clear());

        // 50b. Uncompressed WIF (5...) P2PKH offline signing + inspection
        DByte uSk[32];
        DStdLib::memset(uSk, 0, sizeof(uSk));
        uSk[31] = 0x2A;
        DStringA uWif = DBtcTools::EncodeWif(uSk, false, false);
        DBtcWifInfo uInfo;
        DByte uParsedSk[32];
        DEXPECT(DBtcTools::InspectWifKey(uWif.GetStr(), DBTC_NET_MAINNET, uInfo, uParsedSk));
        DEXPECT(!uInfo.compressed && !uInfo.p2pkhAddress.IsEmpty() && uInfo.p2pkhAddress[0] == '1');
        DBtcUtxo uIn;
        DBtcTx::TxidFromHex("22334455667788990011aabbccddeeff22334455667788990011aabbccddeeff", uIn.txid);
        uIn.vout = 0;
        uIn.valueSats = 100000ULL;
        DBtcInputSpendKind uKind = DBTC_SPEND_P2PKH_UNCOMPRESSED;
        DBtcOutput uOut;
        uOut.address = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        uOut.valueSats = 98000ULL;
        DBtcSignedTx* uTx = ::new (DNewNothrow) DBtcSignedTx();
        DEXPECT(uTx != NULL && DBtcTx::BuildAndSignMultiKey(&uIn, &uKind, &uParsedSk, 1, &uOut, 1, 2u, 0u, *uTx));
        DBtcDecodedTx* uDec = ::new (DNewNothrow) DBtcDecodedTx();
        DEXPECT(uDec != NULL && DBtcInspector::DecodeRawTx(uTx->rawBytes, uTx->rawLen, false, *uDec, NULL));
        DEXPECT(uDec->ok && uDec->inputCount == 1 && uDec->outputCount == 1);
        delete uTx;
        delete uDec;
        DSecureZero(uSk, sizeof(uSk));
        DSecureZero(uParsedSk, sizeof(uParsedSk));
        uWif.Zero();

        // 50c. SSRF & Endpoint Guards (PayJoin & BIP-353 DoH)
        DEXPECT(DBtcPrivacy::IsSafePayJoinEndpoint("https://payjoin.example.com/pj"));
        DEXPECT(DBtcPrivacy::IsSafePayJoinEndpoint(
            "http://examplev3onionaddress1234567890abcdef234567890abcdef2345.onion/pj"));
        DEXPECT(!DBtcPrivacy::IsSafePayJoinEndpoint("http://payjoin.example.com/pj"));
        DEXPECT(!DBtcPrivacy::IsSafePayJoinEndpoint("https://127.0.0.1/pj"));
        DEXPECT(!DBtcPrivacy::IsSafePayJoinEndpoint("https://10.0.0.1/pj"));
        DEXPECT(!DBtcPrivacy::IsSafePayJoinEndpoint("https://172.16.0.1/pj"));
        DEXPECT(!DBtcPrivacy::IsSafePayJoinEndpoint("https://192.168.1.1/pj"));
        DEXPECT(!DBtcPrivacy::IsSafePayJoinEndpoint("https://169.254.169.254/latest/meta-data"));
        DEXPECT(!DBtcPrivacy::IsSafePayJoinEndpoint("https://[::1]/pj"));
        DEXPECT(!DBtcPrivacy::IsSafePayJoinEndpoint("https://[fe80::1]/pj"));
        DEXPECT(!DBtcPrivacy::IsSafePayJoinEndpoint("https://[fc00::1]/pj"));
        DEXPECT(!DBtcPrivacy::IsSafePayJoinEndpoint("https://[::ffff:127.0.0.1]/pj"));
        DEXPECT(!DBtcPrivacy::IsSafePayJoinEndpoint("https://localhost/pj"));
        DEXPECT(!DBtcPrivacy::IsSafePayJoinEndpoint("https://printer.local/pj"));

        DBtcBip353Result badDohRes;
        DStringA badDohErr;
        DEXPECT(!DBtcTools::ResolveBip353("alice@example.com", "http://dns.example.com/dns-query", "", 500u,
                                          badDohRes, &badDohErr));
        DEXPECT(!DBtcTools::ResolveBip353("alice@example.com", "https://127.0.0.1/dns-query", "", 500u,
                                          badDohRes, &badDohErr));
        DEXPECT(!DBtcTools::ResolveBip353("alice@example.com", "https://169.254.169.254/dns-query", "", 500u,
                                          badDohRes, &badDohErr));

        // 50d. Miniscript wallet health check (no false failure)
        DStringA msMnem;
        DEXPECT(WBStore::GenerateMnemonic(12, msMnem));
        DWeb3DerivedAccount msAcc;
        DEXPECT(DWeb3Engine::DeriveFromMnemonic(DWEB3_FAMILY_BTC, msMnem.GetStr(), "", 0u, msAcc));
        DByte msPub33[33];
        DByte msPub64[64];
        DEXPECT(DECP256K1::DerivePublicKey(msAcc.privateKey, msPub64));
        DEXPECT(DECP256K1::TryCompressPubKey(msPub64, msPub33));
        DStringA msPubHex;
        static const char kH50[] = "0123456789abcdef";
        for (DInt32 bi = 0; bi < 33; ++bi)
        {
            char h2[3] = { kH50[(msPub33[bi] >> 4) & 0xF], kH50[msPub33[bi] & 0xF], 0 };
            msPubHex.Append(h2);
        }
        DStringA msPol("pk(");
        msPol.Append(msPubHex);
        msPol.Append(")");
        WBWallet msW;
        DStringA msWid = WBStore::CreateBtcMiniscriptWallet("HealthCheck MS", false, msPol.GetStr(), "",
                                                            DBTC_NET_TESTNET3, &msW, NULL);
        DEXPECT(!msWid.IsEmpty() && msW.btcIsMiniscript);
        WBWalletHealthReport msRep;
        DEXPECT(WBStore::RunWalletHealthCheck(msWid, msRep, NULL));
        DEXPECT(msRep.ok && msRep.addressesMatched);
        DEXPECT(WBStore::Remove(msWid));
        DSecureZero(msAcc.privateKey, sizeof(msAcc.privateKey));

        // 50e..50h. Secret-backed regressions (require system credential store)
        if (DSecretStore::IsAvailable())
        {
            WBWallet srcW;
            srcW.name = "Phase4 Source HD";
            DStringA srcSec;
            DEXPECT(WBStore::PopulateDerivedAddresses(srcW, msMnem.GetStr(), "", &srcSec));
            DBool srcSecOk = false;
            DStringA srcId = WBStore::Upsert(srcW, srcSec, &srcSecOk);
            srcSec.Zero();
            DEXPECT(!srcId.IsEmpty() && srcSecOk);

            // Advance receive & change indices on source, then derive child account #1 -> must start at 0/0!
            DEXPECT(WBStore::AdvanceBtcReceiveIndex(srcId, NULL));
            DEXPECT(WBStore::AdvanceBtcReceiveIndex(srcId, NULL));
            DEXPECT(WBStore::AdvanceBtcChangeIndex(srcId, NULL));
            WBWallet childW;
            DStringA childId = WBStore::CreateDerivedAccountWallet(srcId, 1, "Child Acct 1", &childW, NULL);
            DEXPECT(!childId.IsEmpty() && childW.accountIndex == 1 && childW.btcReceiveIndex == 0 &&
                    childW.btcChangeIndex == 0);

            // Testnet BIP-137 & BIP-322 message signing + verification
            DWeb3DerivedAccount tbSeg, tbTap;
            DEXPECT(WBStore::DeriveBtcSlotNet(srcId, DBTC_SPEND_P2WPKH, 0u, 0u, DBTC_NET_TESTNET3, tbSeg, NULL, NULL));
            DEXPECT(WBStore::DeriveBtcSlotNet(srcId, DBTC_SPEND_P2TR, 0u, 0u, DBTC_NET_TESTNET3, tbTap, NULL, NULL));
            DStringA sig137, sig322;
            DEXPECT(WBStore::SignBtcMessageWithWallet(srcId, DBTC_SPEND_P2WPKH, 0u, 0u, false, "testnet-bip137-check",
                                                      sig137, NULL, DBTC_NET_TESTNET3));
            DEXPECT(DBtcTools::VerifyMessageBip137(tbSeg.address.GetStr(), "testnet-bip137-check", sig137.GetStr()));
            DEXPECT(WBStore::SignBtcMessageWithWallet(srcId, DBTC_SPEND_P2TR, 0u, 0u, true, "testnet-bip322-check",
                                                      sig322, NULL, DBTC_NET_TESTNET3));
            DEXPECT(
                DBtcTools::VerifyMessageBip322Simple(tbTap.address.GetStr(), "testnet-bip322-check", sig322.GetStr()));
            DSecureZero(tbSeg.privateKey, sizeof(tbSeg.privateKey));
            DSecureZero(tbTap.privateKey, sizeof(tbTap.privateKey));

            // Testnet MuSig2 nonce session + partial signing
            DByte mPubA[33], mPubB[33];
            DEXPECT(WBStore::DeriveWalletBtcPubKey33(srcId, DBTC_SPEND_P2TR, 0u, 0u, mPubA, NULL, true));
            DEXPECT(WBStore::DeriveWalletBtcPubKey33(childId, DBTC_SPEND_P2TR, 0u, 0u, mPubB, NULL, true));
            DByte mPubs[2][33];
            DStdLib::memcpy(mPubs[0], mPubA, 33);
            DStdLib::memcpy(mPubs[1], mPubB, 33);
            DBtcMusig2KeyAgg mAgg;
            DEXPECT(DBtcMusig2::AggregateKeys(mPubs, 2, true, mAgg));
            DEXPECT(DStdLib::strncmp(mAgg.taprootAddress.GetStr(), "tb1p", 4) == 0);
            DByte mMsg[32];
            DStdLib::memset(mMsg, 0x42, 32);
            DStringA sidA, sidB;
            DByte pNonceA[66], pNonceB[66], aggNonce[66], psigA[32], psigB[32], finalSig[64];
            DEXPECT(WBStore::CreateMusig2NonceSession(srcId, mMsg, sidA, pNonceA, NULL, DBTC_NET_TESTNET3, 0u, 0u));
            DEXPECT(WBStore::CreateMusig2NonceSession(childId, mMsg, sidB, pNonceB, NULL, DBTC_NET_TESTNET3, 0u, 0u));
            DByte pNonces[2][66];
            DStdLib::memcpy(pNonces[0], pNonceA, 66);
            DStdLib::memcpy(pNonces[1], pNonceB, 66);
            DEXPECT(DBtcMusig2::AggregateNonces(pNonces, 2, aggNonce));
            DEXPECT(WBStore::PartialSignMusig2Session(sidA, srcId, mAgg, aggNonce, mMsg, psigA, NULL,
                                                      DBTC_NET_TESTNET3, 0u, 0u));
            DEXPECT(WBStore::PartialSignMusig2Session(sidB, childId, mAgg, aggNonce, mMsg, psigB, NULL,
                                                      DBTC_NET_TESTNET3, 0u, 0u));
            DByte psigs[2][32];
            DStdLib::memcpy(psigs[0], psigA, 32);
            DStdLib::memcpy(psigs[1], psigB, 32);
            DEXPECT(DBtcMusig2::PartialSigAggregate(psigs, 2, mAgg, aggNonce, mMsg, finalSig));
            DEXPECT(DECP256K1::SchnorrVerify(mAgg.tweakedOutputXOnly, mMsg, finalSig));

            // Multisig .btcwitvault export -> Clear -> Import round-trip
            DBtcCosigner c1, c2;
            DEXPECT(WBStore::ExportWalletBtcXpub(srcId, true, c1, NULL, NULL));
            DEXPECT(WBStore::ExportWalletBtcXpub(childId, true, c2, NULL, NULL));
            DBtcMultisigPolicy mp;
            mp.threshold = 2;
            mp.total = 2;
            mp.isTestnet = true;
            mp.cosigners[0] = c1;
            mp.cosigners[1] = c2;
            DStringA msDesc = DBtcMultisig::FormatDescriptor(mp, true);
            WBWallet msVaultW;
            DStringA msVaultId = WBStore::CreateBtcMultisigWallet("Testnet 2-of-2", msDesc.GetStr(), srcId, "", 0, "",
                                                                  NULL, NULL, 0, &msVaultW, NULL, NULL, NULL);
            DEXPECT(!msVaultId.IsEmpty() && msVaultW.btcIsMultisig && msVaultW.btcMultisigTestnet);
            DStringA msVaultJson, msRestoredId;
            DEXPECT(WBStore::ExportWalletVault(msVaultId, "MultisigVault#2026", DWEB3_SCHEME_MLDSA65, NULL,
                                               msVaultJson, NULL, &fastOpts));
            DEXPECT(WBStore::Clear());
            DEXPECT(WBStore::ImportWalletVault(msVaultJson.GetStr(), "MultisigVault#2026", DStringA(), msRestoredId,
                                               NULL, NULL));
            WBWallet msRestored;
            DEXPECT(WBStore::GetById(msRestoredId, &msRestored));
            DEXPECT(msRestored.btcIsMultisig && msRestored.btcMultisigM == 2 && msRestored.btcMultisigN == 2 &&
                    msRestored.btcMultisigTestnet && msRestored.btcMultisigDescriptor == msDesc);

            // Vault lock security guards: locked state must block Remove, SetCustomRpc, SetProxyUrl, SetAirGapMode(false)
            DEXPECT(WBStore::SetAirGapMode(true));
            DWeb3LocalLockOpts fastLock50;
            fastLock50.argon2MemoryKiB = 16384u;
            fastLock50.argon2TimeCost = 1u;
            fastLock50.argon2Lanes = 1u;
            DEXPECT(WBStore::EnableLocalVaultLock("LockGuard!50", NULL, &fastLock50));
            WBStore::LockLocalVault();
            DEXPECT(WBStore::IsLocalVaultLocked());
            DEXPECT(!WBStore::Remove(msRestoredId));
            DEXPECT(!WBStore::SetCustomRpc("btc", "https://mempool.space/api"));
            DEXPECT(!WBStore::SetProxyUrl("socks5h://127.0.0.1:9050", NULL));
            DEXPECT(!WBStore::SetAirGapMode(false));
            DEXPECT(WBStore::UnlockLocalVault("LockGuard!50", NULL));
            DEXPECT(WBStore::SetAirGapMode(false));
            DEXPECT(WBStore::DisableLocalVaultLock("LockGuard!50", NULL));
        }
        msMnem.Zero();
        msMnem.Empty();
    }

    pq1.WipeSecrets();
    pq2.WipeSecrets();
    pqIdx1.WipeSecrets();
    DSecureZero(btc24.privateKey, sizeof(btc24.privateKey));
    DEXPECT(WBStore::Clear());
    DEXPECT(WBStore::GetProxyUrl().IsEmpty());
    DEXPECT(DWeb3Engine::GetDefaultProxy().IsEmpty());

    DEXPECT(LPSelfTest::EndSandbox());
    TestResult("BTCWitWallet_core_test");
    DStdLib::printf("BTCWitWallet_core_test: %d/%d assertions passed\n", DAtomLoad32(&test_pass),
                    DAtomLoad32(&test_count));
    return DAtomLoad32(&test_pass) == DAtomLoad32(&test_count) ? 0 : 1;
}
