// DOM event bindings & application bootstrap
function bindEvents() {
  document.querySelectorAll("[data-rz]").forEach(el => {
    el.addEventListener("mousedown", () => call("win.resize", { edge: el.getAttribute("data-rz") }));
  });
  const tb = document.getElementById("titlebar");
  tb.addEventListener("mousedown", e => {
    if (e.button !== 0 || (e.target.closest && e.target.closest(NO_DRAG_SEL))) return;
    call("win.drag", {});
  });
  tb.addEventListener("dblclick", e => {
    if (e.target.closest && e.target.closest(NO_DRAG_SEL)) return;
    call("win.max", {});
  });

  document.getElementById("btnNetMain").addEventListener("click", () => switchNetwork("btc"));
  document.getElementById("btnNetTest").addEventListener("click", () => switchNetwork(lastTestChainId || "btc-testnet"));
  document.getElementById("netSubSelect").addEventListener("change", e => {
    if (e.target.value) switchNetwork(e.target.value);
  });
  document.getElementById("btnWinMin").addEventListener("click", () => call("win.min"));
  document.getElementById("btnWinMax").addEventListener("click", () => call("win.max"));
  document.getElementById("btnWinClose").addEventListener("click", () => call("win.close"));
  document.getElementById("themeBtn").addEventListener("click", () => document.body.classList.toggle("light"));
  const langSel = document.getElementById("langSelect");
  if (langSel) {
    langSel.addEventListener("change", e => {
      applyLanguage(e.target.value, true);
      showToast("Language updated");
    });
  }
  document.getElementById("drawerToggleBtn").addEventListener("click", () => {
    setDrawerOpen(!document.getElementById("inspectorDrawer").classList.contains("open"));
  });
  document.getElementById("btnCloseDrawer").addEventListener("click", () => setDrawerOpen(false));
  document.getElementById("btnCopyRaw").addEventListener("click", () => copyText(document.getElementById("txOutput").textContent, "JSON"));

  document.getElementById("btnWelcomeCreate").addEventListener("click", () => openWalletModal("create"));
  document.getElementById("btnWelcomeMultisig").addEventListener("click", () => openWalletModal("multisig"));
  document.getElementById("btnWelcomeImport").addEventListener("click", () => openWalletModal("import"));
  document.getElementById("btnWelcomeWatchOnly").addEventListener("click", () => openWalletModal("watch"));
  document.getElementById("btnWelcomeVaultImport").addEventListener("click", () => {
    document.getElementById("welcomeVaultPass").value = "";
    openModal("vaultImportModal");
  });
  document.getElementById("btnWelcomeVaultImportGo").addEventListener("click", async () => {
    const pass = document.getElementById("welcomeVaultPass").value;
    if (!pass) { showToast("Enter the backup decryption passphrase"); return; }
    try {
      const r = await call("pqc.vaultImportFile", { passphrase: pass });
      document.getElementById("welcomeVaultPass").value = "";
      if (r && r.imported) {
        closeModal("vaultImportModal");
        activeWalletId = r.walletId || "";
        await refreshWallets();
        renderInspector("ok", `.btcwitvault signature verified & restored (${r.sigAlg})`, r);
        showToast("Wallet restored from .btcwitvault");
      }
    } catch (e) {
      showToast(e.message || "Failed to restore from .btcwitvault");
    }
  });
  document.getElementById("btnWelcomeAbout").addEventListener("click", showAboutModal);
  document.getElementById("btnSideAbout").addEventListener("click", showAboutModal);

  const openCrash = async () => { await checkCrashStatus(); openModal("crashModal"); };
  document.getElementById("btnOpenCrashBanner").addEventListener("click", openCrash);
  document.getElementById("btnWelcomeCrash").addEventListener("click", openCrash);
  document.getElementById("btnSideCrash").addEventListener("click", openCrash);
  document.getElementById("btnCopyCrashPath").addEventListener("click", () => copyText(document.getElementById("crashLogPathText").textContent, "Log Path"));
  document.getElementById("btnCopyCrashReport").addEventListener("click", () => copyText(document.getElementById("crashReportPre").textContent, "Crash Report"));
  document.getElementById("btnClearCrash").addEventListener("click", async () => {
    await call("app.crashClear");
    await checkCrashStatus();
    closeModal("crashModal");
    showToast("Crash records cleared");
  });

  document.getElementById("btnAddWallet").addEventListener("click", () => openWalletModal("create"));
  document.getElementById("tabModeCreate").addEventListener("click", () => setWalletModalMode("create"));
  document.getElementById("tabModeMultisig").addEventListener("click", () => setWalletModalMode("multisig"));
  document.getElementById("tabModeWatch").addEventListener("click", () => setWalletModalMode("watch"));
  document.getElementById("tabModeImport").addEventListener("click", () => setWalletModalMode("import"));
  document.querySelectorAll("[data-ms-preset]").forEach(btn => {
    btn.addEventListener("click", () => {
      const parts = String(btn.getAttribute("data-ms-preset") || "2:3").split(":");
      setMsPolicyPreset(parseInt(parts[0], 10) || 2, parseInt(parts[1], 10) || 3);
    });
  });
  document.getElementById("msThresholdInput").addEventListener("input", () => { updateMsPolicyUi(); scheduleMsPreview(220); });
  document.getElementById("msTotalInput").addEventListener("input", () => { updateMsPolicyUi(); scheduleMsPreview(220); });
  document.querySelectorAll("[data-ms-src]").forEach(btn => {
    btn.addEventListener("click", () => setMsKeySource(btn.getAttribute("data-ms-src")));
  });
  document.getElementById("msLocalWalletSelect").addEventListener("change", refreshMsLocalXpub);
  document.getElementById("btnMsCopyLocalXpub").addEventListener("click", () => {
    if (msLocalXpubInfo && msLocalXpubInfo.keyExpr) copyText(msLocalXpubInfo.keyExpr, "Local BIP-48 Key Expression");
    else showToast("Local extended public key is not ready yet");
  });
  document.getElementById("btnMsCopyLocalZpub").addEventListener("click", () => {
    if (msLocalXpubInfo && msLocalXpubInfo.zpub) copyText(msLocalXpubInfo.zpub, msLocalXpubInfo.isTestnet ? "Vpub" : "Zpub");
    else showToast("Local extended public key is not ready yet");
  });
  document.getElementById("msCosignerInput").addEventListener("input", () => scheduleMsPreview(260));
  document.getElementById("btnMsCopyDesc").addEventListener("click", () => {
    if (msPreviewData && msPreviewData.descriptor) copyText(msPreviewData.descriptor, "Multisig Output Descriptor");
  });
  document.getElementById("btnCopyHeroDescriptor").addEventListener("click", () => {
    const w = getActiveWallet();
    if (w && w.btcMultisigDescriptor) copyText(w.btcMultisigDescriptor, "Multisig Output Descriptor");
    else if (w && w.btcSingleDescriptor) copyText(w.btcSingleDescriptor, "Watch-Only BIP-380 Descriptor");
  });
  document.getElementById("btnMsSyncNet").addEventListener("click", () => {
    const w = getActiveWallet();
    if (w && w.btcIsMultisig) switchNetwork(w.btcMultisigTestnet ? "btc-testnet" : "btc");
  });
  document.getElementById("btnExportMyXpub").addEventListener("click", exportMyBip48Xpub);
  document.getElementById("btnCopyMyKeyExpr").addEventListener("click", () => {
    if (lastMyXpubInfo && lastMyXpubInfo.keyExpr) copyText(lastMyXpubInfo.keyExpr, "BIP-48 keyExpr");
  });
  document.getElementById("btnCopyMyZpub").addEventListener("click", () => {
    if (lastMyXpubInfo && lastMyXpubInfo.zpub) copyText(lastMyXpubInfo.zpub, lastMyXpubInfo.isTestnet ? "Vpub" : "Zpub");
  });
  document.getElementById("btnPsbtGoTransfer").addEventListener("click", () => switchTab("transfer"));
  document.getElementById("btnPsbtInspect").addEventListener("click", inspectCurrentPsbt);
  document.getElementById("btnPsbtSign").addEventListener("click", signCurrentPsbt);
  document.getElementById("btnPsbtToggleCombine").addEventListener("click", () => {
    const box = document.getElementById("psbtCombineBox");
    if (box) box.style.display = box.style.display === "flex" ? "none" : "flex";
  });
  document.getElementById("btnPsbtCancelCombine").addEventListener("click", () => {
    const box = document.getElementById("psbtCombineBox");
    if (box) box.style.display = "none";
  });
  document.getElementById("btnPsbtDoCombine").addEventListener("click", combineCurrentPsbt);
  document.getElementById("btnPsbtLoadFile").addEventListener("click", loadPsbtFromFile);
  document.getElementById("btnPsbtSaveFile").addEventListener("click", savePsbtToFile);
  document.getElementById("btnPsbtBbqrExport").addEventListener("click", () => openBbqrModalForPsbt());
  document.getElementById("btnPsbtCopy").addEventListener("click", () => {
    const v = document.getElementById("psbtBase64Input").value.trim();
    if (!v) { showToast("No PSBT to copy"); return; }
    copyText(v, "PSBT Base64");
  });
  document.getElementById("btnPsbtClear").addEventListener("click", () => {
    document.getElementById("psbtBase64Input").value = "";
    document.getElementById("psbtCombineInput").value = "";
    document.getElementById("psbtCombineBox").style.display = "none";
    const vb = document.getElementById("psbtVersionBadge");
    if (vb) vb.style.display = "none";
    renderPsbtAudit(null);
  });
  document.getElementById("btnPsbtFinalizeOffline").addEventListener("click", () => finalizeCurrentPsbt(false));
  document.getElementById("btnPsbtFinalizeBroadcast").addEventListener("click", () => finalizeCurrentPsbt(true));
  document.getElementById("btnModalNetMain").addEventListener("click", () => switchNetwork("btc", true));
  document.getElementById("btnModalNetTest").addEventListener("click", () => switchNetwork("btc-testnet", true));
  document.querySelectorAll("[data-addr-pref]").forEach(btn => {
    btn.addEventListener("click", () => {
      modalDefaultAddrKind = btn.getAttribute("data-addr-pref") || "segwit";
      modalPreferTaproot = (modalDefaultAddrKind === "taproot");
      updateModalAddrPrefUi();
    });
  });
  document.getElementById("btnGen12").addEventListener("click", () => generateNewMnemonic(12, true));
  document.getElementById("btnGen24").addEventListener("click", () => generateNewMnemonic(24, true));
  document.getElementById("btnRefreshMnemonic").addEventListener("click", () => generateNewMnemonic(selectedWordCount, true));
  document.getElementById("btnToggleMnemonic").addEventListener("click", () => {
    mnemonicRevealed = !mnemonicRevealed;
    renderMnemonicGrid(generatedMnemonic);
  });
  for (let i = 0; i < 3; i++) {
    const inp = document.getElementById("verifyWord" + i);
    if (inp) {
      inp.addEventListener("input", () => {
        inp.removeAttribute("aria-invalid");
        document.getElementById("backupVerifyErr").textContent = "";
      });
    }
  }
  document.getElementById("wMnemonic").addEventListener("input", previewWalletDerive);
  document.getElementById("wIndex").addEventListener("input", previewWalletDerive);
  document.getElementById("wPassphrase").addEventListener("input", () => {
    if (walletModalMode === "import" || walletModalMode === "create") previewWalletDerive();
  });
  document.getElementById("btnSaveWallet").addEventListener("click", saveWallet);

  document.querySelectorAll("[data-tab]").forEach(btn => {
    btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
  });

  document.getElementById("modeSegwitBtn").addEventListener("click", () => setBtcAddrKind("segwit"));
  document.getElementById("modeTaprootBtn").addEventListener("click", () => setBtcAddrKind("taproot"));
  document.getElementById("addrMoreSelect").addEventListener("change", e => {
    if (e.target.value) setBtcAddrKind(e.target.value);
  });

  document.querySelectorAll("[data-tx-scene]").forEach(btn => {
    btn.addEventListener("click", () => setTxScene(btn.getAttribute("data-tx-scene")));
  });
  document.querySelectorAll("[data-coop-mode]").forEach(btn => {
    btn.addEventListener("click", () => setCoopMode(btn.getAttribute("data-coop-mode")));
  });
  document.getElementById("btnClearCoinCtrl").addEventListener("click", () => {
    selectedUtxoKeys.clear();
    renderUtxoList();
    showToast("Cleared manual coin control; restored automatic selection");
  });
  document.getElementById("btnOpRetModeText").addEventListener("click", () => {
    opRetMode = "text";
    document.getElementById("btnOpRetModeText").classList.add("active");
    document.getElementById("btnOpRetModeHex").classList.remove("active");
    updateOpRetByteCount();
  });
  document.getElementById("btnOpRetModeHex").addEventListener("click", () => {
    opRetMode = "hex";
    document.getElementById("btnOpRetModeHex").classList.add("active");
    document.getElementById("btnOpRetModeText").classList.remove("active");
    updateOpRetByteCount();
  });
  document.getElementById("txOpRetInput").addEventListener("input", updateOpRetByteCount);
  document.getElementById("btnRuneModeTransfer").addEventListener("click", () => {
    runesMode = "transfer";
    document.getElementById("btnRuneModeTransfer").classList.add("active");
    document.getElementById("btnRuneModeEtch").classList.remove("active");
    document.getElementById("runesTransferFields").style.display = "grid";
    document.getElementById("runesEtchFields").style.display = "none";
  });
  document.getElementById("btnRuneModeEtch").addEventListener("click", () => {
    runesMode = "etch";
    document.getElementById("btnRuneModeEtch").classList.add("active");
    document.getElementById("btnRuneModeTransfer").classList.remove("active");
    document.getElementById("runesTransferFields").style.display = "none";
    document.getElementById("runesEtchFields").style.display = "grid";
  });
  document.getElementById("scriptTemplateSelect").addEventListener("change", updateScriptTemplateUi);
  document.getElementById("btnScriptCreate").addEventListener("click", createScriptVault);
  document.getElementById("btnCopyScriptAddr").addEventListener("click", () => {
    if (lastScriptVault && lastScriptVault.address) copyText(lastScriptVault.address, "P2WSH Contract Address");
  });
  document.getElementById("btnCopyScriptHex").addEventListener("click", () => {
    if (lastScriptVault && lastScriptVault.witnessScriptHex) copyText(lastScriptVault.witnessScriptHex, "WitnessScript Hex");
  });
  document.getElementById("btnScriptSpendPreview").addEventListener("click", spendScriptVaultPreview);

  document.getElementById("btnMuSigMyPub").addEventListener("click", muSigFetchMyPub);
  document.getElementById("btnCopyMuSigMyPub").addEventListener("click", () => copyText(muSigMyPubHex, "My 33B Compressed PubKey"));
  document.getElementById("btnMuSigKeyAgg").addEventListener("click", muSigDoKeyAgg);
  document.getElementById("btnMuSigNonceGen").addEventListener("click", muSigDoNonceGen);
  document.getElementById("btnCopyMuSigNonce").addEventListener("click", () => copyText(document.getElementById("muSigMyNonceVal").textContent, "MuSig2 Nonce"));
  document.getElementById("btnMuSigPartialSign").addEventListener("click", muSigDoPartialSign);
  document.getElementById("btnCopyMuSigPsig").addEventListener("click", () => copyText(muSigLastPsig, "MuSig2 Partial Sig"));
  document.getElementById("btnMuSigAggregate").addEventListener("click", muSigDoAggregate);

  document.getElementById("btnCjAddMyUtxo").addEventListener("click", cjAddMyUtxo);
  document.getElementById("btnCjCreate").addEventListener("click", cjDoCreate);
  document.getElementById("btnCjSignMine").addEventListener("click", cjDoSignMine);
  document.getElementById("btcSlotSelect").addEventListener("change", e => {
    const parts = String(e.target.value || "0:0").split(":");
    activeBtcBranch = parseInt(parts[0] || "0", 10) || 0;
    activeBtcSlotIndex = parseInt(parts[1] || "0", 10) || 0;
    const list = activeBtcBranch === 1 ? (btcHdState.changeSlots || []) : (btcHdState.receiveSlots || []);
    const hit = list.find(s => s.index === activeBtcSlotIndex);
    activeBtcSlotAddress = hit ? hit.address : "";
    lastBtcExposure = null;
    updateAddressDisplay();
  });
  document.getElementById("btnBtcNextRecv").addEventListener("click", async () => {
    const w = getActiveWallet();
    if (!w) return;
    try {
      const r = await call("btc.hdNextReceive", { walletId: w.id });
      lastBtcExposure = null;
      await refreshBtcHdSlots(true);
      showToast(`Derived fresh receive address #${r.receiveIndex} (pubkey hidden)`);
    } catch (e) {
      showToast(e.message || "Failed to derive new receive address");
    }
  });
  document.getElementById("chkAutoRotateChange").addEventListener("change", async e => {
    const w = getActiveWallet();
    if (!w) return;
    try {
      await call("btc.hdSetAutoChange", { walletId: w.id, enabled: Boolean(e.target.checked) });
      showToast(e.target.checked ? "Enabled BTC change auto-rotation (/1/c)" : "Disabled change auto-rotation");
    } catch (err) {
      showToast(err.message || "Failed to save setting");
    }
  });
  document.getElementById("btnPqcRefreshBundle").addEventListener("click", refreshPqcPanel);
  document.getElementById("btnCopyXWingEk").addEventListener("click", () => {
    if (lastPqcBundle && lastPqcBundle.xwingKem) copyText(lastPqcBundle.xwingKem.pubKeyHex, "X-Wing 1216B PubKey");
    else showToast("Refresh post-quantum derivation first");
  });
  document.getElementById("btnPqcSignTest").addEventListener("click", async () => {
    const w = getActiveWallet();
    if (!w) return;
    try {
      const r = await call("pqc.signTest", {
        walletId: w.id,
        scheme: document.getElementById("pqcSignScheme").value,
        message: document.getElementById("pqcSignMsg").value.trim()
      });
      renderInspector(r.verified ? "ok" : "err", r.verified ? `${r.scheme} sign & local verify passed` : "Verification failed", r);
      showToast(`${r.scheme} verified (${r.signatureBytes} B, ${r.durationMs} ms)`);
    } catch (e) {
      showToast(e.message || "Signing self-test failed");
    }
  });
  document.getElementById("btnPqcExportVault").addEventListener("click", async () => {
    const w = getActiveWallet();
    if (!w) return;
    const pass = document.getElementById("pqcVaultPass").value;
    const recEk = document.getElementById("pqcRecipientEkHex").value.trim();
    if (!recEk && pass.length < 8) { showToast("Enter at least an 8-char backup passphrase or a recipient X-Wing public key"); return; }
    try {
      const r = await call("pqc.vaultExportFile", {
        walletId: w.id,
        passphrase: pass,
        sigScheme: document.getElementById("pqcVaultSigAlg").value,
        recipientXWingEkHex: recEk
      });
      document.getElementById("pqcVaultPass").value = "";
      if (r && r.saved) showToast(`Exported .btcwitvault (${r.sigAlg}, ${r.bytes} B)`);
    } catch (e) {
      showToast(e.message || "Failed to export .btcwitvault");
    }
  });
  document.getElementById("btnPqcImportVault").addEventListener("click", async () => {
    const pass = document.getElementById("pqcVaultPass").value;
    const w = getActiveWallet();
    try {
      const r = await call("pqc.vaultImportFile", {
        passphrase: pass,
        recipientWalletId: (!pass && w) ? w.id : ""
      });
      document.getElementById("pqcVaultPass").value = "";
      if (r && r.imported) {
        activeWalletId = r.walletId || "";
        await refreshWallets();
        renderInspector("ok", `.btcwitvault signature verified & restored (${r.sigAlg})`, r);
        showToast("Wallet restored from .btcwitvault");
      }
    } catch (e) {
      showToast(e.message || "Failed to import .btcwitvault");
    }
  });
  document.getElementById("btnPqcLockEnable").addEventListener("click", async () => {
    const pass = document.getElementById("pqcLocalLockPass").value;
    if (pass.length < 6) { showToast("Local vault passphrase must be at least 6 characters"); return; }
    try {
      await call("pqc.lockEnable", { passphrase: pass });
      document.getElementById("pqcLocalLockPass").value = "";
      await refreshPqcLockStatus();
      showToast("Enabled local Argon2id + AES-256-GCM-SIV vault lock");
    } catch (e) {
      showToast(e.message || "Failed to enable vault lock");
    }
  });
  document.getElementById("btnPqcLockNow").addEventListener("click", async () => {
    clearSensitiveUiState();
    await call("pqc.lockNow");
    await refreshPqcLockStatus();
    showToast("Local vault locked");
  });
  document.getElementById("btnPqcLockDisable").addEventListener("click", async () => {
    const pass = document.getElementById("pqcLocalLockPass").value;
    if (!pass) { showToast("Enter the current vault passphrase to disable lock"); return; }
    try {
      await call("pqc.lockDisable", { passphrase: pass });
      document.getElementById("pqcLocalLockPass").value = "";
      await refreshPqcLockStatus();
      showToast("Local vault lock disabled");
    } catch (e) {
      showToast(e.message || "Failed to disable vault lock");
    }
  });
  document.getElementById("btnUnlockVaultConfirm").addEventListener("click", async () => {
    const pass = document.getElementById("unlockVaultPass").value;
    try {
      await call("pqc.lockUnlock", { passphrase: pass });
      document.getElementById("unlockVaultPass").value = "";
      await refreshPqcLockStatus();
      await refreshBtcHdSlots(false);
      showToast("Local vault unlocked");
    } catch (e) {
      showToast(e.message || "Incorrect passphrase");
    }
  });
  document.getElementById("btnRefreshNet").addEventListener("click", refreshBtcNetwork);
  document.getElementById("btnRefreshUtxo").addEventListener("click", refreshBtcNetwork);
  document.getElementById("btnFullWalletScan").addEventListener("click", refreshBtcNetwork);
  document.getElementById("btnExportSingleDesc").addEventListener("click", exportSingleDescriptor);
  document.getElementById("btnOpenReceiveQr").addEventListener("click", () => openReceiveQrModal());
  document.getElementById("btnCopyAddr").addEventListener("click", () => copyText(getActiveAddress(), "BTC Address"));
  document.querySelectorAll("[data-utxo-sub]").forEach(btn => {
    btn.addEventListener("click", () => setUtxoSub(btn.getAttribute("data-utxo-sub")));
  });
  document.querySelectorAll("[data-tool-sub]").forEach(btn => {
    btn.addEventListener("click", () => setToolSub(btn.getAttribute("data-tool-sub")));
  });
  document.querySelectorAll("[data-rpc-preset]").forEach(btn => {
    btn.addEventListener("click", () => applyRpcPreset(btn.getAttribute("data-rpc-preset")));
  });
  document.getElementById("btnTestBackend").addEventListener("click", testBackendConnection);
  document.getElementById("btnExportSinglePsbt").addEventListener("click", exportSingleSigPsbt);
  document.getElementById("btnExportHistoryCsv").addEventListener("click", exportHistoryCsv);

  // HD address list inline actions
  document.getElementById("hdAddrList").addEventListener("click", e => {
    const lb = e.target.closest && e.target.closest("[data-hd-label]");
    if (lb) { openLabelEditModal("addr", lb.getAttribute("data-hd-label")); return; }
    const qr = e.target.closest && e.target.closest("[data-hd-qr]");
    if (qr) { openReceiveQrModal(qr.getAttribute("data-hd-qr")); return; }
    const cp = e.target.closest && e.target.closest("[data-hd-copy]");
    if (cp) copyText(cp.getAttribute("data-hd-copy"), "BTC Address");
  });

  // BIP-21 receive QR modal
  ["qrAmtInput", "qrLabelInput", "qrMsgInput"].forEach(id => {
    document.getElementById(id).addEventListener("input", updateReceiveQr);
  });
  document.getElementById("btnCopyBip21Uri").addEventListener("click", () => {
    const val = qrTargetSensitive ? qrTargetAddr : document.getElementById("receiveBip21Text").textContent;
    copyText(val, qrTargetSensitive ? "Sensitive QR Data" : "BIP-21 URI", qrTargetSensitive);
  });
  document.getElementById("btnCopyQrAddrOnly").addEventListener("click", () => {
    copyText(qrTargetAddr, qrTargetSensitive ? "Sensitive QR Data" : "BTC Address", qrTargetSensitive);
  });

  // BBQr animated QR modal
  document.getElementById("btnBbqrTabExport").addEventListener("click", () => setBbqrTab("export"));
  document.getElementById("btnBbqrTabDecode").addEventListener("click", () => setBbqrTab("decode"));
  document.getElementById("btnBbqrPrev").addEventListener("click", () => { bbqrIdx--; renderBbqrFrame(); });
  document.getElementById("btnBbqrNext").addEventListener("click", () => { bbqrIdx++; renderBbqrFrame(); });
  document.getElementById("btnBbqrPlayPause").addEventListener("click", () => {
    if (bbqrPlaying) {
      stopBbqrPlayback();
    } else if (bbqrParts.length > 1) {
      bbqrPlaying = true;
      document.getElementById("btnBbqrPlayPause").textContent = "Pause";
      bbqrTimer = setInterval(() => { bbqrIdx = (bbqrIdx + 1) % bbqrParts.length; renderBbqrFrame(); }, 650);
    }
  });
  document.getElementById("btnBbqrCopyAll").addEventListener("click", () => {
    if (bbqrParts.length > 0) copyText(bbqrParts.join("\n"), "All Animated QR Frames");
  });
  document.getElementById("btnQrProtoBbqr").addEventListener("click", () => { bbqrProtocol = "bbqr"; encodeAndShowQrExport(); });
  document.getElementById("btnQrProtoBcur").addEventListener("click", () => { bbqrProtocol = "bcur"; encodeAndShowQrExport(); });
  document.getElementById("btnQrCamToggle").addEventListener("click", toggleQrCameraScan);
  document.getElementById("btnQrPickImage").addEventListener("click", pickQrImageFile);
  document.getElementById("btnQrClearFrames").addEventListener("click", () => {
    qrCollectedFrames.clear();
    document.getElementById("bbqrDecodeInput").value = "";
    updateQrScanProgressUi();
  });
  document.getElementById("bbqrDecodeInput").addEventListener("input", updateQrScanProgressUi);
  document.getElementById("bbqrModal").addEventListener("paste", async e => {
    const items = e.clipboardData && e.clipboardData.items;
    if (!items) return;
    for (let i = 0; i < items.length; i++) {
      if (items[i].type && items[i].type.startsWith("image/")) {
        e.preventDefault();
        const blob = items[i].getAsFile();
        if (!blob) return;
        const reader = new FileReader();
        reader.addEventListener("load", async () => {
          try {
            const ok = await decodeQrFromDataUrl(String(reader.result || ""));
            showToast(ok ? "Decoded QR frame from pasted screenshot" : "No valid QR code found in pasted image");
          } catch (err) {
            showToast(err.message || "Failed to decode QR from screenshot");
          }
        });
        reader.readAsDataURL(blob);
        return;
      }
    }
  });
  document.getElementById("btnBbqrDoDecode").addEventListener("click", decodeBbqrInput);

  // Air-Gap toggle, Cold/Hot Pairing Wizard, Health Check, Backup Drill, XRandom & BIP-38
  document.getElementById("btnAirGapToggle").addEventListener("click", () => setAirGapEnabled(!airGapState.airGapMode));
  document.getElementById("btnWelcomeWizard").addEventListener("click", () => openColdHotWizard());
  document.getElementById("btnOpenColdHotWizard").addEventListener("click", () => openColdHotWizard());
  document.getElementById("btnWizRoleCold").addEventListener("click", () => setWizardRole("cold"));
  document.getElementById("btnWizRoleHot").addEventListener("click", () => setWizardRole("hot"));
  document.getElementById("btnWizColdAirGap").addEventListener("click", () => setAirGapEnabled(true));
  document.getElementById("btnWizColdShowDesc").addEventListener("click", async () => {
    closeModal("coldHotWizardModal");
    const w = getActiveWallet();
    if (!w) { showToast("Create or select a cold wallet first"); return; }
    if (w.btcIsMultisig) {
      openReceiveQrModal("", "Multisig Watch-Only Descriptor QR", w.btcMultisigDescriptor);
      return;
    }
    await exportSingleDescriptor();
    if (lastSingleDesc && lastSingleDesc.descriptor) {
      openReceiveQrModal("", "Cold Watch-Only BIP-380 Descriptor QR", lastSingleDesc.descriptor);
    }
  });
  document.getElementById("btnWizColdScanPsbt").addEventListener("click", () => {
    closeModal("coldHotWizardModal");
    openBbqrModalForPsbt("psbt");
  });
  document.getElementById("btnWizHotImportWo").addEventListener("click", () => {
    closeModal("coldHotWizardModal");
    openWalletModal("watch");
  });
  document.getElementById("btnWizHotScanDesc").addEventListener("click", () => {
    closeModal("coldHotWizardModal");
    openBbqrModalForPsbt("watchdesc");
  });
  document.getElementById("btnWizHotGoPsbt").addEventListener("click", () => {
    closeModal("coldHotWizardModal");
    switchTab("psbt");
  });
  document.getElementById("btnWizHotScanSigned").addEventListener("click", () => {
    closeModal("coldHotWizardModal");
    openBbqrModalForPsbt("psbt");
  });

  document.getElementById("btnPqcVaultBbqrExport").addEventListener("click", exportVaultAsBbqr);
  document.getElementById("btnPqcVaultBbqrImport").addEventListener("click", () => openBbqrModalForPsbt("vault"));
  document.getElementById("btnRunHealthCheck").addEventListener("click", runWalletHealthCheck);
  document.getElementById("btnRunBackupDrill").addEventListener("click", runBackupBlindDrill);
  document.getElementById("btnToggleDrillMask").addEventListener("click", () => {
    const inp = document.getElementById("drillMnemonicInput");
    const isPwd = inp.type === "password";
    inp.type = isPwd ? "text" : "password";
    document.getElementById("btnToggleDrillMask").textContent = isPwd ? "Hide" : "Show";
  });
  document.getElementById("btnExportBip38").addEventListener("click", exportCurrentBip38);
  document.getElementById("btnBip38ToggleMask").addEventListener("click", () => {
    if (!lastBip38Export) return;
    bip38ExportRevealed = !bip38ExportRevealed;
    document.getElementById("bip38ExportVal").textContent = bip38ExportRevealed
      ? lastBip38Export
      : "6P••••••••••••••••••••••••••••••••••••••••••••••••••••••••";
    document.getElementById("btnBip38ToggleMask").textContent = bip38ExportRevealed ? "Hide" : "Show";
  });
  document.getElementById("btnBip38Copy").addEventListener("click", () => {
    if (lastBip38Export) copyText(lastBip38Export, "BIP-38 Encrypted Key", true);
  });
  document.getElementById("btnBip38Qr").addEventListener("click", () => {
    if (lastBip38Export) openReceiveQrModal("", "BIP-38 (6P...) Encrypted Paper Key QR", lastBip38Export, { sensitive: true });
  });
  document.getElementById("wifSecretInput").addEventListener("input", () => {
    const v = document.getElementById("wifSecretInput").value.trim();
    document.getElementById("wifBip38PassWrap").style.display = v.startsWith("6P") ? "flex" : "none";
  });

  // XRandom mouse motion + dice physical entropy collector
  const xCanvas = document.getElementById("xrandomCanvas");
  if (xCanvas) {
    const ctx = (typeof xCanvas.getContext === "function") ? xCanvas.getContext("2d") : null;
    const recordXPt = (x, y) => {
      const t = Math.floor((performance.now() * 1000) & 0xFFFF);
      const b0 = ((Math.round(x) & 0xFF) ^ (t & 0xFF)) & 0xFF;
      const b1 = ((Math.round(y) & 0xFF) ^ ((t >> 8) & 0xFF)) & 0xFF;
      if (xrandomBytes.length < 2048) xrandomBytes.push(b0, b1);
      if (ctx) {
        ctx.strokeStyle = "#f7931a";
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        if (xrandomLastPt) ctx.moveTo(xrandomLastPt.x, xrandomLastPt.y);
        else ctx.moveTo(x, y);
        ctx.lineTo(x, y);
        ctx.stroke();
      }
      xrandomLastPt = { x, y };
      updateXRandomMeter();
    };
    xCanvas.addEventListener("mousemove", e => {
      const rc = xCanvas.getBoundingClientRect();
      if (!rc.width || !rc.height) return;
      const x = (e.clientX - rc.left) * (xCanvas.width / rc.width);
      const y = (e.clientY - rc.top) * (xCanvas.height / rc.height);
      recordXPt(x, y);
    });
    xCanvas.addEventListener("mouseleave", () => { xrandomLastPt = null; });
  }
  document.getElementById("xrandomDiceInput").addEventListener("input", updateXRandomMeter);
  document.getElementById("btnResetXRandom").addEventListener("click", resetXRandomCollector);
  document.getElementById("btnGenWithXRandom").addEventListener("click", async () => {
    const hex = buildXRandomHex();
    if (!hex) { showToast("Move your mouse over the pad or enter dice/coin rolls to collect entropy first"); return; }
    await generateNewMnemonic(selectedWordCount, true, hex);
  });

  // BIP-329 label editor modal & toolbox
  document.getElementById("btnLabelEditSave").addEventListener("click", saveLabelEditModal);
  document.getElementById("btnLabelAdd").addEventListener("click", async () => {
    const type = document.getElementById("lblNewType").value;
    const ref = document.getElementById("lblNewRef").value.trim();
    const label = document.getElementById("lblNewText").value.trim();
    if (!ref || !label) { showToast("Enter both reference and label text"); return; }
    try {
      await call("btc.labelSet", { type, ref, label });
      document.getElementById("lblNewRef").value = "";
      document.getElementById("lblNewText").value = "";
      await refreshBip329Labels();
      await refreshHistory();
      showToast("Saved BIP-329 label");
    } catch (e) { showToast(e.message || "Failed to save label"); }
  });
  document.getElementById("bip329LabelList").addEventListener("click", async e => {
    const ed = e.target.closest && e.target.closest("[data-b329-edit]");
    if (ed) {
      const [tp, ...rest] = ed.getAttribute("data-b329-edit").split("|");
      openLabelEditModal(tp, rest.join("|"));
      return;
    }
    const dl = e.target.closest && e.target.closest("[data-b329-del]");
    if (dl) {
      const [tp, ...rest] = dl.getAttribute("data-b329-del").split("|");
      await call("btc.labelSet", { type: tp, ref: rest.join("|"), label: "" });
      await refreshBip329Labels();
      await refreshHistory();
      showToast("Label deleted");
    }
  });
  document.getElementById("btnLabelsExportFile").addEventListener("click", async () => {
    try {
      const r = await call("btc.labelsExport", { saveFile: true });
      if (r && r.saved) showToast(`Exported BIP-329 .jsonl labels (${r.bytes} B)`);
    } catch (e) { showToast(e.message || "Failed to export labels"); }
  });
  document.getElementById("btnLabelsImportFile").addEventListener("click", async () => {
    try {
      const r = await call("btc.labelsImport", { fromFile: true });
      if (r && !r.cancelled) {
        await refreshBip329Labels();
        await refreshHistory();
        showToast(`Imported ${r.imported || 0} BIP-329 label(s)`);
      }
    } catch (e) { showToast(e.message || "Failed to import labels"); }
  });

  // BIP-322/137, WIF, BIP-85 & Descriptor tool handlers
  document.getElementById("btnDoMsgSign").addEventListener("click", doMsgSign);
  document.getElementById("btnCopyMsgSig").addEventListener("click", () => {
    const v = document.getElementById("msgSignOutVal").textContent;
    if (v && v !== "--") copyText(v, "Message Signature");
  });
  document.getElementById("btnDoMsgVerify").addEventListener("click", doMsgVerify);
  document.getElementById("btnWifInspect").addEventListener("click", doWifInspect);
  document.getElementById("btnWifSweepPreview").addEventListener("click", () => doWifSweep(false));
  document.getElementById("btnWifSweepBroadcast").addEventListener("click", () => doWifSweep(true));
  document.getElementById("btnToolExportDesc").addEventListener("click", exportSingleDescriptor);
  document.getElementById("btnCopySingleDesc").addEventListener("click", () => {
    if (lastSingleDesc && lastSingleDesc.descriptor) copyText(lastSingleDesc.descriptor, "BIP-380 Descriptor");
  });
  document.getElementById("btnQrSingleDesc").addEventListener("click", () => {
    if (lastSingleDesc && lastSingleDesc.descriptor) openReceiveQrModal("", "BIP-380 Watch-Only Descriptor QR", lastSingleDesc.descriptor);
  });
  document.getElementById("btnCopySingleXpub").addEventListener("click", () => {
    if (lastSingleDesc) copyText(lastSingleDesc.slip132Key || lastSingleDesc.xpub, "Extended Public Key");
  });
  document.getElementById("btnBip85Derive").addEventListener("click", doBip85Derive);
  document.getElementById("btnBip85ToggleReveal").addEventListener("click", () => {
    bip85Revealed = !bip85Revealed;
    renderBip85Grid();
  });

  document.getElementById("txTo").addEventListener("input", validateRecipientAddr);
  document.getElementById("txAmount").addEventListener("input", updateAmountHint);
  document.querySelectorAll("[data-fee-tier]").forEach(btn => {
    btn.addEventListener("click", () => selectFeeTier(btn.getAttribute("data-fee-tier")));
  });
  document.getElementById("btnPickContact").addEventListener("click", openContactPicker);
  document.getElementById("btnSaveRpc").addEventListener("click", saveCustomRpc);
  document.getElementById("btnSaveProxy").addEventListener("click", () => saveProxyConfig(false));
  document.getElementById("btnClearProxy").addEventListener("click", () => saveProxyConfig(true));
  document.getElementById("btnTopNetLog").addEventListener("click", openNetLogModal);
  document.getElementById("btnOpenNetLogStrip").addEventListener("click", openNetLogModal);
  document.getElementById("btnCloseNetLogX").addEventListener("click", () => closeModal("netLogModal"));
  document.getElementById("btnRefreshNetLog").addEventListener("click", refreshNetLogs);
  document.getElementById("btnClearNetLogs").addEventListener("click", clearNetLogs);
  document.getElementById("btnCopyAllNetLogs").addEventListener("click", () => {
    if (netLogItems.length === 0) { showToast("No RPC logs to copy"); return; }
    copyText(JSON.stringify(netLogItems, null, 2), "All RPC Logs JSON");
  });
  [["netLogFilterAll", "all"], ["netLogFilterOk", "ok"], ["netLogFilterErr", "err"]].forEach(([id, mode]) => {
    document.getElementById(id).addEventListener("click", () => {
      netLogFilter = mode;
      document.getElementById("netLogFilterAll").classList.toggle("active", netLogFilter === "all");
      document.getElementById("netLogFilterOk").classList.toggle("active", netLogFilter === "ok");
      document.getElementById("netLogFilterErr").classList.toggle("active", netLogFilter === "err");
      renderNetLogList();
    });
  });
  document.getElementById("netLogList").addEventListener("click", e => {
    const row = e.target.closest && e.target.closest("[data-netlog-seq]");
    if (!row) return;
    selectedNetLogSeq = Number(row.getAttribute("data-netlog-seq")) || 0;
    renderNetLogList();
  });
  document.getElementById("netLogDetail").addEventListener("click", e => {
    const cp = e.target.closest && e.target.closest("[data-netlog-copy]");
    if (!cp) return;
    const cur = netLogItems.find(x => x.seq === selectedNetLogSeq);
    if (!cur) return;
    const kind = cp.getAttribute("data-netlog-copy");
    if (kind === "url") copyText(cur.url || "", "Request URL");
    else if (kind === "req") copyText(formatLogPayload(cur.request), "Request Payload");
    else if (kind === "resp") copyText(formatLogPayload(cur.response), "Response Body");
  });
  document.getElementById("btnOpenNodeCfg").addEventListener("click", () => {
    switchTab("transfer");
    const adv = document.getElementById("advSection");
    if (adv) {
      adv.open = true;
      if (typeof adv.scrollIntoView === "function") adv.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  });
  document.getElementById("btnSendOnline").addEventListener("click", sendOnline);
  document.getElementById("btnPreviewAnatomy").addEventListener("click", previewTxAnatomy);
  document.getElementById("btnSimulate").addEventListener("click", simulateTx);
  document.getElementById("btnSignOffline").addEventListener("click", signOffline);

  document.getElementById("btnUseSelectedUtxos").addEventListener("click", () => {
    switchTab("transfer");
    updateCoinCtrlBanner();
    showToast(`Locked ${selectedUtxoKeys.size} UTXO(s) into Transaction Workshop`);
  });
  document.getElementById("btnSweepUtxos").addEventListener("click", () => {
    const avail = utxos.filter(u => !u.frozen);
    if (avail.length === 0) { showToast("No unfrozen UTXOs available to consolidate"); return; }
    selectedUtxoKeys.clear();
    avail.forEach(u => selectedUtxoKeys.add(`${u.txid}:${u.vout}`));
    const totalSats = avail.reduce((a, u) => a + (Number(u.valueSats) || 0), 0);
    const estFee = Math.max(300, (11 + 68 * avail.length + 34) * (Number(getEffectiveFeeRateSatVb()) || 2));
    const netSats = totalSats - estFee;
    if (netSats < 546) { showToast("Unfrozen UTXO total is insufficient to cover consolidation fee"); return; }
    document.getElementById("txTo").value = getActiveAddress();
    document.getElementById("txAmount").value = satsToBtcText(netSats);
    setTxScene("normal");
    switchTab("transfer");
    renderUtxoList();
    updateAmountHint();
    validateRecipientAddr();
    showToast(`Prepared consolidation of ${avail.length} unfrozen UTXO(s) — click "Inspect Tx" to review`);
  });

  document.getElementById("utxoList").addEventListener("change", e => {
    const chk = e.target.closest && e.target.closest("[data-utxo-sel]");
    if (!chk) return;
    const u = utxos[Number(chk.getAttribute("data-utxo-sel"))];
    if (!u) return;
    const key = `${u.txid}:${u.vout}`;
    if (chk.checked) selectedUtxoKeys.add(key);
    else selectedUtxoKeys.delete(key);
    renderUtxoList();
  });

  document.getElementById("utxoList").addEventListener("click", async e => {
    const lblBtn = e.target.closest && e.target.closest("[data-utxo-label]");
    if (lblBtn) {
      const u = utxos[Number(lblBtn.getAttribute("data-utxo-label"))];
      if (u) openLabelEditModal("output", `${u.txid}:${u.vout}`);
      return;
    }
    const freezeBtn = e.target.closest && e.target.closest("[data-utxo-freeze]");
    if (freezeBtn) {
      const u = utxos[Number(freezeBtn.getAttribute("data-utxo-freeze"))];
      if (!u) return;
      const key = `${u.txid}:${u.vout}`;
      const nextFrozen = !Boolean(u.frozen);
      try {
        await call("btc.utxoFreeze", {
          outpoint: key,
          frozen: nextFrozen,
          reason: nextFrozen ? (u.likelyPostage ? "Protected possible Ordinal/Rune postage" : "Manually frozen") : ""
        });
        u.frozen = nextFrozen;
        if (nextFrozen) {
          u.frozenReason = u.likelyPostage ? "Protected possible Ordinal/Rune postage" : "Manually frozen";
          selectedUtxoKeys.delete(key);
        } else {
          u.frozenReason = "";
        }
        renderUtxoList();
        showToast(nextFrozen ? "UTXO frozen (skipped by automatic coin selection)" : "UTXO unfrozen");
      } catch (err) {
        showToast(err.message || "Failed to update freeze state");
      }
      return;
    }
    const cpfpBtn = e.target.closest && e.target.closest("[data-utxo-cpfp]");
    if (cpfpBtn) {
      const u = utxos[Number(cpfpBtn.getAttribute("data-utxo-cpfp"))];
      if (!u) return;
      openFeePrompt({
        kind: "cpfp",
        utxo: u,
        title: "CPFP Child-Pays-For-Parent Acceleration",
        desc: `Spends UTXO ${shortAddr(u.txid)}:${u.vout} (${u.valueSats} sats) back to your own address at a higher fee rate to bump the combined parent+child package.`,
        defaultRate: Math.max(20, (feeRates.fastest || 10) + 10)
      });
      return;
    }
    const inspBtn = e.target.closest && e.target.closest("[data-utxo-inspect]");
    if (inspBtn) {
      const u = utxos[Number(inspBtn.getAttribute("data-utxo-inspect"))];
      if (u) inspectAnyTxOrHex(u.txid, activeChainId, false);
      return;
    }
    const useBtn = e.target.closest && e.target.closest("[data-utxo-use]");
    if (useBtn) {
      const u = utxos[Number(useBtn.getAttribute("data-utxo-use"))];
      if (!u) return;
      document.getElementById("offBtcTxid").value = u.txid;
      document.getElementById("offBtcVout").value = String(u.vout);
      document.getElementById("offBtcVal").value = String(u.valueSats);
      switchTab("transfer");
      document.getElementById("advSection").open = true;
      showToast("Loaded selected UTXO into Offline Signing parameters");
    }
  });

  document.getElementById("txBatch").addEventListener("input", updateBatchSummary);
  document.getElementById("btnBatchClear").addEventListener("click", () => {
    document.getElementById("txBatch").value = "";
    updateBatchSummary();
  });
  document.getElementById("btnBatchContacts").addEventListener("click", () => {
    const matched = contacts.filter(c => c.family === "BTC");
    if (matched.length === 0) { showToast("No BTC contacts in Address Book"); return; }
    document.getElementById("txBatch").value = matched.map(c => `${c.address}:`).join("\n");
    updateBatchSummary();
  });

  document.getElementById("btnSaveContact").addEventListener("click", saveContact);
  document.getElementById("contactList").addEventListener("click", async e => {
    const fillBtn = e.target.closest && e.target.closest("[data-ct-fill]");
    if (fillBtn) {
      const ct = contacts.find(c => c.id === fillBtn.getAttribute("data-ct-fill"));
      if (ct) {
        document.getElementById("txTo").value = ct.address;
        validateRecipientAddr();
        switchTab("transfer");
        showToast("Filled recipient: " + ct.name);
      }
      return;
    }
    const delBtn = e.target.closest && e.target.closest("[data-ct-del]");
    if (delBtn) {
      try {
        await call("web3.contactRemove", { id: delBtn.getAttribute("data-ct-del") });
        await refreshContacts();
        showToast("Contact deleted");
      } catch (err) {
        showToast(err.message || "Delete failed");
      }
    }
  });

  document.getElementById("historyList").addEventListener("click", e => {
    const hLbl = e.target.closest && e.target.closest("[data-hist-label]");
    if (hLbl) { openLabelEditModal("tx", hLbl.getAttribute("data-hist-label")); return; }
    const insp = e.target.closest && e.target.closest("[data-hist-inspect]");
    if (insp) {
      const list = document.getElementById("historyList")._items || [];
      const rec = list[Number(insp.getAttribute("data-hist-inspect"))];
      if (!rec) return;
      if (rec.status === "SIGNED" && rec.rawHex) {
        inspectAnyTxOrHex(rec.rawHex, rec.chain || activeChainId, true);
      } else {
        inspectAnyTxOrHex(rec.txid, rec.chain || activeChainId, false);
      }
      return;
    }
    const rbf = e.target.closest && e.target.closest("[data-hist-rbf]");
    if (rbf) {
      openFeePrompt({
        kind: "rbf",
        txid: rbf.getAttribute("data-hist-rbf"),
        chain: rbf.getAttribute("data-hist-chain"),
        cancelToSelf: false,
        title: "BIP-125 RBF Fee Bump",
        desc: `Keeps original recipient and amount while replacing the same inputs at a higher fee rate so miners confirm sooner (opens Inspector first).`,
        defaultRate: Math.max(15, (feeRates.fastest || 10) + 5)
      });
      return;
    }
    const rbfC = e.target.closest && e.target.closest("[data-hist-rbf-cancel]");
    if (rbfC) {
      openFeePrompt({
        kind: "rbf",
        txid: rbfC.getAttribute("data-hist-rbf-cancel"),
        chain: rbfC.getAttribute("data-hist-chain"),
        cancelToSelf: true,
        title: "BIP-125 RBF Cancel to Self",
        desc: `Spends the same inputs at a higher fee rate back to your own wallet, invalidating the unconfirmed original transaction.`,
        defaultRate: Math.max(20, (feeRates.fastest || 10) + 8)
      });
      return;
    }
    const chk = e.target.closest && e.target.closest("[data-hist-check]");
    if (chk) { checkReceipt(chk.getAttribute("data-hist-check"), chk.getAttribute("data-hist-chain")); return; }
    const cp = e.target.closest && e.target.closest("[data-hist-copy]");
    if (cp) copyText(cp.getAttribute("data-hist-copy"), "TxID");
  });
  document.getElementById("btnClearHistory").addEventListener("click", async () => {
    const ok = await askActionConfirm(
      "Confirm Clear Transaction History",
      [
        { label: "Action", value: "Delete all locally recorded transaction history entries from this device." },
        { label: "Note", value: "On-chain transactions and UTXOs are unaffected, but local history entries cannot be undone.", highlight: true }
      ],
      "Clear History",
      true
    );
    if (!ok) return;
    await call("web3.txHistoryClear");
    await refreshHistory();
    showToast("Transaction history cleared");
  });
  document.getElementById("btnInspectAnyTx").addEventListener("click", () => {
    inspectAnyTxOrHex(document.getElementById("manualReceiptTxid").value.trim(), activeChainId, false);
  });
  document.getElementById("btnQueryReceipt").addEventListener("click", () => {
    checkReceipt(document.getElementById("manualReceiptTxid").value.trim());
  });

  // Full-Lifecycle Transaction Inspector event listeners
  document.querySelectorAll("[data-txi-stage]").forEach(btn => {
    btn.addEventListener("click", () => setTxInspectorStage(btn.getAttribute("data-txi-stage")));
  });
  const segHandler = e => {
    const seg = e.target.closest && e.target.closest("[data-seg-label]");
    if (!seg) return;
    document.querySelectorAll("#txiHexSegments .txi-seg.active").forEach(el => el.classList.remove("active"));
    seg.classList.add("active");
    document.getElementById("txiSegCaption").textContent =
      `${seg.getAttribute("data-seg-label")} · Offset +${seg.getAttribute("data-seg-off")} B · Length ${seg.getAttribute("data-seg-len")} B`;
  };
  document.getElementById("txiHexSegments").addEventListener("mouseover", segHandler);
  document.getElementById("txiHexSegments").addEventListener("click", segHandler);
  document.getElementById("btnTxiCopyHex").addEventListener("click", () => {
    if (txInspectorState && txInspectorState.rawTxHex) copyText(txInspectorState.rawTxHex, "RawTx Hex");
    else showToast("No RawTx Hex available");
  });
  document.getElementById("btnTxiBroadcast").addEventListener("click", broadcastInspectorRawTx);
  document.getElementById("btnTxiRefresh").addEventListener("click", () => {
    if (txInspectorState && txInspectorState.txid) inspectAnyTxOrHex(txInspectorState.txid, txInspectorState.chain, false);
  });
  document.getElementById("btnTxiExplorer").addEventListener("click", () => {
    if (!txInspectorState || !txInspectorState.txid) return;
    const pfx = getNetworkMeta(txInspectorState.chain || activeChainId).explorerPrefix;
    if (!pfx) { showToast("No public block explorer for local Regtest"); return; }
    call("app.openUrl", { url: pfx + txInspectorState.txid });
  });
  document.getElementById("btnTxiRbfBump").addEventListener("click", () => {
    if (!txInspectorState || !txInspectorState.txid) return;
    closeModal("txInspectorModal");
    openFeePrompt({
      kind: "rbf",
      txid: txInspectorState.txid,
      chain: txInspectorState.chain,
      cancelToSelf: false,
      title: "BIP-125 RBF Fee Bump",
      desc: "Builds a replacement transaction with a higher fee rate for faster confirmation (opens Inspector first).",
      defaultRate: Math.max(15, (feeRates.fastest || 10) + 5)
    });
  });
  document.getElementById("btnTxiRbfCancel").addEventListener("click", () => {
    if (!txInspectorState || !txInspectorState.txid) return;
    closeModal("txInspectorModal");
    openFeePrompt({
      kind: "rbf",
      txid: txInspectorState.txid,
      chain: txInspectorState.chain,
      cancelToSelf: true,
      title: "BIP-125 RBF Cancel to Self",
      desc: "Sweeps the original inputs back to your wallet at a higher fee rate to cancel the unconfirmed tx.",
      defaultRate: Math.max(20, (feeRates.fastest || 10) + 8)
    });
  });
  document.getElementById("btnFeePromptPreview").addEventListener("click", executeFeePrompt);

  document.querySelectorAll("[data-close]").forEach(btn => {
    btn.addEventListener("click", () => closeModal(btn.getAttribute("data-close")));
  });
  ["walletModal", "contactPickerModal", "crashModal", "vaultImportModal", "netLogModal", "txInspectorModal", "feePromptModal", "receiveQrModal", "bbqrModal", "labelEditModal", "coldHotWizardModal", "torModal"].forEach(id => {
    document.getElementById(id).addEventListener("click", e => { if (e.target.id === id) closeModal(id); });
  });
  document.addEventListener("keydown", e => {
    if (e.key !== "Escape") return;
    const openModals = Array.from(document.querySelectorAll(".modal-mask.on"));
    if (openModals.length === 0) return;
    const top = openModals[openModals.length - 1];
    if (!top || top.id === "vaultUnlockModal") return;
    if (top.id === "confirmActionModal") resolvePendingConfirm(false);
    else closeModal(top.id);
  });
  [
    ["unlockVaultPass", "btnUnlockVaultConfirm"],
    ["feePromptInput", "btnFeePromptPreview"],
    ["labelEditInput", "btnLabelEditSave"],
    ["welcomeVaultPass", "btnWelcomeVaultImportGo"]
  ].forEach(([inId, btnId]) => {
    const inp = document.getElementById(inId);
    const btn = document.getElementById(btnId);
    if (inp && btn) {
      inp.addEventListener("keydown", e => {
        if (e.key === "Enter") { e.preventDefault(); btn.click(); }
      });
    }
  });
  document.getElementById("confirmActionModal").addEventListener("click", e => {
    if (e.target.id === "confirmActionModal") resolvePendingConfirm(false);
  });
  document.getElementById("btnCancelConfirm").addEventListener("click", () => resolvePendingConfirm(false));
  document.getElementById("btnCancelConfirmX").addEventListener("click", () => resolvePendingConfirm(false));
  document.getElementById("confirmModalOkBtn").addEventListener("click", () => resolvePendingConfirm(true));

  // Extended feature listeners (Fiat / Sub-Accounts / Stonewall / PSBT 0x00 / USB HWI / SPV / BIP-352 / SeedQR)
  document.getElementById("chkFiatToggle").addEventListener("change", e => toggleFiatValuation(e.target.checked));
  document.getElementById("fiatCurrSelect").addEventListener("change", updateFiatDisplay);
  document.getElementById("btnDeriveSubAccount").addEventListener("click", deriveSubAccountFromCurrent);
  document.getElementById("btnStonewallBuild").addEventListener("click", runStonewallBuild);
  document.getElementById("btnPsbtTogglePrevTx").addEventListener("click", () => {
    const box = document.getElementById("psbtPrevTxBox");
    box.style.display = box.style.display === "none" ? "flex" : "none";
  });
  document.getElementById("btnPsbtCancelPrevTx").addEventListener("click", () => {
    document.getElementById("psbtPrevTxBox").style.display = "none";
  });
  document.getElementById("btnPsbtDoAttachPrevTx").addEventListener("click", attachPsbtPrevTx);
  document.getElementById("btnHwiScanPsbt").addEventListener("click", () => scanHwiDevices(false));
  document.getElementById("hwiDeviceList").addEventListener("click", e => {
    const btn = e.target.closest && e.target.closest("[data-hwi-act]");
    if (!btn) return;
    const act = btn.getAttribute("data-hwi-act");
    const idx = parseInt(btn.getAttribute("data-hwi-idx") || "-1", 10);
    const dev = hwiDevices[idx];
    if (!dev) return;
    if (act === "xpub") hwiReadXpubForWatchOnly(dev);
    else if (act === "addr") hwiVerifyOnDevice(dev);
    else if (act === "sign") hwiSignCurrentPsbt(dev);
    else if (act === "ledgerReg") openLedgerRegPanel(dev);
    else if (act === "bitboxPair") hwiBitBoxShowPairing(dev);
  });
  document.getElementById("btnCloseBitBoxPair").addEventListener("click", () => {
    document.getElementById("hwiBitBoxPairBox").style.display = "none";
  });
  document.getElementById("btnCloseLedgerReg").addEventListener("click", () => {
    document.getElementById("hwiLedgerRegBox").style.display = "none";
  });
  document.getElementById("btnFillLedgerFromActive").addEventListener("click", prefillLedgerRegFromActiveWallet);
  document.getElementById("btnDoLedgerRegister").addEventListener("click", submitLedgerWalletRegistration);
  document.getElementById("btnCopyLedgerHmac").addEventListener("click", () => {
    if (lastLedgerHmacHex) copyText(lastLedgerHmacHex, "Ledger HMAC");
  });
  document.getElementById("btnHwiFillWatchOnly").addEventListener("click", async () => {
    const devs = await scanHwiDevices(false);
    if (devs.length > 0) await hwiReadXpubForWatchOnly(devs[0]);
  });
  document.getElementById("btnSyncSpvTip").addEventListener("click", syncSpvTipHeader);
  document.getElementById("btnVerifySpvHeader").addEventListener("click", verifyManualSpvHeader);
  document.getElementById("btnP2pSyncHeaders").addEventListener("click", syncHeadersViaP2p);
  document.getElementById("btnP2pScanFilters").addEventListener("click", scanCompactFiltersViaP2p);
  document.getElementById("btnP2pFetchBlocks").addEventListener("click", fetchMatchedBlocksViaP2p);
  document.getElementById("btnTxGoPayJoin").addEventListener("click", () => {
    if (lastPjUri && document.getElementById("pjUriInput")) {
      document.getElementById("pjUriInput").value = lastPjUri;
    }
    switchTab("tools");
    document.querySelectorAll("[data-tool-sub]").forEach(b => b.classList.toggle("active", b.getAttribute("data-tool-sub") === "privacy"));
    document.querySelectorAll("#pane-tools .sub-pane").forEach(p => p.classList.toggle("active", p.id === "toolSub-privacy"));
    if (lastPjUri) parsePayJoinUriInput();
  });
  document.getElementById("btnTxResolveBip353").addEventListener("click", async () => {
    const inp = document.getElementById("txTo");
    const raw = inp ? inp.value.trim() : "";
    if (!raw) return;
    try {
      showToast(`Resolving ${raw} via DoH + DNSSEC…`);
      const r = await call("btc.bip353Resolve", { humanAddress: raw });
      if (r && r.ok) {
        const chosen = r.silentPaymentAddress || r.address;
        if (chosen) {
          inp.value = chosen;
          if (r.hasAmount && r.amountSats) {
            document.getElementById("txAmount").value = (Number(r.amountSats) / 1e8).toFixed(8).replace(/\.?0+$/, "");
            updateAmountHint();
          }
          await validateRecipientAddr();
          const kindTag = r.silentPaymentAddress ? "BIP-352 Silent Payment" : "On-Chain Address";
          showToast(`DNSSEC verified! Resolved ${r.humanAddress} -> ${kindTag}${r.label ? " (" + r.label + ")" : ""}`);
        }
      }
    } catch (e) {
      showToast(e.message || "BIP-353 DNS resolution failed");
    }
  });
  document.getElementById("btnSendMax").addEventListener("click", async () => {
    const w = getActiveWallet();
    if (!w) { showToast("Select a wallet first"); return; }
    let pool = utxos.filter(u => !u.frozen);
    if (selectedUtxoKeys.size > 0) {
      pool = utxos.filter(u => !u.frozen && selectedUtxoKeys.has(`${u.txid}:${u.vout}`));
    }
    if (pool.length === 0) {
      await refreshBtcNetwork();
      pool = utxos.filter(u => !u.frozen);
      if (selectedUtxoKeys.size > 0) {
        pool = utxos.filter(u => !u.frozen && selectedUtxoKeys.has(`${u.txid}:${u.vout}`));
      }
    }
    if (pool.length === 0) { showToast("No unfrozen UTXOs available — refresh balance first"); return; }
    let totalIn = 0n;
    for (const u of pool) totalIn += BigInt(u.valueSats || 0);
    const feeRate = Math.max(1, Number(getEffectiveFeeRateSatVb()) || 2);
    const toVal = (document.getElementById("txTo") && document.getElementById("txTo").value.trim()) || "";
    const outVb = (toVal.startsWith("bc1p") || toVal.startsWith("tb1p") || toVal.startsWith("sp1") || toVal.startsWith("tsp1")) ? 43
      : ((toVal.startsWith("1") || toVal.startsWith("m") || toVal.startsWith("n")) ? 34 : 31);
    const inVb = btcAddrKind === "taproot" ? 58 : (btcAddrKind === "nested" ? 91 : (btcAddrKind === "legacy" ? 148 : 68));
    const estVb = 11 + inVb * pool.length + outVb;
    const estFee = BigInt(Math.ceil(estVb * feeRate));
    if (totalIn <= estFee + 546n) {
      showToast(`Available balance (${totalIn.toString()} sats) cannot cover estimated fee (${estFee.toString()} sats) plus dust limit`);
      return;
    }
    const maxSats = totalIn - estFee;
    document.getElementById("txAmount").value = (Number(maxSats) / 1e8).toFixed(8).replace(/\.?0+$/, "");
    updateAmountHint();
    showToast(`Filled Max amount: ${maxSats.toString()} sats (${pool.length} UTXO(s), est. fee ${estFee.toString()} sats)`);
  });
  let lastSpScanMatches = [];
  let lastSpScanTxid = "";
  let lastSpSpendRawHex = "";
  let lastSpSpendTxid = "";
  document.getElementById("btnSpScanTx").addEventListener("click", async () => {
    const w = getActiveWallet();
    const rawTxHex = document.getElementById("spScanRawTxInput").value.trim();
    if (!w || !rawTxHex) { showToast("Select a wallet and paste RawTx Hex"); return; }
    try {
      const r = await call("btc.silentPaymentScan", { walletId: w.id, rawTxHex, chain: activeChainId, testnet: isTestnet() });
      const box = document.getElementById("spScanResultBox");
      if (box) box.style.display = "block";
      lastSpScanTxid = String(r.txid || "");
      lastSpScanMatches = Array.isArray(r.matches) ? r.matches : [];
      document.getElementById("spScanResultMeta").textContent = `Tx ${lastSpScanTxid.slice(0, 16)}… · Eligible inputs ${r.eligibleInputCount || 0} · Matches ${r.matchCount || 0}`;
      document.getElementById("spScanResultVal").textContent = (lastSpScanMatches.length > 0)
        ? lastSpScanMatches.map(m => `vout #${m.vout}: ${m.valueSats} sats -> ${m.address} (k=${m.k}, tweak=${String(m.tweakHex || "").slice(0, 16)}…)`).join("\n")
        : "No BIP-352 Silent Payment outputs found for this wallet";
      const actEl = document.getElementById("spScanMatchActions");
      if (actEl) {
        actEl.innerHTML = "";
        lastSpScanMatches.forEach((m, idx) => {
          const btn = document.createElement("button");
          btn.className = "btn sm primary";
          btn.type = "button";
          btn.setAttribute("data-sp-fill-idx", String(idx));
          btn.textContent = `Load Spend vout #${m.vout} (${m.valueSats} sats)`;
          actEl.appendChild(btn);
        });
      }
      if (lastSpScanMatches.length > 0) {
        const m0 = lastSpScanMatches[0];
        document.getElementById("spSpendTxid").value = lastSpScanTxid;
        document.getElementById("spSpendVout").value = String(m0.vout);
        document.getElementById("spSpendValueSats").value = String(m0.valueSats);
        document.getElementById("spSpendTweakHex").value = String(m0.tweakHex || "");
        document.getElementById("spSpendExpectedAddr").value = String(m0.address || "");
      }
      showToast(r.matchCount > 0 ? `Detected ${r.matchCount} BIP-352 Silent Payment(s) and loaded into spend form!` : "Scan complete: no matching silent outputs found");
    } catch (e) {
      showToast(e.message || "BIP-352 Silent Payment scan failed");
    }
  });
  document.getElementById("spScanMatchActions").addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-sp-fill-idx]");
    if (!btn) return;
    const idx = parseInt(btn.getAttribute("data-sp-fill-idx"), 10);
    const m = lastSpScanMatches[idx];
    if (!m) return;
    document.getElementById("spSpendTxid").value = lastSpScanTxid;
    document.getElementById("spSpendVout").value = String(m.vout);
    document.getElementById("spSpendValueSats").value = String(m.valueSats);
    document.getElementById("spSpendTweakHex").value = String(m.tweakHex || "");
    document.getElementById("spSpendExpectedAddr").value = String(m.address || "");
    showToast(`Loaded silent UTXO vout #${m.vout} into spend form`);
  });
  document.getElementById("btnSpSpendSign").addEventListener("click", async () => {
    const w = getActiveWallet();
    if (!w) { showToast("Select a local HD wallet first"); return; }
    const txid = document.getElementById("spSpendTxid").value.trim();
    const vout = document.getElementById("spSpendVout").value.trim() || "0";
    const valueSats = document.getElementById("spSpendValueSats").value.trim();
    const tweakHex = document.getElementById("spSpendTweakHex").value.trim();
    const expectedAddress = document.getElementById("spSpendExpectedAddr").value.trim();
    const toAddress = document.getElementById("spSpendToAddr").value.trim();
    const feeRate = document.getElementById("spSpendFeeRate").value.trim() || "2";
    if (!txid || !valueSats || !tweakHex || !toAddress) {
      showToast("Fill in Silent UTXO TxID, amount (sats), tweak, and destination address");
      return;
    }
    try {
      const r = await call("btc.silentPaymentSpend", {
        walletId: w.id, txid, vout, valueSats, tweakHex, expectedAddress, toAddress, feeRate,
        chain: activeChainId, testnet: isTestnet()
      });
      lastSpSpendRawHex = String(r.rawHex || "");
      lastSpSpendTxid = String(r.txid || "");
      document.getElementById("spSpendOutBox").style.display = "block";
      document.getElementById("spSpendOutMeta").textContent = `TxID ${lastSpSpendTxid.slice(0, 16)}… · ${r.vsize} vB · Fee ${r.feeSats} sats · Output ${r.totalOutSats} sats`;
      document.getElementById("spSpendOutRaw").textContent = lastSpSpendRawHex;
      showToast("BIP-352 Silent Spend signed & self-verified locally!");
    } catch (e) {
      showToast(e.message || "BIP-352 Silent Spend signing failed");
    }
  });
  document.getElementById("btnCopySpSpendRaw").addEventListener("click", () => {
    if (lastSpSpendRawHex) copyText(lastSpSpendRawHex, "Silent Spend RawHex");
  });
  document.getElementById("btnBroadcastSpSpend").addEventListener("click", async () => {
    if (!lastSpSpendRawHex) { showToast("Sign a Silent Spend transaction first"); return; }
    const ok = await askActionConfirm("Broadcast BIP-352 Silent Spend", [
      { label: "Network", value: getNetworkMeta(activeChainId).name, highlight: !isTestnet() },
      { label: "TxID", value: lastSpSpendTxid || "--" },
      { label: "Action", value: "Broadcast signed BIP-352 Silent Payment spend transaction (irreversible)" }
    ], "Broadcast Tx", !isTestnet());
    if (!ok) return;
    try {
      const r = await call("btc.broadcastRawHex", {
        rawTxHex: lastSpSpendRawHex,
        chain: activeChainId,
        testnet: isTestnet(),
        rpcUrl: document.getElementById("txRpc").value.trim(),
        allowSelfSigned: Boolean(document.getElementById("chkAllowSelfSigned").checked)
      });
      showToast(`Silent Spend broadcast! TxID: ${String(r.txid || lastSpSpendTxid).slice(0, 16)}…`);
    } catch (e) {
      showToast(e.message || "Failed to broadcast Silent Spend tx");
    }
  });
  let lastMsP2wshRawHex = "";
  let lastMsP2wshTxid = "";
  document.getElementById("btnMsP2wshSpendSign").addEventListener("click", async () => {
    const w = getActiveWallet();
    const expr = document.getElementById("msExprInput").value.trim();
    const txid = document.getElementById("msP2wshTxid").value.trim();
    const vout = parseInt(document.getElementById("msP2wshVout").value.trim() || "0", 10);
    const valueSats = document.getElementById("msP2wshValSats").value.trim();
    const toAddress = document.getElementById("msP2wshToAddr").value.trim();
    const feeSats = document.getElementById("msP2wshFeeSats").value.trim() || "600";
    const nSequence = parseInt(document.getElementById("msP2wshSeq").value.trim() || "4294967293", 10);
    const nLockTime = parseInt(document.getElementById("msP2wshLock").value.trim() || "0", 10);
    const extraKeys = document.getElementById("msP2wshExtraKeys").value.trim();
    const preimageHex = document.getElementById("msP2wshPreimage").value.trim();
    if (!expr || !txid || !valueSats || !toAddress) {
      showToast("Fill in P2WSH policy expression, 64-char TxID, UTXO amount (sats), and destination address");
      return;
    }
    try {
      const r = await call("btc.miniscriptSpendP2wsh", {
        walletId: w ? w.id : "", expr, txid, vout: Number.isFinite(vout) ? vout : 0, valueSats, toAddress, feeSats,
        nSequence: Number.isFinite(nSequence) ? nSequence : 4294967293,
        nLockTime: Number.isFinite(nLockTime) ? nLockTime : 0,
        extraKeys, preimageHex, chain: activeChainId, testnet: isTestnet()
      });
      document.getElementById("msP2wshExtraKeys").value = "";
      if (r && r.ok) {
        lastMsP2wshRawHex = String(r.rawTxHex || "");
        lastMsP2wshTxid = String(r.txid || "");
        const bBtn = document.getElementById("btnMsP2wshBroadcast");
        if (bBtn) bBtn.style.display = "inline-flex";
        renderInspector("ok", `BIP-143 P2WSH Miniscript signed offline (${r.vsize} vB · fee ${r.feeSats} sats)`, r);
        showToast(r.witnessSummary || "P2WSH Miniscript witness constructed & signed offline!");
      }
    } catch (e) {
      showToast(e.message || "P2WSH Miniscript spend signing failed");
    }
  });
  document.getElementById("btnMsP2wshBroadcast").addEventListener("click", async () => {
    if (!lastMsP2wshRawHex) { showToast("Sign a P2WSH policy transaction first"); return; }
    const ok = await askActionConfirm("Broadcast P2WSH Miniscript Spend", [
      { label: "Network", value: getNetworkMeta(activeChainId).name, highlight: !isTestnet() },
      { label: "TxID", value: lastMsP2wshTxid || "--" },
      { label: "Action", value: "Broadcast signed P2WSH Miniscript policy spend transaction (irreversible)" }
    ], "Broadcast Tx", !isTestnet());
    if (!ok) return;
    try {
      const r = await call("btc.broadcastRawHex", {
        rawTxHex: lastMsP2wshRawHex,
        chain: activeChainId,
        testnet: isTestnet(),
        rpcUrl: document.getElementById("txRpc").value.trim(),
        allowSelfSigned: Boolean(document.getElementById("chkAllowSelfSigned").checked)
      });
      showToast(`P2WSH policy tx broadcast! TxID: ${String(r.txid || lastMsP2wshTxid).slice(0, 16)}…`);
    } catch (e) {
      showToast(e.message || "Failed to broadcast P2WSH policy tx");
    }
  });
  document.getElementById("btnMsSaveWallet").addEventListener("click", async () => {
    const expr = document.getElementById("msExprInput").value.trim();
    if (!expr) { showToast("Enter and compile a Miniscript expression first"); return; }
    const name = `Policy Vault (${getNetworkMeta(activeChainId).short})`;
    try {
      const r = await call("btc.miniscriptWalletCreate", { name, isTapscript: false, expr, chain: activeChainId, testnet: isTestnet() });
      if (r && r.ok) {
        activeWalletId = r.id;
        await refreshWallets();
        showToast(`Saved Miniscript policy wallet "${r.name}"`);
      }
    } catch (e) { showToast(e.message || "Failed to save Miniscript policy wallet"); }
  });
  document.getElementById("btnMsTapSaveWallet").addEventListener("click", async () => {
    const w = getActiveWallet();
    const leafLines = document.getElementById("msTapLeavesInput").value.trim();
    const internalKeyHex = document.getElementById("msTapInternalKey").value.trim();
    if (!leafLines) { showToast("Enter at least 1 Tapscript leaf expression first"); return; }
    const name = `Tapscript Vault (${getNetworkMeta(activeChainId).short})`;
    try {
      const r = await call("btc.miniscriptWalletCreate", {
        walletId: w ? w.id : "", name, isTapscript: true, leafLines, internalKeyHex, chain: activeChainId, testnet: isTestnet()
      });
      if (r && r.ok) {
        activeWalletId = r.id;
        await refreshWallets();
        showToast(`Saved Tapscript policy wallet "${r.name}"`);
      }
    } catch (e) { showToast(e.message || "Failed to save Tapscript policy wallet"); }
  });
  document.getElementById("btnMsTapCreatePsbt").addEventListener("click", async () => {
    const w = getActiveWallet();
    const rawSeq = parseInt(document.getElementById("msSpendSeq").value || "4294967293", 10);
    const nSeq = Number.isFinite(rawSeq) ? rawSeq : 4294967293;
    try {
      const r = await call("btc.psbtCreateTapscript", {
        walletId: w ? w.id : "",
        internalKeyHex: document.getElementById("msTapInternalKey").value.trim(),
        leafLines: document.getElementById("msTapLeavesInput").value.trim(),
        leafIndex: parseInt(document.getElementById("msSpendLeafIdx").value || "0", 10) || 0,
        txid: document.getElementById("msSpendTxid").value.trim(),
        vout: parseInt(document.getElementById("msSpendVout").value || "0", 10) || 0,
        valueSats: document.getElementById("msSpendValSats").value.trim(),
        toAddress: document.getElementById("msSpendToAddr").value.trim(),
        feeSats: document.getElementById("msSpendFeeSats").value.trim() || "600",
        nSequence: nSeq,
        chain: activeChainId, testnet: isTestnet()
      });
      if (r && r.ok && r.psbtBase64) {
        if (document.getElementById("psbtBase64Input")) document.getElementById("psbtBase64Input").value = r.psbtBase64;
        copyText(r.psbtBase64, "BIP-371 Tapscript PSBT");
        showToast("Built BIP-371 Tapscript PSBT & loaded into PSBT tab");
      }
    } catch (e) { showToast(e.message || "Failed to build BIP-371 Tapscript PSBT"); }
  });
  document.getElementById("btnMsTapSignPsbt").addEventListener("click", async () => {
    const w = getActiveWallet();
    const psbtBase64 = document.getElementById("psbtBase64Input") ? document.getElementById("psbtBase64Input").value.trim() : "";
    if (!w || !psbtBase64) { showToast("Generate or paste a BIP-371 Tapscript PSBT and select a signing hot wallet"); return; }
    try {
      const r = await call("btc.psbtSignTapscript", {
        walletId: w.id, psbtBase64, branch: 0,
        index: parseInt(document.getElementById("msSpendSlotIdx").value || "0", 10) || 0,
        chain: activeChainId, testnet: isTestnet()
      });
      if (r && r.ok && r.signedPsbtBase64) {
        document.getElementById("psbtBase64Input").value = r.signedPsbtBase64;
        showToast(`BIP-371 signed! Progress ${r.validSigCount}/${r.threshold}${r.readyToFinalize ? " (threshold met — ready to finalize)" : ""}`);
      }
    } catch (e) { showToast(e.message || "BIP-371 Tapscript PSBT signing failed"); }
  });
  document.getElementById("btnTorToggle").addEventListener("click", toggleManagedTor);
  document.getElementById("btnTorModalStart").addEventListener("click", startOrAttachTorNow);
  document.getElementById("btnTorModalStop").addEventListener("click", stopManagedTorNow);
  document.getElementById("btnTorModalPick").addEventListener("click", pickTorBinaryFile);
  document.getElementById("btnTorModalDownload").addEventListener("click", () => {
    call("app.openUrl", { url: "https://www.torproject.org/download/tor/" });
  });
  document.getElementById("btnMsTapSpend").addEventListener("click", runTapscriptLeafSpend);
  document.getElementById("balHistRangeBar").addEventListener("click", e => {
    const btn = e.target.closest && e.target.closest("[data-bal-range]");
    if (!btn) return;
    activeBalHistRange = btn.getAttribute("data-bal-range") || "all";
    document.querySelectorAll("[data-bal-range]").forEach(b => {
      b.classList.toggle("active", b.getAttribute("data-bal-range") === activeBalHistRange);
    });
    renderAnalyticsCharts();
  });
  document.getElementById("btnPjParse").addEventListener("click", parsePayJoinUriInput);
  document.getElementById("btnPjBuildUri").addEventListener("click", buildMyPayJoinUri);
  document.getElementById("btnCopyPjUri").addEventListener("click", () => {
    if (lastPjUri) copyText(lastPjUri, "BIP-78 PayJoin URI");
  });
  document.getElementById("btnPjSend").addEventListener("click", runPayJoinSend);
  document.getElementById("btnPjReceiveProposal").addEventListener("click", runPayJoinReceiveProposal);
  document.getElementById("btnMsPresetInherit").addEventListener("click", () => runMiniscriptPreset("inheritance"));
  document.getElementById("btnMsPresetDegrade").addEventListener("click", () => runMiniscriptPreset("degrading2of3"));
  document.getElementById("btnMsCompile").addEventListener("click", runMiniscriptCompile);
  document.getElementById("btnCopyMsAddr").addEventListener("click", () => {
    if (lastMsAddrOrHash) copyText(lastMsAddrOrHash, "Miniscript Policy Output");
  });
  document.getElementById("btnMsFillTapDemo").addEventListener("click", () => {
    if (!isTestnet()) {
      showToast("Blocked on Mainnet: example uses publicly known test keys (1, 2, 3). Switch to Testnet / Signet / Regtest first!");
      return;
    }
    document.getElementById("msTapLeavesInput").value =
      "Daily Single-Sig|pk(79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)\n" +
      "1-Year Inheritance|and_v(v:pk(c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5),older(52560))\n" +
      "Emergency 2-of-3|multi_a(2,79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5,f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)";
    showToast("[TESTNET ONLY] Loaded 3-leaf Tapscript example using public demo keys — NEVER send real BTC!");
  });
  document.getElementById("btnMsBuildTapTree").addEventListener("click", runBuildTapscriptTree);
  document.getElementById("btnCopyMsTapAddr").addEventListener("click", () => {
    if (lastTapTreeAddr) copyText(lastTapTreeAddr, "Multi-Leaf Taproot Address");
  });
  document.getElementById("btnLoadSilentPayment").addEventListener("click", loadMySilentPayment);
  document.getElementById("btnCopySpAddr").addEventListener("click", () => {
    if (lastSpAddress) copyText(lastSpAddress, "BIP-352 Silent Payment Code");
  });
  document.getElementById("btnQrSpAddr").addEventListener("click", () => {
    if (lastSpAddress) openReceiveQrModal("", "BIP-352 Silent Payment Code (sp1q...)", lastSpAddress);
  });
  document.getElementById("btnDeriveSpOut").addEventListener("click", deriveSilentPaymentOut);
  document.getElementById("btnCopySpDerived").addEventListener("click", () => {
    if (lastSpDerivedAddr) copyText(lastSpDerivedAddr, "One-Time Taproot Address");
  });
  document.getElementById("btnUseSpDerived").addEventListener("click", () => {
    if (!lastSpDerivedAddr) return;
    document.getElementById("txTo").value = lastSpDerivedAddr;
    switchTab("transfer");
    validateRecipientAddr();
    showToast("Filled BIP-352 one-time Taproot address into Send recipient");
  });
  document.getElementById("btnExportSeedQrStd").addEventListener("click", () => exportCurrentSeedQr(false));
  document.getElementById("btnExportSeedQrCmp").addEventListener("click", () => exportCurrentSeedQr(true));
  document.getElementById("btnSeedQrToggleMask").addEventListener("click", () => {
    if (!lastSeedQrVal) return;
    seedQrRevealed = !seedQrRevealed;
    document.getElementById("seedQrVal").textContent = seedQrRevealed ? lastSeedQrVal : "••••••••••••••••••••••••••••••••";
    document.getElementById("btnSeedQrToggleMask").textContent = seedQrRevealed ? "Hide" : "Show";
  });
  document.getElementById("btnSeedQrCopy").addEventListener("click", () => {
    if (lastSeedQrVal) copyText(lastSeedQrVal, "SeedQR (Sensitive)", true);
  });
  document.getElementById("btnSeedQrShowQr").addEventListener("click", () => {
    if (!lastSeedQrVal) return;
    openReceiveQrModal("", lastSeedQrCompact ? "Compact SeedQR (Binary Entropy)" : "Standard SeedQR (Digits)", lastSeedQrVal, { sensitive: true, binaryHex: lastSeedQrCompact });
  });
  document.getElementById("btnDecodeSeedQr").addEventListener("click", decodeSeedQrInput);
  bindHelpPopovers();
}

async function init() {
  bindEvents();
  try {
    const ch = await call("win.chrome");
    if (ch && ch.native) document.body.classList.add("mac");
  } catch (_) {}
  try {
    await initI18n();
  } catch (_) {}
  try {
    const cs = await call("web3.chains");
    chains = Array.isArray(cs) ? cs : [];
    await refreshProxyStatus();
    await refreshTorStatus();
    await refreshAirGapStatus();
    await refreshNetLogs();
    await refreshPqcLockStatus();
    await refreshWallets();
    await refreshBip329Labels();
    updateAddressDisplay();
    renderUtxoList();
    renderHdAddrList();
    await loadCachedWalletScan();
    await loadBalanceHistory();
    await refreshSpvStatus();
    renderAnalyticsCharts();
    await refreshContacts();
    await refreshHistory();
    updateBatchSummary();
    await checkCrashStatus();
  } catch (e) {
    showToast("Initialization failed: " + (e.message || e));
  } finally {
    try { await call("win.ready"); } catch (_) {}
  }
}

window.addEventListener("DOMContentLoaded", init);
