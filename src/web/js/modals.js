// Modal lifecycle, tab/scene switches, confirmation sheet & coin control banners
function openModal(id) {
  const m = document.getElementById(id);
  if (m) m.classList.add("on");
}

function discardActiveDraft() {
  const id = currentDraftId;
  currentDraftId = "";
  currentChallengeIndices = [];
  if (id) call("web3.discardDraft", { draftId: id }).catch(() => {});
}

function clearVerifyInputs() {
  for (let i = 0; i < 3; i++) {
    const inp = document.getElementById("verifyWord" + i);
    if (inp) { inp.value = ""; inp.removeAttribute("aria-invalid"); }
  }
  const err = document.getElementById("backupVerifyErr");
  if (err) err.textContent = "";
}

function renderMnemonicGrid(phrase) {
  const grid = document.getElementById("mnemonicGrid");
  const btn = document.getElementById("btnToggleMnemonic");
  if (!grid) return;
  const parts = String(phrase || "").split(/\s+/).filter(Boolean);
  grid.classList.toggle("cols-6", parts.length >= 24);
  grid.classList.toggle("masked", !mnemonicRevealed);
  grid.innerHTML = parts.map((w, i) => `
    <div class="word-pill"><span class="word-idx">${i + 1}.</span><span>${mnemonicRevealed ? escHtml(w) : "•••••"}</span></div>
  `).join("");
  if (btn) {
    btn.textContent = mnemonicRevealed ? "Hide Mnemonic" : "Reveal Mnemonic";
    btn.setAttribute("aria-pressed", mnemonicRevealed ? "true" : "false");
  }
}

function renderChallengeInputs(indices) {
  const arr = Array.isArray(indices) && indices.length === 3 ? indices : [1, 2, 3];
  for (let i = 0; i < 3; i++) {
    const lbl = document.getElementById("verifyLabel" + i);
    if (lbl) lbl.textContent = `Word #${arr[i]}`;
  }
  clearVerifyInputs();
}

function closeModal(id) {
  hideHelpPopover();
  const m = document.getElementById(id);
  if (m) m.classList.remove("on");
  if (id === "netLogModal" && netLogPollTimer) {
    clearInterval(netLogPollTimer);
    netLogPollTimer = null;
  }
  if (id === "walletModal") {
    discardActiveDraft();
    generatedMnemonic = "";
    generatedPreviewData = null;
    lastPreviewData = null;
    mnemonicRevealed = false;
    mnemonicGenSeq++;
    clearVerifyInputs();
    const wm = document.getElementById("wMnemonic");
    if (wm) wm.value = "";
    const grid = document.getElementById("mnemonicGrid");
    if (grid) { grid.innerHTML = ""; grid.classList.add("masked"); }
    const ack = document.getElementById("wBackupAck");
    if (ack) ack.checked = false;
    const warn = document.getElementById("compromisedWarnBox");
    if (warn) warn.style.display = "none";
    msLocalXpubInfo = null;
    msPreviewData = null;
    msPreviewSeq++;
    clearTimeout(msPreviewTimer);
    const msIn = document.getElementById("msCosignerInput");
    if (msIn) msIn.value = "";
    const msDesc = document.getElementById("msDescPreviewBox");
    if (msDesc) msDesc.style.display = "none";
    const wp = document.getElementById("wPassphrase");
    if (wp) wp.value = "";
    const wo = document.getElementById("watchOnlyDescInput");
    if (wo) wo.value = "";
  }
  if (id === "bbqrModal") {
    stopBbqrPlayback();
    stopQrCamera();
    const bp = document.getElementById("bbqrVaultPassInput");
    if (bp) bp.value = "";
    const bi = document.getElementById("bbqrDecodeInput");
    if (bi) bi.value = "";
  }
  if (id === "receiveQrModal") {
    qrTargetAddr = "";
    qrTargetSensitive = false;
    const rt = document.getElementById("receiveBip21Text");
    if (rt) rt.textContent = "--";
    const rs = document.getElementById("receiveQrSvg");
    if (rs) rs.innerHTML = "";
  }
  if (id === "vaultImportModal") {
    const vp = document.getElementById("welcomeVaultPass");
    if (vp) vp.value = "";
  }
}

function setDrawerOpen(open) {
  const d = document.getElementById("inspectorDrawer");
  if (d) d.classList.toggle("open", Boolean(open));
}

function askActionConfirm(title, rows, confirmText, danger) {
  return new Promise(resolve => {
    if (pendingConfirmResolve) { pendingConfirmResolve(false); pendingConfirmResolve = null; }
    pendingConfirmResolve = resolve;
    document.getElementById("confirmModalTitle").textContent = title;
    document.getElementById("confirmModalBody").innerHTML = rows.map(r => `
      <div class="kv-card">
        <div class="kv-hdr"><span>${escHtml(r.label)}</span></div>
        <div class="kv-val" style="${r.highlight ? "color:var(--warn);font-weight:600;" : ""}">${isLikelyBtcAddressText(r.value) ? renderAddrEdgeHtml(r.value) : escHtml(r.value)}</div>
      </div>
    `).join("");
    const okBtn = document.getElementById("confirmModalOkBtn");
    okBtn.textContent = confirmText || "Confirm";
    okBtn.className = danger ? "btn danger" : "btn primary";
    openModal("confirmActionModal");
  });
}

function resolvePendingConfirm(ok) {
  const fn = pendingConfirmResolve;
  pendingConfirmResolve = null;
  closeModal("confirmActionModal");
  if (fn) fn(Boolean(ok));
}

function showAboutModal() {
  if (window.LP && typeof LP.openAboutModal === "function") {
    LP.openAboutModal({
      app: "btcwitwallet",
      name: "BTCWit Wallet",
      badge: "BTC",
      version: "1.1.1",
      dataDir: "BTCWitWallet",
      tagline: "Self-custodial open-source native Bitcoin desktop wallet (SegWit / Taproot / Multisig / PSBT / Miniscript)",
      features: ["BIP-39/32/44/49/84/86/48/85 HD, Watch-Only, P2WSH Multisig & Miniscript/Tapscript vaults", "BIP-174/370 PSBT, USB Hardware Wallets (Coldcard / Trezor / Ledger / BitBox02), BBQr & BC-UR 2.0 Air-Gap", "MuSig2 (BIP-327), Silent Payments (BIP-352), PayJoin (BIP-78/77), CoinJoin/Stonewall & Neutrino SPV", "Post-quantum hybrid .btcwitvault backup (X-Wing KEM + Argon2id + AES-256-GCM-SIV + ML-DSA-65/SLH-DSA)"],
      url: "https://github.com/btcwit/btcwit-wallet",
      onOpenUrl: (u) => call("app.openUrl", { url: u })
    });
  }
}

function switchTab(tabId) {
  if (tabId === "batch") {
    tabId = "transfer";
    setTxScene("batch");
  }
  ["transfer", "psbt", "utxo", "history", "tools", "contacts", "pqc"].forEach(id => {
    const nav = document.getElementById("nav-" + id);
    const pane = document.getElementById("pane-" + id);
    if (nav) nav.classList.toggle("active", id === tabId);
    if (pane) pane.classList.toggle("active", id === tabId);
  });
  if (tabId === "pqc") refreshPqcPanel();
  if (tabId === "psbt") refreshPsbtWalletSelectors();
  if (tabId === "utxo") renderHdAddrList();
  if (tabId === "tools") refreshBip329Labels();
}

function setUtxoSub(sub) {
  const allowed = ["utxos", "addrs", "analytics"];
  activeUtxoSub = allowed.includes(sub) ? sub : "utxos";
  document.querySelectorAll("[data-utxo-sub]").forEach(b => {
    b.classList.toggle("active", b.getAttribute("data-utxo-sub") === activeUtxoSub);
  });
  allowed.forEach(k => {
    const p = document.getElementById("utxoSub-" + k);
    if (p) p.classList.toggle("active", k === activeUtxoSub);
  });
  if (activeUtxoSub === "addrs") renderHdAddrList();
  if (activeUtxoSub === "analytics") {
    refreshSpvStatus();
    loadBalanceHistory();
  }
}

function setToolSub(sub) {
  const allowed = ["msg", "labels", "wif", "bip85", "health", "privacy", "miniscript"];
  activeToolSub = allowed.includes(sub) ? sub : "msg";
  document.querySelectorAll("[data-tool-sub]").forEach(b => {
    b.classList.toggle("active", b.getAttribute("data-tool-sub") === activeToolSub);
  });
  allowed.forEach(k => {
    const p = document.getElementById("toolSub-" + k);
    if (p) p.classList.toggle("active", k === activeToolSub);
  });
  if (activeToolSub === "labels") refreshBip329Labels();
}

function setBtcAddrKind(kind, persist) {
  const valid = ["segwit", "taproot", "nested", "legacy"];
  btcAddrKind = valid.includes(kind) ? kind : "segwit";
  btcUseTaproot = (btcAddrKind === "taproot");
  lastBtcExposure = null;
  utxos = [];
  scannedSlots = [];
  lastBalanceBtcNum = null;
  selectedUtxoKeys.clear();
  updateCoinCtrlBanner();
  const balEl = document.getElementById("balanceText");
  if (balEl) balEl.textContent = "-- BTC";
  const balSubEl = document.getElementById("balanceSubText");
  if (balSubEl) balSubEl.textContent = "Click Refresh to sync balance, UTXOs & fee rates";
  const utxoSumEl = document.getElementById("utxoSummaryStrip");
  if (utxoSumEl) utxoSumEl.textContent = "Not synced";
  updateFiatDisplay();
  const w = getActiveWallet();
  if (persist !== false && w && !w.btcIsMultisig && !w.btcIsWatchOnly && !w.btcIsMiniscript) {
    const kEnum = BTC_KIND_NAME_TO_ENUM[btcAddrKind] || 0;
    if (Number(w.btcDefaultAddrKind) !== kEnum) {
      w.btcDefaultAddrKind = kEnum;
      w.btcPreferTaproot = (kEnum === 1);
      call("btc.setDefaultAddrKind", { walletId: w.id, addrKind: btcAddrKind }).catch(() => {});
    }
  }
  refreshBtcHdSlots(false);
  renderWalletList();
  renderUtxoList();
  renderHdAddrList();
  loadCachedWalletScan();
}

function setTxScene(scene) {
  const allowed = ["normal", "batch", "opreturn", "script", "runes"];
  activeTxScene = allowed.includes(scene) ? scene : "normal";
  document.querySelectorAll("[data-tx-scene]").forEach(b => {
    b.classList.toggle("active", b.getAttribute("data-tx-scene") === activeTxScene);
  });
  const showRecip = (activeTxScene === "normal" || activeTxScene === "opreturn" || activeTxScene === "runes");
  const recipWrap = document.getElementById("sceneRecipientWrap");
  if (recipWrap) recipWrap.style.display = showRecip ? "flex" : "none";
  const fieldAmt = document.getElementById("fieldAmount");
  if (fieldAmt) fieldAmt.style.display = (activeTxScene === "normal" || activeTxScene === "opreturn" || activeTxScene === "runes") ? "flex" : "none";
  const toLbl = document.getElementById("txToLabel");
  const amtLbl = document.getElementById("txAmountLabel");
  if (toLbl) {
    toLbl.textContent = activeTxScene === "opreturn"
      ? "Optional Recipient Address (blank = OP_RETURN data + change back to wallet)"
      : (activeTxScene === "runes" ? "Rune Recipient Address (blank = 546 sats to active wallet address)" : "Recipient Address");
  }
  if (amtLbl) {
    amtLbl.textContent = activeTxScene === "runes" ? "Postage BTC Amount (default 0.00000546 BTC)" : "Amount";
  }
  document.getElementById("sceneBatchBox").style.display = activeTxScene === "batch" ? "flex" : "none";
  document.getElementById("sceneOpRetBox").style.display = activeTxScene === "opreturn" ? "flex" : "none";
  document.getElementById("sceneRunesBox").style.display = activeTxScene === "runes" ? "flex" : "none";
  document.getElementById("sceneScriptBox").style.display = activeTxScene === "script" ? "flex" : "none";
  const feeSec = document.getElementById("feeSection");
  const actBar = document.getElementById("transferActionBar");
  if (feeSec) feeSec.style.display = activeTxScene === "script" ? "none" : "flex";
  if (actBar) actBar.style.display = activeTxScene === "script" ? "none" : "flex";
  const simBtn = document.getElementById("btnSimulate");
  if (simBtn) simBtn.style.display = (activeTxScene === "normal" && !(getActiveWallet() && getActiveWallet().btcIsMultisig)) ? "" : "none";
  updateCoinCtrlBanner();
}

function setCoopMode(mode) {
  const allowed = ["psbt", "musig2", "coinjoin"];
  activeCoopMode = allowed.includes(mode) ? mode : "psbt";
  document.querySelectorAll("[data-coop-mode]").forEach(b => {
    b.classList.toggle("active", b.getAttribute("data-coop-mode") === activeCoopMode);
  });
  allowed.forEach(m => {
    const pane = document.getElementById("coop-" + m);
    if (pane) pane.classList.toggle("active", m === activeCoopMode);
  });
}

function updateCoinCtrlBanner() {
  const banner = document.getElementById("coinCtrlBanner");
  const txt = document.getElementById("coinCtrlText");
  const useBtn = document.getElementById("btnUseSelectedUtxos");
  const picked = utxos.filter(u => selectedUtxoKeys.has(`${u.txid}:${u.vout}`));
  const totalSats = picked.reduce((a, u) => a + (Number(u.valueSats) || 0), 0);
  if (useBtn) {
    useBtn.style.display = picked.length > 0 ? "inline-flex" : "none";
    useBtn.textContent = `Send Selected (${picked.length})`;
  }
  if (!banner || !txt) return;
  if (picked.length > 0 && activeTxScene !== "script") {
    banner.style.display = "flex";
    txt.textContent = `Manual coin control locked: ${picked.length} UTXO(s) · Total ${satsToBtcText(totalSats)} BTC (${totalSats} sats)`;
  } else {
    banner.style.display = "none";
  }
}

function updateOpRetByteCount() {
  const inp = document.getElementById("txOpRetInput");
  const badge = document.getElementById("opRetByteCount");
  if (!inp || !badge) return;
  const v = inp.value;
  let bytes = 0;
  if (opRetMode === "hex") {
    const clean = v.trim().replace(/^0x/i, "");
    bytes = Math.ceil(clean.length / 2);
  } else {
    bytes = new TextEncoder().encode(v).length;
  }
  badge.textContent = `${bytes} / 80 B`;
  badge.style.color = bytes > 80 ? "var(--err)" : (bytes > 0 ? "var(--ok)" : "");
}

function updateScriptTemplateUi() {
  const sel = document.getElementById("scriptTemplateSelect");
  if (!sel) return;
  const k = sel.value;
  const lockLbl = document.getElementById("scriptLockLabel");
  const lockInp = document.getElementById("scriptLockValue");
  const secPub = document.getElementById("scriptSecPubField");
  const htlcPre = document.getElementById("scriptHtlcPreField");
  const secWrap = document.getElementById("scriptSecondaryPathWrap");
  const secLbl = document.getElementById("scriptSecondaryPathLbl");
  if (k === "cltv") {
    if (lockLbl) lockLbl.textContent = "CLTV Absolute Block Height (< 500M) or Unix Timestamp";
    if (lockInp && (lockInp.value === "144" || !lockInp.value)) lockInp.value = "900000";
    if (secPub) secPub.style.display = "none";
    if (htlcPre) htlcPre.style.display = "none";
    if (secWrap) secWrap.style.display = "none";
  } else if (k === "csv") {
    if (lockLbl) lockLbl.textContent = "CSV Relative Delay Blocks (1..65535, e.g. 144 ≈ 1 day)";
    if (lockInp && Number(lockInp.value) > 65535) lockInp.value = "144";
    if (secPub) secPub.style.display = "flex";
    if (htlcPre) htlcPre.style.display = "none";
    if (secWrap) secWrap.style.display = "inline-flex";
    if (secLbl) secLbl.textContent = "Use CSV Delayed Recovery Path (Backup Key)";
  } else {
    if (lockLbl) lockLbl.textContent = "HTLC Refund Timeout Height / Timestamp";
    if (lockInp && (lockInp.value === "144" || !lockInp.value)) lockInp.value = "900100";
    if (secPub) secPub.style.display = "flex";
    if (htlcPre) htlcPre.style.display = "flex";
    if (secWrap) secWrap.style.display = "inline-flex";
    if (secLbl) secLbl.textContent = "Use Timeout Refund Path (Sender)";
  }
}

