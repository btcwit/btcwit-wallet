// BIP-329 labels, CSV export, BIP-322/137, WIF sweep, BIP-85, Air-Gap, Health/Drill, Tor, P2P, SPV & Charts
async function checkCrashStatus() {
  try {
    const st = await call("app.crashStatus");
    const banner = document.getElementById("crashBanner");
    const wCrash = document.getElementById("btnWelcomeCrash");
    const sCrash = document.getElementById("btnSideCrash");
    if (st && st.logPath) document.getElementById("crashLogPathText").textContent = st.logPath;
    if (st && st.hasCrash && st.report) {
      banner.style.display = "flex";
      if (wCrash) wCrash.style.display = "inline";
      if (sCrash) sCrash.style.display = "inline";
      document.getElementById("crashReportPre").textContent = st.report;
    } else {
      banner.style.display = "none";
      if (wCrash) wCrash.style.display = "none";
      if (sCrash) sCrash.style.display = "none";
      document.getElementById("crashReportPre").textContent = "No crash records found.";
    }
  } catch (_) {}
}

// ---- BIP-329 Standard Wallet Labels ----

function getBip329Label(type, ref) {
  if (!type || !ref) return "";
  return bip329Map.get(`${type}:${ref}`) || "";
}

async function refreshBip329Labels() {
  try {
    const r = await call("btc.labelsList");
    bip329Labels = (r && Array.isArray(r.labels)) ? r.labels : [];
  } catch (_) {
    bip329Labels = [];
  }
  bip329Map = new Map();
  bip329Labels.forEach(it => bip329Map.set(`${it.type}:${it.ref}`, it.label));
  renderBip329LabelList();
  renderUtxoList();
  renderHdAddrList();
}

function renderBip329LabelList() {
  const box = document.getElementById("bip329LabelList");
  if (!box) return;
  if (bip329Labels.length === 0) {
    box.innerHTML = '<div class="list-empty">No BIP-329 labels yet (add above, or click "Label" on any UTXO, address, or transaction row)</div>';
    return;
  }
  box.innerHTML = bip329Labels.map(it => `
    <div class="list-row">
      <div style="min-width:0;flex:1;">
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
          <span class="tag">${escHtml(it.type)}</span>
          <span class="label-pill">${escHtml(it.label)}</span>
        </div>
        <div class="mono" style="font-size:11.5px;color:var(--muted);margin-top:2px;word-break:break-all;">${escHtml(it.ref)}</div>
      </div>
      <div style="display:flex;gap:4px;">
        <button class="btn sm ghost" type="button" data-b329-edit="${escHtml(it.type)}|${escHtml(it.ref)}">Edit</button>
        <button class="btn sm ghost" type="button" data-b329-del="${escHtml(it.type)}|${escHtml(it.ref)}">Delete</button>
      </div>
    </div>
  `).join("");
}

function openLabelEditModal(type, ref) {
  pendingLabelEdit = { type, ref };
  document.getElementById("labelEditTitle").textContent = `Edit BIP-329 Label (${type})`;
  document.getElementById("labelEditRefText").textContent = ref;
  document.getElementById("labelEditInput").value = getBip329Label(type, ref);
  openModal("labelEditModal");
  document.getElementById("labelEditInput").focus();
}

async function saveLabelEditModal() {
  if (!pendingLabelEdit) return;
  const { type, ref } = pendingLabelEdit;
  const label = document.getElementById("labelEditInput").value.trim();
  pendingLabelEdit = null;
  closeModal("labelEditModal");
  try {
    await call("btc.labelSet", { type, ref, label });
    await refreshBip329Labels();
    await refreshHistory();
    showToast(label ? "Saved BIP-329 label" : "Cleared label");
  } catch (e) {
    showToast(e.message || "Failed to save label");
  }
}

// ---- CSV Transaction Export ----

async function exportHistoryCsv() {
  const list = document.getElementById("historyList")._items || [];
  if (list.length === 0) { showToast("No transactions to export"); return; }
  const csvEsc = v => `"${String(v == null ? "" : v).replace(/"/g, '""')}"`;
  const lines = ["txid,chain,status,amount,symbol,from,to,label"];
  list.forEach(r => {
    lines.push([
      r.txid, r.chain || "btc", r.status, r.amount, r.symbol || "BTC",
      r.fromAddress || "", r.toAddress || "", getBip329Label("tx", r.txid)
    ].map(csvEsc).join(","));
  });
  await copyText(lines.join("\n"), "CSV Statement");
  showToast(`Copied ${list.length} transaction(s) as CSV (with BIP-329 labels)`);
}

// ---- Pro Tools Handlers (BIP-322/137 · WIF · BIP-85 · Descriptor) ----

async function doMsgSign() {
  const w = getActiveWallet();
  if (!w) { showToast("Select a BTC wallet first"); return; }
  const msg = document.getElementById("msgSignText").value;
  if (!msg) { showToast("Enter a message to sign first"); return; }
  const bip322 = document.getElementById("msgSignStdSelect").value !== "bip137";
  try {
    const r = await call("btc.signMessage", {
      walletId: w.id,
      chain: activeChainId,
      testnet: isTestnet(),
      addrKind: btcAddrKind,
      btcTaproot: btcUseTaproot,
      branch: activeBtcBranch,
      slotIndex: activeBtcSlotIndex,
      bip322,
      message: msg
    });
    document.getElementById("msgSignOutMeta").textContent = `${r.standard} · Address ${r.address}`;
    document.getElementById("msgSignOutVal").textContent = r.signature || "--";
    document.getElementById("msgSignOutBox").style.display = "flex";
    document.getElementById("msgVerifyAddr").value = r.address || "";
    document.getElementById("msgVerifyText").value = msg;
    document.getElementById("msgVerifySig").value = r.signature || "";
    showToast(`Signed message with ${r.standard}`);
  } catch (e) {
    showToast(e.message || "Message signing failed");
  }
}

async function doMsgVerify() {
  const address = document.getElementById("msgVerifyAddr").value.trim();
  const message = document.getElementById("msgVerifyText").value;
  const signature = document.getElementById("msgVerifySig").value.trim();
  if (!address || !signature) { showToast("Enter signer address and Base64 signature"); return; }
  const tag = document.getElementById("msgVerifyResultTag");
  try {
    const r = await call("btc.verifyMessage", { address, message, signature });
    if (r.valid) {
      tag.className = "tag ok";
      tag.textContent = `✓ Valid (${r.standard})`;
      showToast(`Signature verified (${r.standard})`);
    } else {
      tag.className = "tag err";
      tag.textContent = "✕ Invalid Signature";
      showToast(r.detail || "Signature is invalid or does not match");
    }
  } catch (e) {
    tag.className = "tag err";
    tag.textContent = "✕ Verification Error";
    showToast(e.message || "Signature verification failed");
  }
}

async function doWifInspect() {
  const wif = document.getElementById("wifSecretInput").value.trim();
  const bip38Passphrase = (document.getElementById("wifBip38PassInput") && document.getElementById("wifBip38PassInput").value) || "";
  if (!wif) { showToast("Paste a WIF or BIP-38 (6P...) private key"); return; }
  try {
    const r = await call("btc.wifInspect", { wif, bip38Passphrase, chain: activeChainId, testnet: isTestnet() });
    if (r.isBip38 && r.needsPassphrase) {
      document.getElementById("wifBip38PassWrap").style.display = "flex";
      document.getElementById("wifBip38PassInput").focus();
      showToast("BIP-38 encrypted paper key (6P...) detected — enter passphrase and click Derive");
      return;
    }
    document.getElementById("wifAddrWpk").textContent = r.p2wpkh || "(Uncompressed pubkeys do not support SegWit)";
    document.getElementById("wifAddrTr").textContent = r.p2tr || "(Uncompressed pubkeys do not support Taproot)";
    document.getElementById("wifAddrSh").textContent = r.p2shP2wpkh || "(Uncompressed pubkeys do not support P2SH-P2WPKH)";
    document.getElementById("wifAddrPkh").textContent = r.p2pkh || "--";
    document.getElementById("wifInspectBox").style.display = "flex";
    showToast(`${r.isBip38 ? "BIP-38 decrypted" : "Valid WIF"} (${r.isTestnet ? "Testnet" : "Mainnet"} · ${r.compressed ? "Compressed" : "Uncompressed"})`);
  } catch (e) {
    showToast(e.message || "Failed to parse WIF / BIP-38 key");
  }
}

async function doWifSweep(broadcast) {
  const wif = document.getElementById("wifSecretInput").value.trim();
  const bip38Passphrase = (document.getElementById("wifBip38PassInput") && document.getElementById("wifBip38PassInput").value) || "";
  const targetAddress = document.getElementById("wifTargetAddrInput").value.trim() || getActiveAddress();
  if (!wif) { showToast("Paste a WIF or BIP-38 (6P...) private key first"); return; }
  if (wif.startsWith("6P") && !bip38Passphrase) {
    document.getElementById("wifBip38PassWrap").style.display = "flex";
    document.getElementById("wifBip38PassInput").focus();
    showToast("Enter the BIP-38 (6P...) decryption passphrase first");
    return;
  }
  if (!targetAddress) { showToast("Enter a sweep destination address first"); return; }
  if (broadcast) {
    const ok = await askActionConfirm(
      "Confirm WIF / BIP-38 Paper Wallet Sweep & Broadcast",
      [
        { label: "Network", value: getNetworkMeta(activeChainId).name, highlight: isTestnet() },
        { label: "Sweep Destination", value: targetAddress, highlight: true },
        { label: "Security Note", value: "Sweeps all balances across all 4 derived address types to the target address; private key is wiped immediately afterward." }
      ],
      "Sweep & Broadcast",
      false
    );
    if (!ok) return;
  }
  try {
    showToast("Scanning paper wallet derived addresses & building sweep tx…");
    const r = await call("btc.wifSweep", {
      wif,
      bip38Passphrase,
      targetAddress,
      chain: activeChainId,
      testnet: isTestnet(),
      feeRateSatVb: Number(document.getElementById("wifFeeRateInput").value.trim()) || 0,
      rpcUrl: document.getElementById("txRpc").value.trim(),
      allowSelfSigned: Boolean(document.getElementById("chkAllowSelfSigned").checked),
      broadcast: Boolean(broadcast)
    });
    document.getElementById("wifSecretInput").value = "";
    if (document.getElementById("wifBip38PassInput")) document.getElementById("wifBip38PassInput").value = "";
    if (broadcast) {
      renderInspector("ok", "Paper wallet swept & broadcast", r);
      showToast("Paper wallet sweep broadcast");
      await refreshHistory();
    } else {
      openTxInspector({
        mode: "pre",
        decoded: r.decoded,
        rawTxHex: r.rawTxHex || "",
        feeSats: r.feeSats,
        totalInSats: r.totalInSats,
        totalOutSats: r.totalOutSats,
        vsize: r.vsize,
        txid: r.txid,
        chain: activeChainId,
        allowBroadcast: true
      });
    }
  } catch (e) {
    showToast(e.message || "Paper wallet sweep failed");
  }
}

async function exportSingleDescriptor() {
  const w = getActiveWallet();
  if (!w) { showToast("Select a BTC wallet first"); return; }
  if (w.btcIsMultisig) {
    copyText(w.btcMultisigDescriptor, "Multisig Output Descriptor");
    return;
  }
  try {
    const r = await call("btc.exportDescriptor", {
      walletId: w.id,
      chain: activeChainId,
      testnet: isTestnet(),
      addrKind: btcAddrKind,
      btcTaproot: btcUseTaproot
    });
    lastSingleDesc = r;
    document.getElementById("singleDescOriginLbl").textContent = `BIP-380 Descriptor ([${r.fingerprint}/${r.originPath}] · ${getNetworkMeta(activeChainId).short})`;
    document.getElementById("singleDescVal").textContent = r.descriptor || "--";
    document.getElementById("singleXpubVal").textContent = r.slip132Key || r.xpub || "--";
    document.getElementById("singleDescResultBox").style.display = "flex";
    switchTab("tools");
    setToolSub("bip85");
    showToast("Exported BIP-380 single-sig Output Descriptor (zero keys)");
  } catch (e) {
    showToast(e.message || "Failed to export single-sig Descriptor");
  }
}

function renderBip85Grid() {
  const grid = document.getElementById("bip85WordGrid");
  const btn = document.getElementById("btnBip85ToggleReveal");
  if (!grid) return;
  const parts = String(bip85Mnemonic || "").split(/\s+/).filter(Boolean);
  grid.classList.toggle("cols-6", parts.length >= 24);
  grid.classList.toggle("masked", !bip85Revealed);
  grid.innerHTML = parts.map((w, i) => `
    <div class="word-pill"><span class="word-idx">${i + 1}.</span><span>${bip85Revealed ? escHtml(w) : "•••••"}</span></div>
  `).join("");
  if (btn) btn.textContent = bip85Revealed ? "Hide Child Seed" : "Reveal Child Seed";
}

async function doBip85Derive() {
  const w = getActiveWallet();
  if (!w) { showToast("Select a single-sig mnemonic wallet first"); return; }
  const wordCount = parseInt(document.getElementById("bip85WordCount").value || "12", 10) || 12;
  const index = parseInt(document.getElementById("bip85IndexInput").value || "0", 10) || 0;
  try {
    const r = await call("btc.bip85Derive", { walletId: w.id, wordCount, index });
    bip85Mnemonic = r.mnemonic || "";
    bip85Revealed = false;
    document.getElementById("bip85PathVal").textContent = r.path || `m/83696968'/39'/0'/${wordCount}'/${index}'`;
    document.getElementById("bip85ResultBox").style.display = "flex";
    renderBip85Grid();
    showToast(`Derived BIP-85 ${wordCount}-word child seed #${index} (masked by default)`);
  } catch (e) {
    showToast(e.message || "BIP-85 derivation failed");
  }
}

// ---- Air-Gap Offline Mode, XRandom Physical Entropy, Vault Health Check, Backup Drill, BIP-38 & Pairing Wizard ----

function renderAirGapUi() {
  const pill = document.getElementById("btnAirGapToggle");
  const txt = document.getElementById("airGapPillText");
  const banner = document.getElementById("airGapBanner");
  const wizTag = document.getElementById("wizColdNetTag");
  const on = Boolean(airGapState.airGapMode);
  const online = Boolean(airGapState.networkOnline);
  const summary = airGapState.activeAdaptersSummary || "";

  if (pill && txt) {
    pill.classList.remove("airgap-on", "airgap-danger");
    if (on && online) {
      pill.classList.add("airgap-danger");
      txt.textContent = "Air-Gap · Online!";
    } else if (on) {
      pill.classList.add("airgap-on");
      txt.textContent = "Air-Gap";
    } else {
      txt.textContent = "Online";
    }
  }
  if (banner) {
    if (!on) {
      banner.style.display = "none";
      banner.classList.remove("danger");
    } else if (online) {
      banner.style.display = "block";
      banner.classList.add("danger");
      banner.textContent = `⚠ Air-Gap Warning: outbound network calls are hard-blocked, but active network adapter(s) were detected (${summary || airGapState.activeAdapterCount + " active"})! Disable Wi-Fi / unplug Ethernet for physical isolation.`;
    } else {
      banner.style.display = "block";
      banner.classList.remove("danger");
      banner.textContent = "✓ Air-Gap Offline Mode Active · Network hard-blocked · No active external network adapters detected";
    }
  }
  if (wizTag) {
    if (on && !online) { wizTag.className = "tag ok"; wizTag.textContent = "✓ Physically Offline"; }
    else if (on && online) { wizTag.className = "tag err"; wizTag.textContent = "⚠ Adapter Still Active"; }
    else { wizTag.className = "tag warn"; wizTag.textContent = "Air-Gap Disabled"; }
  }
  const fiatWrap = document.getElementById("fiatToggleWrap");
  const chkFiat = document.getElementById("chkFiatToggle");
  if (on && fiatEnabled) {
    fiatEnabled = false;
    if (chkFiat) chkFiat.checked = false;
    updateFiatDisplay();
  }
  if (fiatWrap) fiatWrap.style.display = on ? "none" : "inline-flex";
}

async function refreshAirGapStatus() {
  try {
    const r = await call("btc.airGapStatus", {});
    if (r) airGapState = r;
    renderAirGapUi();
  } catch (_) {}
}

async function setAirGapEnabled(enabled) {
  try {
    const r = await call("btc.airGapSet", { enabled: Boolean(enabled) });
    if (r) airGapState = r;
    renderAirGapUi();
    if (enabled) {
      showToast(airGapState.networkOnline
        ? "Air-Gap mode enabled (warning: active network adapter detected — disconnect network)"
        : "Air-Gap mode enabled · Network layer hard-blocked");
    } else {
      showToast("Air-Gap mode disabled — online sync & broadcast restored");
    }
  } catch (e) {
    showToast(e.message || "Failed to toggle Air-Gap mode");
  }
}

function resetXRandomCollector() {
  xrandomBytes = [];
  xrandomLastPt = null;
  const cv = document.getElementById("xrandomCanvas");
  if (cv && typeof cv.getContext === "function") {
    const ctx = cv.getContext("2d");
    if (ctx) ctx.clearRect(0, 0, cv.width, cv.height);
  }
  const dice = document.getElementById("xrandomDiceInput");
  if (dice) dice.value = "";
  updateXRandomMeter();
}

function updateXRandomMeter() {
  const dice = ((document.getElementById("xrandomDiceInput") && document.getElementById("xrandomDiceInput").value) || "").trim();
  const bits = Math.min(256, xrandomBytes.length * 4 + dice.length * 3);
  const lbl = document.getElementById("xrandomBitsText");
  const bar = document.getElementById("xrandomBarFill");
  if (lbl) lbl.textContent = `${bits} / 256 bits`;
  if (bar) bar.style.width = `${Math.round((bits / 256) * 100)}%`;
}

function buildXRandomHex() {
  const dice = ((document.getElementById("xrandomDiceInput") && document.getElementById("xrandomDiceInput").value) || "").trim();
  const out = xrandomBytes.slice();
  for (let i = 0; i < dice.length && out.length < 2048; i++) {
    out.push(dice.charCodeAt(i) & 0xFF);
  }
  if (out.length === 0) return "";
  return out.map(b => b.toString(16).padStart(2, "0")).join("");
}

function setHealthBadge(id, pass) {
  const el = document.getElementById(id);
  if (!el) return;
  el.className = pass ? "tag ok" : "tag err";
  el.textContent = pass ? "✓ Pass" : "✕ Fail";
}

async function runWalletHealthCheck() {
  const w = getActiveWallet();
  if (!w) { showToast("Select a BTC wallet to audit first"); return; }
  try {
    const r = await call("btc.healthCheck", { walletId: w.id });
    setHealthBadge("hcSecretTag", Boolean(r.secretReadable));
    setHealthBadge("hcAddrTag", Boolean(r.addressesMatched));
    setHealthBadge("hcDescTag", Boolean(r.descriptorValid));
    setHealthBadge("hcPqcTag", Boolean(r.pqcMatched));
    const kindMap = { "hot-hd": "HD Mnemonic Wallet", "hot-privkey": "Single-Key Wallet", "watch-only": "Watch-Only Wallet", "multisig": "P2WSH Multisig Wallet" };
    document.getElementById("hcMetaLine").textContent = `${r.ok ? "✓ Health Check Passed" : "✕ Issues Detected"} · ${kindMap[r.walletKind] || r.walletKind}`;
    document.getElementById("hcMasterFp").textContent = r.masterFingerprint ? `Fingerprint ${r.masterFingerprint}` : "";
    document.getElementById("hcSummaryText").textContent = r.summary || "--";
    document.getElementById("healthReportBox").style.display = "flex";
    showToast(r.ok ? "Vault & private key health check passed 100%" : "Health check found issues — inspect details");
  } catch (e) {
    showToast(e.message || "Health check failed");
  }
}

async function runBackupBlindDrill() {
  const w = getActiveWallet();
  if (!w) { showToast("Select an active wallet first"); return; }
  const mnemEl = document.getElementById("drillMnemonicInput");
  const passEl = document.getElementById("drillPassphraseInput");
  const mnemonic = mnemEl.value.trim();
  const passphrase = passEl.value;
  if (!mnemonic) { showToast("Enter your 12- or 24-word English backup mnemonic"); return; }
  try {
    const r = await call("btc.backupDrill", { walletId: w.id, mnemonic, passphrase });
    mnemEl.value = "";
    passEl.value = "";
    const box = document.getElementById("drillResultBox");
    const ttl = document.getElementById("drillResultTitle");
    ttl.textContent = r.matched ? "✓ Backup Verified Exact Match" : "✕ Backup Mismatch";
    ttl.style.color = r.matched ? "var(--ok)" : "var(--err)";
    document.getElementById("drillResultFp").textContent = r.derivedFingerprint ? `Derived FP ${r.derivedFingerprint}` : "";
    document.getElementById("drillResultMsg").textContent = r.message || "--";
    box.style.display = "flex";
    showToast(r.matched ? "✓ Paper mnemonic backup verified (inputs cleared)" : "✕ Mnemonic does not match active wallet");
  } catch (e) {
    mnemEl.value = "";
    passEl.value = "";
    showToast(e.message || "Backup drill failed");
  }
}

async function exportCurrentBip38() {
  const w = getActiveWallet();
  if (!w) { showToast("Select a hot wallet first"); return; }
  const passEl = document.getElementById("bip38ExportPassInput");
  const passphrase = passEl.value;
  if (passphrase.length < 4) { showToast("BIP-38 passphrase must be at least 4 characters"); return; }
  try {
    const r = await call("btc.bip38Encrypt", {
      walletId: w.id,
      branch: activeBtcBranch,
      slotIndex: activeBtcSlotIndex,
      addrKind: btcAddrKind,
      chain: activeChainId,
      testnet: isTestnet(),
      passphrase
    });
    passEl.value = "";
    lastBip38Export = r.bip38 || "";
    bip38ExportRevealed = false;
    document.getElementById("bip38ExportMeta").textContent = `BIP-38 · ${r.path || ""} · ${r.address || ""}`;
    document.getElementById("bip38ExportVal").textContent = "6P••••••••••••••••••••••••••••••••••••••••••••••••••••••••";
    document.getElementById("btnBip38ToggleMask").textContent = "Show";
    document.getElementById("bip38ExportBox").style.display = "flex";
    showToast("Generated BIP-38 (6P...) encrypted paper key (masked by default)");
  } catch (e) {
    passEl.value = "";
    showToast(e.message || "BIP-38 encryption failed");
  }
}

async function exportVaultAsBbqr() {
  const w = getActiveWallet();
  if (!w) { showToast("Select a wallet first"); return; }
  const pass = document.getElementById("pqcVaultPass").value;
  if (pass.length < 8) { showToast("Enter a .btcwitvault backup passphrase (min 8 chars) above first"); return; }
  const sigScheme = document.getElementById("pqcVaultSigAlg").value || "ML-DSA-65";
  try {
    showToast("Encrypting via Argon2id + X-Wing + PQC signature & encoding BBQr frames…");
    const r = await call("btc.vaultBbqrExport", { walletId: w.id, passphrase: pass, sigScheme, maxChars: 420 });
    document.getElementById("pqcVaultPass").value = "";
    bbqrExportSource = { kind: "vault", preEncodedParts: r.parts || [] };
    bbqrDecodeMode = "vault";
    document.getElementById("qrProtoSwitchRow").style.display = "none";
    document.getElementById("bbqrModalTitle").textContent = `.btcwitvault BBQr Air-Gap Clone (${r.sigAlg} · ${r.partCount} frames)`;
    openModal("bbqrModal");
    setBbqrTab("export");
    await encodeAndShowQrExport();
    showToast(`Generated ${r.partCount} .btcwitvault BBQr frames for air-gap cloning`);
  } catch (e) {
    showToast(e.message || "Failed to generate .btcwitvault air-gap clone QR");
  }
}

function setWizardRole(role) {
  const isCold = (role !== "hot");
  document.getElementById("btnWizRoleCold").classList.toggle("active", isCold);
  document.getElementById("btnWizRoleHot").classList.toggle("active", !isCold);
  document.getElementById("wizColdPane").style.display = isCold ? "flex" : "none";
  document.getElementById("wizHotPane").style.display = isCold ? "none" : "flex";
  if (isCold) refreshAirGapStatus();
}

function openColdHotWizard(defaultRole) {
  setWizardRole(defaultRole || (airGapState.airGapMode ? "cold" : "hot"));
  openModal("coldHotWizardModal");
}

// ---- Extended Modules: Optional Fiat, Sub-Accounts, SPV, SVG Charts, Stonewall, 0x00, USB HWI, BIP-352, SeedQR ----

function updateFiatDisplay() {
  const valEl = document.getElementById("fiatValueText");
  const sel = document.getElementById("fiatCurrSelect");
  if (!valEl || !sel) return;
  sel.style.display = fiatEnabled ? "inline-block" : "none";
  if (!fiatEnabled || !fiatRates || lastBalanceBtcNum === null || !Number.isFinite(lastBalanceBtcNum)) {
    valEl.style.display = "none";
    valEl.textContent = "";
    return;
  }
  const cur = sel.value || "USD";
  const rate = Number(fiatRates[cur] || 0);
  if (!(rate > 0)) { valEl.style.display = "none"; return; }
  const sym = cur === "USD" ? "$" : (cur === "EUR" ? "€" : "¥");
  const amt = lastBalanceBtcNum * rate;
  valEl.textContent = `≈ ${sym}${amt.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })} ${cur}`;
  valEl.style.display = "inline";
}

async function toggleFiatValuation(on) {
  const chk = document.getElementById("chkFiatToggle");
  if (on && airGapState && airGapState.airGapMode) {
    if (chk) chk.checked = false;
    fiatEnabled = false;
    showToast("Fiat rate lookups are disabled in Air-Gap offline mode");
    updateFiatDisplay();
    return;
  }
  fiatEnabled = Boolean(on);
  if (!fiatEnabled) {
    updateFiatDisplay();
    return;
  }
  try {
    const r = await call("btc.fiatRates", {});
    if (r && r.ok) {
      fiatRates = { USD: Number(r.USD) || 0, CNY: Number(r.CNY) || 0, EUR: Number(r.EUR) || 0 };
      updateFiatDisplay();
      showToast(`Synced reference rates (1 BTC ≈ $${Math.round(fiatRates.USD).toLocaleString("en-US")})`);
    }
  } catch (e) {
    fiatEnabled = false;
    if (chk) chk.checked = false;
    updateFiatDisplay();
    showToast(e.message || "Failed to fetch fiat rates");
  }
}

async function deriveSubAccountFromCurrent() {
  const w = getActiveWallet();
  if (!w || w.btcIsMultisig || w.btcIsWatchOnly || w.btcIsMiniscript) {
    showToast("Select a local HD mnemonic hot wallet to derive a sub-account");
    return;
  }
  let maxAcct = Number(w.accountIndex) || 0;
  wallets.forEach(x => {
    const idx = Number(x.accountIndex) || 0;
    if (idx > maxAcct) maxAcct = idx;
  });
  const nextAcct = Math.min(999, maxAcct + 1);
  const newName = `${w.name} #${nextAcct}`;
  const ok = await askActionConfirm(
    "Derive Independent Sub-Account from Same Seed",
    [
      { label: "Source Seed Wallet", value: w.name },
      { label: "New Account Path", value: `Account #${nextAcct} (m/84'/0'/${nextAcct}' & m/86'/0'/${nextAcct}')`, highlight: true },
      { label: "Account Name", value: newName },
      { label: "Details", value: "Shares the same BIP-39 seed with isolated derivation paths — ideal for separating savings, spending, and privacy accounts." }
    ],
    "Derive Sub-Account",
    false
  );
  if (!ok) return;
  try {
    const r = await call("btc.accountDerive", { walletId: w.id, accountIndex: nextAcct, name: newName });
    if (r && r.ok && r.id) {
      activeWalletId = r.id;
      await refreshWallets();
      showToast(`Derived sub-account ${r.name} (#${r.accountIndex})`);
    }
  } catch (e) {
    showToast(e.message || "Failed to derive sub-account");
  }
}

async function loadBalanceHistory() {
  const w = getActiveWallet();
  if (!w) {
    balanceHistoryPoints = [];
    renderAnalyticsCharts();
    return;
  }
  try {
    const r = await call("btc.balanceHistory", { walletId: w.id, chain: activeChainId, testnet: isTestnet() });
    balanceHistoryPoints = (r && r.ok && Array.isArray(r.points)) ? r.points : [];
  } catch (_) {
    balanceHistoryPoints = [];
  }
  renderAnalyticsCharts();
}

function renderTorModal(r) {
  if (!r) return;
  const tag = document.getElementById("torModalModeTag");
  const msg = document.getElementById("torModalMsg");
  const bin = document.getElementById("torModalBinPath");
  const px = document.getElementById("torModalProxyVal");
  const stopBtn = document.getElementById("btnTorModalStop");
  if (tag) {
    tag.textContent = r.modeLabel || (r.running ? "Running" : "Stopped");
    tag.className = "tag" + (r.running ? " ok" : "");
  }
  if (msg) msg.textContent = r.message || "";
  if (bin) bin.textContent = r.binaryPath || "Local tor binary not found (click \"Select Local tor Binary\" or install Tor Browser)";
  if (px) px.textContent = r.socksProxyUrl || "Inactive (auto-routes to socks5h://127.0.0.1:19050 / 9050 / 9150)";
  if (stopBtn) stopBtn.style.display = (r.running && r.managedByUs) ? "inline-flex" : "none";
}

function openTorModal() {
  renderTorModal(lastTorStatus || { modeLabel: "Not Installed", message: "Checking local Tor status…" });
  document.getElementById("torModal").classList.add("on");
  refreshTorStatus().then(() => renderTorModal(lastTorStatus));
}

async function refreshTorStatus() {
  const btn = document.getElementById("btnTorToggle");
  try {
    const r = await call("btc.torStatus", {});
    lastTorStatus = r;
    if (btn && r && r.ok) {
      if (r.running) {
        btn.textContent = `Tor: ${r.managedByUs ? "Managed" : "Connected"} (${r.socksPort})`;
        btn.style.color = "var(--ok)";
      } else {
        btn.textContent = r.binaryFound ? "Start Tor" : "Tor: Setup";
        btn.style.color = "var(--muted)";
      }
      btn.title = r.message || "Manage built-in Tor daemon or system Tor SOCKS5 tunnel";
    }
    renderTorModal(r);
  } catch (_) {}
}

async function startOrAttachTorNow() {
  try {
    showToast("Starting managed Tor or detecting system Tor SOCKS5 (9050/9150)…");
    const r = await call("btc.torStart", {});
    lastTorStatus = r;
    await refreshTorStatus();
    await refreshProxyStatus();
    if (r && r.ok && r.running) {
      showToast(`${r.modeLabel || "Tor"} ready (${r.socksProxyUrl}) — global proxy enabled`);
      document.getElementById("torModal").classList.remove("on");
    }
  } catch (e) {
    showToast(e.message || "Failed to start Tor");
    openTorModal();
  }
}

async function stopManagedTorNow() {
  try {
    const r = await call("btc.torStop", {});
    lastTorStatus = r;
    await refreshTorStatus();
    await refreshProxyStatus();
    showToast("Managed Tor stopped; restored direct connection");
  } catch (e) {
    showToast(e.message || "Failed to stop managed Tor");
  }
}

async function pickTorBinaryFile() {
  try {
    const r = await call("btc.torPickBinary", {});
    if (r && r.cancelled) return;
    if (r && r.ok) {
      lastTorStatus = r;
      await refreshTorStatus();
      showToast("Bound local Tor binary — click \"Start / Attach Tor\" to connect");
    }
  } catch (e) {
    showToast(e.message || "Failed to select Tor binary");
  }
}

async function toggleManagedTor() {
  if (lastTorStatus && lastTorStatus.running && lastTorStatus.managedByUs) {
    await stopManagedTorNow();
    return;
  }
  if (lastTorStatus && (lastTorStatus.binaryFound || lastTorStatus.running)) {
    await startOrAttachTorNow();
    return;
  }
  openTorModal();
}

async function syncHeadersViaP2p() {
  const peer = document.getElementById("p2pPeerInput").value.trim();
  if (!peer) { showToast("Enter a Bitcoin P2P peer address (host:port)"); return; }
  try {
    showToast(`Connecting to P2P peer ${peer} & verifying 80B header chain…`);
    const r = await call("btc.p2pSyncHeaders", { peer, chain: activeChainId, testnet: isTestnet(), maxBatches: 2 });
    if (r && r.ok) {
      await refreshSpvStatus();
      renderInspector("ok", `P2P sync complete (${r.headersSynced} headers PoW-verified; ${r.storedHeaderCount || r.headersSynced} total in headers.bin)`, r);
      showToast(`P2P (${r.userAgent || peer}) synced ${r.headersSynced} headers · tip #${r.newTipHeight}`);
    }
  } catch (e) {
    showToast(e.message || "P2P header sync failed");
  }
}

async function scanCompactFiltersViaP2p() {
  const w = getActiveWallet();
  const peer = document.getElementById("p2pPeerInput").value.trim();
  const startH = parseInt((document.getElementById("p2pFilterStartHeight") ? document.getElementById("p2pFilterStartHeight").value.trim() : "0") || "0", 10);
  const stopHash = document.getElementById("p2pFilterStopHash") ? document.getElementById("p2pFilterStopHash").value.trim() : "";
  const autoFetchBlocks = !!(document.getElementById("chkP2pAutoFetch") && document.getElementById("chkP2pAutoFetch").checked);
  if (!peer || !w) { showToast("Select a wallet and enter a BIP-157 capable P2P full node"); return; }
  try {
    showToast(`Requesting BIP-157 getcfilters from ${peer} for private serverless scan…`);
    const r = await call("btc.p2pScanFilters", {
      peer, walletId: w.id, startHeight: Number.isFinite(startH) ? startH : 0, stopHash, autoFetchBlocks,
      chain: activeChainId, testnet: isTestnet(), addrKind: btcAddrKind, btcTaproot: btcUseTaproot
    });
    if (r && r.ok) {
      if (Array.isArray(r.matchedBlockHashes) && r.matchedBlockHashes.length > 0 && document.getElementById("p2pFetchHashesInput")) {
        document.getElementById("p2pFetchHashesInput").value = r.matchedBlockHashes.join(",");
      }
      const extra = (r.blocksFetched > 0) ? ` · fetched ${r.blocksFetched} block(s), ${r.utxoCount || 0} UTXO(s)` : "";
      renderInspector("ok", `BIP-157/158 Neutrino scan complete (${r.filtersScanned} filters · ${r.matchedCount} hit(s)${extra})`, r);
      showToast(`Scanned ${r.filtersScanned} compact filters — ${r.matchedCount} matched block(s)${extra}`);
    }
  } catch (e) {
    showToast(e.message || "BIP-157 filter scan failed");
  }
}

async function fetchMatchedBlocksViaP2p() {
  const w = getActiveWallet();
  const peer = document.getElementById("p2pPeerInput").value.trim();
  const blockHashes = document.getElementById("p2pFetchHashesInput") ? document.getElementById("p2pFetchHashesInput").value.trim() : "";
  if (!peer || !w || !blockHashes) { showToast("Select a wallet, enter a P2P peer, and provide matched block hashes"); return; }
  try {
    showToast(`Fetching matched blocks from ${peer} & verifying Merkle Roots locally…`);
    const r = await call("btc.p2pFetchMatchedBlocks", {
      peer, walletId: w.id, blockHashes, chain: activeChainId, testnet: isTestnet(),
      addrKind: btcAddrKind, btcTaproot: btcUseTaproot
    });
    if (r && r.ok) {
      renderInspector("ok", `Neutrino P2P extraction complete (${r.blocksFetched} block(s) / ${r.blockTxCount} txs · ${r.utxoCount} UTXO(s) · ${r.totalReceivedSats} sats)`, r);
      showToast(`Verified ${r.blocksFetched} block(s) and extracted ${r.utxoCount} wallet UTXO(s)`);
    }
  } catch (e) {
    showToast(e.message || "Neutrino P2P block fetch failed");
  }
}

function renderAnalyticsCharts() {
  const balSvg = document.getElementById("balanceChartSvg");
  const feeSvg = document.getElementById("feeHistSvg");
  const balCap = document.getElementById("balanceChartCaption");
  const feeCap = document.getElementById("feeHistCaption");
  if (balSvg) {
    let histPts = [];
    const srcPts = (Array.isArray(onChainBalanceTimeline) && onChainBalanceTimeline.length >= 2)
      ? onChainBalanceTimeline
      : (Array.isArray(balanceHistoryPoints) ? balanceHistoryPoints : []);
    const isTxBased = (srcPts === onChainBalanceTimeline && onChainBalanceTimeline.length >= 2);
    if (activeBalHistRange !== "utxo" && srcPts.length >= 2) {
      const nowSec = Math.floor(Date.now() / 1000);
      const cutSec =
        activeBalHistRange === "7d" ? nowSec - 7 * 86400 :
        activeBalHistRange === "30d" ? nowSec - 30 * 86400 :
        activeBalHistRange === "1y" ? nowSec - 365 * 86400 : 0;
      histPts = srcPts.filter(p => Number(p.ts || 0) >= cutSec);
      if (histPts.length < 2 && activeBalHistRange !== "all") histPts = srcPts.slice(-2);
    }
    if (histPts.length >= 2) {
      const vals = histPts.map(p => Number(p.sats) || 0);
      const minV = Math.min(...vals);
      const maxV = Math.max(minV + 1, ...vals);
      const padL = 16, padR = 12, padT = 14, padB = 22, w = 360 - padL - padR, h = 130 - padT - padB;
      const polyPts = histPts.map((p, idx) => {
        const cx = padL + (idx / (histPts.length - 1)) * w;
        const py = padT + h - Math.round(((Number(p.sats) - minV) / (maxV - minV)) * (h - 6)) - 3;
        return `${cx.toFixed(1)},${py.toFixed(1)}`;
      });
      const areaPts = `${padL},${padT + h} ${polyPts.join(" ")} ${(padL + w).toFixed(1)},${padT + h}`;
      const firstVal = vals[0];
      const lastVal = vals[vals.length - 1];
      const delta = lastVal - firstVal;
      const signStr = delta >= 0 ? `+${delta}` : `${delta}`;
      const srcTag = isTxBased ? `Rebuilt from ${histPts.length} on-chain txs` : `${histPts.length} balance snapshots`;
      balSvg.innerHTML =
        `<line x1="${padL}" y1="${padT + h}" x2="${padL + w}" y2="${padT + h}" stroke="rgba(148,163,184,0.25)" stroke-width="1"/>` +
        `<polygon points="${areaPts}" fill="rgba(247,147,26,0.16)"/>` +
        `<polyline points="${polyPts.join(" ")}" fill="none" stroke="#f7931a" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>` +
        `<text x="${padL}" y="124" fill="#94a3b8" font-size="10">${srcTag} · Current ${(lastVal / 1e8).toFixed(6)} BTC (${signStr} sats)</text>`;
      if (balCap) balCap.textContent = `${isTxBased ? histPts.length + " txs" : histPts.length + " pts"} · ${(lastVal / 1e8).toFixed(4)} BTC`;
    } else if (!utxos || utxos.length === 0) {
      balSvg.innerHTML = `<text x="180" y="70" text-anchor="middle" fill="#64748b" font-size="12">Click Refresh above to scan UTXOs and plot balance history</text>`;
      if (balCap) balCap.textContent = "0 UTXO";
    } else {
      const sorted = utxos.slice().sort((a, b) => (Number(a.valueSats) || 0) - (Number(b.valueSats) || 0));
      let cum = 0;
      const pts = sorted.map((u, idx) => {
        cum += (Number(u.valueSats) || 0);
        return { xIdx: idx, v: Number(u.valueSats) || 0, cum };
      });
      const maxCum = Math.max(1, cum);
      const maxSingle = Math.max(1, ...pts.map(p => p.v));
      const padL = 16, padR = 12, padT = 14, padB = 22, w = 360 - padL - padR, h = 130 - padT - padB;
      const barW = Math.max(8, Math.min(28, Math.floor(w / Math.max(1, pts.length)) - 4));
      let bars = "";
      const polyPts = [];
      pts.forEach((p, idx) => {
        const cx = padL + (pts.length === 1 ? w / 2 : (idx / (pts.length - 1)) * (w - barW) + barW / 2);
        const bh = Math.max(4, Math.round((p.v / maxSingle) * (h * 0.65)));
        const by = padT + h - bh;
        bars += `<rect x="${(cx - barW / 2).toFixed(1)}" y="${by}" width="${barW}" height="${bh}" rx="3" fill="rgba(247,147,26,0.32)" stroke="#f7931a" stroke-width="1"/>`;
        const py = padT + h - Math.round((p.cum / maxCum) * h);
        polyPts.push(`${cx.toFixed(1)},${py.toFixed(1)}`);
      });
      const areaPts = `${padL},${padT + h} ${polyPts.join(" ")} ${(padL + w).toFixed(1)},${padT + h}`;
      balSvg.innerHTML =
        `<line x1="${padL}" y1="${padT + h}" x2="${padL + w}" y2="${padT + h}" stroke="rgba(148,163,184,0.25)" stroke-width="1"/>` +
        bars +
        `<polygon points="${areaPts}" fill="rgba(56,189,248,0.12)"/>` +
        `<polyline points="${polyPts.join(" ")}" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>` +
        `<text x="${padL}" y="124" fill="#94a3b8" font-size="10">${pts.length} UTXO(s) · Cumulative ${(cum / 1e8).toFixed(6)} BTC</text>`;
      if (balCap) balCap.textContent = `${pts.length} UTXO · ${cum} sats`;
    }
  }
  if (feeSvg) {
    const fH = Math.max(1, Number(feeRates.hour) || 1);
    const fM = Math.max(fH, Number(feeRates.halfHour) || 2);
    const fF = Math.max(fM, Number(feeRates.fastest) || 4);
    const tiers = [
      { label: "Econ (~60m)", val: fH, color: "#38bdf8" },
      { label: "Std (~30m)", val: fM, color: "#f7931a" },
      { label: "Fast (~10m)", val: fF, color: "#22c55e" },
      { label: "Boost (+50%)", val: Math.max(fF + 1, Math.ceil(fF * 1.5)), color: "#f43f5e" }
    ];
    const maxV = Math.max(1, ...tiers.map(t => t.val));
    const baseY = 104, maxH = 74;
    let body = `<line x1="16" y1="${baseY}" x2="344" y2="${baseY}" stroke="rgba(148,163,184,0.25)" stroke-width="1"/>`;
    tiers.forEach((t, i) => {
      const bx = 26 + i * 82;
      const bh = Math.max(8, Math.round((t.val / maxV) * maxH));
      const by = baseY - bh;
      body += `<rect x="${bx}" y="${by}" width="54" height="${bh}" rx="5" fill="${t.color}" fill-opacity="0.78"/>`;
      body += `<text x="${bx + 27}" y="${by - 5}" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="600">${t.val} s/vB</text>`;
      body += `<text x="${bx + 27}" y="121" text-anchor="middle" fill="#94a3b8" font-size="10">${t.label}</text>`;
    });
    feeSvg.innerHTML = body;
    if (feeCap) feeCap.textContent = `Low ${fH} / Med ${fM} / High ${fF} sat/vB`;
  }
}

async function refreshSpvStatus() {
  try {
    const r = await call("btc.spvStatus", { chain: activeChainId, testnet: isTestnet() });
    if (!r || !r.ok) return;
    lastSpvStatus = r;
    const cpEl = document.getElementById("spvCpHash");
    const hTag = document.getElementById("spvTipHeightTag");
    const hVal = document.getElementById("spvTipHash");
    if (cpEl && r.halvingCheckpoint && r.halvingCheckpoint.hash) {
      cpEl.textContent = r.halvingCheckpoint.hash.slice(0, 26) + "…";
    }
    if (r.hasTip && r.tipHash) {
      if (hTag) hTag.textContent = `#${r.tipHeight} ✓ PoW`;
      if (hVal) hVal.textContent = `${r.tipHash.slice(0, 26)}… (bits=0x${Number(r.tipBits || 0).toString(16)})`;
    } else {
      if (hTag) hTag.textContent = "Not synced";
      if (hVal) hVal.textContent = "Click \"Sync & Verify Tip Header\" to fetch the latest 80B block header";
    }
  } catch (_) {}
}

async function syncSpvTipHeader() {
  const rpcUrl = document.getElementById("txRpc").value.trim();
  try {
    showToast("Fetching latest 80B block header & verifying PoW difficulty locally…");
    const r = await call("btc.spvSyncTip", { chain: activeChainId, testnet: isTestnet(), rpcUrl });
    if (r && r.ok) {
      await refreshSpvStatus();
      renderInspector("ok", `SPV tip header #${r.height} PoW verified`, r);
      showToast(`Block #${r.height} PoW verified and anchored locally`);
    }
  } catch (e) {
    showToast(e.message || "Failed to sync & verify tip block header");
  }
}

async function verifyManualSpvHeader() {
  const hdrHex = document.getElementById("spvManualHeaderInput").value.trim();
  if (!hdrHex) { showToast("Paste a 160-char Hex (80B) raw block header first"); return; }
  try {
    const r = await call("btc.spvVerifyHeader", { headerHex: hdrHex, saveAsTip: false, chain: activeChainId, testnet: isTestnet() });
    if (r && r.ok) {
      renderInspector("ok", `80B block header offline PoW verified (${r.blockHash.slice(0, 16)}...)`, r);
      showToast(`PoW verified! Hash=${r.blockHash.slice(0, 18)}…`);
    }
  } catch (e) {
    showToast(e.message || "80B block header failed PoW verification");
  }
}

