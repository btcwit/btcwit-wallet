// PSBT v0/v2 workflow, BIP-48 xpub, backend presets & USB hardware wallet (HWI) integration
function refreshPsbtWalletSelectors() {
  const xSel = document.getElementById("psbtXpubWalletSelect");
  const sSel = document.getElementById("psbtSignerWalletSelect");
  const signable = getSignableLocalWallets();
  const fill = (sel, emptyLabel) => {
    if (!sel) return;
    const prev = sel.value;
    sel.innerHTML = "";
    if (signable.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = emptyLabel;
      sel.appendChild(opt);
      return;
    }
    signable.forEach(w => {
      const opt = document.createElement("option");
      opt.value = w.id;
      opt.textContent = w.btcIsMultisig ? `${w.name} (${w.btcMultisigM}-of-${w.btcMultisigN})` : w.name;
      sel.appendChild(opt);
    });
    if (signable.some(w => w.id === prev)) sel.value = prev;
    else if (signable.some(w => w.id === activeWalletId)) sel.value = activeWalletId;
    else sel.value = signable[0].id;
  };
  fill(xSel, "(No local key wallets)");
  fill(sSel, "(No local signing wallets)");
}

async function exportMyBip48Xpub() {
  const wid = document.getElementById("psbtXpubWalletSelect").value;
  if (!wid) { showToast("Create or select a local wallet with private keys first"); return; }
  try {
    const r = await call("btc.exportXpub", { walletId: wid, chain: activeChainId, testnet: isTestnet() });
    lastMyXpubInfo = r;
    document.getElementById("myXpubOriginLabel").textContent =
      `Descriptor Key Expression ([${r.fingerprint || "--"}/${r.originPath || "--"}]${r.isTestnet ? "tpub" : "xpub"}...)`;
    document.getElementById("myXpubKeyExpr").textContent = r.keyExpr || r.xpub || "--";
    document.getElementById("myXpubZpubLabel").textContent =
      r.isTestnet ? "SLIP-132 Testnet Extended PubKey (Vpub)" : "SLIP-132 Mainnet Extended PubKey (Zpub)";
    document.getElementById("myXpubZpub").textContent = r.zpub || "--";
    document.getElementById("myXpubResultBox").style.display = "flex";
    showToast("Derived local BIP-48 extended public key (public only, safe to share)");
  } catch (e) {
    showToast(e.message || "Failed to export BIP-48 xpub");
  }
}

function renderPsbtAudit(sum) {
  lastPsbtSummary = sum || null;
  const box = document.getElementById("psbtAuditBox");
  const tag = document.getElementById("psbtStageTag");
  const btnOff = document.getElementById("btnPsbtFinalizeOffline");
  const btnBcast = document.getElementById("btnPsbtFinalizeBroadcast");
  if (!sum) {
    if (box) box.style.display = "none";
    if (tag) { tag.className = "tag"; tag.textContent = "Waiting for PSBT"; }
    if (btnOff) btnOff.disabled = true;
    if (btnBcast) btnBcast.disabled = true;
    return;
  }
  if (box) box.style.display = "flex";
  const verBadge = document.getElementById("psbtVersionBadge");
  if (verBadge) {
    const pv = Number(sum.psbtVersion) || 0;
    verBadge.style.display = "inline-flex";
    verBadge.textContent = pv === 2 ? "PSBT v2 (BIP-370)" : "PSBT v0 (BIP-174)";
    verBadge.className = pv === 2 ? "tag ok" : "tag";
  }
  const ready = Boolean(sum.readyToFinalize);
  const thr = Number(sum.threshold) || 0;
  const tot = Number(sum.totalCosigners) || 0;
  const minSig = Number(sum.minSignedCount) || 0;
  if (tag) {
    if (ready) {
      tag.className = "tag ok";
      tag.textContent = `Threshold Met ${minSig}/${thr} · Ready to Finalize`;
    } else {
      tag.className = "tag warn";
      tag.textContent = `Needs Signatures (${minSig} / ${thr})`;
    }
  }
  document.getElementById("psbtAuditTxid").textContent = sum.txid || "--";
  document.getElementById("psbtAuditSigProgress").textContent =
    thr > 0 ? `${minSig} / ${thr} (Policy ${thr}-of-${tot})${ready ? " · Quorum reached" : " · Pass to other cosigners"}` : "--";
  const inBtc = sum.totalInBtc || satsToBtcText(sum.totalInSats);
  const outBtc = sum.totalOutBtc || satsToBtcText(sum.totalOutSats);
  document.getElementById("psbtAuditAmounts").textContent = `${inBtc} BTC → ${outBtc} BTC`;
  const feeBtc = sum.feeBtc || satsToBtcText(sum.feeSats);
  document.getElementById("psbtAuditFee").textContent =
    `${sum.feeSats || "0"} sats (${feeBtc} BTC) · ${sum.feeRateSatVb || 0} sat/vB · ~${sum.estimatedVSize || 0} vB`;

  const outs = Array.isArray(sum.outputs) ? sum.outputs : [];
  document.getElementById("psbtAuditOutCount").textContent = `${outs.length} output(s)`;
  const outBox = document.getElementById("psbtAuditOutputs");
  outBox.innerHTML = outs.map((o, idx) => {
    const ownTag = o.isOwnChange
      ? `<span class="tag ok">✓ Verified Own Change (/${escHtml(o.changeBranch)}/${escHtml(o.changeIndex)})</span>`
      : `<span class="tag warn">External Output #${idx + 1}</span>`;
    return `
      <div class="psbt-io-row${o.isOwnChange ? " own-change" : ""}">
        <div class="psbt-io-top">
          ${ownTag}
          <strong class="mono">${escHtml(o.btc || satsToBtcText(o.valueSats))} BTC <span style="color:var(--muted);font-weight:400;">(${escHtml(o.valueSats)} sats)</span></strong>
        </div>
        <div class="psbt-io-addr">${escHtml(o.address || "--")}</div>
      </div>
    `;
  }).join("");

  const ins = Array.isArray(sum.inputs) ? sum.inputs : [];
  document.getElementById("psbtAuditInCount").textContent = `${ins.length} input(s)`;
  const inBox = document.getElementById("psbtAuditInputs");
  inBox.innerHTML = ins.map((inp, idx) => {
    const ok = Number(inp.validSigCount) >= Number(inp.threshold) && Number(inp.threshold) > 0;
    return `
      <div class="psbt-io-row">
        <div class="psbt-io-top">
          <span class="mono" style="font-size:11.5px;color:var(--text);">Input #${idx + 1} · ${escHtml(shortAddr(inp.txid))}:${escHtml(inp.vout)}</span>
          <div style="display:flex;align-items:center;gap:6px;">
            <span class="mono" style="font-size:11.5px;">${escHtml(inp.btc || satsToBtcText(inp.valueSats))} BTC</span>
            <span class="tag ${ok ? "ok" : "warn"}">Signed ${escHtml(inp.validSigCount)} / ${escHtml(inp.threshold)}</span>
          </div>
        </div>
        <div class="psbt-io-addr">${escHtml(inp.address || "--")}</div>
      </div>
    `;
  }).join("");

  if (btnOff) btnOff.disabled = !ready;
  if (btnBcast) btnBcast.disabled = !ready;
}

async function inspectCurrentPsbt() {
  const b64 = document.getElementById("psbtBase64Input").value.trim();
  if (!b64) { showToast("Paste a Base64 PSBT first"); return; }
  try {
    const r = await call("btc.psbtInspect", {
      psbtBase64: b64,
      walletId: activeWalletId,
      chain: activeChainId,
      testnet: isTestnet()
    });
    if (r.psbtBase64) document.getElementById("psbtBase64Input").value = r.psbtBase64;
    renderPsbtAudit(r);
    showToast(`PSBT verified (${r.minSignedCount}/${r.threshold} signatures)`);
  } catch (e) {
    renderPsbtAudit(null);
    showToast(e.message || "Failed to parse PSBT");
  }
}

async function signCurrentPsbt() {
  const b64 = document.getElementById("psbtBase64Input").value.trim();
  if (!b64) { showToast("Paste a Base64 PSBT first"); return; }
  const signerId = document.getElementById("psbtSignerWalletSelect").value || activeWalletId;
  if (!signerId) { showToast("Select a local signing wallet first"); return; }
  try {
    const r = await call("btc.psbtSign", {
      walletId: activeWalletId,
      signerWalletId: signerId,
      psbtBase64: b64,
      chain: activeChainId,
      testnet: isTestnet()
    });
    if (r.psbtBase64) document.getElementById("psbtBase64Input").value = r.psbtBase64;
    renderPsbtAudit(r);
    showToast(r.addedSigs > 0
      ? `Signed locally: added ${r.addedSigs} signature(s) (${r.minSignedCount}/${r.threshold})`
      : `Current signature progress: ${r.minSignedCount}/${r.threshold}`);
  } catch (e) {
    showToast(e.message || "PSBT signing failed");
  }
}

async function combineCurrentPsbt() {
  const psbtA = document.getElementById("psbtBase64Input").value.trim();
  const psbtB = document.getElementById("psbtCombineInput").value.trim();
  if (!psbtA || !psbtB) { showToast("Provide both Base64 PSBTs to combine"); return; }
  try {
    const r = await call("btc.psbtCombine", {
      psbtA,
      psbtB,
      walletId: activeWalletId,
      chain: activeChainId,
      testnet: isTestnet()
    });
    if (r.psbtBase64) document.getElementById("psbtBase64Input").value = r.psbtBase64;
    document.getElementById("psbtCombineInput").value = "";
    document.getElementById("psbtCombineBox").style.display = "none";
    renderPsbtAudit(r);
    showToast(`PSBTs combined (${r.minSignedCount}/${r.threshold} signatures)`);
  } catch (e) {
    showToast(e.message || "Failed to combine PSBTs");
  }
}

async function finalizeCurrentPsbt(broadcast) {
  const b64 = document.getElementById("psbtBase64Input").value.trim();
  if (!b64) { showToast("Paste or build a PSBT first"); return; }
  if (broadcast) {
    const w = getActiveWallet();
    const useTest = (w && w.btcIsMultisig) ? Boolean(w.btcMultisigTestnet) : isTestnet();
    const ok = await askActionConfirm(
      useTest ? "Confirm Finalize & Broadcast Testnet Multisig Tx" : "Confirm Finalize & Broadcast Mainnet Multisig Tx",
      [
        { label: "Network", value: useTest ? "Bitcoin Testnet" : "Bitcoin Mainnet", highlight: useTest },
        { label: "TxID", value: (lastPsbtSummary && lastPsbtSummary.txid) || "--" },
        { label: "Miner Fee", value: lastPsbtSummary ? `${lastPsbtSummary.feeSats} sats (${lastPsbtSummary.feeBtc || satsToBtcText(lastPsbtSummary.feeSats)} BTC)` : "--" },
        { label: "Signatures", value: lastPsbtSummary ? `${lastPsbtSummary.minSignedCount} / ${lastPsbtSummary.threshold} quorum met` : "Pending local verify", highlight: true }
      ],
      "Finalize & Broadcast",
      false
    );
    if (!ok) return;
  }
  try {
    const r = await call("btc.psbtFinalize", {
      psbtBase64: b64,
      walletId: activeWalletId,
      broadcast: Boolean(broadcast),
      chain: activeChainId,
      testnet: isTestnet(),
      rpcUrl: document.getElementById("txRpc").value.trim()
    });
    renderInspector("ok", broadcast ? "BTC multisig tx finalized & broadcast" : "BTC multisig tx finalized offline (RawTx Hex)", {
      txIdOrHash: r.txid,
      rawTxEncoded: r.rawTxHex,
      vsize: r.vsize,
      feeSats: r.feeSats,
      feeBtc: r.feeBtc,
      explorerUrl: r.explorerUrl
    });
    if (broadcast) {
      const tag = document.getElementById("psbtStageTag");
      if (tag) { tag.className = "tag ok"; tag.textContent = "Broadcasted"; }
      showToast("BTC multisig transaction broadcast");
      await refreshHistory();
    } else {
      showToast("Finalized offline — opening Transaction Inspector");
      if (r.rawTxHex) await inspectAnyTxOrHex(r.rawTxHex, activeChainId, true);
    }
  } catch (e) {
    renderInspector("err", broadcast ? "Failed to finalize & broadcast PSBT" : "Failed to finalize PSBT", { error: String(e.message || e) });
    showToast(e.message || "Failed to finalize PSBT");
  }
}

// ---- Sovereign Node Backend Presets & Connectivity Test (Esplora / Electrum / Bitcoin Core RPC) ----

function applyRpcPreset(kind) {
  const inp = document.getElementById("txRpc");
  if (!inp) return;
  const test = isTestnet();
  if (kind === "esplora") {
    inp.value = getNetworkMeta(activeChainId).defaultRpc;
  } else if (kind === "electrum") {
    inp.value = test ? "ssl://electrum.blockstream.info:60002" : "ssl://electrum.blockstream.info:50002";
  } else if (kind === "tor") {
    inp.value = "tcp://your-electrs-node.onion:50001";
    const px = document.getElementById("txProxy");
    if (px && !proxyInfo.configured) px.value = "socks5h://127.0.0.1:9050";
  } else if (kind === "core") {
    const port = activeChainId === "btc-regtest" ? 18443 : (activeChainId === "btc-signet" ? 38332 : (activeChainId === "btc-testnet4" ? 48332 : (test ? 18332 : 8332)));
    inp.value = `bitcoincore://rpcuser:rpcpass@127.0.0.1:${port}`;
  }
  showToast("Filled node preset — customize if needed, then click Test or Save Node");
}

async function testBackendConnection() {
  const resTag = document.getElementById("backendTestResult");
  const rpcUrl = document.getElementById("txRpc").value.trim();
  const allowSelfSigned = Boolean(document.getElementById("chkAllowSelfSigned").checked);
  if (resTag) { resTag.style.display = "inline-flex"; resTag.className = "tag warn"; resTag.textContent = "Testing…"; }
  try {
    const r = await call("btc.backendTest", {
      chain: activeChainId,
      testnet: isTestnet(),
      rpcUrl,
      allowSelfSigned
    });
    const txt = `✓ ${r.kind || "Node"} · Height #${r.tipHeight || 0}${r.chainName ? " · " + r.chainName : ""}${r.pruned ? " (Pruned)" : ""}`;
    if (resTag) { resTag.className = "tag ok"; resTag.textContent = txt; }
    showToast(r.serverBanner ? `Connected: ${r.serverBanner} (#${r.tipHeight})` : txt);
  } catch (e) {
    if (resTag) { resTag.className = "tag err"; resTag.textContent = "✕ " + (e.message || "Connection failed"); }
    showToast("Backend test failed: " + (e.message || e));
  }
}

// ---- Single-Sig PSBT v0/v2 Export + .psbt File I/O + BBQr Animated QR ----

async function exportSingleSigPsbt() {
  const w = getActiveWallet();
  if (!w) { showToast("Create or select a BTC wallet first"); return; }
  if (w.btcIsMultisig) { await createMultisigPsbt(false); return; }
  const toAddr = document.getElementById("txTo").value.trim();
  const amount = document.getElementById("txAmount").value.trim();
  if (!toAddr || !amount) { showToast("Enter recipient BTC address and amount"); return; }

  const selList = utxos.filter(u => selectedUtxoKeys.has(`${u.txid}:${u.vout}`));
  const pool = selList.length > 0 ? selList : utxos.filter(u => !u.frozen);
  let manualSpec = pool.map(u => (
    u.branch !== undefined && u.index !== undefined
      ? `${u.txid}:${u.vout}:${u.valueSats}:${u.branch}:${u.index}`
      : `${u.txid}:${u.vout}:${u.valueSats}`
  )).join("\n");
  if (!manualSpec) {
    const offTx = document.getElementById("offBtcTxid").value.trim();
    const offVout = document.getElementById("offBtcVout").value.trim() || "0";
    const offVal = document.getElementById("offBtcVal").value.trim();
    if (offTx && offVal) manualSpec = `${offTx}:${offVout}:${offVal}:${activeBtcBranch}:${activeBtcSlotIndex}`;
  }
  if (!manualSpec) {
    showToast("Click Refresh above to sync UTXOs, or enter an offline UTXO in Advanced Options");
    return;
  }
  const psbtVersion = parseInt(document.getElementById("psbtVerSelect").value || "0", 10) || 0;
  try {
    const r = await call("btc.psbtCreateSingle", {
      walletId: w.id,
      chain: activeChainId,
      testnet: isTestnet(),
      addrKind: btcAddrKind,
      btcTaproot: btcUseTaproot,
      psbtVersion,
      toAddress: toAddr,
      amount,
      feeRateSatVb: Number(getEffectiveFeeRateSatVb()) || 2,
      selectedUtxos: manualSpec,
      branch: activeBtcBranch,
      slotIndex: activeBtcSlotIndex
    });
    switchTab("psbt");
    setCoopMode("psbt");
    document.getElementById("psbtBase64Input").value = r.psbtBase64 || "";
    renderPsbtAudit(r.summary || r);
    showToast(`Built unsigned PSBT v${r.psbtVersion} — save .psbt file or export BBQr QR`);
  } catch (e) {
    showToast(e.message || "Failed to build single-sig PSBT");
  }
}

async function loadPsbtFromFile() {
  try {
    const r = await call("btc.psbtLoadFile");
    if (!r || r.cancelled) return;
    document.getElementById("psbtBase64Input").value = r.psbtBase64 || "";
    await inspectCurrentPsbt();
    showToast(`Loaded .psbt file (PSBT v${r.psbtVersion || 0})`);
  } catch (e) {
    showToast(e.message || "Failed to load .psbt file");
  }
}

async function savePsbtToFile() {
  const b64 = document.getElementById("psbtBase64Input").value.trim();
  if (!b64) { showToast("No PSBT available to save"); return; }
  try {
    const r = await call("btc.psbtSaveFile", { psbtBase64: b64 });
    if (r && r.saved) showToast(`Saved binary .psbt file (${r.bytes} B)`);
  } catch (e) {
    showToast(e.message || "Failed to save .psbt file");
  }
}

async function attachPsbtPrevTx() {
  const psbtBase64 = document.getElementById("psbtBase64Input").value.trim();
  const prevRawTxHex = document.getElementById("psbtPrevTxHex").value.trim();
  const inputIndex = parseInt(document.getElementById("psbtPrevTxIdx").value.trim() || "0", 10) || 0;
  if (!psbtBase64 || !prevRawTxHex) {
    showToast("Enter both PSBT Base64 and the full previous RawTx Hex for that input");
    return;
  }
  try {
    const r = await call("btc.psbtAttachPrevTx", {
      psbtBase64,
      inputIndex,
      prevRawTxHex,
      chain: activeChainId,
      testnet: isTestnet()
    });
    if (r && r.psbtBase64) {
      document.getElementById("psbtBase64Input").value = r.psbtBase64;
      document.getElementById("psbtPrevTxHex").value = "";
      document.getElementById("psbtPrevTxBox").style.display = "none";
      renderPsbtAudit(r);
      showToast(`Verified stripped TXID & attached NON_WITNESS_UTXO (0x00) to input #${inputIndex}`);
    }
  } catch (e) {
    showToast(e.message || "Failed to attach previous tx (TXID mismatch or invalid hex)");
  }
}

function renderHwiDeviceList() {
  const box = document.getElementById("hwiDeviceList");
  if (!box) return;
  if (!hwiDevices || hwiDevices.length === 0) {
    box.innerHTML = `<div class="empty-tip" style="padding:10px 0;">No USB hardware wallet detected. Connect your device, unlock with PIN, open the Bitcoin app, and click Scan.</div>`;
    return;
  }
  box.innerHTML = "";
  hwiDevices.forEach((d, idx) => {
    const row = document.createElement("div");
    row.className = "hwi-dev-row";
    row.innerHTML = `
      <div style="display:flex;flex-direction:column;gap:2px;">
        <div style="font-size:12.5px;font-weight:600;">${escHtml(d.modelName || d.vendor)} <span class="tag ok">${escHtml(d.vidPid || "")}</span></div>
        <div class="mono" style="font-size:11px;color:var(--muted);">Vendor: ${escHtml(d.vendor || "")}${d.serialNumber ? " · S/N " + escHtml(d.serialNumber) : ""}</div>
      </div>
      <div style="display:flex;gap:5px;flex-wrap:wrap;">
        <button class="btn sm" type="button" data-hwi-act="xpub" data-hwi-idx="${idx}">Read xpub (Watch)</button>
        <button class="btn sm" type="button" data-hwi-act="addr" data-hwi-idx="${idx}">Verify on Screen</button>
        ${d.vendor === "ledger" ? `<button class="btn sm" type="button" data-hwi-act="ledgerReg" data-hwi-idx="${idx}">Register Policy</button>` : ""}
        ${d.vendor === "bitbox02" ? `<button class="btn sm" type="button" data-hwi-act="bitboxPair" data-hwi-idx="${idx}">OLED Pairing</button>` : ""}
        ${d.supportsUsbSign ? `<button class="btn sm primary" type="button" data-hwi-act="sign" data-hwi-idx="${idx}">Sign PSBT via USB</button>` : ""}
      </div>
    `;
    box.appendChild(row);
  });
}

async function scanHwiDevices(silentEmpty) {
  try {
    const r = await call("btc.hwiEnumerate", {});
    hwiDevices = (r && Array.isArray(r.devices)) ? r.devices : [];
    renderHwiDeviceList();
    if (hwiDevices.length > 0) showToast(`Detected ${hwiDevices.length} USB hardware wallet(s)`);
    else if (!silentEmpty) showToast("No USB hardware wallets detected (Coldcard / Trezor / Ledger / BitBox02)");
    return hwiDevices;
  } catch (e) {
    showToast(e.message || "Failed to scan USB hardware wallets");
    return [];
  }
}

async function hwiReadXpubForWatchOnly(dev) {
  const w = getActiveWallet();
  const purpose = btcAddrKind === "taproot" ? 86 : (btcAddrKind === "nested" ? 49 : (btcAddrKind === "legacy" ? 44 : 84));
  const coin = isTestnet() ? 1 : 0;
  const acct = (w && !w.btcIsMultisig && !w.btcIsWatchOnly && !w.btcIsMiniscript && Number(w.accountIndex) >= 0) ? Number(w.accountIndex) : 0;
  const path = `m/${purpose}'/${coin}'/${acct}'`;
  try {
    showToast(`Requesting ${path} xpub from ${dev.modelName} (confirm on device)…`);
    const r = await call("btc.hwiGetXpub", {
      devicePath: dev.devicePath,
      path,
      chain: activeChainId,
      testnet: isTestnet()
    });
    if (r && r.ok && r.xpub) {
      if (r.pairingCode) {
        showBitBoxPairingBox(r.modelName || dev.modelName, r.pairingCode, "");
      }
      const fp = r.fingerprint ? `[${r.fingerprint}/${path.replace(/^m\//, "").replace(/'/g, "h")}]` : "";
      const keyExpr = `${fp}${r.xpub}/<0;1>/*`;
      const desc = btcAddrKind === "taproot"
        ? `tr(${keyExpr})`
        : (btcAddrKind === "nested" ? `sh(wpkh(${keyExpr}))` : (btcAddrKind === "legacy" ? `pkh(${keyExpr})` : `wpkh(${keyExpr})`));
      openWalletModal("watch");
      document.getElementById("wName").value = `${r.modelName || dev.modelName} Watch-Only`;
      document.getElementById("watchOnlyDescInput").value = desc;
      showToast(`Read xpub from ${r.modelName || dev.modelName} and generated Descriptor`);
    }
  } catch (e) {
    showToast(e.message || "Failed to read xpub from hardware wallet");
  }
}

function showBitBoxPairingBox(modelName, pairingCode, channelHashHex) {
  const box = document.getElementById("hwiBitBoxPairBox");
  if (!box) return;
  box.style.display = "block";
  document.getElementById("hwiBitBoxPairMeta").textContent = `${modelName || "BitBox02"} Noise_XX OLED Pairing Code (verify match on device screen)`;
  document.getElementById("hwiBitBoxPairCode").textContent = pairingCode || "--";
  document.getElementById("hwiBitBoxPairHash").textContent = channelHashHex ? `Noise Channel Hash: ${channelHashHex}` : "";
}

async function hwiBitBoxShowPairing(dev) {
  try {
    showToast(`Establishing Noise_XX channel with ${dev.modelName} & reading OLED pairing code…`);
    const r = await call("btc.hwiBitBoxPair", { devicePath: dev.devicePath });
    if (r && r.ok) {
      showBitBoxPairingBox(r.modelName || dev.modelName, r.pairingCode, r.channelHashHex);
      showToast("Verify that the 20-char Base32 pairing code matches your BitBox02 OLED screen");
    }
  } catch (e) {
    showToast(e.message || "Failed to retrieve BitBox02 OLED pairing code");
  }
}

function prefillLedgerRegFromActiveWallet() {
  const w = getActiveWallet();
  if (!w || !w.btcIsMultisig || !w.btcMultisigDescriptor) {
    showToast("No multisig wallet active — you can enter descriptor template and key lines manually");
    return;
  }
  document.getElementById("ledgerRegName").value = (w.name || "BTCWitMultisig").slice(0, 64);
  // Extract template and key lines from wsh(sortedmulti(M,K0/<0;1>/*,K1/<0;1>/*,...))#cs
  const rawDesc = String(w.btcMultisigDescriptor).replace(/#[0-9a-zA-Z]{8}$/, "");
  const m = rawDesc.match(/^wsh\(sortedmulti\((\d+),(.+)\)\)$/);
  if (m) {
    const keys = m[2].split(",").map(s => s.trim().replace(/\/<0;1>\/\*$|\/0\/\*$|\/\*\*$/, ""));
    const tmplArgs = keys.map((_, i) => `@${i}/**`).join(",");
    document.getElementById("ledgerRegTemplate").value = `wsh(sortedmulti(${m[1]},${tmplArgs}))`;
    document.getElementById("ledgerRegKeys").value = keys.join("\n");
  } else {
    document.getElementById("ledgerRegTemplate").value = rawDesc;
  }
  if (w.btcLedgerHmacHex) {
    lastLedgerHmacHex = w.btcLedgerHmacHex;
    document.getElementById("ledgerRegResultBox").style.display = "block";
    document.getElementById("ledgerRegResultMeta").textContent = "Saved Ledger HMAC for this multisig wallet";
    document.getElementById("ledgerRegResultVal").textContent = `WalletID: ${w.btcLedgerWalletIdHex || "--"}\nHMAC: ${w.btcLedgerHmacHex}`;
  }
}

function openLedgerRegPanel(dev) {
  activeLedgerRegDevPath = dev.devicePath || "";
  const box = document.getElementById("hwiLedgerRegBox");
  if (box) box.style.display = "flex";
  prefillLedgerRegFromActiveWallet();
}

async function submitLedgerWalletRegistration() {
  if (!activeLedgerRegDevPath) { showToast("Click \"Register Policy\" on a Ledger device row above first"); return; }
  const w = getActiveWallet();
  const walletName = document.getElementById("ledgerRegName").value.trim();
  const descriptorTemplate = document.getElementById("ledgerRegTemplate").value.trim();
  const keyLines = document.getElementById("ledgerRegKeys").value.trim();
  if (!walletName || !descriptorTemplate || !keyLines) {
    showToast("Enter policy name, descriptor template, and cosigner key expressions");
    return;
  }
  try {
    showToast("Sent multisig policy registration to Ledger — verify and approve on device screen…");
    const r = await call("btc.hwiRegisterLedgerWallet", {
      devicePath: activeLedgerRegDevPath,
      walletId: (w && w.btcIsMultisig) ? w.id : "",
      walletName,
      descriptorTemplate,
      keyLines
    });
    if (r && r.ok) {
      lastLedgerHmacHex = String(r.hmacHex || "");
      document.getElementById("ledgerRegResultBox").style.display = "block";
      document.getElementById("ledgerRegResultMeta").textContent = r.savedToWallet
        ? "Ledger registration succeeded (HMAC saved to active wallet)"
        : "Ledger registration succeeded (copy and save HMAC)";
      document.getElementById("ledgerRegResultVal").textContent = `WalletID: ${r.walletIdHex}\nHMAC: ${r.hmacHex}`;
      if (r.savedToWallet) await refreshWallets();
      showToast(r.message || "Ledger multisig policy registered");
    }
  } catch (e) {
    showToast(e.message || "Ledger multisig policy registration failed");
  }
}

async function hwiVerifyOnDevice(dev) {
  const w = getActiveWallet();
  const purpose = btcAddrKind === "taproot" ? 86 : (btcAddrKind === "nested" ? 49 : (btcAddrKind === "legacy" ? 44 : 84));
  const coin = isTestnet() ? 1 : 0;
  const acct = (w && !w.btcIsMultisig && !w.btcIsWatchOnly && !w.btcIsMiniscript && Number(w.accountIndex) >= 0) ? Number(w.accountIndex) : 0;
  const path = `m/${purpose}'/${coin}'/${acct}'/${activeBtcBranch}/${activeBtcSlotIndex}`;
  try {
    showToast(`Sent address verification to ${dev.modelName} (${path}) — check device screen…`);
    const r = await call("btc.hwiVerifyAddr", {
      devicePath: dev.devicePath,
      path,
      addrKind: btcAddrKind,
      btcTaproot: btcUseTaproot,
      chain: activeChainId,
      testnet: isTestnet()
    });
    if (r && r.ok) {
      showToast(`Verified address on device: ${r.address}`);
    }
  } catch (e) {
    showToast(e.message || "Device address verification failed");
  }
}

async function hwiSignCurrentPsbt(dev) {
  const psbtBase64 = document.getElementById("psbtBase64Input").value.trim();
  if (!psbtBase64) { showToast("Load a PSBT to sign above first"); return; }
  try {
    showToast(`Sending PSBT via USB to ${dev.modelName} — confirm signing on device…`);
    const r = await call("btc.hwiSignPsbt", {
      devicePath: dev.devicePath,
      psbtBase64,
      chain: activeChainId,
      testnet: isTestnet()
    });
    if (r && r.psbtBase64) {
      document.getElementById("psbtBase64Input").value = r.psbtBase64;
      await inspectCurrentPsbt();
      showToast(`${dev.modelName} USB signing complete — PSBT updated!`);
    }
  } catch (e) {
    showToast(e.message || "USB hardware wallet PSBT signing failed");
  }
}

