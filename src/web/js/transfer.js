// Transfer execution, offline signing, batching, RPC/proxy/netlog, contacts, history & tx inspector
function updateAmountHint() {
  const raw = document.getElementById("txAmount").value.trim();
  const hint = document.getElementById("amountSatsHint");
  if (!raw) { hint.textContent = "≥ 546 sats"; hint.style.color = ""; return; }
  if (!/^\d+(\.\d{0,8})?$/.test(raw)) {
    hint.textContent = "Enter a positive BTC amount (up to 8 decimal places)";
    hint.style.color = "var(--err)";
    return;
  }
  const parts = raw.split(".");
  const whole = BigInt(parts[0] || "0");
  const frac = BigInt((parts[1] || "").padEnd(8, "0").slice(0, 8));
  const sats = whole * 100000000n + frac;
  if (sats < 546n) {
    hint.textContent = `${sats.toString()} sats (below 546-sat dust limit)`;
    hint.style.color = "var(--err)";
  } else {
    hint.textContent = `= ${sats.toString()} sats`;
    hint.style.color = "var(--ok)";
  }
}

async function validateRecipientAddr() {
  const inp = document.getElementById("txTo");
  let addr = inp.value.trim();
  const hint = document.getElementById("addrValidHint");
  const pjBanner = document.getElementById("txPayjoinBanner");
  const b353Banner = document.getElementById("txBip353Banner");
  if (pjBanner) pjBanner.style.display = "none";
  if (b353Banner) b353Banner.style.display = "none";
  if (!addr) { hint.textContent = ""; hint.className = "valid-pill"; return; }
  // Detect BIP-353 human-readable Bitcoin payment address (user@domain.com / ₿user@domain.com)
  if (/^(?:₿\s*)?[a-zA-Z0-9._-]{1,63}@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/.test(addr)) {
    if (b353Banner) {
      b353Banner.style.display = "flex";
      const bt = document.getElementById("txBip353BannerText");
      if (bt) bt.textContent = `BIP-353 address ${addr} detected (enforces DoH DNSSEC AD=true)`;
    }
    hint.textContent = "BIP-353 address (click Resolve below)";
    hint.className = "valid-pill ok";
    return;
  }
  if (/^bitcoin:/i.test(addr)) {
    const rawUri = addr;
    // Check for BIP-78 / BIP-77 PayJoin URI first
    if (/[?&]pj=/i.test(rawUri)) {
      try {
        const pj = await call("btc.payjoinParse", { uri: rawUri });
        if (pj && pj.ok && pj.address) {
          lastPjUri = rawUri;
          inp.value = pj.address;
          addr = pj.address;
          if (pj.hasAmount && pj.amountSats) {
            document.getElementById("txAmount").value = (Number(pj.amountSats) / 1e8).toFixed(8).replace(/\.?0+$/, "");
            updateAmountHint();
          }
          if (pjBanner) {
            pjBanner.style.display = "flex";
            const bt = document.getElementById("txPayjoinBannerText");
            if (bt) bt.textContent = pj.version === 2
              ? `Detected BIP-77 Async PayJoin v2 (OHTTP: ${pj.ohttpRelayUrl || ""})`
              : `Detected BIP-78 PayJoin v1 (endpoint: ${pj.pjEndpoint || ""})`;
          }
          showToast(pj.version === 2 ? "Detected BIP-77 Async PayJoin v2 URI" : "Detected BIP-78 PayJoin URI");
        }
      } catch (_) {}
    } else {
      try {
        const parsed = await call("btc.bip21Parse", { uri: rawUri });
        if (parsed && parsed.ok && parsed.address) {
          inp.value = parsed.address;
          addr = parsed.address;
          if (parsed.hasAmount && parsed.amountBtc) {
            document.getElementById("txAmount").value = parsed.amountBtc;
            updateAmountHint();
          }
          showToast("Parsed BIP-21 payment URI" + (parsed.label ? ` (${parsed.label})` : ""));
        }
      } catch (_) {}
    }
  }
  try {
    const r = await call("web3.validateAddress", { chain: activeChainId, address: addr });
    if (!r.valid) {
      hint.textContent = "✕ Invalid BTC address format";
      hint.className = "valid-pill err";
    } else if (r.networkMismatch) {
      hint.textContent = isTestnet() ? "✕ Mainnet address while on Testnet" : "✕ Testnet address while on Mainnet";
      hint.className = "valid-pill err";
    } else if (r.isSilentPayment) {
      hint.textContent = "✓ BIP-352 Silent Payment code (derives one-time bc1p on send)";
      hint.className = "valid-pill ok";
    } else {
      hint.textContent = `✓ Valid ${getNetworkMeta(activeChainId).short} BTC address`;
      hint.className = "valid-pill ok";
    }
  } catch (_) {
    hint.textContent = "";
  }
}

function collectTransferPayload() {
  const w = getActiveWallet();
  return {
    chain: activeChainId,
    walletId: w ? w.id : "",
    btcUseTaproot,
    btcChangeBranch: activeBtcBranch,
    btcAddressIndex: activeBtcSlotIndex,
    rpcUrl: document.getElementById("txRpc").value.trim(),
    toAddress: document.getElementById("txTo").value.trim(),
    amountHuman: document.getElementById("txAmount").value.trim(),
    btcFeeRateSatPerVb: getEffectiveFeeRateSatVb(),
    btcPrevTxidHex: document.getElementById("offBtcTxid").value.trim(),
    btcPrevVout: document.getElementById("offBtcVout").value.trim(),
    btcPrevValueSats: document.getElementById("offBtcVal").value.trim()
  };
}

function renderInspector(kind, title, payload) {
  hasInspectorResult = true;
  syncRootView();
  setDrawerOpen(true);
  const st = document.getElementById("inspectorStatus");
  st.className = "status-box " + (kind === "ok" ? "ok" : kind === "err" ? "err" : "warn");
  st.textContent = title;

  const cards = document.getElementById("inspectorCards");
  cards.innerHTML = "";
  const addKv = (label, val, isLink) => {
    if (val === undefined || val === null || val === "") return;
    const card = document.createElement("div");
    card.className = "kv-card";
    const hdr = document.createElement("div");
    hdr.className = "kv-hdr";
    const sp = document.createElement("span");
    sp.textContent = label;
    hdr.appendChild(sp);
    const btn = document.createElement("button");
    btn.className = "btn sm ghost";
    btn.style.padding = "2px 6px";
    btn.textContent = isLink ? "Open in Browser" : "Copy";
    btn.addEventListener("click", () => isLink ? call("app.openUrl", { url: String(val) }) : copyText(String(val), label));
    hdr.appendChild(btn);
    const v = document.createElement("div");
    v.className = "kv-val";
    v.textContent = String(val);
    card.appendChild(hdr);
    card.appendChild(v);
    cards.appendChild(card);
  };

  if (payload && typeof payload === "object") {
    addKv("TxID", payload.txIdOrHash);
    addKv("From Address", payload.fromAddress);
    addKv("To Address", payload.toAddress);
    if (payload.recipientCount) addKv("Batched Outputs", `${payload.recipientCount} outputs (total ${payload.totalSentBtc || ""} BTC)`);
    if (payload.vsize) addKv("Virtual Size (vBytes)", `${payload.vsize} vB`);
    if (payload.feeSats) addKv("Miner Fee", `${payload.feeSats} sats (${payload.feeBtc || ""} BTC)`);
    if (payload.changeSats !== undefined && payload.changeSats !== null && payload.changeSats !== "0") {
      addKv("Change", `${payload.changeSats} sats`);
    }
    if (payload.estimatedFee) {
      addKv("Estimated Fee", `${payload.estimatedFee} BTC (${payload.estimatedUnits || "--"} vB @ ${payload.unitPrice || "--"} sat/vB)`);
    }
    if (payload.statusText) addKv("Confirmation Status", `${payload.statusText}${payload.blockOrSlot && payload.blockOrSlot !== "0" ? " · Block #" + payload.blockOrSlot : ""}`);
    addKv("Signed Raw Transaction (RawTx Hex)", payload.rawTxEncoded || payload.rawTxHex);
    if (payload.explorerUrl) addKv("Mempool Explorer", payload.explorerUrl, true);
    if (payload.error) addKv("Error Details", payload.error);

    const rawHex = payload.rawTxEncoded || payload.rawTxHex || "";
    const txid = payload.txIdOrHash || payload.txid || "";
    if (payload.decoded || (rawHex && /^[0-9a-fA-F]{120,}$/.test(rawHex)) || (txid && /^[0-9a-fA-F]{64}$/.test(txid))) {
      const btn = document.createElement("button");
      btn.className = "btn sm primary";
      btn.type = "button";
      btn.textContent = "Open Full-Lifecycle Tx Inspector";
      btn.addEventListener("click", () => {
        if (payload.decoded) {
          openTxInspector({
            mode: payload.broadcasted ? "mempool" : "pre",
            decoded: payload.decoded,
            rawTxHex: rawHex || payload.decoded.rawHex,
            feeSats: payload.feeSats,
            totalInSats: payload.totalInSats,
            totalOutSats: payload.totalOutSats,
            vsize: payload.vsize,
            txid: txid || payload.decoded.txid,
            chain: payload.chain || activeChainId,
            explorerUrl: payload.explorerUrl || "",
            allowBroadcast: !payload.broadcasted
          });
        } else if (rawHex && /^[0-9a-fA-F]{120,}$/.test(rawHex)) {
          inspectAnyTxOrHex(rawHex, payload.chain || activeChainId, !payload.broadcasted);
        } else if (txid) {
          inspectAnyTxOrHex(txid, payload.chain || activeChainId, false);
        }
      });
      cards.appendChild(btn);
    }
  }
  document.getElementById("txOutput").textContent = JSON.stringify(payload || {}, null, 2);
}

function buildAdvancedTxPayload(broadcast) {
  const w = getActiveWallet();
  const selList = utxos.filter(u => selectedUtxoKeys.has(`${u.txid}:${u.vout}`));
  let manualSpec = selList.map(u => (
    u.branch !== undefined && u.index !== undefined
      ? `${u.txid}:${u.vout}:${u.valueSats}:${u.branch}:${u.index}`
      : `${u.txid}:${u.vout}:${u.valueSats}`
  )).join("\n");
  if (!manualSpec) {
    const offTx = document.getElementById("offBtcTxid").value.trim();
    const offVout = document.getElementById("offBtcVout").value.trim() || "0";
    const offVal = document.getElementById("offBtcVal").value.trim();
    if (offTx && offVal) manualSpec = `${offTx}:${offVout}:${offVal}`;
  }
  const req = {
    walletId: w ? w.id : "",
    chain: activeChainId,
    testnet: isTestnet(),
    addrKind: btcAddrKind,
    btcTaproot: btcUseTaproot,
    btcSpendBranch: activeBtcBranch,
    btcSpendIndex: activeBtcSlotIndex,
    rpcUrl: document.getElementById("txRpc").value.trim(),
    feeRateSatVb: Number(getEffectiveFeeRateSatVb()) || 0,
    enableRbf: Boolean(document.getElementById("chkEnableRbf").checked),
    trucP2a: Boolean(document.getElementById("chkTrucP2a").checked),
    lockTime: parseInt(document.getElementById("txLockTime").value || "0", 10) || 0,
    selectedUtxos: manualSpec,
    broadcast: Boolean(broadcast)
  };
  if (activeTxScene === "batch") {
    req.batchSpec = document.getElementById("txBatch").value.trim();
  } else {
    req.toAddress = document.getElementById("txTo").value.trim();
    req.amount = document.getElementById("txAmount").value.trim();
  }
  if (activeTxScene === "opreturn") {
    const rawOp = document.getElementById("txOpRetInput").value;
    if (opRetMode === "hex") req.opReturnHex = rawOp.trim();
    else req.opReturnText = rawOp;
  } else if (activeTxScene === "runes") {
    req.runesMode = runesMode;
    if (runesMode === "transfer") {
      req.runeBlock = document.getElementById("runeBlockInput").value.trim();
      req.runeTxIndex = document.getElementById("runeTxIdxInput").value.trim();
      req.runeAmount = document.getElementById("runeAmountInput").value.trim();
    } else {
      req.runeName = document.getElementById("runeNameInput").value.trim();
      req.runeSymbol = document.getElementById("runeSymbolInput").value.trim();
      req.runeDivisibility = document.getElementById("runeDivInput").value.trim() || "0";
      req.runePremine = document.getElementById("runePremineInput").value.trim() || "0";
    }
  }
  return req;
}

function needsAdvancedBuilder() {
  return activeTxScene !== "normal"
    || btcAddrKind === "legacy"
    || btcAddrKind === "nested"
    || selectedUtxoKeys.size > 0
    || Boolean(document.getElementById("chkTrucP2a").checked)
    || !Boolean(document.getElementById("chkEnableRbf").checked)
    || (parseInt(document.getElementById("txLockTime").value || "0", 10) || 0) > 0;
}

async function previewTxAnatomy() {
  const w = getActiveWallet();
  if (!w) { showToast("Create or select a BTC wallet first"); return; }
  if (w.btcIsMiniscript) {
    switchTab("tools");
    setToolSub("miniscript");
    showToast("Miniscript / Tapscript policy vaults are spent from Tools → Miniscript");
    return;
  }
  if (w.btcIsMultisig) {
    await createMultisigPsbt(false);
    return;
  }
  const req = buildAdvancedTxPayload(false);
  try {
    showToast("Building and dissecting transaction anatomy…");
    const res = await call("btc.advancedBuildTx", req);
    openTxInspector({
      mode: "pre",
      decoded: res.decoded,
      rawTxHex: res.rawTxHex || res.rawTxEncoded || "",
      feeSats: res.feeSats,
      totalInSats: res.totalInSats,
      totalOutSats: res.totalOutSats,
      vsize: res.vsize,
      txid: res.txid || res.txIdOrHash,
      chain: activeChainId,
      allowBroadcast: true
    });
  } catch (e) {
    renderInspector("err", "Pre-broadcast inspection failed", { error: String(e.message || e) });
    showToast(e.message || "Pre-broadcast inspection failed");
  }
}

async function createMultisigPsbt(offline) {
  const w = getActiveWallet();
  const p = collectTransferPayload();
  if (!w || !w.btcIsMultisig) { showToast("Select a BTC multisig wallet first"); return; }
  if (!p.toAddress || !p.amountHuman) { showToast("Enter recipient BTC address and amount"); return; }
  if (offline && (!p.btcPrevTxidHex || !p.btcPrevValueSats)) {
    document.getElementById("advSection").open = true;
    showToast("Offline PSBT creation requires previous UTXO TxID and satoshi value in Advanced Options");
    return;
  }
  const req = {
    walletId: w.id,
    to: p.toAddress,
    amount: p.amountHuman,
    btcChangeBranch: activeBtcBranch,
    btcAddressIndex: activeBtcSlotIndex,
    btcFeeRateSatVb: parseInt(p.btcFeeRateSatPerVb || "0", 10) || 0,
    autoSign: Boolean(w.btcMultisigHasLocalSigner),
    rpcUrl: p.rpcUrl
  };
  if (offline) {
    req.btcPrevTxid = p.btcPrevTxidHex;
    req.btcPrevVout = parseInt(p.btcPrevVout || "0", 10) || 0;
    req.btcPrevValueSats = parseInt(p.btcPrevValueSats || "0", 10) || 0;
  }
  try {
    const res = await call("btc.psbtCreate", req);
    switchTab("psbt");
    document.getElementById("psbtBase64Input").value = res.psbtBase64 || "";
    renderPsbtAudit(res);
    showToast(res.addedSigs > 0
      ? `Built multisig PSBT & signed locally (${res.minSignedCount}/${res.threshold})`
      : `Built multisig PSBT (${res.minSignedCount}/${res.threshold} signatures)`);
  } catch (e) {
    renderInspector("err", "Failed to build multisig PSBT", { error: String(e.message || e) });
    showToast(e.message || "Failed to build multisig PSBT");
  }
}

async function sendOnline() {
  const w = getActiveWallet();
  if (w && w.btcIsMultisig) {
    await createMultisigPsbt(false);
    return;
  }
  if (w && w.btcIsWatchOnly) {
    await exportSingleSigPsbt();
    return;
  }
  if (!w) { showToast("Create or select a BTC wallet first"); return; }

  if (needsAdvancedBuilder()) {
    const req = buildAdvancedTxPayload(true);
    const sceneLabel = {
      normal: "Standard Send",
      batch: "1-to-Many Batch",
      opreturn: "OP_RETURN Data Output",
      runes: runesMode === "etch" ? "Runes Etch" : "Runes Transfer"
    }[activeTxScene] || "Advanced BTC Tx";
    const rows = [
      { label: "Network", value: isTestnet() ? "Bitcoin Testnet" : "Bitcoin Mainnet", highlight: isTestnet() },
      { label: "Type / Address", value: `${sceneLabel} · ${btcAddrKind.toUpperCase()}` }
    ];
    if (req.toAddress) rows.push({ label: "Recipient", value: req.toAddress });
    if (req.amount) rows.push({ label: "Amount", value: `${req.amount} BTC`, highlight: true });
    if (req.batchSpec) {
      const cnt = req.batchSpec.split(/[\r\n,]+/).map(s => s.trim()).filter(Boolean).length;
      rows.push({ label: "Batch Outputs", value: `${cnt} recipients combined into 1 transaction`, highlight: true });
    }
    if (req.opReturnText || req.opReturnHex) rows.push({ label: "OP_RETURN Data", value: req.opReturnText || ("0x" + req.opReturnHex) });
    if (req.runesMode) rows.push({ label: "Runes Payload", value: req.runesMode === "etch" ? `Etch ${req.runeName}` : `Transfer ${req.runeBlock}:${req.runeTxIndex} × ${req.runeAmount}` });
    if (req.trucP2a) rows.push({ label: "Advanced Features", value: "v3 TRUC + P2A Zero-Fee Anchor (BIP-431)" });
    if (selectedUtxoKeys.size > 0) rows.push({ label: "Coin Control", value: `${selectedUtxoKeys.size} UTXO(s) manually locked` });
    rows.push({ label: "Target Fee Rate", value: req.feeRateSatVb ? `${req.feeRateSatVb} sat/vB` : "Auto recommended" });

    const ok = await askActionConfirm(isTestnet() ? "Confirm Broadcast Advanced Testnet Tx" : "Confirm Broadcast Advanced Mainnet Tx", rows, "Sign & Broadcast", false);
    if (!ok) return;
    try {
      const res = await call("btc.advancedBuildTx", req);
      renderInspector("ok", `${sceneLabel} signed & broadcast`, res);
      selectedUtxoKeys.clear();
      updateCoinCtrlBanner();
      showToast("Broadcasted to the Bitcoin network");
      await refreshHistory();
    } catch (e) {
      renderInspector("err", "BTC broadcast failed", { error: String(e.message || e) });
      showToast(e.message || "Broadcast failed");
    }
    return;
  }

  const p = collectTransferPayload();
  if (!p.toAddress || !p.amountHuman) { showToast("Enter recipient BTC address and amount"); return; }
  const ok = await askActionConfirm(
    isTestnet() ? "Confirm Broadcast Bitcoin Testnet Tx" : "Confirm Broadcast Bitcoin Mainnet Tx",
    [
      { label: "Network", value: isTestnet() ? "Bitcoin Testnet" : "Bitcoin Mainnet", highlight: isTestnet() },
      { label: "Signing Mode", value: btcUseTaproot ? (isTestnet() ? "Taproot (tb1p)" : "Taproot (BIP-86 bc1p)") : (isTestnet() ? "Native SegWit (tb1q)" : "Native SegWit (BIP-84 bc1q)") },
      { label: "Recipient", value: p.toAddress },
      { label: "Amount", value: `${p.amountHuman} BTC`, highlight: true },
      { label: "Target Fee Rate", value: p.btcFeeRateSatPerVb ? `${p.btcFeeRateSatPerVb} sat/vB` : "Auto recommended" }
    ],
    "Sign & Broadcast",
    false
  );
  if (!ok) return;
  try {
    const res = await call("web3.sendOnline", p);
    renderInspector("ok", "BTC transaction broadcast to network", res);
    showToast("Broadcasted to the Bitcoin network");
    await refreshHistory();
  } catch (e) {
    renderInspector("err", "BTC broadcast failed", { error: String(e.message || e) });
    showToast("Broadcast failed");
  }
}

async function simulateTx() {
  const w = getActiveWallet();
  if (w && w.btcIsMultisig) {
    showToast("For multisig wallets, click \"Build & Sign PSBT\" to preview exact fees and change verification");
    return;
  }
  const p = collectTransferPayload();
  if (!p.walletId || !p.toAddress || !p.amountHuman) { showToast("Enter recipient address and amount first"); return; }
  try {
    const res = await call("web3.simulate", p);
    renderInspector("ok", "BTC fee estimation complete", res);
    showToast(`Estimated fee: ${res.estimatedFee} BTC`);
  } catch (e) {
    renderInspector("err", "Fee estimation failed", { error: String(e.message || e) });
  }
}

async function signOffline() {
  const w = getActiveWallet();
  if (w && w.btcIsMultisig) {
    await createMultisigPsbt(true);
    return;
  }
  if (w && w.btcIsWatchOnly) {
    await exportSingleSigPsbt();
    return;
  }
  if (!w) { showToast("Select a BTC wallet first"); return; }
  if (needsAdvancedBuilder()) {
    const req = buildAdvancedTxPayload(false);
    if (!req.selectedUtxos) {
      document.getElementById("advSection").open = true;
      showToast("For offline signing, select UTXOs in Coin Control or enter previous UTXO TxID & sats in Advanced Options");
      return;
    }
    try {
      const res = await call("btc.advancedBuildTx", req);
      renderInspector("ok", "BTC offline signing complete (not broadcast)", res);
      openTxInspector({
        mode: "pre",
        decoded: res.decoded,
        rawTxHex: res.rawTxHex || "",
        feeSats: res.feeSats,
        totalInSats: res.totalInSats,
        totalOutSats: res.totalOutSats,
        vsize: res.vsize,
        txid: res.txid,
        chain: activeChainId,
        allowBroadcast: true
      });
      showToast("Signed offline — opened in Transaction Inspector");
    } catch (e) {
      renderInspector("err", "BTC offline signing failed", { error: String(e.message || e) });
    }
    return;
  }
  const p = collectTransferPayload();
  if (!p.toAddress || !p.amountHuman) { showToast("Enter recipient address and amount"); return; }
  if (!p.btcPrevTxidHex || !p.btcPrevValueSats) {
    document.getElementById("advSection").open = true;
    showToast("Offline signing requires previous UTXO TxID & satoshi value in Advanced Options");
    return;
  }
  try {
    const res = await call("web3.signOffline", p);
    renderInspector("ok", "BTC offline signing complete (not broadcast)", res);
    showToast("Offline signing succeeded");
    await refreshHistory();
  } catch (e) {
    renderInspector("err", "BTC offline signing failed", { error: String(e.message || e) });
  }
}

function updateBatchSummary() {
  const raw = document.getElementById("txBatch").value.trim();
  const lines = raw ? raw.split(/[\r\n,]+/).map(s => s.trim()).filter(Boolean) : [];
  document.getElementById("batchSummary").textContent = `${lines.length} output(s) (max 31)`;
}

async function batchSend() {
  const activeW = getActiveWallet();
  if (activeW && activeW.btcIsMultisig) {
    showToast("For multisig wallets, use Send → Build PSBT and the PSBT / Multisig tab");
    return;
  }
  const p = collectTransferPayload();
  const spec = document.getElementById("txBatch").value.trim();
  if (!p.walletId) { showToast("Create or select a wallet first"); return; }
  if (!spec) { showToast("Enter at least one recipient line first"); return; }
  const lines = spec.split(/[\r\n,]+/).map(s => s.trim()).filter(Boolean);
  const ok = await askActionConfirm(
    isTestnet() ? "Confirm Testnet Multi-Output Batch Tx" : "Confirm Mainnet Multi-Output Batch Tx",
    [
      { label: "Network", value: isTestnet() ? "Bitcoin Testnet" : "Bitcoin Mainnet" },
      { label: "Signing Mode", value: btcUseTaproot ? (isTestnet() ? "Taproot (tb1p)" : "Taproot (bc1p)") : (isTestnet() ? "Native SegWit (tb1q)" : "Native SegWit (bc1q)") },
      { label: "Batched Outputs", value: `${lines.length} recipient(s) combined in 1 on-chain tx`, highlight: true },
      { label: "Fee Rate", value: p.btcFeeRateSatPerVb ? `${p.btcFeeRateSatPerVb} sat/vB` : "Auto recommended" }
    ],
    "Broadcast Batch Tx",
    false
  );
  if (!ok) return;
  try {
    const res = await call("btc.multiOutSend", Object.assign({}, p, { batchSpec: spec }));
    renderInspector("ok", `1-to-${res.recipientCount} batch transaction broadcast`, res);
    showToast("BTC batch transaction broadcast");
    await refreshHistory();
  } catch (e) {
    renderInspector("err", "BTC batch broadcast failed", { error: String(e.message || e) });
  }
}

async function batchSign() {
  const activeW = getActiveWallet();
  if (activeW && activeW.btcIsMultisig) {
    showToast("For multisig wallets, use Send → Build Offline PSBT and the PSBT / Multisig tab");
    return;
  }
  const p = collectTransferPayload();
  const spec = document.getElementById("txBatch").value.trim();
  if (!p.walletId || !spec) { showToast("Select a wallet and enter recipients"); return; }
  if (!p.btcPrevTxidHex || !p.btcPrevValueSats) {
    switchTab("transfer");
    document.getElementById("advSection").open = true;
    showToast("Enter offline UTXO details in Send → Advanced Options first");
    return;
  }
  try {
    const res = await call("btc.multiOutSign", Object.assign({}, p, { batchSpec: spec }));
    renderInspector("ok", `1-to-${res.recipientCount} batch signed offline`, res);
    showToast("BTC batch signed offline");
    await refreshHistory();
  } catch (e) {
    renderInspector("err", "BTC batch offline signing failed", { error: String(e.message || e) });
  }
}

async function saveCustomRpc() {
  const url = document.getElementById("txRpc").value.trim();
  try {
    await call("web3.saveCustomRpc", { chain: activeChainId, rpcUrl: url });
    chains = await call("web3.chains");
    updateAddressDisplay();
    showToast(url ? "Saved custom node for active network" : "Restored default node");
  } catch (e) {
    showToast(e.message || "Failed to save node");
  }
}

function renderEndpointUi() {
  const c = getCurrentChain();
  const netMeta = getNetworkMeta(activeChainId);
  const baseRaw = c.customRpcUrl || c.defaultRpcUrl || netMeta.defaultRpc;
  const base = String(baseRaw).replace(/\/+$/, "");
  const isCustom = !!c.customRpcUrl;
  const netLabel = netMeta.short;
  const protoTag = /^(ssl|electrum\+ssl|tcp|electrum):\/\//i.test(base)
    ? "Electrum"
    : (/^(bitcoincore|core\+https):\/\//i.test(base) ? "Bitcoin Core RPC" : "Esplora / Mempool");

  const nodeLbl = document.getElementById("activeNodeLabel");
  if (nodeLbl) {
    nodeLbl.textContent = isCustom
      ? `Node: ${protoTag} (${netLabel})`
      : `Node: Default ${netLabel} (${protoTag})`;
  }
  const setHelp = (id, text) => {
    const el = document.getElementById(id);
    if (el) el.setAttribute("data-help", text);
  };
  setHelp("nodeApiHelpBtn",
    `Active BTC ${netMeta.name} (${isCustom ? "Custom" : "Default"} ${protoTag}):\n${base}\n\nAll signing runs offline locally. Supports Esplora REST, Electrum SSL/Tor (.onion), and Bitcoin Core local JSON-RPC. Open "RPC Log" to inspect every request, response, and latency.`);
  setHelp("helpApiRefresh",
    `Click Refresh to run HD gap-limit full-account discovery (btc.walletScan) across Esplora / Electrum (TCP/TLS/Tor) / Bitcoin Core RPC:\n• Esplora: GET ${base}/address/{addr}, GET ${base}/address/{addr}/utxo, GET ${base}/v1/fees/recommended\n• Electrum: blockchain.scripthash.get_balance / listunspent / estimatefee\n• Bitcoin Core: scantxoutset / estimatesmartfee`);
  setHelp("helpApiFee",
    `Live recommended fee rates (Economy / Standard / Priority) from your active backend:\n• Esplora: GET ${base}/v1/fees/recommended\n• Electrum: blockchain.estimatefee · Bitcoin Core: estimatesmartfee`);
  setHelp("helpApiTransfer",
    `Unified Transaction Workshop supports Standard Send (SegWit/Taproot/Nested/Legacy), 1-to-Many Batch, OP_RETURN, CLTV/CSV/HTLC script vaults, Runes, v3 TRUC + P2A anchors, multi-address coin control, BIP-21 parsing, and unsigned PSBT (v0/v2) export.\n• Broadcast: Esplora POST ${base}/tx · Electrum blockchain.transaction.broadcast · Bitcoin Core sendrawtransaction`);
  setHelp("helpApiUtxo",
    `Multi-Address UTXO Coin Control & HD Address Overview:\n• Tracks exact HD derivation path per UTXO and signs mixed-address spends automatically\n• Freeze protection flags likely Ordinals/Runes postage, skips them during coin selection, and syncs BIP-329 spendable:false\n• Supports inline BIP-329 labels, CPFP acceleration, and source transaction inspection`);
  setHelp("helpApiBatch",
    `Combines up to 31 recipient outputs plus automatic change into a single Bitcoin transaction — saving 50%+ on fees, with full support for RBF, v3 P2A, and multi-address coin control.`);
  setHelp("helpApiReceipt",
    `Full-Lifecycle Inspector includes flow diagram, color-coded raw hex anatomy, SegWit weight discount, mempool ETA, and independent local SHA-256d SPV Merkle proof verification.\n• Export standard CSV statements with BIP-329 labels in one click.`);
  setHelp("helpApiPsbt",
    `BIP-174 (PSBT v0) & BIP-370 (PSBT v2) / Taproot MuSig2 (BIP-327) / CoinJoin (BIP-69) Collaborative Hub:\n• Supports single-sig (P2TR/P2WPKH/P2SH/P2PKH) and P2WSH multisig PSBT workflows\n• Binary .psbt file import/export and BBQr / BC-UR 2.0 animated QR air-gap transfer (Coldcard Q / Sparrow / Electrum compatible).`);
}

function formatLogPayload(raw) {
  if (!raw) return "(empty)";
  const t = String(raw).trim();
  if (!t) return "(empty)";
  if (t.startsWith("{") || t.startsWith("[")) {
    try { return JSON.stringify(JSON.parse(t), null, 2); } catch (_) {}
  }
  return t;
}

function updateNetLogBadges() {
  const b = document.getElementById("topNetLogBadge");
  if (b) b.textContent = String(netLogTotal);
  const stripBtn = document.getElementById("btnOpenNetLogStrip");
  if (stripBtn) stripBtn.textContent = netLogTotal > 0 ? `RPC Log (${netLogTotal})` : "RPC Log";
  const okCnt = netLogItems.filter(x => x.ok).length;
  const errCnt = netLogItems.length - okCnt;
  const sum = document.getElementById("netLogSummaryTag");
  if (sum) sum.textContent = `${netLogItems.length} total · ${okCnt} OK · ${errCnt} failed`;
}

function getFilteredNetLogs() {
  if (netLogFilter === "ok") return netLogItems.filter(x => x.ok);
  if (netLogFilter === "err") return netLogItems.filter(x => !x.ok);
  return netLogItems;
}

function renderNetLogDetail() {
  const box = document.getElementById("netLogDetail");
  if (!box) return;
  const list = getFilteredNetLogs();
  let cur = list.find(x => x.seq === selectedNetLogSeq);
  if (!cur && list.length > 0) {
    cur = list[0];
    selectedNetLogSeq = cur.seq;
  }
  if (!cur) {
    box.innerHTML = `<div class="netlog-empty"><div>Select a request on the left to view details</div><div style="font-size:11.5px;color:var(--muted-2);">Inspect redacted URL, request payload, response body, and latency (ms)</div></div>`;
    return;
  }
  const stTag = cur.ok
    ? `<span class="tag ok">${cur.status || "OK"}</span>`
    : `<span class="tag err">${cur.status || "ERR"}</span>`;
  const durCls = !cur.ok ? "err" : (cur.durationMs >= 1500 ? "slow" : "");
  const routeTxt = cur.proxy ? `Proxy · ${cur.proxy}` : "Direct";
  const errHtml = cur.error ? `<div class="netlog-err-banner">Error: ${escHtml(cur.error)}</div>` : "";
  box.innerHTML =
    `<div class="netlog-meta-grid">` +
      `<div class="netlog-meta-cell"><span class="netlog-meta-k">Operation</span><span class="netlog-meta-v">${escHtml(cur.method)} ${escHtml(cur.operation)}</span></div>` +
      `<div class="netlog-meta-cell"><span class="netlog-meta-k">Status / Latency</span><span class="netlog-meta-v" style="display:flex;align-items:center;gap:6px;">${stTag}<span class="netlog-dur ${durCls}">${cur.durationMs} ms</span></span></div>` +
      `<div class="netlog-meta-cell"><span class="netlog-meta-k">Time / Route</span><span class="netlog-meta-v">${escHtml(cur.time)} · ${escHtml(routeTxt)}</span></div>` +
    `</div>` +
    `<div class="kv-card">` +
      `<div class="kv-hdr"><span>Endpoint URL (Redacted)</span><button class="btn sm ghost" type="button" data-netlog-copy="url">Copy URL</button></div>` +
      `<div class="kv-val">${escHtml(cur.url || "--")}</div>` +
    `</div>` +
    errHtml +
    `<div class="kv-card">` +
      `<div class="kv-hdr"><span>Request Payload</span><button class="btn sm ghost" type="button" data-netlog-copy="req">Copy Request</button></div>` +
      `<pre class="netlog-pre">${escHtml(formatLogPayload(cur.request))}</pre>` +
    `</div>` +
    `<div class="kv-card">` +
      `<div class="kv-hdr"><span>Response Body</span><button class="btn sm ghost" type="button" data-netlog-copy="resp">Copy Response</button></div>` +
      `<pre class="netlog-pre">${escHtml(formatLogPayload(cur.response))}</pre>` +
    `</div>`;
}

function renderNetLogList() {
  const listEl = document.getElementById("netLogList");
  if (!listEl) return;
  updateNetLogBadges();
  const list = getFilteredNetLogs();
  if (list.length === 0) {
    listEl.innerHTML = `<div class="netlog-empty"><div>No network calls recorded yet</div><div style="font-size:11.5px;color:var(--muted-2);">Calls are logged automatically on refresh, fee check, broadcast, or status lookup</div></div>`;
    renderNetLogDetail();
    return;
  }
  if (!list.some(x => x.seq === selectedNetLogSeq)) selectedNetLogSeq = list[0].seq;
  listEl.innerHTML = list.map(it => {
    const active = it.seq === selectedNetLogSeq ? " active" : "";
    const stTag = it.ok ? `<span class="tag ok">${it.status || "OK"}</span>` : `<span class="tag err">${it.status || "ERR"}</span>`;
    const durCls = !it.ok ? "err" : (it.durationMs >= 1500 ? "slow" : "");
    return `<button class="netlog-row${active}" type="button" data-netlog-seq="${it.seq}">` +
      `<div class="netlog-row-top">` +
        `<div class="netlog-op-wrap">${stTag}<span class="netlog-op">${escHtml(it.method)} ${escHtml(it.operation)}</span></div>` +
        `<span class="netlog-dur ${durCls}">${it.durationMs} ms</span>` +
      `</div>` +
      `<div class="netlog-row-sub"><span>${escHtml(it.time)}</span><span>${it.proxy ? "Proxy" : "Direct"}</span></div>` +
    `</button>`;
  }).join("");
  renderNetLogDetail();
}

async function refreshNetLogs() {
  try {
    const res = await call("web3.netLogs", { limit: 128 });
    netLogItems = (res && Array.isArray(res.items)) ? res.items : [];
    netLogTotal = (res && typeof res.total === "number") ? res.total : netLogItems.length;
  } catch (_) {}
  updateNetLogBadges();
  const m = document.getElementById("netLogModal");
  if (m && m.classList.contains("on")) renderNetLogList();
}

function refreshNetLogBadge() {
  refreshNetLogs();
}

function openNetLogModal() {
  openModal("netLogModal");
  refreshNetLogs();
  if (netLogPollTimer) clearInterval(netLogPollTimer);
  netLogPollTimer = setInterval(() => {
    const m = document.getElementById("netLogModal");
    if (!m || !m.classList.contains("on")) {
      clearInterval(netLogPollTimer);
      netLogPollTimer = null;
      return;
    }
    refreshNetLogs();
  }, 1500);
}

async function clearNetLogs() {
  try {
    await call("web3.netLogsClear");
    netLogItems = [];
    netLogTotal = 0;
    selectedNetLogSeq = 0;
    renderNetLogList();
    showToast("RPC call log cleared");
  } catch (e) {
    showToast(e.message || "Failed to clear log");
  }
}

function renderProxyUi() {
  const badge = document.getElementById("proxyStateBadge");
  if (badge) {
    badge.className = proxyInfo.configured ? "tag ok" : "tag";
    badge.textContent = proxyInfo.configured ? "Proxy" : "Direct";
    badge.title = proxyInfo.configured ? ("Connected via proxy: " + proxyInfo.maskedUrl) : "Direct connection (no in-app proxy configured)";
  }
  const hint = document.getElementById("proxySavedHint");
  if (hint) {
    hint.textContent = proxyInfo.configured ? ("Active: " + proxyInfo.maskedUrl) : "Direct connection";
  }
  const inp = document.getElementById("txProxy");
  if (inp) {
    inp.placeholder = proxyInfo.configured
      ? ("Active: " + proxyInfo.maskedUrl + " — enter a new URL to override")
      : "Blank for direct, e.g. http://127.0.0.1:7890 or socks5://127.0.0.1:9050";
  }
  const clr = document.getElementById("btnClearProxy");
  if (clr) clr.style.display = proxyInfo.configured ? "" : "none";
}

async function refreshProxyStatus() {
  try {
    const p = await call("web3.getProxy");
    proxyInfo = {
      configured: !!(p && p.configured),
      maskedUrl: (p && p.maskedUrl) ? String(p.maskedUrl) : ""
    };
  } catch (_) {
    proxyInfo = { configured: false, maskedUrl: "" };
  }
  renderProxyUi();
}

async function saveProxyConfig(explicitClear) {
  const inp = document.getElementById("txProxy");
  const url = explicitClear ? "" : (inp ? inp.value.trim() : "");
  try {
    const res = await call("web3.saveProxy", { proxyUrl: url });
    proxyInfo = {
      configured: !!(res && res.configured),
      maskedUrl: (res && res.maskedUrl) ? String(res.maskedUrl) : ""
    };
    if (inp) inp.value = "";
    renderProxyUi();
    showToast(proxyInfo.configured ? ("Proxy saved: " + proxyInfo.maskedUrl) : "Proxy cleared; restored direct connection");
  } catch (e) {
    showToast(e.message || "Failed to save proxy");
  }
}

async function refreshContacts() {
  try {
    contacts = await call("web3.contacts");
    if (!Array.isArray(contacts)) contacts = [];
  } catch (_) {
    contacts = [];
  }
  const btcContacts = contacts.filter(c => c.family === "BTC");
  document.getElementById("contactBadge").textContent = String(btcContacts.length);
  const box = document.getElementById("contactList");
  if (btcContacts.length === 0) {
    box.innerHTML = '<div class="list-empty">No saved BTC contacts yet</div>';
    return;
  }
  box.innerHTML = "";
  btcContacts.forEach(ct => {
    const row = document.createElement("div");
    row.className = "list-row";
    row.innerHTML = `
      <div style="min-width:0;flex:1;">
        <div style="display:flex;align-items:center;gap:6px;">
          <strong>${escHtml(ct.name)}</strong>
          ${ct.note ? `<span class="tag">${escHtml(ct.note)}</span>` : ""}
        </div>
        <div class="mono" style="font-size:11.5px;color:var(--muted);margin-top:2px;">${escHtml(ct.address)}</div>
      </div>
      <div style="display:flex;gap:6px;">
        <button class="btn sm" data-ct-fill="${escHtml(ct.id)}">Use</button>
        <button class="btn sm ghost" data-ct-del="${escHtml(ct.id)}">Delete</button>
      </div>
    `;
    box.appendChild(row);
  });
}

async function saveContact() {
  const name = document.getElementById("cName").value.trim();
  const address = document.getElementById("cAddr").value.trim();
  const note = document.getElementById("cNote").value.trim();
  if (!name || !address) { showToast("Enter contact name and BTC address"); return; }
  try {
    await call("web3.contactSave", { name, family: "BTC", address, note });
    document.getElementById("cName").value = "";
    document.getElementById("cAddr").value = "";
    document.getElementById("cNote").value = "";
    await refreshContacts();
    showToast("Contact saved");
  } catch (e) {
    showToast(e.message || "Failed to save contact");
  }
}

function openContactPicker() {
  const list = document.getElementById("contactPickerList");
  const matched = contacts.filter(c => c.family === "BTC");
  if (matched.length === 0) {
    list.innerHTML = '<div class="list-empty">No BTC contacts in Address Book</div>';
  } else {
    list.innerHTML = "";
    matched.forEach(ct => {
      const row = document.createElement("div");
      row.className = "list-row";
      row.style.cursor = "pointer";
      row.innerHTML = `
        <div style="min-width:0;flex:1;">
          <strong>${escHtml(ct.name)}</strong>
          <div class="mono" style="font-size:11.5px;color:var(--muted);">${escHtml(ct.address)}</div>
        </div>
        <button class="btn sm">Select</button>
      `;
      row.addEventListener("click", () => {
        document.getElementById("txTo").value = ct.address;
        validateRecipientAddr();
        closeModal("contactPickerModal");
      });
      list.appendChild(row);
    });
  }
  openModal("contactPickerModal");
}

async function refreshHistory() {
  let items = [];
  try {
    items = await call("web3.txHistory");
    if (!Array.isArray(items)) items = [];
  } catch (_) {}
  document.getElementById("historyBadge").textContent = String(items.length);
  const box = document.getElementById("historyList");
  if (items.length === 0) {
    box.innerHTML = '<div class="list-empty">No BTC transactions recorded yet</div>';
    return;
  }
  box.innerHTML = "";
  items.forEach((r, idx) => {
    const row = document.createElement("div");
    row.className = "list-row";
    const cls = r.status === "CONFIRMED" ? "ok" : r.status === "FAILED" ? "err" : "warn";
    const netTag = getNetworkMeta(r.chain || "btc").short;
    const txLbl = getBip329Label("tx", r.txid);
    const lblTag = txLbl ? `<span class="label-pill">${escHtml(txLbl)}</span>` : "";
    const canRbf = r.status !== "CONFIRMED" && r.status !== "FAILED";
    row.innerHTML = `
      <div style="min-width:0;flex:1;">
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
          <span class="tag ${cls}">${escHtml(r.status)}</span>
          <span class="tag">${escHtml(netTag)}</span>
          <strong>${escHtml(r.amount)} ${escHtml(r.symbol || "BTC")}</strong>
          <span style="font-size:11.5px;color:var(--muted);">→ ${escHtml(shortAddr(r.toAddress))}</span>
          ${lblTag}
        </div>
        <div class="mono" style="font-size:11.5px;color:var(--muted);margin-top:2px;">${escHtml(shortAddr(r.txid))}</div>
      </div>
      <div style="display:flex;gap:5px;flex-wrap:wrap;">
        <button class="btn sm ghost" type="button" data-hist-label="${escHtml(r.txid)}">Label</button>
        <button class="btn sm primary" type="button" data-hist-inspect="${idx}">Inspect</button>
        ${canRbf ? `<button class="btn sm" type="button" data-hist-rbf="${escHtml(r.txid)}" data-hist-chain="${escHtml(r.chain || "btc")}">RBF Bump</button>` : ""}
        ${canRbf ? `<button class="btn sm" type="button" data-hist-rbf-cancel="${escHtml(r.txid)}" data-hist-chain="${escHtml(r.chain || "btc")}">Cancel</button>` : ""}
        <button class="btn sm" type="button" data-hist-check="${escHtml(r.txid)}" data-hist-chain="${escHtml(r.chain || "btc")}">Status</button>
        <button class="btn sm ghost" type="button" data-hist-copy="${escHtml(r.txid)}">Copy</button>
      </div>
    `;
    box.appendChild(row);
  });
  box._items = items;
}

// ---- Full-Lifecycle Transaction Inspector (Pre-Broadcast → Mempool → Mined SPV Merkle Verify) ----

function setTxInspectorStage(stage) {
  txInspectorStage = stage;
  [["pre", "txiStepPre", "txiStagePre"], ["mempool", "txiStepMempool", "txiStageMempool"], ["mined", "txiStepMined", "txiStageMined"]].forEach(([k, btnId, stageId]) => {
    const b = document.getElementById(btnId);
    const p = document.getElementById(stageId);
    if (b) b.classList.toggle("active", k === stage);
    if (p) p.classList.toggle("active", k === stage);
  });
}

function formatUnixTime(ts) {
  const n = Number(ts) || 0;
  if (n <= 0) return "--";
  try { return new Date(n * 1000).toLocaleString("en-US", { hour12: false }); } catch (_) { return String(n); }
}

function openTxInspector(st) {
  txInspectorState = st || {};
  const d = st.decoded || {};
  const detail = st.detail || null;
  const isConfirmed = Boolean(detail && detail.confirmed);
  const isOnChain = Boolean(detail && detail.found);
  const rawHex = st.rawTxHex || d.rawHex || "";

  const lifeTag = document.getElementById("txiLifecycleTag");
  const stepMemTag = document.getElementById("txiStepMemTag");
  const stepMinedTag = document.getElementById("txiStepMinedTag");
  if (isConfirmed) {
    lifeTag.className = "tag ok";
    lifeTag.textContent = `Confirmed · ${detail.confirmations || 1} conf(s)`;
    stepMemTag.className = "tag ok";
    stepMemTag.textContent = "Mined";
    stepMinedTag.className = "tag ok";
    stepMinedTag.textContent = `#${detail.blockHeight || "--"}`;
  } else if (isOnChain) {
    lifeTag.className = "tag warn";
    lifeTag.textContent = "In Mempool (Unconfirmed)";
    stepMemTag.className = "tag warn";
    stepMemTag.textContent = `${detail.feeRateSatVb || "--"} sat/vB`;
    stepMinedTag.className = "tag";
    stepMinedTag.textContent = "Unconfirmed";
  } else {
    lifeTag.className = "tag";
    lifeTag.textContent = "Pre-Broadcast Local Decode";
    stepMemTag.className = "tag";
    stepMemTag.textContent = "Unbroadcast";
    stepMinedTag.className = "tag";
    stepMinedTag.textContent = "Unconfirmed";
  }

  // Stage 1: Pre-broadcast binary & script anatomy
  const pills = [];
  if (d.txCategory) pills.push(`<span class="tag ok">${escHtml(d.txCategory)}</span>`);
  pills.push(`<span class="tag">Version ${escHtml(d.version || 2)}${d.isTrucV3 ? " · TRUC v3" : ""}</span>`);
  pills.push(`<span class="tag ${d.isSegwit ? "ok" : ""}">${d.isSegwit ? "SegWit BIP-141" : "Legacy (Non-SegWit)"}</span>`);
  pills.push(`<span class="tag ${d.rbfSignaled ? "ok" : "warn"}">${d.rbfSignaled ? "RBF Signaled (Bumpable)" : "RBF Disabled"}</span>`);
  if (d.lockTimeDesc) pills.push(`<span class="tag">${escHtml(d.lockTimeDesc)}</span>`);
  if (d.isCoinbase) pills.push(`<span class="tag warn">Coinbase Block Reward</span>`);
  document.getElementById("txiMetaPills").innerHTML = pills.join("");

  document.getElementById("txiTxidVal").textContent = d.txid || st.txid || "--";
  document.getElementById("txiWtxidVal").textContent = d.wtxid || d.txid || "--";
  renderTxFlowSvg(d, detail, st);

  const totalB = Number(d.totalBytes) || 0;
  const baseB = Number(d.baseBytes) || totalB;
  const witB = Number(d.witnessBytes) || Math.max(0, totalB - baseB);
  const basePct = totalB > 0 ? Math.max(5, Math.round((baseB / totalB) * 100)) : 100;
  const witPct = totalB > 0 ? Math.max(0, 100 - basePct) : 0;
  document.getElementById("txiBarBase").style.width = `${basePct}%`;
  document.getElementById("txiBarWit").style.width = `${witPct}%`;
  const disc = Number(d.segwitDiscountPct) || 0;
  const discEl = document.getElementById("txiDiscountBadge");
  discEl.textContent = disc > 0 ? `SegWit saves ${disc}% block weight` : "No SegWit discount";
  discEl.className = disc > 0 ? "tag ok" : "tag";
  document.getElementById("txiWeightStats").textContent =
    `Base ${baseB} B (×4) + Witness ${witB} B (×1) = Total ${totalB} B · Weight ${d.weightUnits || 0} WU · Virtual Size ${d.vsize || st.vsize || 0} vB`;

  // Color-coded RawTx Hex
  const hexBox = document.getElementById("txiHexSegments");
  const segs = Array.isArray(d.segments) ? d.segments : [];
  if (rawHex && segs.length > 0) {
    hexBox.innerHTML = segs.map((s, idx) => {
      const slice = rawHex.slice(s.offset * 2, (s.offset + s.len) * 2);
      const cls = `seg-${s.kind || "version"}`;
      return `<span class="txi-seg ${cls}" data-seg-idx="${idx}" data-seg-label="${escHtml(s.label)}" data-seg-off="${s.offset}" data-seg-len="${s.len}">${escHtml(slice)}</span>`;
    }).join(" ");
  } else {
    hexBox.textContent = rawHex || "(No raw hex available)";
  }

  // Inputs + Witness
  const ins = Array.isArray(d.inputs) ? d.inputs : [];
  const prevs = (detail && Array.isArray(detail.inputPrevs)) ? detail.inputPrevs : [];
  document.getElementById("txiInHdr").textContent = `Inputs & Witness Stack (${ins.length})`;
  document.getElementById("txiInputList").innerHTML = ins.map((inp, idx) => {
    const pv = prevs[idx];
    const pvLine = pv && pv.valueSats ? `<span class="mono" style="font-size:11px;color:var(--accent);">${escHtml(satsToBtcText(pv.valueSats))} BTC (${escHtml(pv.valueSats)} sats)</span>` : "";
    const ordTag = inp.hasOrdinalEnvelope
      ? `<span class="tag warn">Ordinals Inscription · ${escHtml(inp.ordinalMime || "data")} (${inp.ordinalBodyBytes} B)</span>`
      : "";
    const relTag = inp.hasRelativeTimelock ? `<span class="tag warn">${escHtml(inp.relativeLockDesc)}</span>` : "";
    const witHtml = (inp.witnessItems || []).map((w, wi) =>
      `<div class="txi-asm">Witness[${wi}] · ${escHtml(w.role)} (${w.byteLen} B): ${escHtml(w.asmText || w.hexPreview)}</div>`
    ).join("");
    const sigAsm = inp.scriptSigAsm ? `<div class="txi-asm">scriptSig (${inp.scriptSigLen} B): ${escHtml(inp.scriptSigAsm)}</div>` : "";
    return `
      <div class="psbt-io-row">
        <div class="psbt-io-top">
          <span class="tag">${escHtml(inp.detectedType || "Input")}</span>
          ${pvLine}${ordTag}${relTag}
        </div>
        <div class="psbt-io-addr">#${idx} · ${inp.isCoinbase ? "Coinbase Input" : `${escHtml(shortAddr(inp.prevTxid))}:${escHtml(inp.prevVout)}`} · seq 0x${(Number(inp.sequence) >>> 0).toString(16)}</div>
        ${pv && pv.address ? `<div class="psbt-io-addr" style="color:var(--muted);">Source Address: ${escHtml(pv.address)}</div>` : ""}
        ${sigAsm}${witHtml}
      </div>
    `;
  }).join("") || '<div class="list-empty">No inputs</div>';

  // Outputs + Script ASM + Outspends
  const outs = Array.isArray(d.outputs) ? d.outputs : [];
  const outspends = (detail && Array.isArray(detail.outspends)) ? detail.outspends : [];
  document.getElementById("txiOutHdr").textContent = `Outputs & Script ASM (${outs.length})`;
  document.getElementById("txiOutputList").innerHTML = outs.map((o, idx) => {
    const sp = outspends[idx];
    const spTag = sp
      ? (sp.spent ? `<span class="tag err">Spent (${escHtml(shortAddr(sp.txid))})</span>` : `<span class="tag ok">Unspent UTXO</span>`)
      : "";
    const opExtra = o.isRunesRunestone
      ? `<div class="txi-asm" style="color:var(--accent);">${escHtml(o.runesSummary || "Runes Runestone")}</div>`
      : (o.opReturnText ? `<div class="txi-asm" style="color:var(--ok);">OP_RETURN UTF-8: ${escHtml(o.opReturnText)}</div>` : "");
    return `
      <div class="psbt-io-row">
        <div class="psbt-io-top">
          <div style="display:flex;gap:5px;align-items:center;flex-wrap:wrap;">
            <span class="tag">${escHtml(o.scriptType || "Script")}</span>
            ${spTag}
          </div>
          <strong class="mono">${escHtml(o.btc)} BTC <span style="color:var(--muted);font-weight:400;">(${escHtml(o.valueSats)} sats)</span></strong>
        </div>
        <div class="psbt-io-addr">#${idx} · ${escHtml(o.address || "--")}</div>
        ${opExtra}
        <div class="txi-asm">${escHtml(o.scriptAsm || "--")}</div>
      </div>
    `;
  }).join("") || '<div class="list-empty">No outputs</div>';

  // Stage 2: Mempool status
  const feeSats = detail ? detail.feeSats : (st.feeSats || "0");
  const vsizeNum = Number((detail && detail.vsize) || d.vsize || st.vsize || 0);
  const feeRateNum = detail ? Number(detail.feeRateSatVb || 0) : (vsizeNum > 0 ? Math.ceil(Number(feeSats || 0) / vsizeNum) : 0);
  const inSats = detail ? detail.totalInSats : (st.totalInSats || "0");
  const outSats = detail ? detail.totalOutSats : (st.totalOutSats || d.totalOutSats || "0");
  document.getElementById("txiMemStats").innerHTML = `
    <div class="psbt-stat-cell"><span class="psbt-stat-k">Fee & Effective Fee Rate</span><span class="psbt-stat-v">${escHtml(feeSats)} sats (${escHtml(satsToBtcText(feeSats))} BTC) · ${feeRateNum} sat/vB</span></div>
    <div class="psbt-stat-cell"><span class="psbt-stat-k">Total Input / Output</span><span class="psbt-stat-v">${escHtml(satsToBtcText(inSats))} BTC → ${escHtml(satsToBtcText(outSats))} BTC</span></div>
    <div class="psbt-stat-cell"><span class="psbt-stat-k">Current Network Fee Rates</span><span class="psbt-stat-v">${detail && detail.mempoolFastFee ? `Fast ${detail.mempoolFastFee} / Std ${detail.mempoolHalfFee} / Econ ${detail.mempoolHourFee} sat/vB` : "(Local pre-broadcast preview)"}</span></div>
    <div class="psbt-stat-cell"><span class="psbt-stat-k">RBF Eligibility (BIP-125)</span><span class="psbt-stat-v">${d.rbfSignaled ? "✓ RBF Bump / Cancel Allowed" : "✕ RBF Off (CPFP Only)"}</span></div>
  `;
  document.getElementById("txiMemEtaText").textContent = detail
    ? (detail.mempoolEtaDesc || (isConfirmed ? "This transaction has left the mempool and is confirmed in a block." : "Waiting in the mempool for miner confirmation."))
    : "Local Pre-Broadcast Decode — not yet broadcast to the network. Verify all fields below, then click \"Confirm & Broadcast Tx\" when ready.";
  const memAct = document.getElementById("txiMemActions");
  memAct.style.display = (isOnChain && !isConfirmed && d.rbfSignaled) ? "flex" : "none";

  // Stage 3: Mined block proof & local SPV Merkle verification
  const blk = (detail && detail.blockInfo) || {};
  const mp = (detail && detail.merkleProof) || {};
  const confs = Number((detail && detail.confirmations) || 0);
  document.getElementById("txiBlockStats").innerHTML = `
    <div class="psbt-stat-cell"><span class="psbt-stat-k">Confirmations & Finality</span><span class="psbt-stat-v">${isConfirmed ? `${confs} conf(s)${confs >= 6 ? " · ✓ Final (≥6)" : " · Awaiting more confirmations"}` : "Not yet mined"}</span></div>
    <div class="psbt-stat-cell"><span class="psbt-stat-k">Block Height & Time</span><span class="psbt-stat-v">${isConfirmed ? `#${detail.blockHeight} · ${formatUnixTime(detail.blockTime)}` : "--"}</span></div>
    <div class="psbt-stat-cell"><span class="psbt-stat-k">Block Position / Total Txs</span><span class="psbt-stat-v">${isConfirmed ? `#${mp.posInBlock || 0} of ${blk.txCount || "--"} txs (${blk.sizeBytes || "--"} B)` : "--"}</span></div>
    <div class="psbt-stat-cell"><span class="psbt-stat-k">Block Hash</span><span class="psbt-stat-v">${escHtml((detail && detail.blockHash) || "--")}</span></div>
  `;
  const mBox = document.getElementById("txiMerkleBox");
  const mBadge = document.getElementById("txiMerkleBadge");
  mBox.classList.toggle("verified", Boolean(mp.verified));
  if (mp.verified) {
    mBadge.className = "tag ok";
    mBadge.textContent = "✓ Local SHA-256d Merkle Proof Verified";
  } else if (isConfirmed) {
    mBadge.className = "tag warn";
    mBadge.textContent = mp.found ? "✕ Merkle Root Mismatch" : "No Merkle Proof Returned by Node";
  } else {
    mBadge.className = "tag";
    mBadge.textContent = "Awaiting Confirmation";
  }
  document.getElementById("txiHeaderMerkleRoot").textContent = blk.merkleRoot || "--";
  document.getElementById("txiComputedMerkleRoot").textContent = mp.computedRoot || "--";
  const mSteps = Array.isArray(mp.steps) ? mp.steps : [];
  document.getElementById("txiMerkleSteps").innerHTML = mSteps.map(s =>
    `<div class="txi-merkle-step">L${s.level} [${s.siblingOnRight ? "Hash || Sibling" : "Sibling || Hash"}] sibling=${escHtml(shortAddr(s.sibling))} → SHA256d=${escHtml(shortAddr(s.combined))}</div>`
  ).join("");

  // Footer buttons
  document.getElementById("btnTxiBroadcast").style.display = (st.allowBroadcast && rawHex && !isOnChain) ? "inline-flex" : "none";
  const hasTxid = Boolean((d.txid || st.txid) && /^[0-9a-fA-F]{64}$/.test(d.txid || st.txid));
  document.getElementById("btnTxiRefresh").style.display = (hasTxid && isOnChain) ? "inline-flex" : "none";
  document.getElementById("btnTxiExplorer").style.display = (hasTxid && isOnChain) ? "inline-flex" : "none";

  setTxInspectorStage(st.initialStage || (isConfirmed ? "mined" : (isOnChain ? "mempool" : "pre")));
  openModal("txInspectorModal");
}

async function inspectAnyTxOrHex(input, chainOverride, allowBroadcast) {
  const s = String(input || "").trim().replace(/^0x/i, "");
  if (!s) { showToast("Enter a 64-char TxID or RawTx Hex"); return; }
  const targetChain = chainOverride || activeChainId;
  const targetTestnet = targetChain !== "btc";
  if (/^[0-9a-fA-F]{64}$/.test(s)) {
    try {
      showToast("Fetching on-chain lifecycle & running local SPV Merkle verification…");
      const detail = await call("btc.inspectTx", {
        txid: s,
        chain: targetChain,
        testnet: targetTestnet,
        rpcUrl: targetChain === activeChainId ? document.getElementById("txRpc").value.trim() : ""
      });
      openTxInspector({
        mode: detail.confirmed ? "mined" : "mempool",
        detail,
        decoded: detail.decoded,
        rawTxHex: detail.decoded ? detail.decoded.rawHex : "",
        txid: detail.txid || s,
        chain: targetChain,
        allowBroadcast: false
      });
    } catch (e) {
      showToast(e.message || "Failed to fetch transaction lifecycle details");
    }
    return;
  }
  if (/^[0-9a-fA-F]{120,}$/.test(s) && s.length % 2 === 0) {
    try {
      const dec = await call("btc.decodeRawTx", { rawTxHex: s, chain: targetChain, testnet: targetTestnet });
      openTxInspector({
        mode: "pre",
        decoded: dec,
        rawTxHex: s,
        txid: dec.txid,
        chain: targetChain,
        allowBroadcast: Boolean(allowBroadcast)
      });
    } catch (e) {
      showToast(e.message || "Failed to decode RawTx Hex");
    }
    return;
  }
  showToast("Enter a valid 64-char TxID or even-length RawTx Hex");
}

async function broadcastInspectorRawTx() {
  if (!txInspectorState || !txInspectorState.rawTxHex) return;
  const targetChain = txInspectorState.chain || activeChainId;
  const isT = targetChain !== "btc";
  const ok = await askActionConfirm(
    isT ? "Confirm Broadcast Preview Tx to Testnet" : "Confirm Broadcast Preview Tx to Mainnet",
    [
      { label: "Network", value: isT ? "Bitcoin Testnet" : "Bitcoin Mainnet", highlight: isT },
      { label: "TxID", value: txInspectorState.txid || "--" },
      { label: "vSize / Fee", value: `${txInspectorState.vsize || (txInspectorState.decoded && txInspectorState.decoded.vsize) || "--"} vB · ${txInspectorState.feeSats || "--"} sats`, highlight: true }
    ],
    "Confirm & Broadcast",
    false
  );
  if (!ok) return;
  try {
    const r = await call("btc.broadcastRawHex", {
      rawTxHex: txInspectorState.rawTxHex,
      chain: targetChain,
      testnet: isT,
      fromAddress: getActiveAddress(),
      rpcUrl: document.getElementById("txRpc").value.trim()
    });
    closeModal("txInspectorModal");
    renderInspector("ok", "Transaction broadcast from Lifecycle Inspector", r);
    showToast("Broadcasted to the Bitcoin network");
    await refreshHistory();
  } catch (e) {
    showToast(e.message || "Broadcast failed");
  }
}

// ---- RBF / CPFP Fee Prompt & Actions ----

function openFeePrompt(cfg) {
  pendingFeePrompt = cfg;
  document.getElementById("feePromptTitle").textContent = cfg.title;
  document.getElementById("feePromptDesc").textContent = cfg.desc;
  document.getElementById("feePromptInput").value = String(cfg.defaultRate || Math.max(15, (feeRates.fastest || 10) + 5));
  openModal("feePromptModal");
}

async function executeFeePrompt() {
  if (!pendingFeePrompt) return;
  const rate = parseInt(document.getElementById("feePromptInput").value || "0", 10) || 0;
  if (rate <= 0) { showToast("Enter a target fee rate greater than 0 (sat/vB)"); return; }
  const cfg = pendingFeePrompt;
  pendingFeePrompt = null;
  closeModal("feePromptModal");
  const w = getActiveWallet();
  if (!w || w.btcIsMultisig) { showToast("Select a single-sig BTC wallet first"); return; }
  try {
    showToast("Building replacement / acceleration tx & dissecting anatomy…");
    let res;
    if (cfg.kind === "rbf") {
      res = await call("btc.rbfBump", {
        walletId: w.id,
        txid: cfg.txid,
        chain: cfg.chain || activeChainId,
        addrKind: btcAddrKind,
        newFeeRateSatVb: rate,
        cancelToSelf: Boolean(cfg.cancelToSelf),
        broadcast: false,
        rpcUrl: document.getElementById("txRpc").value.trim()
      });
    } else {
      res = await call("btc.cpfpAccelerate", {
        walletId: w.id,
        parentTxid: cfg.utxo.txid,
        parentVout: cfg.utxo.vout,
        parentValueSats: cfg.utxo.valueSats,
        targetPackageFeeRateSatVb: rate,
        chain: activeChainId,
        addrKind: btcAddrKind,
        broadcast: false,
        rpcUrl: document.getElementById("txRpc").value.trim()
      });
    }
    openTxInspector({
      mode: "pre",
      decoded: res.decoded,
      rawTxHex: res.rawTxHex || "",
      feeSats: res.feeSats,
      totalInSats: res.totalInSats,
      totalOutSats: res.totalOutSats,
      vsize: res.vsize,
      txid: res.txid,
      chain: cfg.chain || activeChainId,
      allowBroadcast: true
    });
  } catch (e) {
    showToast(e.message || "Failed to build replacement / acceleration tx");
  }
}

