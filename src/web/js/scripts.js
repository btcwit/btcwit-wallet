// Programmable CLTV/CSV/HTLC script vaults & Miniscript / Tapscript workspaces
// ---- Programmable Script Vaults (CLTV / CSV / HTLC) ----

async function createScriptVault() {
  const w = getActiveWallet();
  if (!w || w.btcIsMultisig) { showToast("Select a single-sig BTC wallet first"); return; }
  const kind = document.getElementById("scriptTemplateSelect").value;
  try {
    const r = await call("btc.scriptCreate", {
      walletId: w.id,
      chain: activeChainId,
      testnet: isTestnet(),
      templateKind: kind,
      lockValue: document.getElementById("scriptLockValue").value.trim(),
      secondaryPubHex: document.getElementById("scriptSecPubHex").value.trim(),
      preimageText: document.getElementById("scriptPreimageText").value
    });
    lastScriptVault = Object.assign({ templateKind: kind }, r);
    document.getElementById("scriptSummaryLbl").textContent = r.summary || "P2WSH Contract Address";
    document.getElementById("scriptAddrVal").textContent = r.address || "--";
    document.getElementById("scriptAsmVal").textContent = r.scriptAsm || "--";
    document.getElementById("scriptResultBox").style.display = "flex";
    showToast("Generated P2WSH script contract address & witness script");
  } catch (e) {
    showToast(e.message || "Failed to create script vault");
  }
}

async function spendScriptVaultPreview() {
  const w = getActiveWallet();
  if (!w || !lastScriptVault) { showToast("Generate or select a P2WSH contract first"); return; }
  try {
    const r = await call("btc.scriptSpend", {
      walletId: w.id,
      chain: activeChainId,
      testnet: isTestnet(),
      templateKind: document.getElementById("scriptTemplateSelect").value,
      lockValue: document.getElementById("scriptLockValue").value.trim(),
      secondaryPubHex: document.getElementById("scriptSecPubHex").value.trim(),
      preimageText: document.getElementById("scriptPreimageText").value,
      useSecondaryPath: Boolean(document.getElementById("chkScriptSecondaryPath").checked),
      prevTxid: document.getElementById("scriptSpendTxid").value.trim(),
      prevVout: document.getElementById("scriptSpendVout").value.trim() || "0",
      prevValueSats: document.getElementById("scriptSpendSats").value.trim(),
      toAddress: document.getElementById("scriptSpendTo").value.trim() || getActiveAddress(),
      feeRateSatVb: Number(getEffectiveFeeRateSatVb()) || 2
    });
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
  } catch (e) {
    showToast(e.message || "Failed to build unlock transaction");
  }
}

function renderMiniscriptResult(r) {
  if (!r || !r.ok) return;
  const box = document.getElementById("msResultBox");
  if (box) box.style.display = "flex";
  const isTap = Boolean(r.isTapscript);
  lastMsAddrOrHash = isTap ? (r.tapLeafHash || "") : (r.p2wshAddress || "");
  const btnCopy = document.getElementById("btnCopyMsAddr");
  if (btnCopy) btnCopy.style.display = lastMsAddrOrHash ? "inline-flex" : "none";
  document.getElementById("msOutAddrLabel").textContent = isTap ? "BIP-341 TapLeaf Hash (0xC0)" : "P2WSH Policy Address";
  document.getElementById("msOutAddr").textContent = lastMsAddrOrHash || "--";
  document.getElementById("msOutStatsTag").textContent =
    `${r.scriptLen || 0}B · ${r.keyCount || 0} key(s) · ${r.branchCount || 1} path(s)`;
  document.getElementById("msOutSummary").textContent = r.policySummary || r.message || "--";
  document.getElementById("msOutAsm").textContent = r.scriptAsm || "--";
  document.getElementById("msOutHex").textContent = r.scriptHex || "--";
}

async function runMiniscriptPreset(preset) {
  const w = getActiveWallet();
  const isTapscript = Boolean(document.getElementById("chkMsTapscript") && document.getElementById("chkMsTapscript").checked);
  try {
    const r = await call("btc.miniscriptPreset", {
      preset,
      walletId: w ? w.id : "",
      isTapscript,
      delayBlocks: 52560,
      chain: activeChainId,
      testnet: isTestnet()
    });
    if (r && r.ok) {
      if (r.expr) document.getElementById("msExprInput").value = r.expr;
      renderMiniscriptResult(r);
      showToast(preset === "degrading2of3" ? "Compiled 2-of-3 degrading to 1-of-3 policy" : "Compiled 1-year inheritance vault policy");
    }
  } catch (e) {
    showToast(e.message || "Failed to generate Miniscript preset");
  }
}

async function runMiniscriptCompile() {
  const expr = document.getElementById("msExprInput").value.trim();
  if (!expr) { showToast("Enter a Miniscript expression or click a preset above"); return; }
  const isTapscript = Boolean(document.getElementById("chkMsTapscript") && document.getElementById("chkMsTapscript").checked);
  try {
    const r = await call("btc.miniscriptCompile", { expr, isTapscript, chain: activeChainId, testnet: isTestnet() });
    if (r && r.ok) {
      renderMiniscriptResult(r);
      showToast(`Miniscript compiled (${r.scriptLen} bytes)`);
    }
  } catch (e) {
    showToast(e.message || "Miniscript compilation failed");
  }
}

async function runBuildTapscriptTree() {
  const w = getActiveWallet();
  const internalKeyHex = document.getElementById("msTapInternalKey").value.trim();
  const leafLines = document.getElementById("msTapLeavesInput").value.trim();
  if (!leafLines) { showToast("Enter at least 1 Tapscript leaf expression"); return; }
  try {
    const r = await call("btc.tapscriptTreeBuild", {
      walletId: w ? w.id : "",
      internalKeyHex,
      leafLines,
      chain: activeChainId,
      testnet: isTestnet()
    });
    if (r && r.ok) {
      lastTapTreeAddr = r.taprootAddress || "";
      document.getElementById("msTapTreeBox").style.display = "flex";
      const copyBtn = document.getElementById("btnCopyMsTapAddr");
      if (copyBtn) copyBtn.style.display = lastTapTreeAddr ? "inline-flex" : "none";
      document.getElementById("msTapOutAddr").textContent = lastTapTreeAddr || "--";
      document.getElementById("msTapOutRoot").textContent = r.merkleRoot || "--";
      document.getElementById("msTapLeafCountTag").textContent = `${r.leafCount || 0} leaf(s) · parity=${r.outputParity}`;
      const list = document.getElementById("msTapLeafList");
      list.innerHTML = "";
      (r.leaves || []).forEach(lf => {
        const card = document.createElement("div");
        card.className = "pq-kv";
        const top = document.createElement("div");
        top.className = "pq-kv-top";
        const sp = document.createElement("span");
        sp.textContent = `#${lf.index + 1} ${lf.label}`;
        const cbBtn = document.createElement("button");
        cbBtn.className = "btn sm ghost";
        cbBtn.type = "button";
        cbBtn.textContent = "Copy Control Block";
        cbBtn.addEventListener("click", () => copyText(lf.controlBlockHex, `Leaf #${lf.index + 1} Control Block`));
        top.appendChild(sp);
        top.appendChild(cbBtn);
        const val = document.createElement("div");
        val.className = "pq-kv-val mono";
        val.style.wordBreak = "break-all";
        val.textContent = `ASM: ${lf.scriptAsm} | CB: ${lf.controlBlockHex}`;
        card.appendChild(top);
        card.appendChild(val);
        list.appendChild(card);
      });
      showToast(`Built BIP-341 multi-leaf Tapscript tree (${r.leafCount} leaves)`);
    }
  } catch (e) {
    showToast(e.message || "Failed to build multi-leaf Tapscript tree");
  }
}

async function runTapscriptLeafSpend() {
  const w = getActiveWallet();
  if (!w || w.btcIsWatchOnly || w.btcIsMultisig || w.btcIsMiniscript) {
    showToast("Offline Tapscript leaf signing requires a local single-sig HD wallet");
    return;
  }
  const internalKeyHex = document.getElementById("msTapInternalKey").value.trim();
  const leafLines = document.getElementById("msTapLeavesInput").value.trim();
  const leafIndex = parseInt(document.getElementById("msSpendLeafIdx").value.trim() || "0", 10);
  const signerIndex = parseInt(document.getElementById("msSpendSlotIdx").value.trim() || "0", 10);
  const txid = document.getElementById("msSpendTxid").value.trim();
  const vout = parseInt(document.getElementById("msSpendVout").value.trim() || "0", 10);
  const valueSats = document.getElementById("msSpendValSats").value.trim();
  const toAddress = document.getElementById("msSpendToAddr").value.trim();
  const feeSats = document.getElementById("msSpendFeeSats").value.trim() || "600";
  const nSequence = parseInt(document.getElementById("msSpendSeq").value.trim() || "4294967293", 10);
  if (!leafLines || !txid || !valueSats || !toAddress) {
    showToast("Build a Tapscript tree and fill in UTXO TxID, amount (sats), and destination address");
    return;
  }
  try {
    const r = await call("btc.tapscriptSpend", {
      walletId: w.id,
      internalKeyHex,
      leafLines,
      leafIndex: Number.isFinite(leafIndex) ? leafIndex : 0,
      signerBranch: 0,
      signerIndex: Number.isFinite(signerIndex) ? signerIndex : 0,
      txid,
      vout: Number.isFinite(vout) ? vout : 0,
      valueSats,
      toAddress,
      feeSats,
      nSequence: Number.isFinite(nSequence) ? nSequence : 4294967293,
      nLockTime: 0,
      chain: activeChainId,
      testnet: isTestnet()
    });
    if (r && r.ok) {
      renderInspector("ok", `BIP-342 Tapscript leaf "${r.leafLabel || "#" + leafIndex}" signed offline`, r);
      showToast(`Signed Tapscript spend (${r.vsize} vB · TxID ${String(r.txid || "").slice(0, 14)}…)`);
    }
  } catch (e) {
    showToast(e.message || "Tapscript leaf offline signing failed");
  }
}

