// Wallet management, network switching, HD slots, UTXO list, PQC status & wallet wizard
function getNetworkMeta(chainId) {
  const cid = chainId || activeChainId || "btc";
  if (cid === "btc-testnet4") {
    return {
      id: "btc-testnet4", name: "Bitcoin Testnet4", short: "Testnet4", hrp: "tb1", isTest: true,
      defaultRpc: "https://mempool.space/testnet4/api", explorerPrefix: "https://mempool.space/testnet4/tx/",
      banner: "Connected to Bitcoin Testnet4 (prefix tb1q / tb1p) — for testing only; testnet coins have no real value"
    };
  }
  if (cid === "btc-signet") {
    return {
      id: "btc-signet", name: "Bitcoin Signet", short: "Signet", hrp: "tb1", isTest: true,
      defaultRpc: "https://mempool.space/signet/api", explorerPrefix: "https://mempool.space/signet/tx/",
      banner: "Connected to Bitcoin Signet (prefix tb1q / tb1p) — ideal for reliable contract & integration testing"
    };
  }
  if (cid === "btc-regtest") {
    return {
      id: "btc-regtest", name: "Bitcoin Regtest (Local)", short: "Regtest", hrp: "bcrt1", isTest: true,
      defaultRpc: "bitcoincore://user:pass@127.0.0.1:18443", explorerPrefix: "",
      banner: "Connected to Bitcoin Regtest (prefix bcrt1q / bcrt1p) — configure a local Bitcoin Core / Electrs node"
    };
  }
  if (cid === "btc-testnet") {
    return {
      id: "btc-testnet", name: "Bitcoin Testnet3", short: "Testnet3", hrp: "tb1", isTest: true,
      defaultRpc: "https://mempool.space/testnet/api", explorerPrefix: "https://mempool.space/testnet/tx/",
      banner: "Connected to Bitcoin Testnet3 (prefix tb1q / tb1p) — for testing only; testnet coins have no real value"
    };
  }
  return {
    id: "btc", name: "Bitcoin Mainnet", short: "Mainnet", hrp: "bc1", isTest: false,
    defaultRpc: "https://mempool.space/api", explorerPrefix: "https://mempool.space/tx/", banner: ""
  };
}

function isTestnet() {
  return activeChainId !== "btc";
}

function getCurrentChain() {
  const m = getNetworkMeta(activeChainId);
  return chains.find(c => c.id === activeChainId) || {
    id: m.id,
    displayName: m.name,
    defaultRpcUrl: m.defaultRpc,
    customRpcUrl: "",
    isTestnet: m.isTest
  };
}

function getActiveWallet() {
  return wallets.find(w => w.id === activeWalletId) || wallets[0] || null;
}

function getAddressForMode(w, useTaproot) {
  if (!w) return "";
  if (w.btcIsMultisig || w.btcIsMiniscript) return w.btcAddress || "";
  if (isTestnet()) {
    if (useTaproot) return w.btcTestnetTaprootAddress || w.btcTestnetAddress || "";
    return w.btcTestnetAddress || "";
  }
  if (useTaproot) return w.btcTaprootAddress || w.btcAddress || "";
  return w.btcAddress || "";
}

function getActiveAddress(w) {
  w = w || getActiveWallet();
  if (!w) return "";
  if (w.id === activeWalletId && activeBtcSlotAddress) return activeBtcSlotAddress;
  return getAddressForMode(w, btcUseTaproot);
}

function syncRootView() {
  const hasWallets = wallets.length > 0;
  document.getElementById("welcomeView").classList.toggle("on", !hasWallets);
  document.getElementById("appView").classList.toggle("on", hasWallets);
  const toggleBtn = document.getElementById("drawerToggleBtn");
  if (toggleBtn) toggleBtn.style.display = (hasWallets && hasInspectorResult) ? "inline-flex" : "none";
  if (!hasWallets) setDrawerOpen(false);
}

function updateAddressDisplay() {
  const netMeta = getNetworkMeta(activeChainId);
  const test = netMeta.isTest;
  const hrp = netMeta.hrp;
  const c = getCurrentChain();
  const w = getActiveWallet();
  const isMs = Boolean(w && w.btcIsMultisig);
  const isWo = Boolean(w && w.btcIsWatchOnly);
  const isMini = Boolean(w && w.btcIsMiniscript);
  const addr = getActiveAddress();
  document.getElementById("btnNetMain").className = "net-btn" + (!test ? " active" : "");
  document.getElementById("btnNetTest").className = "net-btn" + (test ? " test-active" : "");
  const subSel = document.getElementById("netSubSelect");
  if (subSel) {
    subSel.classList.toggle("active", test);
    if (test) subSel.value = activeChainId;
  }
  const tBanner = document.getElementById("testnetBanner");
  if (tBanner) {
    tBanner.style.display = test ? "block" : "none";
    if (test) tBanner.textContent = netMeta.banner;
  }
  document.getElementById("modeSegwitBtn").textContent = `SegWit (${hrp}q)`;
  document.getElementById("modeTaprootBtn").textContent = `Taproot (${hrp}p)`;
  document.getElementById("activeBtcAddr").innerHTML = addr ? renderAddrEdgeHtml(addr) : "--";
  document.getElementById("modeSegwitBtn").classList.toggle("active", btcAddrKind === "segwit");
  document.getElementById("modeTaprootBtn").classList.toggle("active", btcAddrKind === "taproot");
  const moreSel = document.getElementById("addrMoreSelect");
  if (moreSel) {
    if (moreSel.options && moreSel.options.length >= 3) {
      moreSel.options[1].textContent = test ? "Nested (2...)" : "Nested (3...)";
      moreSel.options[2].textContent = test ? "Legacy (m/n...)" : "Legacy (1...)";
    }
    moreSel.value = (btcAddrKind === "nested" || btcAddrKind === "legacy") ? btcAddrKind : "";
    moreSel.classList.toggle("active", btcAddrKind === "nested" || btcAddrKind === "legacy");
  }

  const addrSeg = document.getElementById("addrModeSeg");
  const msBar = document.getElementById("multisigHeroBar");
  if (addrSeg) addrSeg.style.display = (isMs || isWo || isMini) ? "none" : "inline-flex";
  if (msBar) msBar.style.display = (isMs || isWo || isMini) ? "flex" : "none";

  const sendBtn = document.getElementById("btnSendOnline");
  const simBtn = document.getElementById("btnSimulate");
  const offBtn = document.getElementById("btnSignOffline");
  if (isMs) {
    const msNet = w.btcMultisigTestnet ? "Testnet" : "Mainnet";
    const polBadge = document.getElementById("multisigPolicyBadge");
    if (polBadge) {
      polBadge.textContent = `P2WSH ${w.btcMultisigM}-of-${w.btcMultisigN} · ${msNet}`;
      polBadge.className = w.btcMultisigTestnet ? "tag warn" : "tag ok";
    }
    const sigBadge = document.getElementById("multisigSignerBadge");
    if (sigBadge) {
      sigBadge.textContent = w.btcMultisigHasLocalSigner ? "Local Signer" : "Watch-Only";
      sigBadge.className = w.btcMultisigHasLocalSigner ? "tag ok" : "tag";
    }
    const syncBtn = document.getElementById("btnMsSyncNet");
    if (syncBtn) {
      const mismatch = Boolean(w.btcMultisigTestnet) !== test;
      syncBtn.style.display = mismatch ? "inline-flex" : "none";
      syncBtn.textContent = w.btcMultisigTestnet ? "Switch to Testnet" : "Switch to Mainnet";
    }
    document.getElementById("signModeBadge").textContent = `${msNet} · P2WSH ${w.btcMultisigM}-of-${w.btcMultisigN} Multisig (PSBT)`;
    if (sendBtn) sendBtn.textContent = w.btcMultisigHasLocalSigner ? "Build & Sign PSBT" : "Build Online PSBT";
    if (simBtn) simBtn.style.display = "none";
    if (offBtn) offBtn.textContent = "Build Offline PSBT";
  } else if (isWo) {
    const woKindNames = ["P2WPKH SegWit", "Taproot P2TR", "Nested P2SH", "Legacy P2PKH"];
    const kindTxt = woKindNames[Number(w.btcWatchOnlyKind) || 0] || "P2WPKH";
    const polBadge = document.getElementById("multisigPolicyBadge");
    if (polBadge) {
      polBadge.textContent = `Watch-Only · ${kindTxt}`;
      polBadge.className = "tag ok";
    }
    const sigBadge = document.getElementById("multisigSignerBadge");
    if (sigBadge) {
      sigBadge.textContent = "Zero-Key Watch-Only";
      sigBadge.className = "tag";
    }
    const syncBtn = document.getElementById("btnMsSyncNet");
    if (syncBtn) syncBtn.style.display = "none";
    document.getElementById("signModeBadge").textContent = `${netMeta.short} · Watch-Only (${kindTxt} · PSBT)`;
    if (sendBtn) sendBtn.textContent = "Export Unsigned PSBT";
    if (simBtn) simBtn.style.display = "none";
    if (offBtn) offBtn.textContent = "Export PSBT";
  } else if (isMini) {
    const miniKind = w.btcMiniscriptIsTapscript ? "Tapscript Policy" : "P2WSH Miniscript";
    const polBadge = document.getElementById("multisigPolicyBadge");
    if (polBadge) {
      polBadge.textContent = `${miniKind} · ${netMeta.short}`;
      polBadge.className = "tag ok";
    }
    const sigBadge = document.getElementById("multisigSignerBadge");
    if (sigBadge) {
      sigBadge.textContent = "Use Tools → Miniscript to Spend";
      sigBadge.className = "tag";
    }
    const syncBtn = document.getElementById("btnMsSyncNet");
    if (syncBtn) syncBtn.style.display = "none";
    document.getElementById("signModeBadge").textContent = `${netMeta.short} · ${miniKind} Vault`;
    if (sendBtn) sendBtn.textContent = "Spend via Miniscript";
    if (simBtn) simBtn.style.display = "none";
    if (offBtn) offBtn.textContent = "Spend via Miniscript";
  } else {
    const kindLbl = btcAddrKind === "taproot"
      ? "BIP-86 Taproot"
      : (btcAddrKind === "legacy" ? "BIP-44 Legacy P2PKH" : (btcAddrKind === "nested" ? "BIP-49 Nested SegWit" : "BIP-84 SegWit"));
    document.getElementById("signModeBadge").textContent = `${netMeta.short} · ${kindLbl}`;
    if (sendBtn) sendBtn.textContent = "Sign & Broadcast";
    if (simBtn) simBtn.style.display = activeTxScene === "normal" ? "" : "none";
    if (offBtn) offBtn.textContent = "Sign Offline";
  }

  document.getElementById("txTo").placeholder = test ? `${hrp}q... / ${hrp}p... / tsp1q... / bitcoin:...?pj=...` : "bc1q... / bc1p... / sp1q... / bitcoin:...?pj=...";
  document.getElementById("txRpc").placeholder = `Blank = default ${c.defaultRpcUrl || netMeta.defaultRpc} (also supports ssl:// or bitcoincore://)`;
  document.getElementById("rpcSavedHint").textContent = c.customRpcUrl ? ("Custom node: " + c.customRpcUrl) : "";
  renderEndpointUi();
  renderBtcExposureStrip();
}

function renderBtcExposureStrip() {
  const strip = document.getElementById("pqExposureStrip");
  const txt = document.getElementById("pqExposureText");
  const tag = document.getElementById("pqExposureTag");
  const helpBtn = document.getElementById("pqExposureHelpBtn");
  if (!strip || !txt || !tag) return;
  const w = getActiveWallet();
  const isMs = Boolean(w && w.btcIsMultisig);
  if (!isMs && btcUseTaproot) {
    strip.className = "pq-strip warn";
    txt.textContent = "Taproot PubKey Visible On-Chain";
    if (helpBtn) helpBtn.setAttribute("data-help", "Taproot (bc1p/tb1p) addresses embed the tweaked public key directly; for long-term cold storage, prefer non-reused SegWit (bc1q) addresses.");
    tag.className = "tag warn";
    tag.textContent = "Taproot PubKey Visible";
    return;
  }
  if (!lastBtcExposure || !lastBtcExposure.checked) {
    strip.className = "pq-strip";
    txt.textContent = isMs ? "P2WSH Multisig Script Exposure · Unchecked" : "PubKey Exposure · Unchecked";
    if (helpBtn) helpBtn.setAttribute("data-help", isMs
      ? "P2WSH multisig addresses hide all N public keys behind a 32-byte SHA-256 hash until first spend (quantum-resistant against Shor's algorithm). Click Refresh to verify on-chain."
      : "SegWit addresses hide the public key behind HASH160 until first spend (quantum-resistant against Shor's algorithm). Click Refresh to verify on-chain.");
    tag.className = "tag";
    tag.textContent = "Unchecked";
    return;
  }
  if (lastBtcExposure.pubKeyExposed) {
    const spent = lastBtcExposure.spentTxoCount || 1;
    strip.className = "pq-strip danger";
    txt.textContent = isMs
      ? `Multisig script exposed (${spent} spend(s)) — rotate to a new address`
      : `Public key exposed (${spent} spend(s)) — rotate to a new address`;
    if (helpBtn) helpBtn.setAttribute("data-help", isMs
      ? `This multisig address has spent ${spent} time(s) on-chain, revealing the witness script and all cosigner pubkeys. Click "+ New Address" to derive a fresh slot.`
      : `This address has spent ${spent} time(s) on-chain, permanently exposing its secp256k1 public key. Click "+ New Address" to avoid address reuse.`);
    tag.className = "tag err";
    tag.textContent = "PubKey Exposed";
  } else {
    const funded = lastBtcExposure.fundedTxoCount || 0;
    strip.className = "pq-strip safe";
    txt.textContent = `On-Chain Verified Safe (${funded} recv · 0 spent)`;
    if (helpBtn) helpBtn.setAttribute("data-help", isMs
      ? `On-chain verified: ${funded} receive(s), 0 spends — all cosigner pubkeys remain hidden behind 32-byte SHA-256 (Shor-resistant).`
      : `On-chain verified: ${funded} receive(s), 0 spends — secp256k1 pubkey remains hidden behind HASH160 (Shor-resistant).`);
    tag.className = "tag ok";
    tag.textContent = "PubKey Hidden";
  }
}

async function refreshBtcHdSlots(preferLatestReceive) {
  const w = getActiveWallet();
  const sel = document.getElementById("btcSlotSelect");
  const btnNext = document.getElementById("btnBtcNextRecv");
  const chkRot = document.getElementById("chkAutoRotateChange");
  if (!w || !sel) {
    activeBtcSlotAddress = "";
    return;
  }
  try {
    const res = await call("btc.hdSlots", { walletId: w.id, chain: activeChainId, testnet: isTestnet(), taproot: btcUseTaproot, addrKind: btcAddrKind });
    btcHdState = res || btcHdState;
    chkRot.checked = Boolean(btcHdState.autoRotateChange);
    chkRot.disabled = !btcHdState.isHd;
    btnNext.disabled = !btcHdState.isHd;
    const allSlots = [];
    (btcHdState.receiveSlots || []).forEach(s => allSlots.push(Object.assign({ kind: "recv" }, s)));
    (btcHdState.changeSlots || []).forEach(s => allSlots.push(Object.assign({ kind: "chg" }, s)));
    sel.innerHTML = "";
    allSlots.forEach(s => {
      const opt = document.createElement("option");
      opt.value = `${s.branch}:${s.index}`;
      const label = s.branch === 0 ? `Receive #${s.index}` : `Change #${s.index}`;
      opt.textContent = `${label} (${s.path}) · ${shortAddr(s.address)}`;
      sel.appendChild(opt);
    });
    if (preferLatestReceive && btcHdState.receiveSlots && btcHdState.receiveSlots.length > 0) {
      const last = btcHdState.receiveSlots[btcHdState.receiveSlots.length - 1];
      activeBtcBranch = last.branch;
      activeBtcSlotIndex = last.index;
      activeBtcSlotAddress = last.address;
    } else {
      const match = allSlots.find(s => s.branch === activeBtcBranch && s.index === activeBtcSlotIndex) || allSlots[0];
      if (match) {
        activeBtcBranch = match.branch;
        activeBtcSlotIndex = match.index;
        activeBtcSlotAddress = match.address;
      } else {
        activeBtcSlotAddress = "";
      }
    }
    sel.value = `${activeBtcBranch}:${activeBtcSlotIndex}`;
    updateAddressDisplay();
  } catch (_) {
    activeBtcSlotAddress = "";
    updateAddressDisplay();
  }
}

async function refreshPqcLockStatus() {
  try {
    const st = await call("pqc.lockStatus");
    const enabled = Boolean(st && st.enabled);
    const locked = Boolean(st && st.locked);
    const badge = document.getElementById("pqcLockBadge");
    const tag = document.getElementById("pqcLockStateTag");
    if (badge) badge.textContent = locked ? "Locked" : (enabled ? "2FA" : "PQC");
    if (tag) {
      tag.textContent = locked ? "Locked" : (enabled ? "Enabled · Unlocked" : "Disabled");
      tag.className = "tag " + (locked ? "warn" : (enabled ? "ok" : ""));
    }
    document.getElementById("btnPqcLockEnable").style.display = enabled ? "none" : "inline-flex";
    document.getElementById("btnPqcLockNow").style.display = (enabled && !locked) ? "inline-flex" : "none";
    document.getElementById("btnPqcLockDisable").style.display = enabled ? "inline-flex" : "none";
    if (locked) {
      clearSensitiveUiState();
      openModal("vaultUnlockModal");
    } else {
      closeModal("vaultUnlockModal");
    }
    return { enabled, locked };
  } catch (_) {
    return { enabled: false, locked: false };
  }
}

async function refreshPqcPanel() {
  const st = await refreshPqcLockStatus();
  const w = getActiveWallet();
  if (!w || st.locked) return;
  try {
    const b = await call("pqc.bundle", { walletId: w.id, testnet: isTestnet() });
    lastPqcBundle = b;
    document.getElementById("pqcMlPath").textContent = `ML-DSA-65 (${b.mlDsa65.path})`;
    document.getElementById("pqcMlFp").textContent = `SHA3-256 Fingerprint: ${b.mlDsa65.fingerprint}`;
    document.getElementById("pqcBip360Addr").textContent = b.mlDsa65.bip360PreviewAddr || "--";
    document.getElementById("pqcSlhPath").textContent = `SLH-DSA-128s (${b.slhDsa128s.path})`;
    document.getElementById("pqcSlhFp").textContent = `SHA3-256 Fingerprint: ${b.slhDsa128s.fingerprint}`;
    document.getElementById("pqcXwPath").textContent = `X-Wing KEM (${b.xwingKem.path})`;
    document.getElementById("pqcXwFp").textContent = `SHA3-256 Fingerprint: ${b.xwingKem.fingerprint}`;
  } catch (e) {
    document.getElementById("pqcMlFp").textContent = e.message || "Unlock vault to derive";
  }
}

function switchNetwork(chainId, silent) {
  if (chainId !== "btc") lastTestChainId = chainId;
  if (activeChainId === chainId) {
    updateModalNetUi();
    updateModalAddrPrefUi();
    return;
  }
  activeChainId = chainId;
  utxos = [];
  scannedSlots = [];
  lastBalanceBtcNum = null;
  balanceHistoryPoints = [];
  onChainBalanceTimeline = [];
  selectedUtxoKeys.clear();
  updateCoinCtrlBanner();
  feeRates = { hour: 0, halfHour: 0, fastest: 0 };
  document.getElementById("txRpc").value = "";
  document.getElementById("btcFeeRate").value = "";
  document.getElementById("feeRateHour").textContent = "-- sat/vB";
  document.getElementById("feeRateHalf").textContent = "-- sat/vB";
  document.getElementById("feeRateFast").textContent = "-- sat/vB";
  document.getElementById("feeSourceHint").textContent = "Click Refresh above to sync";
  document.getElementById("balanceText").textContent = "-- BTC";
  document.getElementById("balanceSubText").textContent = "Click Refresh to sync balance, UTXOs & fee rates";
  document.getElementById("utxoSummaryStrip").textContent = "Not synced";
  updateAddressDisplay();
  updateFiatDisplay();
  updateModalNetUi();
  updateModalAddrPrefUi();
  refreshBtcHdSlots(false);
  renderWalletList();
  renderUtxoList();
  renderHdAddrList();
  validateRecipientAddr();
  loadCachedWalletScan();
  loadBalanceHistory();
  refreshSpvStatus();
  renderAnalyticsCharts();
  if (lastMyXpubInfo && Boolean(lastMyXpubInfo.isTestnet) !== isTestnet()) {
    lastMyXpubInfo = null;
    const xBox = document.getElementById("myXpubResultBox");
    if (xBox) xBox.style.display = "none";
  }
  const wm = document.getElementById("walletModal");
  if (wm && wm.classList.contains("on") && walletModalMode === "multisig") {
    refreshMsLocalXpub();
  }
  const meta = getNetworkMeta(activeChainId);
  if (!silent) showToast(`Switched to ${meta.name} (${meta.hrp})`);
}

function renderWalletList() {
  const box = document.getElementById("walletList");
  box.innerHTML = "";
  wallets.forEach(w => {
    const row = document.createElement("div");
    row.className = "wallet-item" + (w.id === activeWalletId ? " active" : "");
    const useTap = (w.id === activeWalletId) ? btcUseTaproot : Boolean(w.btcPreferTaproot);
    const addr = getAddressForMode(w, useTap);
    const msTag = w.btcIsMultisig
      ? `<span class="ms-mini-tag${w.btcMultisigTestnet ? " test" : ""}">${w.btcMultisigM}-of-${w.btcMultisigN}</span>`
      : (w.btcIsMiniscript
        ? `<span class="watch-mini-tag">${w.btcMiniscriptIsTapscript ? "TAP" : "POLICY"}</span>`
        : (w.btcIsWatchOnly ? `<span class="watch-mini-tag">WATCH</span>` : ""));
    row.innerHTML = `
      <div class="wallet-meta">
        <div class="wallet-name-row"><div class="wallet-name">${escHtml(w.name)}</div>${msTag}</div>
        <div class="wallet-subaddr">${escHtml(shortAddr(addr))}</div>
      </div>
      <button class="wallet-del" type="button" title="Remove wallet" aria-label="Remove wallet">✕</button>
    `;
    row.addEventListener("click", () => {
      activeWalletId = w.id;
      if (w.btcIsWatchOnly) {
        btcAddrKind = BTC_KIND_ENUM_TO_NAME[Number(w.btcWatchOnlyKind) || 0] || "segwit";
        btcUseTaproot = (btcAddrKind === "taproot");
      } else if (w.btcIsMultisig || w.btcIsMiniscript) {
        btcAddrKind = (w.btcIsMiniscript && w.btcMiniscriptIsTapscript) ? "taproot" : "segwit";
        btcUseTaproot = (btcAddrKind === "taproot");
      } else {
        const dk = (typeof w.btcDefaultAddrKind === "number") ? w.btcDefaultAddrKind : (w.btcPreferTaproot ? 1 : 0);
        btcAddrKind = BTC_KIND_ENUM_TO_NAME[dk] || "segwit";
        btcUseTaproot = (btcAddrKind === "taproot");
      }
      clearSensitiveUiState();
      selectedUtxoKeys.clear();
      scannedSlots = [];
      balanceHistoryPoints = [];
      onChainBalanceTimeline = [];
      updateCoinCtrlBanner();
      activeBtcBranch = 0;
      activeBtcSlotIndex = w.btcIsMultisig ? (w.btcReceiveIndex || 0) : (w.btcReceiveIndex || w.accountIndex || 0);
      activeBtcSlotAddress = "";
      lastBtcExposure = null;
      if (w.btcIsMultisig) {
        const wantChain = w.btcMultisigTestnet ? "btc-testnet" : "btc";
        if (activeChainId !== wantChain) switchNetwork(wantChain, true);
      } else if (w.btcIsWatchOnly) {
        const wantTest = Boolean(w.btcWatchOnlyTestnet);
        if (wantTest !== isTestnet()) switchNetwork(wantTest ? lastTestChainId : "btc", true);
      }
      renderWalletList();
      refreshBtcHdSlots(false);
      refreshPsbtWalletSelectors();
      updateAddressDisplay();
      utxos = [];
      renderUtxoList();
      renderHdAddrList();
      document.getElementById("balanceText").textContent = "-- BTC";
      document.getElementById("balanceSubText").textContent = "Click Refresh to sync balance, UTXOs & fee rates";
      lastBalanceBtcNum = null;
      updateFiatDisplay();
      loadCachedWalletScan();
      loadBalanceHistory();
    });
    row.querySelector(".wallet-del").addEventListener("click", async e => {
      e.stopPropagation();
      const ok = await askActionConfirm(
        w.btcIsMultisig ? "Confirm Remove BTC Multisig Wallet" : "Confirm Remove BTC Wallet",
        [
          { label: "Wallet Name", value: w.name },
          { label: w.btcIsMultisig ? "First Multisig Address" : "SegWit Address", value: w.btcAddress || "--" },
          {
            label: "Security Warning",
            value: w.btcIsMultisig
              ? "Removing deletes the local multisig Descriptor record (and any newly created local key). Make sure your mnemonic and full Descriptor are backed up."
              : "Removing wipes the encrypted private key from local storage. Make sure your mnemonic is backed up offline.",
            highlight: true
          }
        ],
        "Remove Wallet",
        true
      );
      if (!ok) return;
      try {
        await call("web3.walletRemove", { id: w.id });
        showToast("Wallet removed");
        await refreshWallets();
      } catch (err) {
        showToast(err.message || "Failed to remove wallet");
      }
    });
    box.appendChild(row);
  });
}

async function refreshWallets() {
  try {
    wallets = await call("web3.wallets");
    if (!Array.isArray(wallets)) wallets = [];
  } catch (_) {
    wallets = [];
  }
  if (!wallets.some(w => w.id === activeWalletId)) {
    activeWalletId = wallets.length > 0 ? wallets[0].id : "";
  }
  const activeW = getActiveWallet();
  if (activeW) {
    if (activeW.btcIsWatchOnly) {
      btcAddrKind = BTC_KIND_ENUM_TO_NAME[Number(activeW.btcWatchOnlyKind) || 0] || "segwit";
    } else if (activeW.btcIsMultisig || activeW.btcIsMiniscript) {
      btcAddrKind = (activeW.btcIsMiniscript && activeW.btcMiniscriptIsTapscript) ? "taproot" : "segwit";
    } else {
      const dk = (typeof activeW.btcDefaultAddrKind === "number") ? activeW.btcDefaultAddrKind : (activeW.btcPreferTaproot ? 1 : 0);
      btcAddrKind = BTC_KIND_ENUM_TO_NAME[dk] || "segwit";
    }
    btcUseTaproot = (btcAddrKind === "taproot");
    activeBtcBranch = 0;
    activeBtcSlotIndex = activeW.btcIsMultisig ? (activeW.btcReceiveIndex || 0) : (activeW.btcReceiveIndex || activeW.accountIndex || 0);
    activeBtcSlotAddress = "";
    if (activeW.btcIsMultisig) {
      const wantChain = activeW.btcMultisigTestnet ? "btc-testnet" : "btc";
      if (activeChainId !== wantChain) activeChainId = wantChain;
    }
  }
  syncRootView();
  renderWalletList();
  refreshPsbtWalletSelectors();
  await refreshBtcHdSlots(false);
  updateAddressDisplay();
}

function renderUtxoList() {
  const box = document.getElementById("utxoList");
  document.getElementById("utxoBadge").textContent = String(utxos.length);
  updateCoinCtrlBanner();
  if (utxos.length === 0) {
    box.innerHTML = '<div class="list-empty">No UTXOs found (click "Full Account Scan" to sync all addresses via gap-limit discovery)</div>';
    return;
  }
  box.innerHTML = "";
  utxos.forEach((u, idx) => {
    const key = `${u.txid}:${u.vout}`;
    const isSel = selectedUtxoKeys.has(key);
    const isFrozen = Boolean(u.frozen);
    const lbl = u.label || getBip329Label("output", key);
    const row = document.createElement("div");
    row.className = "list-row" + (isFrozen ? " frozen-row" : (isSel ? " selected-row" : ""));
    const confTag = u.confirmed ? '<span class="tag ok">Confirmed</span>' : '<span class="tag warn">Unconfirmed</span>';
    const postageTag = u.likelyPostage ? '<span class="tag warn" title="Small UTXO (≤10,000 sats) — commonly Ordinals inscription or Runes postage; consider freezing">⚠ Possible Ordinal/Rune</span>' : "";
    const frozenTag = isFrozen ? `<span class="tag err">🔒 Frozen${u.frozenReason ? " · " + escHtml(u.frozenReason) : ""}</span>` : "";
    const pathTag = u.path ? `<span class="tag">${escHtml(u.path)}</span>` : "";
    const lblTag = lbl ? `<span class="label-pill" title="BIP-329 Label">${escHtml(lbl)}</span>` : "";
    row.innerHTML = `
      <input type="checkbox" class="utxo-chk" data-utxo-sel="${idx}" ${isSel ? "checked" : ""} ${isFrozen ? "disabled" : ""} title="${isFrozen ? "Frozen — unfreeze before selecting" : "Select for manual multi-address coin control"}">
      <div style="min-width:0;flex:1;">
        <div style="display:flex;align-items:center;gap:5px;flex-wrap:wrap;">
          <strong class="mono">${escHtml(u.btc)} BTC</strong>
          <span class="tag">${escHtml(u.valueSats)} sats</span>
          ${confTag}${pathTag}${postageTag}${frozenTag}${lblTag}
        </div>
        <div class="mono" style="font-size:11.5px;color:var(--muted);margin-top:2px;">${escHtml(shortAddr(u.txid))}:${escHtml(u.vout)}${u.address ? " · " + escHtml(shortAddr(u.address)) : ""}</div>
      </div>
      <div style="display:flex;gap:5px;flex-wrap:wrap;">
        <button class="btn sm ghost" type="button" data-utxo-label="${idx}">Label</button>
        <button class="btn sm" type="button" data-utxo-freeze="${idx}">${isFrozen ? "Unfreeze" : "Freeze"}</button>
        <button class="btn sm" type="button" data-utxo-cpfp="${idx}" title="Spend this UTXO in a high-fee CPFP child transaction to accelerate its unconfirmed parent">CPFP</button>
        <button class="btn sm" type="button" data-utxo-inspect="${idx}">Inspect</button>
        <button class="btn sm ghost" type="button" data-utxo-use="${idx}">Offline</button>
      </div>
    `;
    box.appendChild(row);
  });
}

function renderHdAddrList() {
  const box = document.getElementById("hdAddrList");
  const sumTag = document.getElementById("hdAddrSummaryTag");
  if (!box) return;
  let items = scannedSlots;
  if (!items || items.length === 0) {
    items = [];
    (btcHdState.receiveSlots || []).forEach(s => items.push({
      branch: 0, index: s.index, address: s.address, path: s.path, totalSats: "0", btc: "0", txCount: 0, pubKeyExposed: false, label: getBip329Label("addr", s.address)
    }));
    (btcHdState.changeSlots || []).forEach(s => items.push({
      branch: 1, index: s.index, address: s.address, path: s.path, totalSats: "0", btc: "0", txCount: 0, pubKeyExposed: false, label: getBip329Label("addr", s.address)
    }));
  }
  if (sumTag) sumTag.textContent = `${items.length} slots`;
  if (items.length === 0) {
    box.innerHTML = '<div class="list-empty">Click "Rescan" to discover receive and change addresses via gap-limit scan</div>';
    return;
  }
  box.innerHTML = items.map((s, idx) => {
    const lbl = s.label || getBip329Label("addr", s.address);
    const roleTag = s.branch === 1 ? '<span class="tag">Change /1</span>' : '<span class="tag ok">Receive /0</span>';
    const expTag = s.pubKeyExposed ? '<span class="tag err">Exposed</span>' : (Number(s.txCount) > 0 ? '<span class="tag warn">Used</span>' : '<span class="tag">Unused</span>');
    const lblTag = lbl ? `<span class="label-pill">${escHtml(lbl)}</span>` : "";
    return `
      <div class="list-row">
        <div style="min-width:0;flex:1;">
          <div style="display:flex;align-items:center;gap:5px;flex-wrap:wrap;">
            ${roleTag}
            <span class="mono" style="font-size:11.5px;color:var(--text-2);">${escHtml(s.path || `#${s.index}`)}</span>
            <strong class="mono">${escHtml(s.btc || "0")} BTC</strong>
            <span class="tag">${escHtml(s.txCount || 0)} tx</span>
            ${expTag}${lblTag}
          </div>
          <div class="mono" style="font-size:11.5px;color:var(--muted);margin-top:2px;word-break:break-all;">${escHtml(s.address || "--")}</div>
        </div>
        <div style="display:flex;gap:4px;flex-wrap:wrap;">
          <button class="btn sm ghost" type="button" data-hd-label="${escHtml(s.address)}">Label</button>
          <button class="btn sm ghost" type="button" data-hd-qr="${escHtml(s.address)}">QR</button>
          <button class="btn sm ghost" type="button" data-hd-copy="${escHtml(s.address)}">Copy</button>
        </div>
      </div>
    `;
  }).join("");
}

function getEffectiveFeeRateSatVb() {
  const custom = document.getElementById("btcFeeRate").value.trim();
  if (custom) return custom;
  if (selectedFeeTier === "fast" && feeRates.fastest > 0) return String(feeRates.fastest);
  if (selectedFeeTier === "hour" && feeRates.hour > 0) return String(feeRates.hour);
  if (feeRates.halfHour > 0) return String(feeRates.halfHour);
  return "";
}

function selectFeeTier(tier) {
  selectedFeeTier = tier;
  document.querySelectorAll("[data-fee-tier]").forEach(btn => {
    btn.classList.toggle("active", btn.getAttribute("data-fee-tier") === tier);
  });
  const val = tier === "fast" ? feeRates.fastest : (tier === "hour" ? feeRates.hour : feeRates.halfHour);
  if (val > 0) document.getElementById("btcFeeRate").value = String(val);
}

function applyWalletScanData(scan, fromCache) {
  if (!scan || !scan.ok) return;
  const w = getActiveWallet();
  const addr = getActiveAddress(w);
  if (scan.feeRates && scan.feeRates.ok) {
    feeRates = {
      hour: Number(scan.feeRates.hour) || 1,
      halfHour: Number(scan.feeRates.halfHour) || 2,
      fastest: Number(scan.feeRates.fastest) || 4
    };
    document.getElementById("feeRateHour").textContent = `${feeRates.hour} sat/vB`;
    document.getElementById("feeRateHalf").textContent = `${feeRates.halfHour} sat/vB`;
    document.getElementById("feeRateFast").textContent = `${feeRates.fastest} sat/vB`;
    document.getElementById("feeSourceHint").textContent = fromCache
      ? "Loaded cached fee rates · Click Refresh to sync"
      : `Synced live fee rates via ${scan.backendKind || "Node"}`;
    if (!document.getElementById("btcFeeRate").value.trim()) selectFeeTier(selectedFeeTier);
  }
  scannedSlots = Array.isArray(scan.slots) ? scan.slots : [];
  utxos = Array.isArray(scan.utxos) ? scan.utxos : [];
  onChainBalanceTimeline = Array.isArray(scan.balanceTimeline) ? scan.balanceTimeline : [];
  const btcStr = scan.totalBtc || "0";
  lastBalanceBtcNum = Number(btcStr);
  document.getElementById("balanceText").textContent = `${btcStr} BTC`;
  document.getElementById("balanceSubText").textContent = fromCache
    ? `Cached ${scan.totalSats || "0"} sats · ${utxos.length} UTXO(s) · ${scannedSlots.length} slot(s) (click Refresh to sync)`
    : `Account total ${scan.totalSats || "0"} sats · ${utxos.length} UTXO(s) · ${scannedSlots.length} slot(s) (${scan.backendKind || "Esplora"})`;
  const curSlot = scannedSlots.find(s => s.address === addr);
  lastBtcExposure = curSlot
    ? { checked: true, pubKeyExposed: Boolean(curSlot.pubKeyExposed), spentTxoCount: curSlot.pubKeyExposed ? 1 : 0, fundedTxoCount: Number(curSlot.txCount) || 0 }
    : { checked: true, pubKeyExposed: false, spentTxoCount: 0, fundedTxoCount: 0 };
  renderBtcExposureStrip();
  renderUtxoList();
  renderHdAddrList();
  renderAnalyticsCharts();
  updateFiatDisplay();
  const totalSats = utxos.reduce((acc, u) => acc + (Number(u.valueSats) || 0), 0);
  document.getElementById("utxoSummaryStrip").textContent = utxos.length > 0 ? `${utxos.length} UTXO(s) · ${totalSats} sats` : "0 UTXOs";
}

async function loadCachedWalletScan() {
  const w = getActiveWallet();
  if (!w) return;
  try {
    const r = await call("btc.walletScanCache", {
      walletId: w.id,
      chain: activeChainId,
      testnet: isTestnet(),
      addrKind: btcAddrKind,
      btcTaproot: btcUseTaproot
    });
    if (r && r.cached && r.scan) {
      applyWalletScanData(r.scan, true);
    }
  } catch (_) {}
}

async function refreshBtcNetwork() {
  const w = getActiveWallet();
  const addr = getActiveAddress(w);
  const rpcUrl = document.getElementById("txRpc").value.trim();
  const allowSelfSigned = Boolean(document.getElementById("chkAllowSelfSigned") && document.getElementById("chkAllowSelfSigned").checked);
  const isNonEsploraRpc = /^(ssl|tcp|bitcoincore):\/\//i.test(rpcUrl);
  document.getElementById("balanceText").textContent = "Scanning…";

  // Prefer Sparrow-grade HD gap-limit full-account scan (compatible with Esplora / Electrum / Bitcoin Core RPC & policy wallets)
  if (w && (w.btcIsMultisig || w.btcIsWatchOnly || w.btcIsMiniscript || btcHdState.isHd)) {
    try {
      const scan = await call("btc.walletScan", {
        walletId: w.id,
        chain: activeChainId,
        testnet: isTestnet(),
        addrKind: btcAddrKind,
        btcTaproot: btcUseTaproot,
        rpcUrl,
        allowSelfSigned,
        gapLimit: 10
      });
      if (scan && scan.ok) {
        applyWalletScanData(scan, false);
        showToast(`Account scan complete (${scan.backendKind || "Esplora"} · ${scannedSlots.length} addresses · ${utxos.length} UTXOs)`);
        return;
      }
    } catch (scanErr) {
      if (isNonEsploraRpc) {
        document.getElementById("balanceText").textContent = "Sync Failed";
        document.getElementById("balanceSubText").textContent = scanErr.message || String(scanErr);
        showToast("Node scan failed: " + (scanErr.message || scanErr));
        return;
      }
      // Fallback for non-HD wallets or single-address Esplora endpoints to btc.networkInfo
    }
  }

  try {
    const res = await call("btc.networkInfo", {
      chain: activeChainId,
      address: addr,
      rpcUrl
    });
    if (res.feeRates && res.feeRates.ok) {
      feeRates = {
        hour: Number(res.feeRates.hour) || 1,
        halfHour: Number(res.feeRates.halfHour) || 2,
        fastest: Number(res.feeRates.fastest) || 4
      };
      document.getElementById("feeRateHour").textContent = `${feeRates.hour} sat/vB`;
      document.getElementById("feeRateHalf").textContent = `${feeRates.halfHour} sat/vB`;
      document.getElementById("feeRateFast").textContent = `${feeRates.fastest} sat/vB`;
      document.getElementById("feeSourceHint").textContent = "Synced live node recommended fee rates";
      if (!document.getElementById("btcFeeRate").value.trim()) selectFeeTier(selectedFeeTier);
    }
    if (res.balance && res.balance.ok) {
      lastBalanceBtcNum = Number(res.balance.totalBtc);
      document.getElementById("balanceText").textContent = `${res.balance.totalBtc} BTC`;
      document.getElementById("balanceSubText").textContent =
        `${res.balance.totalSats} sats · Confirmed ${res.balance.confirmedBtc} BTC · ${res.utxoCount || 0} UTXO(s)`;
    } else {
      lastBalanceBtcNum = null;
      document.getElementById("balanceText").textContent = "-- BTC";
      document.getElementById("balanceSubText").textContent = (res.balance && res.balance.error) || "Balance lookup failed";
    }
    lastBtcExposure = res.exposure || null;
    renderBtcExposureStrip();
    utxos = Array.isArray(res.utxos) ? res.utxos : [];
    renderUtxoList();
    renderHdAddrList();
    renderAnalyticsCharts();
    updateFiatDisplay();
    const totalSats = utxos.reduce((acc, u) => acc + (Number(u.valueSats) || 0), 0);
    document.getElementById("utxoSummaryStrip").textContent = utxos.length > 0 ? `${utxos.length} UTXO(s) · ${totalSats} sats` : "0 UTXOs";
    showToast("Synced BTC balance, UTXOs & live fee rates");
  } catch (e) {
    document.getElementById("balanceText").textContent = "Sync Failed";
    document.getElementById("balanceSubText").textContent = e.message || String(e);
    showToast("Refresh failed: " + (e.message || e));
  }
}

function updateModalNetUi() {
  const test = isTestnet();
  const mMain = document.getElementById("btnModalNetMain");
  const mTest = document.getElementById("btnModalNetTest");
  if (mMain) mMain.className = "seg-tab" + (!test ? " active" : "");
  if (mTest) mTest.className = "seg-tab" + (test ? " active test-active" : "");
}

function updateModalAddrPrefUi() {
  const test = isTestnet();
  modalPreferTaproot = (modalDefaultAddrKind === "taproot");
  document.getElementById("prefSegwitTitle").textContent = test ? "SegWit (tb1q)" : "SegWit (bc1q)";
  document.getElementById("prefTaprootTitle").textContent = test ? "Taproot (tb1p)" : "Taproot (bc1p)";
  const nT = document.getElementById("prefNestedTitle");
  const lT = document.getElementById("prefLegacyTitle");
  if (nT) nT.textContent = test ? "Nested (2...)" : "Nested (3...)";
  if (lT) lT.textContent = test ? "Legacy (m/n...)" : "Legacy (1...)";
  document.getElementById("prefSegwitBtn").className = "seg-tab" + (modalDefaultAddrKind === "segwit" ? " active addr-active" : "");
  document.getElementById("prefTaprootBtn").className = "seg-tab" + (modalDefaultAddrKind === "taproot" ? " active addr-active" : "");
  const nB = document.getElementById("prefNestedBtn");
  const lB = document.getElementById("prefLegacyBtn");
  if (nB) nB.className = "seg-tab" + (modalDefaultAddrKind === "nested" ? " active addr-active" : "");
  if (lB) lB.className = "seg-tab" + (modalDefaultAddrKind === "legacy" ? " active addr-active" : "");
  renderModalDerivePreview();
}

function renderModalDerivePreview() {
  const box = document.getElementById("derivePreviewBox");
  const lbl = document.getElementById("derivePreviewLabel");
  const txt = document.getElementById("derivePreviewText");
  if (!lastPreviewData) { box.style.display = "none"; return; }
  const test = isTestnet();
  const netLabel = test ? "Testnet" : "Mainnet";
  let selectedAddr = "--";
  if (modalDefaultAddrKind === "taproot") {
    selectedAddr = test ? (lastPreviewData.btcTestnetTaprootAddress || "--") : (lastPreviewData.btcTaprootAddress || "--");
  } else if (modalDefaultAddrKind === "nested") {
    selectedAddr = test ? (lastPreviewData.btcTestnetNestedAddress || "--") : (lastPreviewData.btcNestedAddress || "--");
  } else if (modalDefaultAddrKind === "legacy") {
    selectedAddr = test ? (lastPreviewData.btcTestnetLegacyAddress || "--") : (lastPreviewData.btcLegacyAddress || "--");
  } else {
    selectedAddr = test ? (lastPreviewData.btcTestnetAddress || "--") : (lastPreviewData.btcAddress || "--");
  }
  if (lbl) lbl.textContent = `Derived Address · ${BTC_KIND_LABELS[modalDefaultAddrKind] || "SegWit"} (${netLabel})`;
  box.style.display = "flex";
  txt.textContent = selectedAddr;
}

function updateWordCountButtons() {
  document.getElementById("btnGen12").classList.toggle("active", selectedWordCount === 12);
  document.getElementById("btnGen24").classList.toggle("active", selectedWordCount === 24);
  const grid = document.getElementById("mnemonicGrid");
  if (grid) grid.classList.toggle("cols-6", selectedWordCount >= 24);
}

function getSingleSigLocalWallets() {
  return wallets.filter(w => !w.btcIsMultisig && w.hasSecret);
}

function getSignableLocalWallets() {
  return wallets.filter(w => w.hasSecret || w.btcMultisigHasLocalSigner);
}

function updateMsPolicyUi() {
  const mInp = document.getElementById("msThresholdInput");
  const nInp = document.getElementById("msTotalInput");
  let m = parseInt(mInp ? mInp.value : "2", 10) || 2;
  let n = parseInt(nInp ? nInp.value : "3", 10) || 3;
  if (n < 2) n = 2;
  if (n > 15) n = 15;
  if (m < 1) m = 1;
  if (m > n) m = n;
  const presetKey = `${m}:${n}`;
  document.querySelectorAll("[data-ms-preset]").forEach(btn => {
    btn.classList.toggle("active", btn.getAttribute("data-ms-preset") === presetKey);
  });
  const lbl = document.getElementById("msCosignerLabel");
  if (lbl) {
    if (msKeySource === "watch") {
      lbl.textContent = `Full Output Descriptor or all ${n} cosigner pubkeys (one xpub / Zpub per line)`;
    } else {
      const need = Math.max(1, n - 1);
      lbl.textContent = `Other Cosigner PubKeys (${need} more needed, one xpub / Zpub per line, or paste full Descriptor)`;
    }
  }
}

function setMsPolicyPreset(m, n) {
  const mInp = document.getElementById("msThresholdInput");
  const nInp = document.getElementById("msTotalInput");
  if (mInp) mInp.value = String(m);
  if (nInp) nInp.value = String(n);
  updateMsPolicyUi();
  scheduleMsPreview(0);
}

function refreshMsLocalWalletSelect() {
  const sel = document.getElementById("msLocalWalletSelect");
  if (!sel) return;
  const list = getSingleSigLocalWallets();
  const prev = sel.value;
  sel.innerHTML = "";
  if (list.length === 0) {
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = "(No local single-sig wallets)";
    sel.appendChild(opt);
    return;
  }
  list.forEach(w => {
    const opt = document.createElement("option");
    opt.value = w.id;
    opt.textContent = `${w.name} (${shortAddr(isTestnet() ? w.btcTestnetAddress : w.btcAddress)})`;
    sel.appendChild(opt);
  });
  if (list.some(w => w.id === prev)) sel.value = prev;
  else if (list.some(w => w.id === activeWalletId)) sel.value = activeWalletId;
  else sel.value = list[0].id;
}

async function refreshMsLocalXpub() {
  const keyText = document.getElementById("msLocalKeyText");
  const keyLbl = document.getElementById("msLocalKeyLabel");
  if (msKeySource === "watch") {
    msLocalXpubInfo = null;
    scheduleMsPreview(0);
    return;
  }
  if (msKeySource === "reuse") {
    refreshMsLocalWalletSelect();
    const wid = document.getElementById("msLocalWalletSelect").value;
    if (!wid) {
      msLocalXpubInfo = null;
      if (keyText) keyText.textContent = "No reusable single-sig wallet found — switch to \"New Seed\" or \"Watch-Only / Import\"";
      scheduleMsPreview(0);
      return;
    }
    if (keyLbl) keyLbl.textContent = `Local Cosigner (BIP-48 · ${isTestnet() ? "Testnet" : "Mainnet"})`;
    if (keyText) keyText.textContent = "Deriving local BIP-48 extended public key…";
    try {
      const r = await call("btc.exportXpub", { walletId: wid, chain: activeChainId, testnet: isTestnet() });
      msLocalXpubInfo = r;
      if (keyText) keyText.textContent = r.keyExpr || r.xpub || "--";
    } catch (e) {
      msLocalXpubInfo = null;
      if (keyText) keyText.textContent = "Export failed: " + (e.message || e);
    }
    scheduleMsPreview(0);
    return;
  }
  if (keyLbl) keyLbl.textContent = `New Seed Cosigner (BIP-48 · ${isTestnet() ? "Testnet" : "Mainnet"})`;
  if (!currentDraftId) {
    msLocalXpubInfo = null;
    if (keyText) keyText.textContent = "Generating new mnemonic draft…";
    return;
  }
  try {
    const r = await call("btc.exportXpub", { draftId: currentDraftId, chain: activeChainId, testnet: isTestnet(), accountIndex: 0 });
    msLocalXpubInfo = r;
    if (keyText) keyText.textContent = r.keyExpr || r.xpub || "--";
  } catch (e) {
    msLocalXpubInfo = null;
    if (keyText) keyText.textContent = "Draft derivation failed: " + (e.message || e);
  }
  scheduleMsPreview(0);
}

function setMsKeySource(src) {
  msKeySource = src;
  document.querySelectorAll("[data-ms-src]").forEach(btn => {
    btn.classList.toggle("active", btn.getAttribute("data-ms-src") === src);
  });
  const localBox = document.getElementById("msLocalKeyBox");
  const localSel = document.getElementById("msLocalWalletSelect");
  const createBox = document.getElementById("createOnlyBox");
  if (localBox) localBox.style.display = src === "watch" ? "none" : "flex";
  if (localSel) localSel.style.display = src === "reuse" ? "" : "none";
  if (createBox && walletModalMode === "multisig") {
    createBox.style.display = src === "new" ? "flex" : "none";
  }
  const ackTxt = document.getElementById("backupAckText");
  if (ackTxt && walletModalMode === "multisig") {
    ackTxt.textContent = src === "new"
      ? "I have written down the new mnemonic offline and backed up the multisig Descriptor"
      : "I have backed up the full multisig Descriptor (losing it makes recovery difficult)";
  }
  updateMsPolicyUi();
  if (src === "new") {
    updateWordCountButtons();
    if (!generatedMnemonic || !currentDraftId) {
      generateNewMnemonic(selectedWordCount, false);
    } else {
      refreshMsLocalXpub();
    }
  } else {
    refreshMsLocalXpub();
  }
}

function scheduleMsPreview(delayMs) {
  clearTimeout(msPreviewTimer);
  if (delayMs <= 0) {
    previewMultisig();
    return;
  }
  msPreviewTimer = setTimeout(previewMultisig, delayMs);
}

async function previewMultisig() {
  if (walletModalMode !== "multisig") return;
  const seq = ++msPreviewSeq;
  const raw = (document.getElementById("msCosignerInput").value || "").trim();
  const statusEl = document.getElementById("msStatusLine");
  const descBox = document.getElementById("msDescPreviewBox");
  const descText = document.getElementById("msDescPreviewText");
  const deriveBox = document.getElementById("derivePreviewBox");
  const deriveLbl = document.getElementById("derivePreviewLabel");
  const deriveVal = document.getElementById("derivePreviewText");

  const setIdle = (msg, isErr) => {
    msPreviewData = null;
    if (deriveBox) deriveBox.style.display = "none";
    if (descBox) descBox.style.display = "none";
    if (statusEl) {
      statusEl.textContent = msg;
      statusEl.className = "ms-status-line" + (isErr ? " err" : "");
    }
  };

  let req = null;
  if (/^wsh\s*\(/i.test(raw)) {
    req = { descriptor: raw };
  } else {
    const m = parseInt(document.getElementById("msThresholdInput").value || "2", 10) || 2;
    const n = parseInt(document.getElementById("msTotalInput").value || "3", 10) || 3;
    if (m < 1 || n < 2 || n > 15 || m > n) {
      setIdle("Invalid quorum: must satisfy 1 ≤ M ≤ N and 2 ≤ N ≤ 15", true);
      return;
    }
    const keys = [];
    if (msKeySource !== "watch" && msLocalXpubInfo && msLocalXpubInfo.keyExpr) {
      keys.push(msLocalXpubInfo.keyExpr);
    }
    if (raw) {
      raw.split(/[\r\n,;]+/).map(s => s.trim()).filter(Boolean).forEach(k => keys.push(k));
    }
    if (keys.length < n) {
      const rem = n - keys.length;
      setIdle(`Collected ${keys.length} / ${n} cosigner pubkeys — paste ${rem} more (or paste a full Descriptor)`, false);
      return;
    }
    if (keys.length > n) {
      setIdle(`Entered ${keys.length} pubkeys, exceeding N=${n} — increase N or remove extra lines`, true);
      return;
    }
    req = { threshold: m, chain: activeChainId, testnet: isTestnet(), cosignerKeys: keys.join("\n") };
  }

  try {
    const r = await call("btc.multisigPreview", req);
    if (seq !== msPreviewSeq || walletModalMode !== "multisig") return;
    msPreviewData = r;
    if (/^wsh\s*\(/i.test(raw)) {
      document.getElementById("msThresholdInput").value = String(r.threshold);
      document.getElementById("msTotalInput").value = String(r.total);
      updateMsPolicyUi();
    }
    if (deriveLbl) deriveLbl.textContent = `Multisig Address · P2WSH ${r.threshold}-of-${r.total} (${r.isTestnet ? "Testnet" : "Mainnet"})`;
    if (deriveVal) deriveVal.textContent = r.firstAddress || "--";
    if (deriveBox) deriveBox.style.display = "flex";
    if (descText) descText.textContent = r.descriptor || "--";
    if (descBox) descBox.style.display = "flex";
    if (statusEl) {
      statusEl.textContent = `✓ Verified BIP-48 / BIP-67 / BIP-380 policy (receive & change addresses ready)`;
      statusEl.className = "ms-status-line ok";
    }
  } catch (e) {
    if (seq !== msPreviewSeq || walletModalMode !== "multisig") return;
    setIdle("✕ " + (e.message || "Multisig validation failed"), true);
  }
}

function setWalletModalMode(mode) {
  walletModalMode = mode;
  document.getElementById("tabModeCreate").classList.toggle("active", mode === "create");
  document.getElementById("tabModeMultisig").classList.toggle("active", mode === "multisig");
  document.getElementById("tabModeWatch").classList.toggle("active", mode === "watch");
  document.getElementById("tabModeImport").classList.toggle("active", mode === "import");
  const isMs = mode === "multisig";
  const isWo = mode === "watch";
  document.getElementById("addrPrefField").style.display = (isMs || isWo) ? "none" : "flex";
  document.getElementById("msPolicyField").style.display = isMs ? "flex" : "none";
  document.getElementById("multisigOnlyBox").style.display = isMs ? "flex" : "none";
  document.getElementById("watchOnlyBox").style.display = isWo ? "flex" : "none";
  document.getElementById("createOnlyBox").style.display =
    (mode === "create" || (isMs && msKeySource === "new")) ? "flex" : "none";
  document.getElementById("importOnlyBox").style.display = mode === "import" ? "flex" : "none";
  document.getElementById("passphraseFieldBox").style.display = (mode === "create" || mode === "import") ? "flex" : "none";
  document.getElementById("backupAckWrap").style.display = (mode === "create" || isMs) ? "flex" : "none";
  const ackTxt = document.getElementById("backupAckText");
  if (ackTxt && mode === "create") {
    ackTxt.textContent = "I have written down my mnemonic offline (private keys stay encrypted locally)";
  }
  document.getElementById("walletModalTitle").textContent =
    mode === "create" ? "Create BTC Wallet" : (isMs ? "Create BTC Multisig Wallet" : (isWo ? "Import BTC Watch-Only Wallet" : "Import BTC Wallet"));
  document.getElementById("btnSaveWallet").textContent =
    isMs ? "Create Multisig" : (isWo ? "Create Watch-Only" : "Save Wallet");
  if (mode === "create") {
    updateWordCountButtons();
    document.getElementById("compromisedWarnBox").style.display = "none";
    if (!generatedMnemonic) {
      generateNewMnemonic(selectedWordCount, false);
    } else {
      lastPreviewData = generatedPreviewData;
      renderModalDerivePreview();
    }
  } else if (isMs) {
    document.getElementById("compromisedWarnBox").style.display = "none";
    const defaultSrc = getSingleSigLocalWallets().length > 0 ? "reuse" : "new";
    if (msKeySource === "reuse" && getSingleSigLocalWallets().length === 0) msKeySource = defaultSrc;
    setMsKeySource(msKeySource);
  } else if (isWo) {
    document.getElementById("compromisedWarnBox").style.display = "none";
    document.getElementById("derivePreviewBox").style.display = "none";
  } else {
    lastPreviewData = null;
    previewWalletDerive();
  }
}

function openWalletModal(mode) {
  discardActiveDraft();
  selectedWordCount = 12;
  modalPreferTaproot = false;
  modalDefaultAddrKind = "segwit";
  generatedMnemonic = "";
  generatedPreviewData = null;
  lastPreviewData = null;
  msLocalXpubInfo = null;
  msPreviewData = null;
  msKeySource = getSingleSigLocalWallets().length > 0 ? "reuse" : "new";
  mnemonicRevealed = false;
  mnemonicGenSeq++;
  msPreviewSeq++;
  clearTimeout(msPreviewTimer);
  clearVerifyInputs();
  const targetMode = mode || "create";
  document.getElementById("wName").value = targetMode === "multisig"
    ? `BTC Multisig #${wallets.length + 1}`
    : (targetMode === "watch" ? `BTC Watch-Only #${wallets.length + 1}` : `BTC Wallet #${wallets.length + 1}`);
  document.getElementById("wMnemonic").value = "";
  document.getElementById("wIndex").value = "0";
  document.getElementById("wPassphrase").value = "";
  document.getElementById("watchOnlyDescInput").value = "";
  document.getElementById("wBackupAck").checked = false;
  document.getElementById("mnemonicGrid").innerHTML = "";
  document.getElementById("compromisedWarnBox").style.display = "none";
  document.getElementById("derivePreviewBox").style.display = "none";
  document.getElementById("msThresholdInput").value = "2";
  document.getElementById("msTotalInput").value = "3";
  document.getElementById("msCosignerInput").value = "";
  document.getElementById("msDescPreviewBox").style.display = "none";
  updateWordCountButtons();
  updateModalNetUi();
  updateModalAddrPrefUi();
  updateMsPolicyUi();
  openModal("walletModal");
  setWalletModalMode(targetMode);
}

async function generateNewMnemonic(words, notify, extraEntropyHex) {
  discardActiveDraft();
  selectedWordCount = (words === 24) ? 24 : 12;
  mnemonicRevealed = false;
  clearVerifyInputs();
  updateWordCountButtons();
  document.getElementById("wBackupAck").checked = false;
  const seq = ++mnemonicGenSeq;
  try {
    const pass = (document.getElementById("wPassphrase") && document.getElementById("wPassphrase").value) || "";
    const req = { words: selectedWordCount, passphrase: pass };
    if (extraEntropyHex) req.extraEntropyHex = extraEntropyHex;
    const r = await call("web3.generateMnemonic", req);
    if (seq !== mnemonicGenSeq) {
      if (r && r.draftId) call("web3.discardDraft", { draftId: r.draftId }).catch(() => {});
      return;
    }
    currentDraftId = r.draftId || "";
    currentChallengeIndices = Array.isArray(r.challengeIndices) ? r.challengeIndices.slice(0, 3) : [];
    generatedMnemonic = r.mnemonic || "";
    generatedPreviewData = r;
    renderMnemonicGrid(generatedMnemonic);
    renderChallengeInputs(currentChallengeIndices);
    if (walletModalMode === "create") {
      lastPreviewData = r;
      renderModalDerivePreview();
    } else if (walletModalMode === "multisig" && msKeySource === "new") {
      await refreshMsLocalXpub();
    }
    if (notify) {
      showToast(r.xrandomMixed
        ? `Generated new ${selectedWordCount}-word mnemonic mixed with XRandom physical entropy`
        : `Generated fresh ${selectedWordCount}-word mnemonic`);
    }
  } catch (e) {
    if (seq === mnemonicGenSeq) showToast(e.message || "Failed to generate mnemonic");
  }
}

async function previewWalletDerive() {
  const m = walletModalMode === "create"
    ? String(generatedMnemonic || "").trim()
    : document.getElementById("wMnemonic").value.trim();
  const idx = walletModalMode === "create" ? 0 : (parseInt(document.getElementById("wIndex").value || "0", 10) || 0);
  const pass = (document.getElementById("wPassphrase") && document.getElementById("wPassphrase").value) || "";
  const warn = document.getElementById("compromisedWarnBox");
  if (!m) { lastPreviewData = null; renderModalDerivePreview(); warn.style.display = "none"; return; }
  try {
    const r = await call("web3.derivePreview", { mnemonic: m, accountIndex: idx, passphrase: pass });
    warn.style.display = (walletModalMode === "import" && r.compromised) ? "block" : "none";
    lastPreviewData = r;
    renderModalDerivePreview();
  } catch (_) {
    warn.style.display = "none";
    lastPreviewData = null;
    renderModalDerivePreview();
  }
}

async function saveWallet() {
  const name = document.getElementById("wName").value.trim();
  if (!name) { showToast("Enter a wallet name"); return; }
  const btn = document.getElementById("btnSaveWallet");

  if (walletModalMode === "create") {
    if (!currentDraftId || currentChallengeIndices.length !== 3) {
      showToast("Draft session expired — regenerate mnemonic");
      return;
    }
    const errEl = document.getElementById("backupVerifyErr");
    const words = [];
    let firstInvalid = null;
    for (let i = 0; i < 3; i++) {
      const inp = document.getElementById("verifyWord" + i);
      const val = inp ? inp.value.trim() : "";
      if (!val) {
        if (inp) inp.setAttribute("aria-invalid", "true");
        if (!firstInvalid) firstInvalid = inp;
      } else if (inp) {
        inp.removeAttribute("aria-invalid");
      }
      words.push(val);
    }
    if (firstInvalid) {
      if (errEl) errEl.textContent = "Please fill in all 3 requested backup words.";
      if (typeof firstInvalid.focus === "function") firstInvalid.focus();
      return;
    }
    if (!document.getElementById("wBackupAck").checked) {
      showToast("Please confirm you have backed up the mnemonic offline");
      return;
    }
    btn.disabled = true;
    const pass = (document.getElementById("wPassphrase") && document.getElementById("wPassphrase").value) || "";
    try {
      const r = await call("web3.walletSave", {
        name,
        draftId: currentDraftId,
        accountIndex: 0,
        passphrase: pass,
        btcPreferTaproot: modalDefaultAddrKind === "taproot",
        btcDefaultAddrKind: modalDefaultAddrKind,
        verifyPos0: currentChallengeIndices[0],
        verifyWord0: words[0],
        verifyPos1: currentChallengeIndices[1],
        verifyWord1: words[1],
        verifyPos2: currentChallengeIndices[2],
        verifyWord2: words[2]
      });
      if (!r || !r.id || r.secretStored !== true) throw new Error("OS secure storage failed to save private key");
      currentDraftId = "";
      activeWalletId = r.id;
      btcAddrKind = modalDefaultAddrKind;
      btcUseTaproot = (btcAddrKind === "taproot");
      closeModal("walletModal");
      await refreshWallets();
      showToast(`BTC wallet verified & saved (${isTestnet() ? "Testnet" : "Mainnet"} · ${BTC_KIND_LABELS[btcAddrKind] || "SegWit"})`);
    } catch (e) {
      const msg = String(e.message || e);
      if (errEl) errEl.textContent = msg;
      if (e && e.code === "EBACKUP_VERIFY") {
        for (let i = 0; i < 3; i++) {
          const inp = document.getElementById("verifyWord" + i);
          if (inp) inp.setAttribute("aria-invalid", "true");
        }
      }
      showToast(msg || "Failed to save wallet");
    } finally {
      btn.disabled = false;
    }
    return;
  }

  if (walletModalMode === "multisig") {
    if (!msPreviewData || !msPreviewData.descriptor) {
      await previewMultisig();
      if (!msPreviewData || !msPreviewData.descriptor) {
        showToast("Provide and validate all cosigner pubkeys or paste a valid Descriptor first");
        return;
      }
    }
    const payload = {
      name,
      descriptor: msPreviewData.descriptor
    };
    const errEl = document.getElementById("backupVerifyErr");
    if (msKeySource === "reuse") {
      const wid = document.getElementById("msLocalWalletSelect").value;
      if (!wid) { showToast("Select a local wallet to reuse or switch key source"); return; }
      payload.localSignerWalletId = wid;
    } else if (msKeySource === "new") {
      if (!currentDraftId || currentChallengeIndices.length !== 3) {
        showToast("New mnemonic draft expired — please regenerate");
        return;
      }
      const words = [];
      let firstInvalid = null;
      for (let i = 0; i < 3; i++) {
        const inp = document.getElementById("verifyWord" + i);
        const val = inp ? inp.value.trim() : "";
        if (!val) {
          if (inp) inp.setAttribute("aria-invalid", "true");
          if (!firstInvalid) firstInvalid = inp;
        } else if (inp) {
          inp.removeAttribute("aria-invalid");
        }
        words.push(val);
      }
      if (firstInvalid) {
        if (errEl) errEl.textContent = "Please fill in all 3 requested backup words.";
        if (typeof firstInvalid.focus === "function") firstInvalid.focus();
        return;
      }
      payload.draftId = currentDraftId;
      payload.accountIndex = 0;
      payload.verifyPos0 = currentChallengeIndices[0];
      payload.verifyWord0 = words[0];
      payload.verifyPos1 = currentChallengeIndices[1];
      payload.verifyWord1 = words[1];
      payload.verifyPos2 = currentChallengeIndices[2];
      payload.verifyWord2 = words[2];
    }
    if (!document.getElementById("wBackupAck").checked) {
      showToast("Please confirm you have backed up the multisig Descriptor and mnemonic");
      return;
    }
    btn.disabled = true;
    try {
      const r = await call("btc.multisigCreate", payload);
      if (!r || !r.id) throw new Error("Failed to create BTC multisig wallet");
      currentDraftId = "";
      activeWalletId = r.id;
      btcUseTaproot = false;
      closeModal("walletModal");
      switchNetwork(r.isTestnet ? "btc-testnet" : "btc", true);
      await refreshWallets();
      renderInspector("ok", `Created P2WSH ${r.threshold}-of-${r.total} Multisig Wallet (back up Descriptor!)`, {
        fromAddress: r.btcAddress,
        rawTxEncoded: r.descriptor
      });
      showToast(`Created ${r.threshold}-of-${r.total} P2WSH multisig wallet`);
    } catch (e) {
      const msg = String(e.message || e);
      if (e && e.code === "EQUIZ") {
        if (errEl) errEl.textContent = msg;
        for (let i = 0; i < 3; i++) {
          const inp = document.getElementById("verifyWord" + i);
          if (inp) inp.setAttribute("aria-invalid", "true");
        }
      }
      showToast(msg || "Failed to create multisig wallet");
    } finally {
      btn.disabled = false;
    }
    return;
  }

  if (walletModalMode === "watch") {
    const desc = (document.getElementById("watchOnlyDescInput").value || "").trim();
    if (!desc) { showToast("Paste a BIP-380 single-sig Descriptor or xpub/ypub/zpub"); return; }
    btn.disabled = true;
    try {
      const r = await call("btc.watchOnlyCreate", {
        name,
        descriptor: desc,
        chain: activeChainId,
        testnet: isTestnet()
      });
      if (!r || !r.id) throw new Error("Failed to create Watch-Only wallet");
      activeWalletId = r.id;
      closeModal("walletModal");
      await refreshWallets();
      showToast(`Watch-Only wallet imported (zero keys · ${shortAddr(r.btcAddress)})`);
    } catch (e) {
      showToast(e.message || "Failed to import Watch-Only wallet");
    } finally {
      btn.disabled = false;
    }
    return;
  }

  const mnemonic = document.getElementById("wMnemonic").value.trim();
  const idx = parseInt(document.getElementById("wIndex").value || "0", 10) || 0;
  const pass = (document.getElementById("wPassphrase") && document.getElementById("wPassphrase").value) || "";
  if (!mnemonic) { showToast("Enter a BIP-39 mnemonic or private key"); return; }
  btn.disabled = true;
  try {
    const r = await call("web3.walletSave", {
      name,
      mnemonic,
      accountIndex: idx,
      passphrase: pass,
      btcPreferTaproot: modalDefaultAddrKind === "taproot",
      btcDefaultAddrKind: modalDefaultAddrKind
    });
    if (!r || !r.id || r.secretStored !== true) throw new Error("OS secure storage failed to save private key");
    activeWalletId = r.id;
    btcAddrKind = modalDefaultAddrKind;
    btcUseTaproot = (btcAddrKind === "taproot");
    closeModal("walletModal");
    await refreshWallets();
    showToast(`BTC wallet saved (${isTestnet() ? "Testnet" : "Mainnet"} · ${BTC_KIND_LABELS[btcAddrKind] || "SegWit"})`);
  } catch (e) {
    showToast(e.message || "Failed to save wallet");
  } finally {
    btn.disabled = false;
  }
}

