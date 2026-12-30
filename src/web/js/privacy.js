// MuSig2, CoinJoin, PayJoin (BIP-78/77), Stonewall & Silent Payments (BIP-352)
// ---- Taproot MuSig2 (BIP-327) 2-Round Collaborative Signing ----

function collectMuSigAllPubKeys() {
  const list = [];
  if (muSigMyPubHex) list.push(muSigMyPubHex);
  const peers = document.getElementById("muSigPeerPubs").value.trim();
  if (peers) peers.split(/[\r\n,;]+/).map(s => s.trim()).filter(Boolean).forEach(k => {
    if (!list.includes(k)) list.push(k);
  });
  return list.join("\n");
}

function collectMuSigTxParams() {
  return {
    prevTxid: document.getElementById("muSigPrevTxid").value.trim(),
    prevVout: document.getElementById("muSigPrevVout").value.trim() || "0",
    prevValueSats: document.getElementById("muSigPrevSats").value.trim(),
    toAddress: document.getElementById("muSigToAddr").value.trim(),
    amountSats: document.getElementById("muSigSendSats").value.trim(),
    msgText: document.getElementById("muSigMsgText").value.trim()
  };
}

async function muSigFetchMyPub() {
  const w = getActiveWallet();
  if (!w || w.btcIsMultisig) { showToast("Select a single-sig BTC wallet first"); return; }
  try {
    const r = await call("btc.musig2KeyAgg", { walletId: w.id, chain: activeChainId, testnet: isTestnet(), includeSelf: true, peerPubKeys: "" });
    muSigMyPubHex = r.myPubKeyHex || "";
    document.getElementById("muSigMyPubVal").textContent = muSigMyPubHex || "--";
    document.getElementById("muSigMyPubBox").style.display = "flex";
    showToast("Derived local BIP-86 33B compressed pubkey");
  } catch (e) {
    showToast(e.message || "Failed to derive pubkey");
  }
}

async function muSigDoKeyAgg() {
  const w = getActiveWallet();
  if (!w || w.btcIsMultisig) { showToast("Select a single-sig BTC wallet first"); return; }
  try {
    const r = await call("btc.musig2KeyAgg", {
      walletId: w.id,
      chain: activeChainId,
      testnet: isTestnet(),
      includeSelf: true,
      peerPubKeys: document.getElementById("muSigPeerPubs").value.trim()
    });
    muSigMyPubHex = r.myPubKeyHex || muSigMyPubHex;
    document.getElementById("muSigMyPubVal").textContent = muSigMyPubHex || "--";
    document.getElementById("muSigMyPubBox").style.display = "flex";
    if (!r.aggregated) { showToast("Paste at least 1 other cosigner's 66-char compressed pubkey"); return; }
    muSigSortedPubs = r.sortedPubKeys || [];
    document.getElementById("muSigAggAddrVal").textContent = `✓ ${r.signerCount}-of-${r.signerCount} Private Address: ${r.taprootAddress}`;
    showToast("MuSig2 KeyAgg succeeded");
  } catch (e) {
    showToast(e.message || "MuSig2 KeyAgg failed");
  }
}

async function muSigDoNonceGen() {
  const w = getActiveWallet();
  if (!w || w.btcIsMultisig) { showToast("Select a single-sig BTC wallet first"); return; }
  const allPubs = muSigSortedPubs.length >= 2 ? muSigSortedPubs.join("\n") : collectMuSigAllPubKeys();
  try {
    const r = await call("btc.musig2NonceGen", Object.assign({
      walletId: w.id,
      chain: activeChainId,
      testnet: isTestnet(),
      allPubKeys: allPubs
    }, collectMuSigTxParams()));
    muSigSessionId = r.sessionId || "";
    document.getElementById("muSigSessionLbl").textContent = `Round-1 Public Nonce (session ${shortAddr(muSigSessionId)} · single-use lock active)`;
    document.getElementById("muSigMyNonceVal").textContent = r.pubNonceHex || "--";
    document.getElementById("muSigMyNonceBox").style.display = "flex";
    const allN = document.getElementById("muSigAllNonces");
    if (allN && !allN.value.includes(r.pubNonceHex)) {
      allN.value = (allN.value.trim() ? allN.value.trim() + "\n" : "") + r.pubNonceHex;
    }
    showToast("Generated one-time public nonce — exchange with all cosigners");
  } catch (e) {
    showToast(e.message || "Failed to generate nonce");
  }
}

async function muSigDoPartialSign() {
  const w = getActiveWallet();
  if (!w || !muSigSessionId) { showToast("Generate your local one-time nonce in Step 2 first"); return; }
  const allPubs = muSigSortedPubs.length >= 2 ? muSigSortedPubs.join("\n") : collectMuSigAllPubKeys();
  try {
    const r = await call("btc.musig2PartialSign", Object.assign({
      walletId: w.id,
      sessionId: muSigSessionId,
      chain: activeChainId,
      testnet: isTestnet(),
      allPubKeys: allPubs,
      allPubNonces: document.getElementById("muSigAllNonces").value.trim()
    }, collectMuSigTxParams()));
    muSigLastPsig = r.partialSigHex || "";
    muSigSessionId = "";
    const cpBtn = document.getElementById("btnCopyMuSigPsig");
    if (cpBtn) cpBtn.style.display = "inline-flex";
    const allP = document.getElementById("muSigAllPsigs");
    if (allP && !allP.value.includes(muSigLastPsig)) {
      allP.value = (allP.value.trim() ? allP.value.trim() + "\n" : "") + muSigLastPsig;
    }
    showToast("Partial signature created (local secret nonce wiped)");
  } catch (e) {
    showToast(e.message || "Partial signing failed");
  }
}

async function muSigDoAggregate() {
  const allPubs = muSigSortedPubs.length >= 2 ? muSigSortedPubs.join("\n") : collectMuSigAllPubKeys();
  try {
    const r = await call("btc.musig2Aggregate", Object.assign({
      chain: activeChainId,
      testnet: isTestnet(),
      allPubKeys: allPubs,
      allPubNonces: document.getElementById("muSigAllNonces").value.trim(),
      allPartialSigs: document.getElementById("muSigAllPsigs").value.trim()
    }, collectMuSigTxParams()));
    if (r.decoded && r.rawTxHex) {
      openTxInspector({
        mode: "pre",
        decoded: r.decoded,
        rawTxHex: r.rawTxHex,
        feeSats: r.feeSats,
        vsize: r.vsize,
        txid: r.txid,
        chain: activeChainId,
        allowBroadcast: true
      });
    } else {
      renderInspector("ok", "MuSig2 64B Schnorr aggregation & local verification passed", r);
    }
    showToast("✓ BIP-327 Schnorr signature aggregated & verified");
  } catch (e) {
    showToast(e.message || "Failed to aggregate Schnorr signature");
  }
}

// ---- Collaborative CoinJoin (BIP-69 + BIP-174 PSBT) ----

function cjAddMyUtxo() {
  const addr = getActiveAddress();
  const picked = utxos.filter(u => selectedUtxoKeys.has(`${u.txid}:${u.vout}`))[0] || utxos.find(u => !u.frozen);
  if (!picked || !addr) {
    showToast("Refresh UTXOs on your active SegWit (bc1q) address first");
    return;
  }
  const line = `${picked.txid}|${picked.vout}|${picked.valueSats}|${addr}|${addr}|${addr}`;
  const ta = document.getElementById("cjParticipantsInput");
  ta.value = (ta.value.trim() ? ta.value.trim() + "\n" : "") + line;
  showToast("Added local UTXO (replace column 5 with a fresh unused receive address)");
}

async function cjDoCreate() {
  try {
    const r = await call("btc.coinjoinCreate", {
      chain: activeChainId,
      testnet: isTestnet(),
      equalDenomSats: document.getElementById("cjEqualSats").value.trim(),
      feeRateSatVb: document.getElementById("cjFeeRate").value.trim() || "2",
      participantsSpec: document.getElementById("cjParticipantsInput").value.trim()
    });
    document.getElementById("psbtBase64Input").value = r.psbtBase64 || "";
    setCoopMode("psbt");
    renderPsbtAudit(r);
    showToast("Built BIP-69 sorted CoinJoin PSBT — each participant can now sign and combine");
  } catch (e) {
    showToast(e.message || "Failed to build CoinJoin PSBT");
  }
}

async function cjDoSignMine() {
  const w = getActiveWallet();
  const b64 = document.getElementById("psbtBase64Input").value.trim();
  if (!w || w.btcIsMultisig) { showToast("Select a single-sig BTC wallet"); return; }
  if (!b64) { showToast("Build or paste a CoinJoin PSBT on the PSBT tab first"); return; }
  try {
    const r = await call("btc.coinjoinSign", { walletId: w.id, psbtBase64: b64, chain: activeChainId, testnet: isTestnet() });
    document.getElementById("psbtBase64Input").value = r.psbtBase64 || "";
    setCoopMode("psbt");
    renderPsbtAudit(r);
    showToast(`Signed local CoinJoin input(s) (added ${r.addedSigs} signature(s))`);
  } catch (e) {
    showToast(e.message || "Failed to sign CoinJoin input");
  }
}

async function checkReceipt(txid, chainOverride) {
  if (!txid) { showToast("Enter a BTC TxID"); return; }
  const targetChain = chainOverride || activeChainId;
  try {
    const res = await call("web3.receipt", {
      chain: targetChain,
      rpcUrl: targetChain === activeChainId ? document.getElementById("txRpc").value.trim() : "",
      txid
    });
    renderInspector(res.statusText === "CONFIRMED" ? "ok" : "warn", `Status: ${res.statusText}`, res);
    await refreshHistory();
  } catch (e) {
    renderInspector("err", "Failed to query BTC confirmation status", { error: String(e.message || e) });
  }
}

async function parsePayJoinUriInput() {
  const uri = document.getElementById("pjUriInput").value.trim();
  if (!uri) { showToast("Paste a BIP-78 PayJoin URI (bitcoin:...?pj=...) first"); return; }
  try {
    const r = await call("btc.payjoinParse", { uri });
    if (r && r.ok) {
      lastPjUri = uri;
      document.getElementById("pjPreviewBox").style.display = "block";
      const verTag = r.version === 2 ? `BIP-77 v2 (OHTTP: ${r.ohttpRelayUrl || "--"})` : `BIP-78 v1 (${r.pjEndpoint})`;
      document.getElementById("pjPreviewMeta").textContent =
        `${verTag} | To: ${r.address.slice(0, 16)}… | Amount: ${r.hasAmount ? r.amountSats + " sats" : "Any"}`;
      document.getElementById("pjPreviewVal").textContent = uri;
      showToast(r.version === 2 ? "Parsed BIP-77 Async PayJoin v2 (OHTTP) URI" : "Parsed BIP-78 PayJoin URI");
    }
  } catch (e) {
    showToast(e.message || "Failed to parse PayJoin URI");
  }
}

async function buildMyPayJoinUri() {
  const w = getActiveWallet();
  const addr = getActiveAddress(w);
  const ep = document.getElementById("pjEndpointBuildInput").value.trim();
  const amt = document.getElementById("pjAmountBuildInput").value.trim();
  if (!addr || !ep) { showToast("Select a wallet and enter an https:// or .onion PayJoin endpoint"); return; }
  try {
    const r = await call("btc.payjoinBuildUri", { address: addr, pjEndpoint: ep, amountSats: amt || "0", allowOutputSubstitution: true });
    if (r && r.ok && r.uri) {
      lastPjUri = r.uri;
      document.getElementById("pjUriInput").value = r.uri;
      document.getElementById("pjPreviewBox").style.display = "block";
      document.getElementById("pjPreviewMeta").textContent = "Generated BIP-78 PayJoin Receive URI";
      document.getElementById("pjPreviewVal").textContent = r.uri;
      showToast("Generated standard BIP-78 PayJoin URI");
    }
  } catch (e) {
    showToast(e.message || "Failed to build PayJoin URI");
  }
}

async function runPayJoinSend() {
  const w = getActiveWallet();
  const uri = document.getElementById("pjUriInput").value.trim();
  const psbtBase64 = (document.getElementById("psbtBase64Input") ? document.getElementById("psbtBase64Input").value.trim() : "");
  if (!uri) { showToast("Enter a BIP-78 PayJoin URI first"); return; }
  if (!psbtBase64) { showToast("Prepare or paste your signed Fallback PSBT on the PSBT / Multisig tab first"); return; }
  const broadcast = Boolean(document.getElementById("chkPjBroadcast") && document.getElementById("chkPjBroadcast").checked);
  const rpcUrl = document.getElementById("txRpc").value.trim();
  let changeAddr = "";
  try {
    // 1. Inspect Fallback PSBT to extract the true change address; never blindly substitute active receive address
    try {
      const insp = await call("btc.psbtInspect", {
        psbtBase64,
        walletId: w ? w.id : "",
        chain: activeChainId,
        testnet: isTestnet()
      });
      if (insp && Array.isArray(insp.outputs)) {
        const ownChg = insp.outputs.find(o => o && o.isOwnChange && o.address);
        if (ownChg) changeAddr = ownChg.address;
      }
    } catch (_) {
      // Backend still auto-identifies the real change output from wallet descriptors
    }

    const basePayload = {
      walletId: w ? w.id : "",
      uri,
      psbtBase64,
      changeAddress: changeAddr,
      feeRateSatVb: String(getEffectiveFeeRateSatVb() || 2),
      maxAdditionalFeeSats: "5000",
      broadcast,
      chain: activeChainId,
      testnet: isTestnet(),
      rpcUrl
    };

    // 2. Phase 1 (confirmed: false): submit Fallback PSBT & run BIP-78 anti-theft checks; preview only without signing/broadcasting
    showToast("Submitting Fallback PSBT to PayJoin endpoint & running BIP-78 security checks…");
    const preview = await call("btc.payjoinSend", Object.assign({}, basePayload, { confirmed: false }));
    if (!preview || !preview.ok) return;

    const ok = await askActionConfirm(
      broadcast ? "Confirm BIP-78 PayJoin Re-Sign & Broadcast" : "Confirm BIP-78 PayJoin Sender Re-Sign",
      [
        { label: "PayJoin Endpoint", value: preview.endpoint || uri },
        { label: "Inputs Change", value: `${preview.origInputCount || 0} → ${preview.proposalInputCount || 0} (receiver added +${preview.addedReceiverInputs || 0} input(s), +${preview.receiverAddedSats || "0"} sats)` },
        { label: "Outputs Change", value: `${preview.origOutputCount || 0} → ${preview.proposalOutputCount || 0}` },
        { label: "Fee Delta", value: `+${preview.feeDeltaSats || 0} sats`, highlight: Number(preview.feeDeltaSats || 0) > 0 },
        { label: "Sender Change Delta", value: `${preview.senderChangeDeltaSats || 0} sats`, highlight: Number(preview.senderChangeDeltaSats || 0) < 0 },
        { label: "Verified Change Addr", value: changeAddr || "(Auto-detected from wallet descriptor / No change)" },
        { label: "Broadcast After Re-Sign", value: broadcast ? "Yes (broadcast immediately to BTC node)" : "No (output re-signed PSBT / RawTx only)", highlight: broadcast }
      ],
      broadcast ? "Re-Sign & Broadcast" : "Confirm Re-Sign",
      broadcast
    );
    if (!ok) {
      renderInspector("warn", "PayJoin re-sign cancelled by user (verified proposal kept for audit)", preview);
      showToast("Cancelled PayJoin re-sign and broadcast");
      return;
    }

    // 3. Phase 2 (confirmed: true): re-sign only original sender inputs on the confirmed proposalPsbtBase64
    const r = await call("btc.payjoinSend", Object.assign({}, basePayload, {
      confirmed: true,
      proposalPsbtBase64: preview.proposalPsbtBase64 || ""
    }));
    if (r && r.ok) {
      if (r.signedPsbtBase64 && document.getElementById("psbtBase64Input")) {
        document.getElementById("psbtBase64Input").value = r.signedPsbtBase64;
      }
      renderInspector("ok", r.message || "BIP-78 PayJoin passed all security checks", r);
      showToast(r.message || "BIP-78 PayJoin completed");
    }
  } catch (e) {
    showToast(e.message || "PayJoin exchange or security check failed");
  }
}

async function runPayJoinReceiveProposal() {
  const w = getActiveWallet();
  if (!w || w.btcIsWatchOnly || w.btcIsMultisig || w.btcIsMiniscript) {
    showToast("Generating a receiver PayJoin Proposal requires a local single-sig HD wallet");
    return;
  }
  const psbtBase64 = (document.getElementById("psbtBase64Input") ? document.getElementById("psbtBase64Input").value.trim() : "");
  if (!psbtBase64) { showToast("Paste the sender's Fallback PSBT on the PSBT / Multisig tab first"); return; }
  const avail = (utxos || []).find(u => !u.frozen);
  if (!avail) { showToast("No unfrozen UTXOs available to contribute — refresh balance first"); return; }
  try {
    const r = await call("btc.payjoinReceiveProposal", {
      walletId: w.id,
      psbtBase64,
      txid: avail.txid,
      vout: Number(avail.vout) || 0,
      valueSats: String(avail.valueSats || "0"),
      spendKind: btcAddrKind,
      branch: Number(avail.branch) || 0,
      index: Number(avail.index) || 0,
      feeRateSatVb: String(getEffectiveFeeRateSatVb() || 2),
      chain: activeChainId,
      testnet: isTestnet()
    });
    if (r && r.ok && r.proposalPsbtBase64) {
      if (document.getElementById("psbtBase64Input")) {
        document.getElementById("psbtBase64Input").value = r.proposalPsbtBase64;
      }
      renderInspector("ok", `Generated BIP-78 Receiver Proposal PSBT (contributed ${r.injectedValueSats} sats)`, r);
      showToast("Receiver PayJoin Proposal PSBT loaded into PSBT editor");
    }
  } catch (e) {
    showToast(e.message || "Failed to construct receiver PayJoin Proposal");
  }
}

async function runStonewallBuild() {
  const w = getActiveWallet();
  if (!w || w.btcIsWatchOnly || w.btcIsMultisig || w.btcIsMiniscript) {
    showToast("Stonewall simulated CoinJoin requires a local single-sig HD wallet");
    return;
  }
  const toAddress = document.getElementById("txTo").value.trim();
  const rawAmt = document.getElementById("txAmount").value.trim();
  if (!toAddress || !/^\d+(\.\d{0,8})?$/.test(rawAmt)) {
    showToast("Enter a valid recipient address and BTC amount (up to 8 decimals) above first");
    return;
  }
  const amtParts = rawAmt.split(".");
  const amountSatsBig = BigInt(amtParts[0] || "0") * 100000000n + BigInt((amtParts[1] || "").padEnd(8, "0").slice(0, 8));
  if (amountSatsBig < 546n) {
    showToast("Amount must be at least 546 satoshis (0.00000546 BTC)");
    return;
  }
  const feeRateSatVb = Number(getEffectiveFeeRateSatVb()) || 0;
  try {
    showToast("Building Stonewall simulated CoinJoin (2 equal outputs + 2 change + entropy)…");
    const r = await call("btc.stonewallBuild", {
      walletId: w.id,
      toAddress,
      amountSats: amountSatsBig.toString(),
      feeRateSatVb: String(feeRateSatVb),
      chain: activeChainId,
      testnet: isTestnet(),
      addrKind: btcAddrKind,
      btcTaproot: btcUseTaproot,
      rpcUrl: document.getElementById("txRpc").value.trim(),
      allowSelfSigned: Boolean(document.getElementById("chkAllowSelfSigned").checked),
      broadcast: false
    });
    const sw = r && r.stonewall;
    const ent = sw ? (Number(sw.entropyMilliBits || 0) / 1000).toFixed(3) : "0.000";
    openTxInspector({
      mode: "signed",
      decoded: r.decoded,
      rawTxHex: r.rawTxHex || r.rawHex || (r.decoded && r.decoded.rawHex) || "",
      txid: r.txid || (r.decoded && r.decoded.txid) || "",
      vsize: r.vsize,
      feeSats: r.feeSats,
      totalInSats: r.totalInSats,
      totalOutSats: r.totalOutSats,
      chain: activeChainId,
      allowBroadcast: true
    });
    showToast(`Stonewall ready! Boltzmann entropy: ${ent} bits — review and broadcast in Inspector`);
  } catch (e) {
    showToast(e.message || "Failed to build Stonewall transaction");
  }
}

async function loadMySilentPayment() {
  const w = getActiveWallet();
  if (!w) { showToast("Select a local HD wallet first"); return; }
  try {
    const r = await call("btc.silentPaymentInfo", { walletId: w.id, chain: activeChainId, testnet: isTestnet() });
    if (r && r.ok && r.spAddress) {
      lastSpAddress = r.spAddress;
      document.getElementById("spMyPath").textContent = r.path || "m/352'/0'/0'/{0',1'}/0";
      document.getElementById("spMyAddress").textContent = r.spAddress;
      document.getElementById("spMyInfoBox").style.display = "flex";
      showToast("Derived BIP-352 Silent Payment code (sp1q...)");
    }
  } catch (e) {
    showToast(e.message || "Failed to derive Silent Payment address");
  }
}

async function deriveSilentPaymentOut() {
  const w = getActiveWallet();
  if (!w) { showToast("Select a local hot wallet first"); return; }
  const recipientSpAddr = document.getElementById("spTargetAddrInput").value.trim();
  if (!recipientSpAddr) { showToast("Paste recipient sp1q... or tsp1q... Silent Payment code"); return; }
  let utxoTxid = document.getElementById("spInputTxid").value.trim();
  let utxoVout = parseInt(document.getElementById("spInputVout").value.trim() || "0", 10) || 0;
  let branch = activeBtcBranch;
  let slotIndex = activeBtcSlotIndex;
  if (!utxoTxid && utxos.length > 0) {
    utxoTxid = utxos[0].txid;
    utxoVout = Number(utxos[0].vout) || 0;
    branch = Number(utxos[0].branch) || 0;
    slotIndex = Number(utxos[0].index) || 0;
    document.getElementById("spInputTxid").value = utxoTxid;
    document.getElementById("spInputVout").value = String(utxoVout);
  }
  if (!utxoTxid) { showToast("Enter input UTXO TxID, or click Refresh above to sync UTXOs"); return; }
  try {
    const r = await call("btc.silentPaymentDeriveOut", {
      walletId: w.id,
      recipientSpAddr,
      utxoTxid,
      utxoVout,
      branch,
      slotIndex,
      addrKind: btcAddrKind,
      btcTaproot: btcUseTaproot,
      outputK: 0,
      chain: activeChainId,
      testnet: isTestnet()
    });
    if (r && r.ok && r.taprootAddress) {
      lastSpDerivedAddr = r.taprootAddress;
      document.getElementById("spDerivedTaprootAddr").textContent = r.taprootAddress;
      document.getElementById("spDerivedOutBox").style.display = "flex";
      showToast("Derived unique one-time Taproot output address for Silent Payment recipient");
    }
  } catch (e) {
    showToast(e.message || "Failed to derive BIP-352 one-time address");
  }
}

