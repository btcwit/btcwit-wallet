// Offline ISO/IEC 18004 QR SVG renderer, Tx flow diagram, BBQr/BC-UR camera/image decode & SeedQR
// ---- Offline QR SVG Engine (ISO/IEC 18004 ECC-L v1..v15), Flow Diagram & Pro Tools ----

const QR_GF_EXP = new Uint8Array(512);
const QR_GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    QR_GF_EXP[i] = x;
    QR_GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) QR_GF_EXP[i] = QR_GF_EXP[i - 255];
})();

function qrGfMul(a, b) {
  return (a === 0 || b === 0) ? 0 : QR_GF_EXP[QR_GF_LOG[a] + QR_GF_LOG[b]];
}

function qrRsPoly(ecLen) {
  let p = [1];
  for (let i = 0; i < ecLen; i++) {
    const next = new Array(p.length + 1).fill(0);
    const factor = QR_GF_EXP[i];
    for (let j = 0; j < p.length; j++) {
      next[j] ^= p[j];
      next[j + 1] ^= qrGfMul(p[j], factor);
    }
    p = next;
  }
  return p;
}

function qrRsEncode(data, ecLen) {
  const gen = qrRsPoly(ecLen);
  const res = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i++) {
    const f = data[i] ^ res[0];
    for (let j = 0; j < ecLen - 1; j++) res[j] = res[j + 1];
    res[ecLen - 1] = 0;
    if (f !== 0) {
      for (let j = 0; j < ecLen; j++) res[j] ^= qrGfMul(gen[j + 1], f);
    }
  }
  return res;
}

const QR_SPEC_L = [
  null,
  { cap: 19, ec: 7, b1: 1, k1: 19, b2: 0, k2: 0, align: [] },
  { cap: 34, ec: 10, b1: 1, k1: 34, b2: 0, k2: 0, align: [6, 18] },
  { cap: 55, ec: 15, b1: 1, k1: 55, b2: 0, k2: 0, align: [6, 22] },
  { cap: 80, ec: 20, b1: 1, k1: 80, b2: 0, k2: 0, align: [6, 26] },
  { cap: 108, ec: 26, b1: 1, k1: 108, b2: 0, k2: 0, align: [6, 30] },
  { cap: 136, ec: 18, b1: 2, k1: 68, b2: 0, k2: 0, align: [6, 34] },
  { cap: 156, ec: 20, b1: 2, k1: 78, b2: 0, k2: 0, align: [6, 22, 38] },
  { cap: 194, ec: 24, b1: 2, k1: 97, b2: 0, k2: 0, align: [6, 24, 42] },
  { cap: 232, ec: 30, b1: 2, k1: 116, b2: 0, k2: 0, align: [6, 26, 46] },
  { cap: 274, ec: 18, b1: 2, k1: 68, b2: 2, k2: 69, align: [6, 28, 50] },
  { cap: 324, ec: 20, b1: 4, k1: 81, b2: 0, k2: 0, align: [6, 30, 54] },
  { cap: 370, ec: 24, b1: 2, k1: 92, b2: 2, k2: 93, align: [6, 32, 58] },
  { cap: 428, ec: 26, b1: 4, k1: 107, b2: 0, k2: 0, align: [6, 34, 62] },
  { cap: 461, ec: 30, b1: 3, k1: 115, b2: 1, k2: 116, align: [6, 26, 46, 66] },
  { cap: 523, ec: 22, b1: 5, k1: 87, b2: 1, k2: 88, align: [6, 26, 48, 70] }
];

function qrVersionInfoBits(ver) {
  let d = ver << 12;
  for (let i = 17; i >= 12; i--) {
    if ((d >>> i) & 1) d ^= 0x1f25 << (i - 12);
  }
  return (ver << 12) | d;
}

function renderQrSvg(text, rawBytesOverride) {
  const bytes = (rawBytesOverride instanceof Uint8Array) ? rawBytesOverride : new TextEncoder().encode(String(text || ""));
  let ver = 0;
  for (let v = 1; v < QR_SPEC_L.length; v++) {
    const hdrBits = 4 + (v >= 10 ? 16 : 8);
    if (hdrBits + bytes.length * 8 <= QR_SPEC_L[v].cap * 8) { ver = v; break; }
  }
  if (!ver) {
    return '<div style="color:#475569;font-size:12px;text-align:center;padding:18px;">Payload exceeds single-frame QR capacity — use animated BBQr export</div>';
  }
  const spec = QR_SPEC_L[ver];
  const bits = [];
  const pushBits = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, ver >= 10 ? 16 : 8);
  for (let i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);
  const maxBits = spec.cap * 8;
  for (let i = 0; i < 4 && bits.length < maxBits; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);
  const dataCW = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let k = 0; k < 8; k++) b = (b << 1) | bits[i + k];
    dataCW.push(b);
  }
  let padToggle = 0;
  while (dataCW.length < spec.cap) {
    dataCW.push(padToggle ? 0x11 : 0xec);
    padToggle ^= 1;
  }

  const dBlocks = [];
  const eBlocks = [];
  let off = 0;
  for (let i = 0; i < spec.b1; i++) {
    const blk = dataCW.slice(off, off + spec.k1);
    off += spec.k1;
    dBlocks.push(blk);
    eBlocks.push(qrRsEncode(blk, spec.ec));
  }
  for (let i = 0; i < spec.b2; i++) {
    const blk = dataCW.slice(off, off + spec.k2);
    off += spec.k2;
    dBlocks.push(blk);
    eBlocks.push(qrRsEncode(blk, spec.ec));
  }
  const codewords = [];
  const maxK = Math.max(spec.k1, spec.k2);
  for (let i = 0; i < maxK; i++) {
    for (let b = 0; b < dBlocks.length; b++) if (i < dBlocks[b].length) codewords.push(dBlocks[b][i]);
  }
  for (let i = 0; i < spec.ec; i++) {
    for (let b = 0; b < eBlocks.length; b++) codewords.push(eBlocks[b][i]);
  }

  const N = 17 + 4 * ver;
  const mat = Array.from({ length: N }, () => new Int8Array(N).fill(-1));
  const isFunc = Array.from({ length: N }, () => new Uint8Array(N));
  const setFunc = (r, c, v) => {
    if (r >= 0 && r < N && c >= 0 && c < N) { mat[r][c] = v ? 1 : 0; isFunc[r][c] = 1; }
  };
  const drawFinder = (r0, c0) => {
    for (let r = -1; r <= 7; r++) {
      for (let c = -1; c <= 7; c++) {
        const inside = r >= 0 && r <= 6 && c >= 0 && c <= 6;
        const dark = inside && (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4));
        setFunc(r0 + r, c0 + c, dark);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, N - 7);
  drawFinder(N - 7, 0);
  for (let i = 8; i < N - 8; i++) {
    setFunc(6, i, (i % 2) === 0);
    setFunc(i, 6, (i % 2) === 0);
  }
  setFunc(N - 8, 8, 1);
  for (let i = 0; i < spec.align.length; i++) {
    for (let j = 0; j < spec.align.length; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === spec.align.length - 1) ||
          (i === spec.align.length - 1 && j === 0)) continue;
      const r0 = spec.align[i], c0 = spec.align[j];
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          setFunc(r0 + dr, c0 + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
        }
      }
    }
  }
  // Format info (ECC L + Mask 0 = 0x77C4, MSB=bit14 .. LSB=bit0)
  const fmt = 0x77c4;
  for (let i = 0; i <= 5; i++) setFunc(8, i, (fmt >>> (14 - i)) & 1);
  setFunc(8, 7, (fmt >>> 8) & 1);
  setFunc(8, 8, (fmt >>> 7) & 1);
  setFunc(7, 8, (fmt >>> 6) & 1);
  for (let i = 0; i < 6; i++) setFunc(5 - i, 8, (fmt >>> (5 - i)) & 1);
  for (let i = 0; i < 7; i++) setFunc(N - 1 - i, 8, (fmt >>> (14 - i)) & 1);
  for (let i = 0; i < 8; i++) setFunc(8, N - 8 + i, (fmt >>> (7 - i)) & 1);
  if (ver >= 7) {
    const vb = qrVersionInfoBits(ver);
    for (let i = 0; i < 18; i++) {
      const bit = (vb >>> i) & 1;
      const a = Math.floor(i / 3), b = (i % 3) + N - 11;
      setFunc(a, b, bit);
      setFunc(b, a, bit);
    }
  }
  // Place data bits with Mask 0 ((r + c) % 2 === 0)
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  for (let right = N - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const upward = (((N - 1 - right) >> 1) & 1) === 0;
    for (let step = 0; step < N; step++) {
      const r = upward ? (N - 1 - step) : step;
      for (let dx = 0; dx < 2; dx++) {
        const c = right - dx;
        if (isFunc[r][c]) continue;
        let bit = 0;
        if (bitIdx < totalBits) {
          bit = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        if (((r + c) & 1) === 0) bit ^= 1;
        mat[r][c] = bit;
      }
    }
  }
  const q = 4;
  const full = N + q * 2;
  const paths = [];
  for (let r = 0; r < N; r++) {
    for (let c = 0; c < N; c++) {
      if (mat[r][c] === 1) paths.push(`M${c + q},${r + q}h1v1h-1z`);
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${full} ${full}"><rect width="${full}" height="${full}" fill="#ffffff"/><path d="${paths.join("")}" fill="#0f172a"/></svg>`;
}

// Sparrow-style SVG transaction flow diagram (Inputs → Center Tx Box → Outputs + Fee)
function renderTxFlowSvg(d, detail, st) {
  const wrap = document.getElementById("txiFlowDiagram");
  const sumEl = document.getElementById("txiFlowSummary");
  if (!wrap) return;
  const ins = Array.isArray(d.inputs) ? d.inputs : [];
  const prevs = (detail && Array.isArray(detail.inputPrevs)) ? detail.inputPrevs : [];
  const outs = Array.isArray(d.outputs) ? d.outputs : [];
  const feeSats = Number(detail ? detail.feeSats : (st && st.feeSats) || 0) || 0;
  const vsize = Number((detail && detail.vsize) || d.vsize || (st && st.vsize) || 0) || 0;
  const rate = vsize > 0 && feeSats > 0 ? Math.ceil(feeSats / vsize) : 0;
  if (sumEl) sumEl.textContent = `${ins.length} in → ${outs.length} out${feeSats > 0 ? ` + ${feeSats} sats fee (${rate} sat/vB)` : ""}`;

  const leftItems = ins.slice(0, 6).map((inp, i) => {
    const pv = prevs[i];
    const amt = pv && pv.valueSats ? `${satsToBtcText(pv.valueSats)} BTC` : (inp.detectedType || "UTXO");
    const sub = inp.isCoinbase ? "Coinbase" : `${shortAddr(inp.prevTxid)}:${inp.prevVout}`;
    return { title: `#${i} ${amt}`, sub, color: "#f7931a" };
  });
  if (ins.length > 6) leftItems.push({ title: `+ ${ins.length - 6} more input(s)`, sub: "...", color: "#94a3b8" });

  const rightItems = outs.slice(0, 6).map((o, i) => {
    const isMeta = o.scriptType === "OP_RETURN" || o.scriptType === "P2A";
    const color = o.isRunesRunestone ? "#a855f7" : (isMeta ? "#38bdf8" : "#10b981");
    return { title: `#${i} ${o.btc} BTC`, sub: o.scriptType === "OP_RETURN" ? "OP_RETURN Data" : shortAddr(o.address || o.scriptType), color };
  });
  if (outs.length > 6) rightItems.push({ title: `+ ${outs.length - 6} more output(s)`, sub: "...", color: "#94a3b8" });
  if (feeSats > 0) rightItems.push({ title: `Fee ${feeSats} sats`, sub: `${rate} sat/vB · ${vsize} vB`, color: "#f59e0b" });

  const rows = Math.max(leftItems.length, rightItems.length, 1);
  const rowH = 38;
  const H = Math.max(92, rows * rowH + 16);
  const W = 820;
  const midX = 335, midW = 150, midH = 52, midY = (H - midH) / 2;
  const parts = [`<svg class="txi-flow-svg" viewBox="0 0 ${W} ${H}" xmlns="http://www.w3.org/2000/svg">`];

  const drawNode = (x, y, w, h, title, sub, stroke) => {
    parts.push(`<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="7" fill="rgba(30,41,59,0.55)" stroke="${stroke}" stroke-width="1.2"/>`);
    parts.push(`<text x="${x + 9}" y="${y + 13}" fill="#f8fafc" font-size="11" font-family="Consolas,monospace" font-weight="600">${escHtml(title)}</text>`);
    parts.push(`<text x="${x + 9}" y="${y + 26}" fill="#94a3b8" font-size="10" font-family="Consolas,monospace">${escHtml(sub)}</text>`);
  };

  leftItems.forEach((it, idx) => {
    const y = (H - leftItems.length * rowH) / 2 + idx * rowH + 3;
    const cy = y + 16;
    parts.push(`<path d="M 248 ${cy} C 292 ${cy}, 292 ${H / 2}, ${midX} ${H / 2}" fill="none" stroke="${it.color}" stroke-opacity="0.55" stroke-width="1.6"/>`);
    drawNode(8, y, 240, 32, it.title, it.sub, it.color);
  });

  rightItems.forEach((it, idx) => {
    const y = (H - rightItems.length * rowH) / 2 + idx * rowH + 3;
    const cy = y + 16;
    parts.push(`<path d="M ${midX + midW} ${H / 2} C 528 ${H / 2}, 528 ${cy}, 572 ${cy}" fill="none" stroke="${it.color}" stroke-opacity="0.6" stroke-width="1.6"/>`);
    drawNode(572, y, 240, 32, it.title, it.sub, it.color);
  });

  parts.push(`<rect x="${midX}" y="${midY}" width="${midW}" height="${midH}" rx="10" fill="rgba(247,147,26,0.16)" stroke="#f7931a" stroke-width="1.5"/>`);
  parts.push(`<text x="${midX + midW / 2}" y="${midY + 22}" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="700">BTC Transaction</text>`);
  parts.push(`<text x="${midX + midW / 2}" y="${midY + 39}" text-anchor="middle" fill="#fbbf24" font-size="10.5" font-family="Consolas,monospace">v${escHtml(d.version || 2)} · ${vsize} vB</text>`);
  parts.push("</svg>");
  wrap.innerHTML = parts.join("");
}

function stopBbqrPlayback() {
  bbqrPlaying = false;
  if (bbqrTimer) { clearInterval(bbqrTimer); bbqrTimer = null; }
  const btn = document.getElementById("btnBbqrPlayPause");
  if (btn) btn.textContent = "Play";
}

function renderBbqrFrame() {
  const wrap = document.getElementById("bbqrSvgWrap");
  const cap = document.getElementById("bbqrFrameCaption");
  if (!wrap || !cap) return;
  if (!bbqrParts || bbqrParts.length === 0) {
    wrap.innerHTML = '<div style="color:#475569;font-size:12px;">No BBQr frames available</div>';
    cap.textContent = "Frame 0 / 0";
    return;
  }
  const idx = ((bbqrIdx % bbqrParts.length) + bbqrParts.length) % bbqrParts.length;
  bbqrIdx = idx;
  wrap.innerHTML = renderQrSvg(bbqrParts[idx]);
  cap.textContent = `Frame ${idx + 1} / ${bbqrParts.length} · ${bbqrParts[idx].slice(0, 8)} (${bbqrParts[idx].length} chars)`;
}

function setBbqrTab(tab) {
  const isExp = tab === "export";
  document.getElementById("btnBbqrTabExport").classList.toggle("active", isExp);
  document.getElementById("btnBbqrTabDecode").classList.toggle("active", !isExp);
  document.getElementById("bbqrExportPane").style.display = isExp ? "flex" : "none";
  document.getElementById("bbqrDecodePane").style.display = isExp ? "none" : "flex";
  if (!isExp) stopBbqrPlayback();
  else stopQrCamera();
}

function stopQrCamera() {
  if (qrCamScanTimer) { clearInterval(qrCamScanTimer); qrCamScanTimer = null; }
  if (qrCamStream) {
    try { qrCamStream.getTracks().forEach(t => t.stop()); } catch (_) {}
    qrCamStream = null;
  }
  const vid = document.getElementById("qrCamVideo");
  if (vid) { vid.srcObject = null; vid.style.display = "none"; }
  const btn = document.getElementById("btnQrCamToggle");
  if (btn) btn.textContent = "Start Camera Scan";
}

function startBbqrAutoplay() {
  stopBbqrPlayback();
  if (bbqrParts.length > 1) {
    bbqrPlaying = true;
    document.getElementById("btnBbqrPlayPause").textContent = "Pause";
    bbqrTimer = setInterval(() => {
      bbqrIdx = (bbqrIdx + 1) % bbqrParts.length;
      renderBbqrFrame();
    }, 650);
  }
}

async function encodeAndShowQrExport() {
  if (!bbqrExportSource) return;
  document.getElementById("btnQrProtoBbqr").classList.toggle("primary", bbqrProtocol === "bbqr");
  document.getElementById("btnQrProtoBcur").classList.toggle("primary", bbqrProtocol === "bcur");
  try {
    let r = null;
    if (bbqrExportSource.kind === "vault") {
      bbqrParts = Array.isArray(bbqrExportSource.preEncodedParts) ? bbqrExportSource.preEncodedParts : [];
      bbqrIdx = 0;
      renderBbqrFrame();
      startBbqrAutoplay();
      return;
    }
    if (bbqrProtocol === "bcur") {
      r = await call("btc.bcurEncode", {
        urType: bbqrExportSource.urType || "crypto-psbt",
        inputFormat: bbqrExportSource.inputFormat || "base64",
        payload: bbqrExportSource.payload,
        maxFragmentBytes: 140
      });
    } else {
      r = await call("btc.bbqrEncode", {
        fileType: bbqrExportSource.fileType || "P",
        inputFormat: bbqrExportSource.inputFormat || "base64",
        payload: bbqrExportSource.payload,
        maxChars: 280
      });
    }
    bbqrParts = Array.isArray(r.parts) ? r.parts : [];
    bbqrIdx = 0;
    renderBbqrFrame();
    startBbqrAutoplay();
  } catch (e) {
    showToast(e.message || "Animated QR encoding failed");
  }
}

async function openBbqrModalForPsbt(forceDecodeMode) {
  bbqrDecodeMode = forceDecodeMode || "psbt";
  document.getElementById("bbqrVaultPassWrap").style.display = (bbqrDecodeMode === "vault") ? "flex" : "none";
  document.getElementById("qrProtoSwitchRow").style.display = "flex";
  document.getElementById("bbqrModalTitle").textContent =
    bbqrDecodeMode === "vault" ? "Air-Gap .btcwitvault Animated QR Clone"
    : bbqrDecodeMode === "watchdesc" ? "Scan Watch-Only Descriptor QR"
    : "Air-Gap Animated QR Hub (BBQr / BC-UR 2.0)";
  document.getElementById("btnBbqrDoDecode").textContent =
    bbqrDecodeMode === "vault" ? "Reassemble & Restore .btcwitvault Wallet"
    : bbqrDecodeMode === "watchdesc" ? "Fill Watch-Only Import"
    : "Reassemble & Load PSBT";

  const b64 = document.getElementById("psbtBase64Input").value.trim();
  openModal("bbqrModal");
  if (forceDecodeMode || !b64) {
    setBbqrTab("decode");
    return;
  }
  bbqrExportSource = { kind: "psbt", payload: b64, fileType: "P", inputFormat: "base64", urType: "crypto-psbt" };
  setBbqrTab("export");
  await encodeAndShowQrExport();
}

function updateQrScanProgressUi() {
  const tag = document.getElementById("qrScanProgressTag");
  if (!tag) return;
  const lines = document.getElementById("bbqrDecodeInput").value
    .split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  if (lines.length === 0) {
    tag.className = "tag";
    tag.textContent = "Paste screenshot with Ctrl+V · Auto-detects BBQr / BC-UR / Descriptor";
    return;
  }
  const first = lines[0];
  let expected = 0;
  let proto = "Text";
  if (/^B\$[2HZ][PTUJ][0-9A-Z]{4}/i.test(first)) {
    proto = "BBQr";
    expected = parseInt(first.slice(4, 6), 36) || 0;
  } else if (/^UR:[A-Z0-9-]+\/\d+-\d+\//i.test(first)) {
    proto = "BC-UR";
    const m = first.match(/^UR:[A-Z0-9-]+\/(\d+)-(\d+)\//i);
    if (m) expected = parseInt(m[2], 10) || 0;
  } else if (/^UR:[A-Z0-9-]+\//i.test(first)) {
    proto = "BC-UR Single";
    expected = 1;
  }
  if (expected > 0) {
    const done = lines.length >= expected;
    tag.className = done ? "tag ok" : "tag warn";
    tag.textContent = `${proto}: collected ${lines.length} / ${expected} frame(s)${done ? " · Complete!" : " (scan next frame)"}`;
  } else {
    tag.className = "tag ok";
    tag.textContent = `Detected ${lines.length} QR payload(s)`;
  }
}

function appendScannedQrPayload(rawText) {
  const clean = String(rawText || "").trim();
  if (!clean) return false;
  const ta = document.getElementById("bbqrDecodeInput");
  const curLines = ta.value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  if (curLines.includes(clean)) return false;
  curLines.push(clean);
  ta.value = curLines.join("\n");
  qrCollectedFrames.add(clean);
  updateQrScanProgressUi();
  return true;
}

async function decodeQrFromImageSource(imgSource) {
  if (typeof window.BarcodeDetector === "function") {
    try {
      const detector = new window.BarcodeDetector({ formats: ["qr_code"] });
      const codes = await detector.detect(imgSource);
      if (codes && codes.length > 0) {
        let added = 0;
        for (const c of codes) {
          if (c && c.rawValue && appendScannedQrPayload(c.rawValue)) added++;
        }
        if (added > 0) return true;
      }
    } catch (_) {}
  }
  if (window.BTCWitQrDecoder && typeof window.BTCWitQrDecoder.decodeSource === "function") {
    const res = window.BTCWitQrDecoder.decodeSource(imgSource);
    if (res && res.data && appendScannedQrPayload(res.data)) return true;
    return false;
  }
  showToast("QR decoder unavailable — paste frame text directly");
  return false;
}

async function decodeQrFromDataUrl(dataUrl) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.addEventListener("load", async () => {
      try {
        const ok = await decodeQrFromImageSource(img);
        resolve(ok);
      } catch (e) { reject(e); }
    });
    img.addEventListener("error", () => reject(new Error("Image decode failed")));
    img.src = dataUrl;
  });
}

async function toggleQrCameraScan() {
  if (qrCamStream) { stopQrCamera(); return; }
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    showToast("Camera access is unavailable in this sandbox — use \"Scan QR Image\" or paste a screenshot with Ctrl+V");
    return;
  }
  const hasNative = typeof window.BarcodeDetector === "function";
  const hasBuiltIn = Boolean(window.BTCWitQrDecoder && typeof window.BTCWitQrDecoder.decodeSource === "function");
  if (!hasNative && !hasBuiltIn) {
    showToast("QR decoder is unavailable — paste frame text directly");
    return;
  }
  try {
    qrCamStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" }, audio: false });
    const vid = document.getElementById("qrCamVideo");
    vid.srcObject = qrCamStream;
    vid.style.display = "block";
    await vid.play();
    document.getElementById("btnQrCamToggle").textContent = "Stop Camera";
    const detector = hasNative ? new window.BarcodeDetector({ formats: ["qr_code"] }) : null;
    qrCamScanTimer = setInterval(async () => {
      if (!vid || vid.readyState < 2) return;
      try {
        let gotNew = false;
        if (detector) {
          try {
            const codes = await detector.detect(vid);
            if (codes && codes.length > 0) {
              for (const c of codes) {
                if (c && c.rawValue && appendScannedQrPayload(c.rawValue)) gotNew = true;
              }
            }
          } catch (_) {}
        }
        if (!gotNew && hasBuiltIn) {
          const res = window.BTCWitQrDecoder.decodeSource(vid);
          if (res && res.data && appendScannedQrPayload(res.data)) gotNew = true;
        }
        if (gotNew) {
          const ta = document.getElementById("bbqrDecodeInput");
          const lines = ta.value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
          const first = lines[0] || "";
          const urM = first.match(/^ur:[^/]+\/(\d+)-(\d+)\//i);
          const bbM = first.match(/^B\$2[A-Z]([0-9A-Z]{2})([0-9A-Z]{2})/i);
          const urNeed = urM ? parseInt(urM[2], 10) : 0;
          const bbNeed = bbM ? parseInt(bbM[1], 36) : 0;
          if ((urNeed > 0 && lines.length >= urNeed) || (bbNeed > 0 && lines.length >= bbNeed) ||
              (!urM && !bbM && lines.length === 1)) {
            try { await decodeBbqrInput(); } catch (_) {}
          } else {
            showToast(`Camera captured frame #${lines.length}`);
          }
        }
      } catch (_) {}
    }, 180);
  } catch (e) {
    stopQrCamera();
    showToast("Could not start camera (" + (e.message || "permission denied") + ") — use \"Scan QR Image\" or Ctrl+V paste");
  }
}

async function pickQrImageFile() {
  try {
    const r = await call("btc.qrLoadImage", {});
    if (!r || r.cancelled || !r.dataUrl) return;
    const found = await decodeQrFromDataUrl(r.dataUrl);
    if (found) showToast("Decoded 1 QR frame from image");
    else showToast("No valid QR code found in image — crop closer and retry");
  } catch (e) {
    showToast(e.message || "Failed to load or decode QR image");
  }
}

async function decodeBbqrInput() {
  const txt = document.getElementById("bbqrDecodeInput").value.trim();
  if (!txt) { showToast("Scan, paste a screenshot, or paste BBQr / BC-UR frames first"); return; }

  if (bbqrDecodeMode === "vault") {
    const pass = document.getElementById("bbqrVaultPassInput").value;
    if (!pass) { showToast("Enter the .btcwitvault clone decryption passphrase"); return; }
    try {
      const r = await call("btc.vaultBbqrImport", { partsText: txt, passphrase: pass });
      document.getElementById("bbqrVaultPassInput").value = "";
      document.getElementById("bbqrDecodeInput").value = "";
      stopQrCamera();
      closeModal("bbqrModal");
      activeWalletId = r.walletId || "";
      await refreshWallets();
      renderInspector("ok", `Air-gap BBQr clone restored (${r.sigAlg})`, r);
      showToast("Wallet restored from air-gap animated QR");
    } catch (e) {
      showToast(e.message || "Air-gap clone decode or signature check failed");
    }
    return;
  }

  if (bbqrDecodeMode === "watchdesc") {
    stopQrCamera();
    closeModal("bbqrModal");
    openWalletModal("watch");
    document.getElementById("watchOnlyDescInput").value = txt;
    showToast("Filled detected Descriptor into Watch-Only import");
    return;
  }

  // Auto-detect BC-UR (UR:...), BBQr (B$...), Descriptor, or Base64 PSBT
  const firstLine = txt.split(/\r?\n/).map(s => s.trim()).filter(Boolean)[0] || "";
  try {
    let r = null;
    if (/^ur:/i.test(firstLine)) {
      r = await call("btc.bcurDecode", { partsText: txt });
      stopQrCamera();
      closeModal("bbqrModal");
      if ((r.urType === "crypto-psbt" || r.urType === "psbt") && r.base64) {
        document.getElementById("psbtBase64Input").value = r.base64;
        switchTab("psbt");
        await inspectCurrentPsbt();
        showToast(`Restored PSBT from BC-UR 2.0 (${r.bytes} B)`);
      } else {
        copyText(r.base64 || r.hex, "BC-UR payload");
        showToast(`Decoded BC-UR (${r.urType}, ${r.bytes} B)`);
      }
      return;
    }
    if (/^B\$/i.test(firstLine)) {
      r = await call("btc.bbqrDecode", { partsText: txt });
      stopQrCamera();
      closeModal("bbqrModal");
      if (r.fileType === "P" && r.base64) {
        document.getElementById("psbtBase64Input").value = r.base64;
        switchTab("psbt");
        await inspectCurrentPsbt();
        showToast(`Restored PSBT from BBQr (${r.bytes} B)`);
      } else if (r.fileType === "T" && r.hex) {
        inspectAnyTxOrHex(r.hex, activeChainId, true);
      } else {
        copyText(r.base64 || r.hex, "BBQr payload");
        showToast(`Decoded BBQr (${r.bytes} B) and copied`);
      }
      return;
    }
    // Auto-detect single-frame plain text (Descriptor or Base64 PSBT)
    if (/^(wpkh|tr|sh\(|pkh|wsh)\(/i.test(firstLine) || /^(xpub|ypub|zpub|tpub|upub|vpub)/i.test(firstLine)) {
      stopQrCamera();
      closeModal("bbqrModal");
      openWalletModal("watch");
      document.getElementById("watchOnlyDescInput").value = firstLine;
      showToast("Detected Watch-Only Descriptor / extended public key");
      return;
    }
    if (/^cHNidP/i.test(firstLine)) {
      stopQrCamera();
      closeModal("bbqrModal");
      document.getElementById("psbtBase64Input").value = firstLine;
      switchTab("psbt");
      await inspectCurrentPsbt();
      showToast("Detected and loaded Base64 PSBT");
      return;
    }
    if (/^\d{48}$/.test(firstLine) || /^\d{96}$/.test(firstLine) ||
        /^[0-9a-fA-F]{32}$/.test(firstLine) || /^[0-9a-fA-F]{64}$/.test(firstLine)) {
      const isDigits = /^\d{48}$/.test(firstLine) || /^\d{96}$/.test(firstLine);
      const sd = await call("btc.seedQrDecode", isDigits ? { text: firstLine } : { hex: firstLine });
      if (sd && sd.ok && sd.mnemonic) {
        stopQrCamera();
        closeModal("bbqrModal");
        openWalletModal("import");
        document.getElementById("wMnemonic").value = sd.mnemonic;
        previewWalletDerive();
        showToast(`Decoded ${sd.wordCount}-word mnemonic from ${isDigits ? "Standard" : "Compact"} SeedQR`);
        return;
      }
    }
    showToast("Unrecognized format (supports B$2... BBQr, UR:... BC-UR, SeedQR, Descriptor, or Base64 PSBT)");
  } catch (e) {
    showToast(e.message || "Failed to decode animated QR");
  }
}

// ---- BIP-21 Receive QR Modal ----

async function openReceiveQrModal(addrOverride, customTitle, rawTextOverride, opts) {
  const isSensitive = Boolean(opts && opts.sensitive);
  const isBinaryHex = Boolean(opts && opts.binaryHex);
  if (rawTextOverride) {
    qrTargetAddr = rawTextOverride;
    qrTargetSensitive = isSensitive;
    document.getElementById("receiveQrTitle").textContent = customTitle || "QR Code";
    document.getElementById("qrAmtInput").style.display = "none";
    document.getElementById("qrLabelInput").style.display = "none";
    document.getElementById("qrMsgInput").style.display = "none";
    document.getElementById("receiveBip21Text").textContent = isSensitive
      ? "•••••••••••••••••••••••• (Sensitive — masked; Copy uses 45s auto-clear)"
      : rawTextOverride;
    let rawBytes = null;
    if (isBinaryHex && /^[0-9a-fA-F]+$/.test(rawTextOverride) && (rawTextOverride.length % 2 === 0)) {
      rawBytes = new Uint8Array(rawTextOverride.length / 2);
      for (let i = 0; i < rawBytes.length; i++) {
        rawBytes[i] = parseInt(rawTextOverride.slice(i * 2, i * 2 + 2), 16);
      }
    }
    document.getElementById("receiveQrSvg").innerHTML = renderQrSvg(rawTextOverride, rawBytes);
    openModal("receiveQrModal");
    return;
  }
  const addr = addrOverride || getActiveAddress();
  if (!addr) { showToast("No active BTC address available"); return; }
  qrTargetAddr = addr;
  qrTargetSensitive = false;
  document.getElementById("receiveQrTitle").textContent = customTitle || `Bitcoin BIP-21 Receive QR (${getNetworkMeta(activeChainId).short})`;
  document.getElementById("qrAmtInput").style.display = "";
  document.getElementById("qrLabelInput").style.display = "";
  document.getElementById("qrMsgInput").style.display = "";
  document.getElementById("qrAmtInput").value = "";
  document.getElementById("qrLabelInput").value = getBip329Label("addr", addr) || "";
  document.getElementById("qrMsgInput").value = "";
  openModal("receiveQrModal");
  await updateReceiveQr();
}

async function updateReceiveQr() {
  if (!qrTargetAddr || document.getElementById("qrAmtInput").style.display === "none") return;
  const amountBtc = document.getElementById("qrAmtInput").value.trim();
  const label = document.getElementById("qrLabelInput").value.trim();
  const message = document.getElementById("qrMsgInput").value.trim();
  let uri = `bitcoin:${qrTargetAddr}`;
  try {
    const r = await call("btc.bip21Build", { address: qrTargetAddr, amountBtc, label, message });
    if (r && r.uri) uri = r.uri;
  } catch (_) {}
  document.getElementById("receiveBip21Text").textContent = uri;
  document.getElementById("receiveQrSvg").innerHTML = renderQrSvg(uri);
}

async function exportCurrentSeedQr(compact) {
  const w = getActiveWallet();
  if (!w) { showToast("Select a local mnemonic hot wallet first"); return; }
  const ok = await askActionConfirm(
    compact ? "Export Compact SeedQR (Contains Plaintext Seed Entropy)" : "Export Standard SeedQR (Contains Plaintext Seed Indices)",
    [
      { label: "Wallet", value: w.name },
      { label: "Security Warning", value: "SeedQR is equivalent to your plaintext mnemonic! Ensure no cameras or bystanders are present and never screenshot or transmit online.", highlight: true }
    ],
    "Show SeedQR Offline",
    true
  );
  if (!ok) return;
  try {
    const r = await call("btc.seedQrExport", { walletId: w.id, compact: Boolean(compact) });
    if (r && r.ok) {
      lastSeedQrCompact = Boolean(r.compact);
      lastSeedQrVal = r.compact ? (r.hex || "") : (r.digits || "");
      seedQrRevealed = false;
      document.getElementById("seedQrMeta").textContent = r.compact
        ? `Compact SeedQR (${r.byteLength} B · Hex · Masked)`
        : `Standard SeedQR (${lastSeedQrVal.length} digits · Masked)`;
      document.getElementById("seedQrVal").textContent = "••••••••••••••••••••••••••••••••";
      document.getElementById("btnSeedQrToggleMask").textContent = "Show";
      document.getElementById("seedQrBox").style.display = "flex";
      showToast("SeedQR generated offline (masked by default)");
    }
  } catch (e) {
    showToast(e.message || "Failed to export SeedQR");
  }
}

async function decodeSeedQrInput() {
  const raw = document.getElementById("seedQrDecodeInput").value.trim();
  if (!raw) { showToast("Enter a 48/96-digit Standard SeedQR or 32/64-char Hex Compact SeedQR"); return; }
  const isDigits = /^\d{48}$/.test(raw) || /^\d{96}$/.test(raw);
  try {
    const r = await call("btc.seedQrDecode", isDigits ? { text: raw } : { hex: raw });
    document.getElementById("seedQrDecodeInput").value = "";
    if (r && r.ok && r.mnemonic) {
      openWalletModal("import");
      document.getElementById("wMnemonic").value = r.mnemonic;
      previewWalletDerive();
      showToast(`Decoded ${r.wordCount}-word mnemonic from SeedQR into Import`);
    }
  } catch (e) {
    showToast(e.message || "SeedQR decode or BIP-39 checksum check failed");
  }
}

