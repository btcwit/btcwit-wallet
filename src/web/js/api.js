// Native bridge RPC helper, help popovers, clipboard & formatting utilities
function hideHelpPopover() {
  const pop = document.getElementById("helpPopover");
  if (pop) pop.classList.remove("on");
  if (activeHelpBtn) {
    activeHelpBtn.classList.remove("active");
    activeHelpBtn = null;
  }
  helpPinned = false;
}

function showHelpPopover(btn, pin) {
  const pop = document.getElementById("helpPopover");
  if (!pop || !btn) return;
  const text = btn.getAttribute("data-help") || "";
  if (!text) return;
  if (activeHelpBtn && activeHelpBtn !== btn) activeHelpBtn.classList.remove("active");
  activeHelpBtn = btn;
  if (pin) helpPinned = true;
  btn.classList.add("active");
  pop.textContent = text;
  pop.style.left = "0px";
  pop.style.top = "0px";
  pop.classList.add("on");
  if (typeof btn.getBoundingClientRect !== "function" || typeof pop.getBoundingClientRect !== "function") return;
  const r = btn.getBoundingClientRect();
  const pr = pop.getBoundingClientRect();
  const vw = window.innerWidth || 960;
  const vh = window.innerHeight || 680;
  let left = r.left + r.width / 2 - pr.width / 2;
  if (left + pr.width > vw - 10) left = vw - pr.width - 10;
  if (left < 10) left = 10;
  let top = r.bottom + 8;
  if (top + pr.height > vh - 10 && r.top - pr.height - 8 >= 10) {
    top = r.top - pr.height - 8;
  }
  pop.style.left = Math.round(left) + "px";
  pop.style.top = Math.round(top) + "px";
}

function bindHelpPopovers() {
  if (typeof document.addEventListener !== "function") return;
  document.addEventListener("mouseover", e => {
    const btn = e.target && e.target.closest && e.target.closest(".help-dot[data-help]");
    if (btn && !helpPinned) showHelpPopover(btn, false);
  });
  document.addEventListener("mouseout", e => {
    const btn = e.target && e.target.closest && e.target.closest(".help-dot[data-help]");
    if (btn && !helpPinned) hideHelpPopover();
  });
  document.addEventListener("focusin", e => {
    const btn = e.target && e.target.closest && e.target.closest(".help-dot[data-help]");
    if (btn && !helpPinned) showHelpPopover(btn, false);
  });
  document.addEventListener("focusout", e => {
    const btn = e.target && e.target.closest && e.target.closest(".help-dot[data-help]");
    if (btn && !helpPinned) hideHelpPopover();
  });
  document.addEventListener("click", e => {
    const btn = e.target && e.target.closest && e.target.closest(".help-dot[data-help]");
    if (btn) {
      e.preventDefault();
      e.stopPropagation();
      if (helpPinned && activeHelpBtn === btn) hideHelpPopover();
      else showHelpPopover(btn, true);
      return;
    }
    if (activeHelpBtn) hideHelpPopover();
  });
  document.addEventListener("keydown", e => {
    if (e.key === "Escape" && activeHelpBtn) hideHelpPopover();
  });
  document.addEventListener("scroll", () => { if (activeHelpBtn) hideHelpPopover(); }, true);
}

function call(name, payload) {
  let p;
  if (window.dream && typeof window.dream.invoke === "function") p = window.dream.invoke(name, payload || {});
  else if (window.dream && typeof window.dream.call === "function") p = window.dream.call(name, payload || {});
  else return Promise.reject(new Error("bridge unavailable"));
  if (NET_LOG_TRIGGERS.has(name) && p && typeof p.then === "function") {
    p.then(() => refreshNetLogBadge(), () => refreshNetLogBadge());
  }
  return p;
}

function escHtml(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function shortAddr(a) {
  if (!a || a.length <= 18) return a || "--";
  return a.slice(0, 10) + "..." + a.slice(-6);
}

function satsToBtcText(sats) {
  try {
    const v = BigInt(String(sats == null ? "0" : sats));
    const neg = v < 0n;
    const abs = neg ? -v : v;
    const whole = abs / 100000000n;
    const frac = String(abs % 100000000n).padStart(8, "0").replace(/0+$/, "");
    return (neg ? "-" : "") + whole.toString() + (frac ? "." + frac : "");
  } catch (_) {
    return "0";
  }
}

function showToast(msg) {
  const toastEl = document.getElementById("toast");
  if (!toastEl) return;
  toastEl.textContent = (typeof t === "function") ? t(msg) : msg;
  toastEl.classList.add("on");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastEl.classList.remove("on"), 2400);
}

function renderAddrEdgeHtml(addr) {
  const s = String(addr || "");
  if (s.length < 18) return escHtml(s || "--");
  const head = escHtml(s.slice(0, 6));
  const mid = escHtml(s.slice(6, -6));
  const tail = escHtml(s.slice(-6));
  return `<span class="addr-edge">${head}</span>${mid}<span class="addr-edge">${tail}</span>`;
}

function isLikelyBtcAddressText(s) {
  const v = String(s || "").trim();
  if (v.length < 26 || v.length > 90 || /\s/.test(v)) return false;
  return /^(bc1|tb1|bcrt1|[13mn2])[a-zA-Z0-9]+$/.test(v);
}

async function copyText(text, label, sensitive) {
  if (!text) return;
  const isSens = Boolean(sensitive);
  try {
    const r = await call("web3.copyText", { text: String(text), sensitive: isSens, autoClear: isSens });
    if (isSens && r && r.token) {
      if (clipAutoClearTimer) clearTimeout(clipAutoClearTimer);
      const tok = r.token;
      clipAutoClearTimer = setTimeout(() => {
        call("web3.clearClipboardIfMatch", { token: tok }).then(res => {
          if (res && res.cleared) showToast("Sensitive clipboard data cleared automatically");
        }).catch(() => {});
      }, 45000);
      showToast(label ? t("Securely copied {label} (clipboard auto-clears in 45s)", { label: t(label) }) : t("Securely copied"));
    } else {
      showToast(label ? t("Copied {label}", { label: t(label) }) : t("Copied"));
    }
  } catch (_) {
    if (isSens) {
      showToast("Secure clipboard bridge unavailable — refused unguarded copy of sensitive secret");
      return;
    }
    if (navigator.clipboard) navigator.clipboard.writeText(String(text));
    showToast("Copied");
  }
}

function clearSensitiveUiState() {
  bip85Mnemonic = "";
  bip85Revealed = false;
  const b85Grid = document.getElementById("bip85WordGrid");
  if (b85Grid) b85Grid.innerHTML = "";
  const b85Box = document.getElementById("bip85ResultBox");
  if (b85Box) b85Box.style.display = "none";
  lastSeedQrVal = "";
  lastSeedQrCompact = false;
  seedQrRevealed = false;
  const sqVal = document.getElementById("seedQrVal");
  if (sqVal) sqVal.textContent = "--";
  const sqBox = document.getElementById("seedQrBox");
  if (sqBox) sqBox.style.display = "none";
  lastBip38Export = "";
  bip38ExportRevealed = false;
  const b38Val = document.getElementById("bip38ExportVal");
  if (b38Val) b38Val.textContent = "--";
  const b38Box = document.getElementById("bip38ExportBox");
  if (b38Box) b38Box.style.display = "none";
  [
    "bip38ExportPassInput", "wifSecretInput", "wifBip38PassInput",
    "msP2wshExtraKeys", "msP2wshPreimage", "drillMnemonicInput",
    "drillPassphraseInput", "pqcVaultPass", "pqcLocalLockPass",
    "welcomeVaultPass", "bbqrVaultPassInput", "spSpendTweakHex"
  ].forEach(elId => {
    const el = document.getElementById(elId);
    if (el && "value" in el) el.value = "";
  });
}

