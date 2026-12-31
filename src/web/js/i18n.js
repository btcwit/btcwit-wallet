// Multi-language i18n engine (20 languages + Auto OS detection + live RTL & MutationObserver)
const I18N_ATTRS = ["title", "placeholder", "aria-label", "data-help"];
const I18N_SKIP_TAGS = new Set([
  "SCRIPT", "STYLE", "SVG", "PATH", "CIRCLE", "RECT", "LINE", "POLYLINE", "POLYGON", "G", "DEFS", "TEXTAREA"
]);
const I18N_SKIP_IDS = new Set([
  "activeBtcAddr", "txOutput", "crashReportPre", "crashLogPathText",
  "psbtBase64Input", "psbtCombineInput", "mnemonicGrid", "bip85WordGrid",
  "seedQrVal", "bip38ExportVal", "receiveBip21Text"
]);
const I18N_LANG_CODES = new Set(I18N_LANGS.map(l => l.code));
const I18N_RTL_CODES = new Set(I18N_LANGS.filter(l => l.rtl).map(l => l.code));

const I18N_ORIG_TEXT = typeof WeakMap === "function" ? new WeakMap() : null;
const I18N_ORIG_ATTR = typeof WeakMap === "function" ? new WeakMap() : null;

let currentLangPref = "auto";
let currentLangCode = "en";
let detectedSystemLang = "";
let _i18nIndexMap = null;
let _i18nApplying = false;
let _i18nObserver = null;
const _i18nPendingNodes = new Set();
let _i18nFlushScheduled = false;

function normalizeLangTag(raw) {
  if (raw == null) return "";
  let s = String(raw).trim();
  if (!s) return "";
  s = s.split(".")[0].split("@")[0].replace(/_/g, "-");
  const low = s.toLowerCase();
  if (low === "auto" || low === "system") return "auto";
  if (low === "c" || low === "posix") return "en";
  if (low.startsWith("zh")) {
    if (low.includes("hant") || low.includes("-tw") || low.includes("-hk") || low.includes("-mo")) return "zh-TW";
    return "zh-CN";
  }
  if (low.startsWith("pt")) return "pt-BR";
  const primary = low.split("-")[0];
  const map = {
    en: "en", ja: "ja", ko: "ko", es: "es", fr: "fr", de: "de", ru: "ru",
    it: "it", nl: "nl", pl: "pl", tr: "tr", vi: "vi", th: "th",
    id: "id", in: "id", uk: "uk", ar: "ar", hi: "hi"
  };
  return map[primary] || "";
}

function resolveLang(pref, sysLang) {
  const p = normalizeLangTag(pref);
  if (p && p !== "auto" && I18N_LANG_CODES.has(p)) return p;
  const sys = normalizeLangTag(sysLang)
    || normalizeLangTag(detectedSystemLang)
    || normalizeLangTag(typeof navigator !== "undefined" ? (navigator.language || (navigator.languages && navigator.languages[0])) : "");
  if (sys && sys !== "auto" && I18N_LANG_CODES.has(sys)) return sys;
  return "en";
}

function _ensureI18nIndex() {
  if (_i18nIndexMap) return _i18nIndexMap;
  _i18nIndexMap = new Map();
  for (let i = 0; i < I18N_STRINGS.length; i++) {
    const s = I18N_STRINGS[i];
    if (!_i18nIndexMap.has(s)) _i18nIndexMap.set(s, i);
    const norm = s.replace(/\s+/g, " ").trim();
    if (norm && !_i18nIndexMap.has(norm)) _i18nIndexMap.set(norm, i);
  }
  return _i18nIndexMap;
}

function _lookupRaw(enText, langCode) {
  if (!enText || !langCode || langCode === "en") return null;
  const pack = I18N_PACKS[langCode];
  if (!pack) return null;
  const idxMap = _ensureI18nIndex();
  let idx = idxMap.get(enText);
  if (idx === undefined) {
    const norm = enText.replace(/\s+/g, " ").trim();
    idx = idxMap.get(norm);
  }
  if (idx === undefined) return null;
  const tr = pack[idx];
  return (typeof tr === "string" && tr.length > 0) ? tr : null;
}

function _applyVars(tpl, vars) {
  if (!vars) return tpl;
  return tpl.replace(/\{([a-zA-Z0-9_]+)\}/g, (m, k) => (
    Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : m
  ));
}

function t(enText, vars, langOverride) {
  const s = String(enText == null ? "" : enText);
  if (!s) return "";
  const lang = langOverride || currentLangCode;
  const leadTrail = s.match(/^(\s*)([\s\S]*?)(\s*)$/);
  const lead = leadTrail ? leadTrail[1] : "";
  const core = leadTrail ? leadTrail[2] : s;
  const trail = leadTrail ? leadTrail[3] : "";
  if (!core) return s;

  if (vars) {
    const hit = _lookupRaw(core, lang) || core;
    return lead + _applyVars(hit, vars) + trail;
  }
  if (lang === "en") return s;

  const direct = _lookupRaw(core, lang);
  if (direct) return lead + direct + trail;

  let m;
  if ((m = core.match(/^Word #(\d+)$/))) {
    return lead + t("Word #{n}", { n: m[1] }, lang) + trail;
  }
  if ((m = core.match(/^(\d+) outputs$/))) {
    return lead + t("{n} outputs", { n: m[1] }, lang) + trail;
  }
  if ((m = core.match(/^Manual coin control locked:\s*(\d+)\s*UTXO(?:\(s\)|s)(.*)$/))) {
    return lead + t("Manual coin control locked: {n} UTXOs", { n: m[1] }, lang) + m[2] + trail;
  }
  if ((m = core.match(/^Node:\s*(.+)$/))) {
    return lead + t("Node: {name}", { name: m[1] }, lang) + trail;
  }
  if ((m = core.match(/^Tor:\s*(.+)$/))) {
    return lead + t("Tor: {state}", { state: t(m[1], null, lang) }, lang) + trail;
  }
  if ((m = core.match(/^About\s+(.+)$/))) {
    return lead + t("About {name}", { name: m[1] }, lang) + trail;
  }
  if ((m = core.match(/^Securely copied\s+(.+?)\s*\(clipboard auto-clears in 45s\)$/))) {
    return lead + t("Securely copied {label} (clipboard auto-clears in 45s)", { label: t(m[1], null, lang) }, lang) + trail;
  }
  if ((m = core.match(/^Copied\s+(.+)$/))) {
    return lead + t("Copied {label}", { label: t(m[1], null, lang) }, lang) + trail;
  }
  if ((m = core.match(/^Initialization failed:\s*(.+)$/))) {
    return lead + t("Initialization failed: {err}", { err: m[1] }, lang) + trail;
  }
  const prefixes = ["Refresh failed:", "Node scan failed:", "Export failed:", "Draft derivation failed:"];
  for (const pfx of prefixes) {
    if (core.startsWith(pfx + " ")) {
      const trPfx = _lookupRaw(pfx, lang) || pfx;
      return lead + trPfx + " " + core.slice(pfx.length + 1) + trail;
    }
  }
  return s;
}

function _shouldSkipNode(el) {
  if (!el || el.nodeType !== 1) return false;
  if (I18N_SKIP_TAGS.has(el.tagName)) return true;
  if (el.id && I18N_SKIP_IDS.has(el.id)) return true;
  if (el.hasAttribute && el.hasAttribute("data-no-i18n")) return true;
  if (el.classList && (
    el.classList.contains("mono") ||
    el.classList.contains("asset-addr-text") ||
    el.classList.contains("word-pill") ||
    el.classList.contains("raw-pre")
  )) return true;
  return false;
}

function _isProtectedOption(el) {
  if (!el || el.tagName !== "OPTION") return false;
  const sel = el.parentElement;
  return Boolean(sel && sel.id === "langSelect" && el.value !== "auto");
}

function _translateTextNode(node) {
  if (!I18N_ORIG_TEXT || !node || node.nodeType !== 3) return;
  const parent = node.parentElement;
  if (!parent || _shouldSkipNode(parent) || _isProtectedOption(parent)) return;
  const cur = node.nodeValue;
  if (!cur || !cur.trim()) return;
  let rec = I18N_ORIG_TEXT.get(node);
  if (!rec || cur !== rec.last) {
    rec = { orig: cur, last: cur };
    I18N_ORIG_TEXT.set(node, rec);
  }
  const next = currentLangCode === "en" ? rec.orig : t(rec.orig);
  if (node.nodeValue !== next) node.nodeValue = next;
  rec.last = next;
}

function _translateElementAttrs(el) {
  if (!I18N_ORIG_ATTR || !el || el.nodeType !== 1) return;
  let map = I18N_ORIG_ATTR.get(el);
  for (const attr of I18N_ATTRS) {
    if (!el.hasAttribute || !el.hasAttribute(attr)) continue;
    const cur = el.getAttribute(attr);
    if (!cur || !cur.trim()) continue;
    if (!map) {
      map = {};
      I18N_ORIG_ATTR.set(el, map);
    }
    let rec = map[attr];
    if (!rec || cur !== rec.last) {
      rec = { orig: cur, last: cur };
      map[attr] = rec;
    }
    const next = currentLangCode === "en" ? rec.orig : t(rec.orig);
    if (cur !== next) el.setAttribute(attr, next);
    rec.last = next;
  }
}

function _walkAndTranslate(node) {
  if (!node) return;
  if (node.nodeType === 3) {
    _translateTextNode(node);
    return;
  }
  if (node.nodeType !== 1) return;
  _translateElementAttrs(node);
  if (_shouldSkipNode(node)) return;
  if (node.id === "langSelect") {
    const autoOpt = node.querySelector && node.querySelector('option[value="auto"]');
    if (autoOpt && autoOpt.firstChild) _translateTextNode(autoOpt.firstChild);
    return;
  }
  for (let child = node.firstChild; child; child = child.nextSibling) {
    _walkAndTranslate(child);
  }
}

function applyI18nToTree(root) {
  if (!root) return;
  _i18nApplying = true;
  try {
    _walkAndTranslate(root);
  } finally {
    _i18nApplying = false;
  }
}

function _flushI18nQueue() {
  _i18nFlushScheduled = false;
  if (_i18nPendingNodes.size === 0) return;
  const batch = Array.from(_i18nPendingNodes);
  _i18nPendingNodes.clear();
  _i18nApplying = true;
  try {
    for (const n of batch) {
      if (n && n.isConnected !== false) _walkAndTranslate(n);
    }
  } finally {
    _i18nApplying = false;
  }
}

function startI18nObserver() {
  if (_i18nObserver || typeof MutationObserver !== "function" || typeof document === "undefined" || !document.body) return;
  _i18nObserver = new MutationObserver(mutations => {
    if (_i18nApplying) return;
    for (const m of mutations) {
      if (m.type === "childList") {
        for (const added of m.addedNodes) _i18nPendingNodes.add(added);
      } else if (m.type === "characterData" || m.type === "attributes") {
        _i18nPendingNodes.add(m.target);
      }
    }
    if (_i18nPendingNodes.size > 0 && !_i18nFlushScheduled) {
      _i18nFlushScheduled = true;
      Promise.resolve().then(_flushI18nQueue);
    }
  });
  _i18nObserver.observe(document.body, {
    childList: true,
    subtree: true,
    characterData: true,
    attributes: true,
    attributeFilter: I18N_ATTRS
  });
}

function applyLanguage(pref, persist) {
  const norm = normalizeLangTag(pref);
  const nextPref = (norm === "auto" || (norm && I18N_LANG_CODES.has(norm))) ? norm : "auto";
  currentLangPref = nextPref;
  currentLangCode = resolveLang(nextPref, detectedSystemLang);

  if (typeof document !== "undefined") {
    if (document.documentElement) {
      document.documentElement.lang = currentLangCode;
      document.documentElement.dir = I18N_RTL_CODES.has(currentLangCode) ? "rtl" : "ltr";
    }
    const sel = document.getElementById("langSelect");
    if (sel && sel.value !== currentLangPref) sel.value = currentLangPref;
    if (document.body) applyI18nToTree(document.body);
  }
  if (persist) {
    call("app.setLang", { lang: currentLangPref }).catch(() => {});
  }
  return currentLangCode;
}

function _populateLangSelect() {
  if (typeof document === "undefined") return;
  const sel = document.getElementById("langSelect");
  if (!sel || typeof document.createElement !== "function") return;
  if (sel.options && sel.options.length >= I18N_LANGS.length + 1) return;
  sel.innerHTML = "";
  const autoOpt = document.createElement("option");
  autoOpt.value = "auto";
  autoOpt.textContent = "Auto (System)";
  sel.appendChild(autoOpt);
  for (const lang of I18N_LANGS) {
    const opt = document.createElement("option");
    opt.value = lang.code;
    opt.textContent = lang.native;
    opt.setAttribute("data-no-i18n", "1");
    sel.appendChild(opt);
  }
}

async function initI18n() {
  _populateLangSelect();
  let saved = "auto";
  try {
    const r = await call("app.getLang");
    if (r) {
      if (r.systemLang) detectedSystemLang = String(r.systemLang);
      if (r.lang) saved = String(r.lang);
    }
  } catch (_) {}
  applyLanguage(saved, false);
  startI18nObserver();
}

if (typeof window !== "undefined") {
  window.BTCWitI18n = {
    t,
    applyLanguage,
    initI18n,
    resolveLang,
    normalizeLangTag,
    getCurrentLang: () => currentLangCode,
    getSavedPref: () => currentLangPref,
    isRtl: (code) => I18N_RTL_CODES.has(code || currentLangCode),
    langs: I18N_LANGS
  };
}
