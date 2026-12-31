#!/usr/bin/env node
//
// BTCWit Wallet — Automated Web UI Parity, Syntax & QR Round-Trip Test Suite
// Run: node tests/web_ui_test.mjs
//
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

let passed = 0;
let failed = 0;

function check(cond, msg) {
  if (cond) {
    passed++;
  } else {
    failed++;
    console.error('FAIL:', msg);
  }
}

function walkFiles(dir, exts, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) walkFiles(full, exts, out);
    else if (exts.some(ext => e.name.endsWith(ext))) out.push(full);
  }
  return out;
}

// ============================================================================
// 1. Modular Web UI JS & CSS Syntax / Hygiene Checks
// ============================================================================
const JS_ORDER = [
  'state.js', 'i18n-packs.js', 'i18n.js', 'api.js', 'modals.js', 'wallet.js', 'transfer.js',
  'psbt.js', 'privacy.js', 'scripts.js', 'qr-codec.js', 'tools.js', 'app.js'
];
const jsDir = path.join(ROOT, 'src', 'web', 'js');
const sharedDir = path.join(ROOT, 'src', 'web', 'shared');
const htmlPath = path.join(ROOT, 'src', 'web', 'index.html');
const cssPath = path.join(ROOT, 'src', 'web', 'styles', 'app.css');

const html = fs.readFileSync(htmlPath, 'utf8');
const css = fs.readFileSync(cssPath, 'utf8');

// Check HTML contains asset placeholders that WBEmbeddedWeb.cpp inlines
check(html.includes('<link rel="stylesheet" href="styles/app.css">'), 'index.html must reference styles/app.css');
check(html.includes('<script src="shared/lp-common.js"></script>'), 'index.html must reference shared/lp-common.js');
check(html.includes('<script src="shared/qr-decoder.js"></script>'), 'index.html must reference shared/qr-decoder.js');
check(html.includes('<script src="js/app-bundle.js"></script>'), 'index.html must reference js/app-bundle.js');
check(!/<style[\s>]/i.test(html), 'index.html should not contain monolithic inline <style> block');

// Check CSS brace balance
let cssDepth = 0;
let cssNeg = false;
for (const ch of css) {
  if (ch === '{') cssDepth++;
  else if (ch === '}') { cssDepth--; if (cssDepth < 0) cssNeg = true; }
}
check(cssDepth === 0 && !cssNeg && css.length > 5000, `styles/app.css brace balance failed (depth=${cssDepth})`);

// Check individual JS files & assembled IIFE syntax
let appJsCombined = '(() => {\n"use strict";\n';
let allWebJs = '';
for (const fn of JS_ORDER) {
  const full = path.join(jsDir, fn);
  check(fs.existsSync(full), `Missing modular JS file src/web/js/${fn}`);
  const src = fs.readFileSync(full, 'utf8');
  let ok = true;
  try {
    new Function('"use strict";\n' + src);
  } catch (err) {
    ok = false;
    console.error(`Syntax error in src/web/js/${fn}:`, err.message);
  }
  check(ok, `src/web/js/${fn} must parse cleanly`);
  appJsCombined += src + '\n';
  allWebJs += src + '\n';
}
appJsCombined += '})();\n';
{
  let ok = true;
  try { new Function(appJsCombined); } catch (err) { ok = false; console.error('Bundle syntax error:', err.message); }
  check(ok, 'Assembled app-bundle.js IIFE must parse cleanly');
}

for (const sharedFn of ['lp-common.js', 'qr-decoder.js']) {
  const full = path.join(sharedDir, sharedFn);
  check(fs.existsSync(full), `Missing shared JS file src/web/shared/${sharedFn}`);
  const src = fs.readFileSync(full, 'utf8');
  let ok = true;
  try { new Function(src); } catch (err) { ok = false; console.error(`Syntax error in ${sharedFn}:`, err.message); }
  check(ok, `src/web/shared/${sharedFn} must parse cleanly`);
  allWebJs += src + '\n';
}

// ============================================================================
// 2. RPC Binding Parity (Backend C++ vs Frontend JS)
// ============================================================================
const shellFiles = [
  ...walkFiles(path.join(ROOT, 'src', 'shell'), ['.cpp']),
  path.join(ROOT, 'src', 'ui', 'UIWeb', 'DWebShellBase.cpp')
];

const boundRpcs = new Set();
const dupBinds = [];
for (const f of shellFiles) {
  const txt = fs.readFileSync(f, 'utf8');
  for (const m of txt.matchAll(/web->Bind\(\s*"([^"]+)"/g)) {
    if (boundRpcs.has(m[1])) dupBinds.push(m[1]);
    boundRpcs.add(m[1]);
  }
}

const calledRpcs = new Set();
for (const m of allWebJs.matchAll(/\b(?:call|invoke)\(\s*["']([a-zA-Z0-9_.]+)["']/g)) {
  calledRpcs.add(m[1]);
}
for (const m of allWebJs.matchAll(/["']((?:win|app|web3|btc|pqc)\.[a-zA-Z0-9_]+)["']/g)) {
  // Include NET_LOG_TRIGGERS entries too so stale trigger names are caught!
  calledRpcs.add(m[1]);
}

const missingInBackend = [...calledRpcs].filter(r => !boundRpcs.has(r)).sort();
const unusedInUi = [...boundRpcs].filter(r => !calledRpcs.has(r)).sort();

check(dupBinds.length === 0, `Duplicate backend RPC bindings: ${JSON.stringify(dupBinds)}`);
check(boundRpcs.size > 100 && boundRpcs.size <= 256, `Backend RPC bind count ${boundRpcs.size} out of (100..256]`);
check(missingInBackend.length === 0, `RPCs called/referenced by UI but missing in backend: ${JSON.stringify(missingInBackend)}`);
check(unusedInUi.length === 0, `RPCs bound in backend but unused by UI: ${JSON.stringify(unusedInUi)}`);

// ============================================================================
// 3. DOM ID Parity & Duplicate ID Check
// ============================================================================
const idCounts = new Map();
for (const m of html.matchAll(/\bid="([^"]+)"/g)) {
  idCounts.set(m[1], (idCounts.get(m[1]) || 0) + 1);
}
const dupHtmlIds = [...idCounts.entries()].filter(([, c]) => c > 1).map(([k]) => k);
check(dupHtmlIds.length === 0, `Duplicate HTML id attributes: ${JSON.stringify(dupHtmlIds)}`);

const dynamicIds = new Set();
for (const m of allWebJs.matchAll(/\.id\s*=\s*["']([^"']+)["']/g)) {
  dynamicIds.add(m[1]);
}
const missingDomIds = new Set();
for (const m of allWebJs.matchAll(/getElementById\(\s*["']([^"']+)["']\s*\)/g)) {
  if (!idCounts.has(m[1]) && !dynamicIds.has(m[1])) missingDomIds.add(m[1]);
}
check(missingDomIds.size === 0, `getElementById targets missing in index.html: ${JSON.stringify([...missingDomIds])}`);

// ============================================================================
// 4. Built-in QR Encoder + Pure-JS QR Decoder Round-Trip Tests
// ============================================================================
const qrDecoderCode = fs.readFileSync(path.join(sharedDir, 'qr-decoder.js'), 'utf8');
const qrCodecCode = fs.readFileSync(path.join(jsDir, 'qr-codec.js'), 'utf8');
const qrEngineEnd = qrCodecCode.indexOf('function renderTxFlowSvg');
check(qrEngineEnd > 0, 'Locate renderQrSvg block in src/web/js/qr-codec.js');

const sandbox = { window: {}, TextEncoder, TextDecoder, Uint8Array, Int32Array, Uint8ClampedArray, Math, Array, String, Number, Error };
vm.createContext(sandbox);
vm.runInContext(qrDecoderCode, sandbox);
vm.runInContext(qrCodecCode.slice(0, qrEngineEnd), sandbox);

const decoder = sandbox.window.BTCWitQrDecoder;
check(decoder && typeof decoder.decodeImageData === 'function', 'BTCWitQrDecoder.decodeImageData must be exported');

function rasterizeQrSvg(svg, scale = 4) {
  const vb = svg.match(/viewBox="0 0 (\d+) (\d+)"/);
  if (!vb) throw new Error('SVG missing viewBox');
  const modN = Number(vb[1]);
  const w = modN * scale;
  const h = modN * scale;
  const rgba = new Uint8ClampedArray(w * h * 4);
  rgba.fill(255);
  const pathMatch = svg.match(/<path d="([^"]+)"/);
  if (!pathMatch) throw new Error('SVG missing path');
  for (const m of pathMatch[1].matchAll(/M(\d+),(\d+)h1v1h-1z/g)) {
    const mx = Number(m[1]);
    const my = Number(m[2]);
    for (let dy = 0; dy < scale; dy++) {
      for (let dx = 0; dx < scale; dx++) {
        const idx = ((my * scale + dy) * w + (mx * scale + dx)) * 4;
        rgba[idx] = 0; rgba[idx + 1] = 0; rgba[idx + 2] = 0; rgba[idx + 3] = 255;
      }
    }
  }
  return { rgba, w, h };
}

const qrVectors = [
  { name: 'V1 short text', text: 'BTCWIT' },
  { name: 'V3 Taproot address', text: 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr' },
  { name: 'V5 BIP-21 URI', text: 'bitcoin:bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu?amount=0.125&label=ColdVault' },
  { name: 'V7+ BBQr frame', text: 'B$2P0300' + 'A'.repeat(160) },
  { name: 'V10+ BC-UR PSBT', text: 'UR:CRYPTO-PSBT/1-3/' + 'LPAEFGHJKMNPRSTUVWXYZ0123456789'.repeat(8) },
  { name: 'V14 large descriptor', text: 'wsh(sortedmulti(2,[73c5da0a/48h/0h/0h/2h]xpub6E' + 'a'.repeat(260) + '))' },
];

for (const tc of qrVectors) {
  const svg = sandbox.renderQrSvg(tc.text);
  const { rgba, w, h } = rasterizeQrSvg(svg, 4);
  const res = decoder.decodeImageData({ data: rgba, width: w, height: h });
  check(res && res.data === tc.text, `QR round-trip failed for ${tc.name}`);
}

// Compact SeedQR raw binary bytes (non-UTF-8 16-byte entropy 0x00..0xFF)
{
  const rawEntropy = new Uint8Array([0x00, 0x80, 0xff, 0xfe, 0x91, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xf7, 0x11, 0x22, 0x33, 0x44, 0x55]);
  const svg = sandbox.renderQrSvg('', rawEntropy);
  const { rgba, w, h } = rasterizeQrSvg(svg, 4);
  const res = decoder.decodeImageData({ data: rgba, width: w, height: h });
  const bytesMatch = res && res.bytes && res.bytes.length === rawEntropy.length &&
    rawEntropy.every((b, idx) => res.bytes[idx] === b);
  check(bytesMatch, 'Compact SeedQR raw binary byte round-trip failed');
}

// Inverted polarity + Reed-Solomon error correction
{
  const text = 'bitcoin:tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx?amount=0.005';
  const svg = sandbox.renderQrSvg(text);
  const { rgba, w, h } = rasterizeQrSvg(svg, 4);
  // Invert polarity
  const inv = new Uint8ClampedArray(rgba.length);
  for (let i = 0; i < rgba.length; i += 4) {
    inv[i] = 255 - rgba[i]; inv[i + 1] = 255 - rgba[i + 1]; inv[i + 2] = 255 - rgba[i + 2]; inv[i + 3] = 255;
  }
  const rInv = decoder.decodeImageData({ data: inv, width: w, height: h });
  check(rInv && rInv.data === text, 'QR inverted polarity decode failed');

  // Inject noise into 2 data modules near the bottom-right corner
  const noisy = new Uint8ClampedArray(rgba);
  for (const [mx, my] of [[18, 18], [19, 18]]) {
    for (let dy = 0; dy < 4; dy++) {
      for (let dx = 0; dx < 4; dx++) {
        const idx = ((my * 4 + dy) * w + (mx * 4 + dx)) * 4;
        noisy[idx] = 255 - noisy[idx]; noisy[idx + 1] = 255 - noisy[idx + 1]; noisy[idx + 2] = 255 - noisy[idx + 2];
      }
    }
  }
  const rNoisy = decoder.decodeImageData({ data: noisy, width: w, height: h });
  check(rNoisy && rNoisy.data === text, 'QR Reed-Solomon error correction decode failed');
}

// ============================================================================
// 5. Multi-Language i18n Pack Integrity, Resolution & RTL Tests
// ============================================================================
{
  const i18nPacksSrc = fs.readFileSync(path.join(jsDir, 'i18n-packs.js'), 'utf8');
  const i18nEngineSrc = fs.readFileSync(path.join(jsDir, 'i18n.js'), 'utf8');
  const i18nSandbox = {
    window: {},
    navigator: { language: 'en-US' },
    Map, Set, Array, String, Number, Object, RegExp, Promise, WeakMap,
    call: () => Promise.resolve({})
  };
  vm.createContext(i18nSandbox);
  vm.runInContext(i18nPacksSrc + '\n' + i18nEngineSrc + '\nthis.__i18n = { I18N_LANGS, I18N_STRINGS, I18N_PACKS, api: window.BTCWitI18n };', i18nSandbox);
  const { I18N_LANGS, I18N_STRINGS, I18N_PACKS, api } = i18nSandbox.__i18n;

  check(Array.isArray(I18N_LANGS) && I18N_LANGS.length === 20, `Expected 20 languages, got ${I18N_LANGS && I18N_LANGS.length}`);
  check(Array.isArray(I18N_STRINGS) && I18N_STRINGS.length >= 1000, `Expected >= 1000 master strings, got ${I18N_STRINGS && I18N_STRINGS.length}`);
  for (const lang of I18N_LANGS) {
    if (lang.code === 'en') continue;
    const pack = I18N_PACKS[lang.code];
    check(Array.isArray(pack) && pack.length === I18N_STRINGS.length, `Locale ${lang.code} length mismatch (${pack && pack.length} vs ${I18N_STRINGS.length})`);
    const nonEmpty = pack ? pack.filter(s => typeof s === 'string' && s.length > 0).length : 0;
    check(nonEmpty >= Math.floor(I18N_STRINGS.length * 0.85), `Locale ${lang.code} has too few translated entries (${nonEmpty}/${I18N_STRINGS.length})`);
  }

  check(api.resolveLang('auto', 'zh-Hans-CN') === 'zh-CN', 'resolveLang zh-Hans-CN -> zh-CN');
  check(api.resolveLang('auto', 'zh_TW.UTF-8') === 'zh-TW', 'resolveLang zh_TW.UTF-8 -> zh-TW');
  check(api.resolveLang('auto', 'zh-HK') === 'zh-TW', 'resolveLang zh-HK -> zh-TW');
  check(api.resolveLang('auto', 'ja-JP') === 'ja', 'resolveLang ja-JP -> ja');
  check(api.resolveLang('auto', 'pt-PT') === 'pt-BR', 'resolveLang pt-PT -> pt-BR');
  check(api.resolveLang('auto', 'ar-SA') === 'ar', 'resolveLang ar-SA -> ar');
  check(api.resolveLang('auto', 'xx-ZZ') === 'en', 'resolveLang unknown -> en');
  check(api.resolveLang('de', 'ja-JP') === 'de', 'explicit locale overrides system locale');
  check(api.isRtl('ar') === true && api.isRtl('en') === false && api.isRtl('zh-CN') === false, 'RTL detection for ar only');

  api.applyLanguage('zh-CN', false);
  check(api.getCurrentLang() === 'zh-CN', 'applyLanguage sets zh-CN');
  check(api.t('Create Wallet') !== 'Create Wallet', 'zh-CN translates Create Wallet');
  check(api.t('Word #7').includes('7') && api.t('Word #7') !== 'Word #7', 'zh-CN translates template Word #7');
  check(api.t('Copied Address') !== 'Copied Address', 'zh-CN translates dynamic Copied Address');

  api.applyLanguage('ar', false);
  check(api.isRtl() === true && api.t('Send') !== 'Send', 'ar sets RTL and translates Send');

  api.applyLanguage('en', false);
  check(api.t('Create Wallet') === 'Create Wallet', 'en restores exact English');
}

console.log(`BTCWitWallet web_ui_test: ${passed}/${passed + failed} assertions passed (RPCs=${boundRpcs.size}, DOM IDs=${idCounts.size})`);
if (failed > 0) process.exit(1);
