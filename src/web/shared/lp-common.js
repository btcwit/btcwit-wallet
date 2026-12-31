//
//  lp-common.js -- BTCWit Wallet About Modal helper (100% English, zero telemetry)
//

(function () {
  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function tr(s, vars) {
    if (window.BTCWitI18n && typeof window.BTCWitI18n.t === 'function') {
      return window.BTCWitI18n.t(s, vars);
    }
    return String(s == null ? '' : s);
  }

  let _aboutUrlFn = null;
  let _aboutUrl = 'https://github.com/btcwit/btcwit-wallet';

  function _isSafeHttpsUrl(u) {
    if (typeof u !== 'string') return false;
    const s = u.trim();
    if (!s || /[\x00-\x1f\x7f\\]/.test(s)) return false;
    try {
      const parsed = new URL(s);
      return parsed.protocol === 'https:' && !!parsed.hostname && !parsed.username && !parsed.password;
    } catch (_) {
      return false;
    }
  }

  function _injectAboutStyles() {
    if (document.getElementById('lp-about-modal-style')) return;
    const st = document.createElement('style');
    st.id = 'lp-about-modal-style';
    st.textContent = `
#lp-about-backdrop { position:fixed; inset:0; background:rgba(3,7,18,0.72); backdrop-filter:blur(4px); z-index:99999; display:none; align-items:center; justify-content:center; font-family:system-ui,-apple-system,"Segoe UI",sans-serif; color:#e2e8f0; }
#lp-about-backdrop.open { display:flex; }
.lp-about-dialog { width:500px; max-width:92vw; background:#0f172a; border:1px solid #334155; border-radius:12px; box-shadow:0 24px 60px rgba(0,0,0,0.65); display:flex; flex-direction:column; overflow:hidden; }
.lp-about-hdr { padding:12px 16px; background:#1e293b; border-bottom:1px solid #334155; display:flex; align-items:center; justify-content:space-between; }
.lp-about-hdr-title { font-size:14px; font-weight:700; color:#f8fafc; }
.lp-about-close { background:transparent; border:none; color:#94a3b8; font-size:15px; cursor:pointer; padding:4px 8px; border-radius:6px; }
.lp-about-close:hover { background:rgba(255,255,255,0.1); color:#fff; }
.lp-about-body { padding:18px 20px; display:flex; flex-direction:column; gap:12px; }
.lp-about-hero { display:flex; align-items:center; gap:14px; padding-bottom:14px; border-bottom:1px solid rgba(51,65,85,0.7); }
.lp-about-logo { width:48px; height:48px; border-radius:12px; background:linear-gradient(135deg,#f59e0b,#d97706); color:#fff; font-weight:800; font-size:16px; display:flex; align-items:center; justify-content:center; flex-shrink:0; box-shadow:0 6px 16px rgba(245,158,11,0.35); }
.lp-about-name { font-size:16px; font-weight:700; color:#f8fafc; display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
.lp-about-ver { font-size:11px; padding:2px 8px; border-radius:999px; background:rgba(245,158,11,0.18); color:#fbbf24; font-weight:600; border:1px solid rgba(245,158,11,0.35); }
.lp-about-tag { font-size:12px; color:#94a3b8; margin-top:4px; line-height:1.45; }
.lp-about-feats { display:flex; flex-direction:column; gap:6px; font-size:12px; color:#cbd5e1; line-height:1.6; }
.lp-about-site { background:#162033; border:1px solid #334155; border-radius:8px; padding:10px 12px; display:flex; align-items:center; justify-content:space-between; gap:10px; }
.lp-about-site-url { font-size:12px; color:#60a5fa; font-family:Consolas,monospace; text-decoration:none; cursor:pointer; }
.lp-about-site-url:hover { text-decoration:underline; }
.lp-about-ftr { padding:10px 16px; background:#1e293b; border-top:1px solid #334155; display:flex; align-items:center; justify-content:space-between; font-size:11.5px; color:#94a3b8; }
.lp-about-btn { padding:6px 14px; border-radius:6px; border:1px solid #f59e0b; background:#d97706; color:#fff; font-size:12px; font-weight:600; cursor:pointer; white-space:nowrap; }
.lp-about-btn:hover { background:#b45309; }
.lp-about-btn.sec { background:#334155; border-color:#475569; color:#f8fafc; }
.lp-about-btn.sec:hover { background:#475569; }
`;
    document.head.appendChild(st);
  }

  function _openAboutUrl(u) {
    if (!_isSafeHttpsUrl(u)) return;
    if (_aboutUrlFn) _aboutUrlFn(u);
    else window.open(u, '_blank', 'noopener,noreferrer');
  }

  function closeAboutModal() {
    const bd = document.getElementById('lp-about-backdrop');
    if (bd) bd.classList.remove('open');
  }

  function openAboutModal(opts) {
    opts = opts || {};
    _injectAboutStyles();
    let bd = document.getElementById('lp-about-backdrop');
    if (!bd) {
      bd = document.createElement('div');
      bd.id = 'lp-about-backdrop';
      bd.addEventListener('click', (e) => {
        if (e.target === bd) { closeAboutModal(); return; }
        const actEl = e.target && e.target.closest ? e.target.closest('[data-action]') : null;
        if (!actEl) return;
        const act = actEl.getAttribute('data-action');
        if (act === 'close-about') closeAboutModal();
        else if (act === 'open-site') _openAboutUrl(_aboutUrl);
        else if (act === 'open-releases') _openAboutUrl('https://github.com/btcwit/btcwit-wallet/releases');
      });
      document.body.appendChild(bd);
    }
    const name = opts.name || 'BTCWit Wallet';
    const badge = opts.badge || 'BTC';
    const ver = String(opts.version || '1.1.2').replace(/^[vV]/, '');
    const tagline = tr(opts.tagline || 'Self-custodial open-source native Bitcoin desktop wallet');
    const fallbackUrl = 'https://github.com/btcwit/btcwit-wallet';
    const rawUrl = opts.url || fallbackUrl;
    const url = _isSafeHttpsUrl(rawUrl) ? rawUrl.trim() : fallbackUrl;
    const feats = Array.isArray(opts.features) ? opts.features : [];
    _aboutUrl = url;
    _aboutUrlFn = typeof opts.onOpenUrl === 'function' ? opts.onOpenUrl : null;

    const featsHtml = feats.length > 0
      ? `<div class="lp-about-feats">${feats.map(f => `<div>• ${esc(tr(f))}</div>`).join('')}</div>`
      : '';

    bd.innerHTML = `
<div class="lp-about-dialog">
  <div class="lp-about-hdr">
    <span class="lp-about-hdr-title">${esc(tr('About {name}', { name }))}</span>
    <button class="lp-about-close" data-action="close-about">✕</button>
  </div>
  <div class="lp-about-body">
    <div class="lp-about-hero">
      <div class="lp-about-logo">${esc(badge)}</div>
      <div>
        <div class="lp-about-name">${esc(name)} <span class="lp-about-ver">v${esc(ver)}</span></div>
        <div class="lp-about-tag">${esc(tagline)}</div>
      </div>
    </div>
    ${featsHtml}
    <div class="lp-about-site">
      <div style="min-width:0;">
        <div style="font-size:11px;color:#94a3b8;margin-bottom:2px;">${esc(tr('Open-Source Repository'))}</div>
        <span class="lp-about-site-url" data-action="open-site">${esc(url)}</span>
      </div>
      <button class="lp-about-btn" data-action="open-site">GitHub</button>
    </div>
    <div class="lp-about-site">
      <div style="min-width:0;">
        <div style="font-size:11px;color:#94a3b8;margin-bottom:2px;">${esc(tr('Releases & Verification (Zero Auto-Telemetry)'))}</div>
        <div style="font-size:12px;color:#cbd5e1;">${esc(tr('BTCWit Wallet never phones home. Check GitHub Releases manually for signed builds.'))}</div>
      </div>
      <button class="lp-about-btn sec" data-action="open-releases">${esc(tr('Releases'))}</button>
    </div>
  </div>
  <div class="lp-about-ftr">
    <span>${esc(tr('Licensed under Apache-2.0 · BTCWit Contributors'))}</span>
    <button class="lp-about-btn sec" data-action="close-about">${esc(tr('Close'))}</button>
  </div>
</div>`;
    bd.classList.add('open');
  }

  window.LP = { openAboutModal, closeAboutModal };
})();
