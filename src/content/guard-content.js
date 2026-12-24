/* SafeLink Guardian — Guard Suite content script (isolated world, all frames, document_start).
 * Cosmetic filtering, tracking-link cleaning, page scam/phishing checks with a warning banner.
 */
(function () {
  'use strict';
  if (window.__safelinkGuardContent) return;
  window.__safelinkGuardContent = true;
  const isTop = window === window.top;
  const S = self.SafeLinkSuite, Scam = self.SafeLinkScam;
  let cfg = null;
  const pageSignals = { beforeunload: false, alerts: 0, fullscreen: false, pushState: 0 };

  function send(msg) {
    return new Promise((resolve) => {
      try { chrome.runtime.sendMessage(msg, (r) => { void chrome.runtime.lastError; resolve(r || null); }); } catch (_) { resolve(null); }
    });
  }

  // ---- messages from the page-world guard ----
  window.addEventListener('message', (e) => {
    if (e.source !== window || !e.data || e.data.__sg !== 1) return;
    const d = e.data;
    if (d.kind === 'fp' && typeof d.scriptUrl === 'string') send({ type: 'GS_PAGE_SIGNAL', kind: 'fp', scriptUrl: d.scriptUrl.slice(0, 500) });
    else if (d.kind === 'notif-blocked') send({ type: 'GS_PAGE_SIGNAL', kind: 'notif-blocked' });
    else if (d.kind === 'signals' && d.signals && typeof d.signals === 'object') {
      pageSignals.beforeunload = !!d.signals.beforeunload; pageSignals.alerts = Number(d.signals.alerts) || 0;
      pageSignals.fullscreen = !!d.signals.fullscreen; pageSignals.pushState = Number(d.signals.pushState) || 0;
      if (isTop) scheduleScan(300);
    }
  });

  // ---- cosmetic filtering ----
  const seenIds = new Set(), seenClasses = new Set();
  let firstCosmetic = true, cosmeticTimer = 0, pending = [];
  function collectTokens(root) {
    const ids = [], classes = [];
    const nodes = root.nodeType === 1 ? [root].concat(Array.from(root.querySelectorAll('[id],[class]')).slice(0, 4000)) : [];
    for (const el of nodes) {
      if (el.id && !seenIds.has(el.id)) { seenIds.add(el.id); ids.push(el.id); }
      const cl = el.classList;
      if (cl) for (let i = 0; i < cl.length; i++) { const c = cl[i]; if (!seenClasses.has(c)) { seenClasses.add(c); classes.push(c); } }
    }
    return { ids, classes };
  }
  function flushCosmetic(rootNodes) {
    if (!cfg || !cfg.cosmeticEnabled) return;
    const ids = [], classes = [];
    for (const n of rootNodes) { const t = collectTokens(n); ids.push(...t.ids); classes.push(...t.classes); }
    if (!firstCosmetic && !ids.length && !classes.length) return;
    const first = firstCosmetic; firstCosmetic = false;
    Promise.resolve(send({ type: 'GS_COSMETIC', first, ids: ids.slice(0, 3000), classes: classes.slice(0, 3000) })).then((r) => { if (r && r.proc && r.proc.length) addProcedural(r.proc); }).catch(() => {});
  }
  // text-matching hide rules ("hide boxes that contain the word Sponsored"): small, throttled, capped
  const procRules = []; let procTimer = 0;
  function addProcedural(list) { for (const [css, text] of list) procRules.push([css, String(text).toLowerCase()]); runProcedural(); }
  function runProcedural() {
    if (procTimer || !procRules.length) return;
    procTimer = setTimeout(() => {
      procTimer = 0;
      for (const [css, text] of procRules) {
        let nodes; try { nodes = document.querySelectorAll(css); } catch (_) { continue; }
        for (let i = 0; i < nodes.length && i < 300; i++) { const n = nodes[i]; if (n.__sgHid) continue; if ((n.textContent || '').toLowerCase().indexOf(text) >= 0) { n.__sgHid = 1; n.style.setProperty('display', 'none', 'important'); } }
      }
    }, 300);
  }
  function startCosmetic() {
    if (!cfg || !cfg.cosmeticEnabled) return;
    const run = () => { flushCosmetic([document.documentElement]); };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', run, { once: true }); else run();
    try {
      new MutationObserver((muts) => {
        for (const m of muts) for (const n of m.addedNodes) if (n.nodeType === 1) pending.push(n);
        runProcedural();
        if (!cosmeticTimer) cosmeticTimer = setTimeout(() => { cosmeticTimer = 0; const batch = pending.splice(0, 200); if (batch.length) flushCosmetic(batch); }, 400);
      }).observe(document, { childList: true, subtree: true });
    } catch (_) { /* ignore */ }
  }

  // ---- tracking-link cleaner ----
  function cleanAnchor(a) {
    try {
      if (!a || !a.href || !S) return;
      const dest = S.unwrapRedirector(a.href);
      if (dest && dest !== a.href) { a.dataset.safelinkOrig = a.href; a.href = dest; }
    } catch (_) { /* ignore */ }
  }
  function startLinkCleaner() {
    if (!cfg || !cfg.privacy || !cfg.privacy.linkCleaner || !S) return;
    const handler = (e) => { const a = e.target && e.target.closest ? e.target.closest('a[href]') : null; if (a) cleanAnchor(a); };
    for (const t of ['mousedown', 'touchstart', 'focusin', 'contextmenu', 'keydown']) document.addEventListener(t, handler, true);
  }

  // ---- page scan (top frame) ----
  let scanTimer = 0, scans = 0, dismissed = false, lastBannerScore = 0;
  function scheduleScan(ms) { clearTimeout(scanTimer); scanTimer = setTimeout(scan, ms); }

  function visibleText() {
    try { return (document.body && document.body.innerText || '').slice(0, 15000); } catch (_) { return ''; }
  }
  function bitbCount() {
    try {
      const re = /^(https?:\/\/)?(www\.)?(accounts\.google\.com|login\.microsoftonline\.com|login\.live\.com|appleid\.apple\.com|facebook\.com|www\.facebook\.com|github\.com\/login|signin\.aws\.amazon\.com|id\.apple\.com|login\.yahoo\.com|discord\.com\/login)[^\s]*$/i;
      const host = location.hostname.replace(/^www\./, '');
      if (/(^|\.)(google|microsoft|live|apple|facebook|github|amazon|yahoo|discord)\.com$/.test(host) || /(^|\.)microsoftonline\.com$/.test(host)) return 0;
      const hasLoginUi = !!document.querySelector('iframe, input[type=password], input[type=email]');
      if (!hasLoginUi || !document.body) return 0;
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      let n = 0, checked = 0, node;
      while ((node = walker.nextNode()) && checked < 2500) {
        checked++;
        const t = node.nodeValue.trim();
        if (t.length < 8 || t.length > 120 || !re.test(t)) continue;
        const el = node.parentElement;
        if (!el || el.closest('a,script,style,textarea,input,code,pre')) continue;
        let anc = el, styled = false;
        for (let i = 0; i < 6 && anc; i++, anc = anc.parentElement) {
          const cs = getComputedStyle(anc);
          if ((cs.borderRadius && cs.borderRadius !== '0px') || (cs.boxShadow && cs.boxShadow !== 'none')) { styled = true; break; }
        }
        if (styled) n++;
      }
      return n;
    } catch (_) { return 0; }
  }
  function snapshot(pageCfg) {
    const q = (s) => Array.from(document.querySelectorAll(s));
    const pw = q('input[type=password]').some((e) => e.offsetParent !== null || e.getClientRects().length);
    const otp = q('input[autocomplete="one-time-code"], input[name*=otp i], input[id*=otp i]').length > 0;
    const card = q('input[autocomplete^="cc-"], input[name*="cardnumber" i], input[name*="card-number" i]').length > 0;
    const forms = q('form').filter((f) => f.querySelector('input[type=password], input[autocomplete^="cc-"], input[autocomplete="one-time-code"]'));
    const exts = q('a[href]').slice(0, 400).map((a) => { try { const p = new URL(a.href).pathname; const m = /\.([a-z0-9]{2,5})$/i.exec(p); return m ? m[1].toLowerCase() : ''; } catch (_) { return ''; } }).filter(Boolean);
    return {
      url: location.href, host: location.hostname, isHttps: location.protocol === 'https:', trusted: !!pageCfg.trusted, urlRisk: pageCfg.urlRisk || 0,
      title: document.title || '', headings: q('h1,h2').slice(0, 6).map((h) => (h.innerText || '').slice(0, 100)),
      text: visibleText(), hasPassword: pw, hasOtp: otp, hasCard: card,
      formActions: forms.map((f) => f.getAttribute('action') || '').slice(0, 10),
      scripts: q('script[src]').map((s) => s.src).slice(0, 200),
      inlineSamples: q('script:not([src])').slice(0, 20).map((s) => (s.textContent || '').slice(0, 2000)),
      downloadExts: exts, bitbCandidates: cfg.guard && cfg.guard.bitb ? bitbCount() : 0, signals: pageSignals
    };
  }
  function enabledFilter(res) {
    const g = cfg.guard || {};
    res.reasons = res.reasons.filter((r) => {
      if (r.code === 'TECH_SUPPORT_SCAM' || r.code === 'SCARE_PAGE' || r.code === 'PAGE_TRAPS') return g.techSupport !== false;
      if (['BRAND_MISMATCH', 'INSECURE_CREDENTIAL_FORM', 'IP_CREDENTIAL_FORM', 'CROSS_SITE_FORM', 'RISKY_SITE_LOGIN'].includes(r.code)) return g.phishingForm !== false;
      if (r.code === 'CRYPTOMINER') return g.cryptominer !== false;
      if (r.code === 'BITB') return g.bitb !== false;
      if (r.code === 'FAKE_UPDATE') return g.fakeUpdate !== false;
      return true;
    });
    res.score = Math.min(100, res.reasons.reduce((a, r) => a + r.points, 0));
    res.severity = Scam.severity(res.score);
    return res;
  }
  async function scan() {
    if (!isTop || !cfg || !Scam || !document.body) return;
    scans++;
    const pageCfg = cfg;
    const res = enabledFilter(Scam.analyzePage(snapshot(pageCfg)));
    if (res.score >= 20 && res.score !== lastBannerScore) {
      lastBannerScore = res.score;
      send({ type: 'GS_PAGE_SIGNAL', kind: 'guard', report: { score: res.score, reasons: res.reasons } });
    }
    if (res.score >= 45 && !dismissed) showBanner(res);
    if (scans < 3) scheduleScan(scans === 1 ? 3500 : 9000);
  }

  function showBanner(res) {
    let host = document.getElementById('safelink-guard-banner');
    if (!host) {
      host = document.createElement('div');
      host.id = 'safelink-guard-banner';
      host.style.cssText = 'all:initial;position:fixed;top:0;left:0;right:0;z-index:2147483647;';
      (document.documentElement || document.body).appendChild(host);
      host.attachShadow({ mode: 'open' });
    }
    const crit = res.severity === 'critical';
    const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    host.shadowRoot.innerHTML = `
      <style>
        .bar{font:14px/1.45 system-ui,Segoe UI,Arial,sans-serif;color:#fff;background:${crit ? '#b91c1c' : '#c2410c'};padding:12px 16px;box-shadow:0 2px 12px rgba(0,0,0,.35);display:flex;gap:14px;align-items:flex-start}
        .t{font-weight:700;font-size:15px;margin-bottom:2px}.r{opacity:.95;margin:0;padding-left:18px}.r li{margin:1px 0}
        .btns{margin-left:auto;display:flex;gap:8px;flex-shrink:0}
        button{font:inherit;font-weight:600;border:0;border-radius:6px;padding:7px 12px;cursor:pointer}
        .leave{background:#fff;color:#7f1d1d}.dismiss{background:rgba(255,255,255,.2);color:#fff}
      </style>
      <div class="bar" role="alert"><div><div class="t">SafeLink Guardian: ${crit ? 'Critical' : 'High'} risk page (${res.score}/100)</div>
        <ul class="r">${res.reasons.slice(0, 3).map((r) => `<li>${esc(r.title)}</li>`).join('')}</ul>
        <div style="opacity:.85;font-size:12px;margin-top:4px">This is an automatic warning from programmed rules (a guess, not proof) and can be wrong. Do not call numbers, install files or enter passwords here unless you are sure.</div></div>
        <div class="btns"><button class="leave">Leave page</button><button class="dismiss">Dismiss</button></div></div>`;
    host.shadowRoot.querySelector('.leave').onclick = () => { if (history.length > 1) history.back(); else location.href = 'about:blank'; };
    host.shadowRoot.querySelector('.dismiss').onclick = () => { dismissed = true; host.remove(); };
  }

  // ---- boot ----
  (async function init() {
    const res = await send({ type: 'GS_PAGE_CONFIG' });
    if (!res || !res.ok) return;
    cfg = res;
    window.postMessage({ __sgCfg: 1, cfg: { gpc: !!(res.privacy && res.privacy.gpc), canvasDetect: !!(res.privacy && res.privacy.canvasDetect), fpShield: !!(res.privacy && res.privacy.fpShield) && !res.paused, notificationGuard: !!(res.guard && res.guard.notificationGuard) } }, location.origin === 'null' ? '*' : location.origin);
    startCosmetic();
    startLinkCleaner();
    if (isTop && !res.paused) {
      const go = () => scheduleScan(1200);
      if (document.readyState === 'complete') go(); else window.addEventListener('load', go, { once: true });
    }
  })();
})();
