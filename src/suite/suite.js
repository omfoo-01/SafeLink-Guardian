/* SafeLink Control Center UI. All page-derived strings are inserted with textContent (never innerHTML). */
(function () {
  'use strict';
  const H = self.SafeLinkHackbar;
  const $ = (id) => document.getElementById(id);
  const send = (m) => chrome.runtime.sendMessage(m).catch((e) => ({ ok: false, error: String(e && e.message || e) }));
  let toastTimer;
  function toast(t) { const n = $('toast'); n.textContent = t; n.classList.add('on'); clearTimeout(toastTimer); toastTimer = setTimeout(() => n.classList.remove('on'), 2200); }
  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (k === 'class') n.className = v; else if (k === 'on') for (const [e, f] of Object.entries(v)) n.addEventListener(e, f);
      else if (v !== undefined && v !== null) n.setAttribute(k, v);
    }
    for (const k of kids.flat()) if (k !== null && k !== undefined) n.append(k.nodeType ? k : document.createTextNode(String(k)));
    return n;
  }
  const clear = (n) => { while (n.firstChild) n.removeChild(n.firstChild); return n; };
  const tag = (t) => el('span', { class: 'tag ' + t }, t);
  function fail(r) { if (r && r.ok === false) { toast(r.error || 'Something went wrong'); return true; } return false; }

  let STATE = null;
  async function load() { const r = await send({ type: 'GS_GET_STATE' }); if (fail(r)) return; STATE = r.state; renderAll(); }

  // ---------- navigation ----------
  $('nav').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-p]'); if (!b) return;
    document.querySelectorAll('#nav button').forEach((x) => x.classList.toggle('on', x === b));
    document.querySelectorAll('.panel').forEach((p) => p.classList.toggle('on', p.id === 'p-' + b.dataset.p));
    if (b.dataset.p === 'site') loadSite(); if (b.dataset.p === 'logger') loadLog();
    location.hash = b.dataset.p;
  });
  function go(p) { const b = document.querySelector('#nav button[data-p="' + p + '"]'); if (b) b.click(); }

  // ---------- toggles ----------
  function toggleRow(path, title, sub, value) {
    const cb = el('input', { type: 'checkbox' }); cb.checked = !!value;
    cb.addEventListener('change', async () => { const r = await send({ type: 'GS_SET', path, value: cb.checked }); if (!fail(r)) toast('Saved'); else cb.checked = !cb.checked; });
    return el('label', {}, cb, el('span', {}, title, sub ? el('small', {}, sub) : null));
  }
  function renderToggles() {
    const s = STATE;
    clear($('listToggles')).append(
      toggleRow('lists.easylist', 'Ads (EasyList-derived)', 'Blocks ad servers and ad URL patterns', s.lists.easylist),
      toggleRow('lists.easyprivacy', 'Trackers (EasyPrivacy-derived)', 'Blocks analytics and tracking requests', s.lists.easyprivacy),
      toggleRow('lists.miners', 'Cryptominers', 'Blocks known in-browser mining scripts and pools', s.lists.miners),
      toggleRow('lists.cosmetic', 'Hide leftover ad boxes', 'Hides common ad containers (generic and per-site)', s.lists.cosmetic));
    clear($('guardToggles')).append(
      toggleRow('guard.techSupport', 'Tech-support scam pages', 'Fake virus alerts with phone numbers and "do not close" pressure', s.guard.techSupport),
      toggleRow('guard.phishingForm', 'Suspicious login forms', 'Brand mismatch, insecure or cross-site password forms', s.guard.phishingForm),
      toggleRow('guard.fakeUpdate', 'Fake update / download lures', 'Pages that push a "browser update" or "codec" download', s.guard.fakeUpdate),
      toggleRow('guard.bitb', 'Fake pop-up windows', 'In-page imitations of a sign-in window (browser-in-the-browser)', s.guard.bitb),
      toggleRow('guard.cryptominer', 'Cryptominer scripts', 'Warns when a page loads mining code', s.guard.cryptominer),
      toggleRow('guard.notificationGuard', 'Notification prompt guard', 'Blocks notification permission prompts the page raises without you clicking', s.guard.notificationGuard));
    clear($('privToggles')).append(
      toggleRow('privacy.gpc', 'Send Global Privacy Control', 'Tells sites you opt out of sale/sharing of your data (Sec-GPC and navigator.globalPrivacyControl)', s.privacy.gpc),
      toggleRow('privacy.dnt', 'Send Do Not Track', 'Legacy signal, mostly ignored by sites', s.privacy.dnt),
      toggleRow('privacy.trimReferrer', 'Hide the referring page from other sites', 'Removes the Referer header on cross-site requests. A few sites may break.', s.privacy.trimReferrer),
      toggleRow('privacy.linkCleaner', 'Unwrap tracking redirects in links', 'Links like google.com/url?q=… go straight to the destination', s.privacy.linkCleaner),
      toggleRow('privacy.fpShield', 'Fingerprint shield', 'Adds invisible noise to canvas and offline-audio read-backs so trackers cannot recognise you. Turn off for a site that misbehaves (photo editors, some captchas).', s.privacy.fpShield),
      toggleRow('privacy.canvasDetect', 'Count canvas-fingerprinting attempts', 'Feeds the tracker learner and the site panel', s.privacy.canvasDetect));
  }

  // ---------- site ----------
  async function loadTabs(sel) {
    const r = await send({ type: 'GS_LOG_TABS' }); const cur = sel.value; clear(sel);
    if (fail(r)) return;
    sel.append(el('option', { value: '' }, 'Current tab'));
    for (const t of r.tabs) sel.append(el('option', { value: t.id }, t.host + ' - ' + t.title));
    sel.value = cur;
  }
  async function loadSite() {
    await loadTabs($('siteTab'));
    const id = $('siteTab').value ? Number($('siteTab').value) : undefined;
    const r = await send({ type: 'GS_GET_SITE', tabId: id }); const body = clear($('siteBody'));
    if (fail(r) || !r.supported) { $('siteLead').textContent = 'Open a normal web page in another tab, then press Refresh.'; return; }
    $('siteLead').textContent = r.host;
    body.append(el('div', { class: 'stats' },
      el('div', { class: 'stat' }, el('b', {}, r.blocked), 'requests blocked'), el('div', { class: 'stat' }, el('b', {}, r.thirdParties), 'third-party hosts'),
      el('div', { class: 'stat' }, el('b', {}, r.hidden), 'elements hidden'), el('div', { class: 'stat' }, el('b', {}, r.signals.fp), 'canvas probes')));
    if (r.guard && r.guard.score) body.append(el('div', { class: 'box' }, el('b', {}, 'Scam check score ' + r.guard.score + ': '), r.guard.reasons.map((x) => x.title).join('; ')));
    const pause = el('input', { type: 'checkbox' }); pause.checked = r.paused;
    pause.addEventListener('change', async () => { fail(await send({ type: 'GS_SET_PAUSED', host: r.host, paused: pause.checked })) || toast(pause.checked ? 'Paused on ' + r.host : 'Resumed'); });
    const mode = el('select', {}, ...[['default', 'Normal'], ['trusted', 'Trusted'], ['untrusted', 'Untrusted (no scripts)']].map(([v, t]) => el('option', { value: v }, t)));
    mode.value = r.noscript.mode === 'custom' ? 'default' : r.noscript.mode;
    mode.addEventListener('change', async () => { fail(await send({ type: 'GS_SET_NOSCRIPT', host: r.host, mode: mode.value })) || toast('Reload the site to apply'); });
    body.append(el('div', { class: 'row' }, el('label', { class: 'sw' }, pause, 'Turn all blocking off on this site'), el('label', {}, 'Scripts ', mode)));
    const tb = el('tbody');
    for (const d of r.domains) {
      tb.append(el('tr', {}, el('td', {}, d.host), el('td', {}, d.third ? '3rd party' : 'same site'), el('td', {}, d.blocked ? d.blocked + ' blocked' : ''), el('td', {}, d.badger && d.badger !== 'allow' ? tag(d.badger) : ''),
        el('td', {}, ...['block', 'allow'].map((a) => el('button', { on: { click: async () => { fail(await send({ type: 'GS_FIREWALL_SET', entry: { site: r.host, dest: d.host, type: '*', party: 'any', action: a } })) || (toast(a + ' ' + d.host), loadSite()); } } }, a === 'block' ? 'Block' : 'Allow')))));
    }
    body.append(el('table', { class: 'tbl' }, el('thead', {}, el('tr', {}, ...['Host', 'Party', 'Blocked', 'Learned', 'Rule'].map((x) => el('th', {}, x)))), tb));
  }
  $('siteRefresh').addEventListener('click', loadSite); $('siteTab').addEventListener('change', loadSite);

  // ---------- custom filters ----------
  function renderCustom() {
    $('customText').value = STATE.customFilters.text || '';
    const c = STATE.customFilters;
    $('customInfo').textContent = c.error ? c.error : (c.rules || c.cosmetic || c.unsupported ? c.rules + ' network rules, ' + c.cosmetic + ' hide rules, ' + c.unsupported + ' skipped' : '');
  }
  $('customSave').addEventListener('click', async () => { const r = await send({ type: 'GS_CUSTOM_FILTERS_SET', text: $('customText').value }); if (fail(r)) return; STATE.customFilters = r.customFilters; renderCustom(); toast('Filters applied'); });

  // ---------- firewall ----------
  for (const t of ['*', 'script', 'frame', 'image', 'media', 'font', 'css', 'xhr', 'other']) $('fwType').append(el('option', { value: t }, t === '*' ? 'all types' : t));
  function renderFw() {
    const b = clear($('fwBody'));
    if (!STATE.firewall.length) b.append(el('tr', {}, el('td', { colspan: 5 }, 'No rules yet.')));
    for (const f of STATE.firewall) b.append(el('tr', {}, el('td', {}, f.site), el('td', {}, f.dest), el('td', {}, f.type), el('td', {}, tag(f.action)),
      el('td', {}, el('button', { on: { click: async () => { fail(await send({ type: 'GS_FIREWALL_SET', entry: f, remove: true })) || load(); } } }, 'Remove'))));
  }
  $('fwAdd').addEventListener('click', async () => {
    const r = await send({ type: 'GS_FIREWALL_SET', entry: { site: $('fwSite').value.trim() || '*', dest: $('fwDest').value.trim(), type: $('fwType').value, party: 'any', action: $('fwAction').value } });
    if (!fail(r)) { toast('Rule added'); $('fwDest').value = ''; load(); }
  });
  $('fwClear').addEventListener('click', async () => { if (confirm('Remove all firewall rules?')) { await send({ type: 'GS_FIREWALL_CLEAR' }); load(); } });

  // ---------- noscript ----------
  $('nsMode').addEventListener('change', () => $('nsCustom').classList.toggle('hidden', $('nsMode').value !== 'custom'));
  $('nsDefault').addEventListener('change', async () => { fail(await send({ type: 'GS_SET_NS_DEFAULT', mode: $('nsDefault').value })) || toast('Saved. Reload open tabs.'); });
  $('nsAdd').addEventListener('click', async () => {
    const mode = $('nsMode').value;
    const custom = mode === 'custom' ? { scriptsFirstParty: $('c_first').checked, scriptsThirdParty: $('c_third').checked, inline: $('c_inline').checked, eval: $('c_eval').checked,
      objects: $('c_obj').checked, frames: $('c_frames').checked, media: $('c_media').checked, fonts: $('c_fonts').checked, allowDomains: $('c_allow').value.split(',').map((x) => x.trim()).filter(Boolean) } : undefined;
    const r = await send({ type: 'GS_SET_NOSCRIPT', host: $('nsHost').value.trim(), mode, custom }); if (!fail(r)) { toast('Saved'); load(); }
  });
  function renderNs() {
    $('nsDefault').value = STATE.noscript.defaultMode;
    const b = clear($('nsBody')); const sites = Object.entries(STATE.noscript.sites);
    if (!sites.length) b.append(el('tr', {}, el('td', { colspan: 3 }, 'No per-site rules.')));
    for (const [h, v] of sites) b.append(el('tr', {}, el('td', {}, h), el('td', {}, v.mode), el('td', {}, el('button', { on: { click: async () => { await send({ type: 'GS_SET_NOSCRIPT', host: h, mode: 'default' }); load(); } } }, 'Reset'))));
  }

  // ---------- badger ----------
  function renderBadger() {
    $('bgThr').textContent = STATE.badger.threshold; $('bgOn').checked = STATE.badger.enabled;
    const b = clear($('bgBody'));
    if (!STATE.badger.rows.length) b.append(el('tr', {}, el('td', { colspan: 4 }, 'Nothing learned yet. Browse normally and entries appear here.')));
    for (const r of STATE.badger.rows) {
      const sel = el('select', {}, ...[['', 'Automatic'], ['allow', 'Always allow'], ['cookieblock', 'Block cookies only'], ['block', 'Block']].map(([v, t]) => el('option', { value: v }, t)));
      sel.value = r.override || '';
      sel.addEventListener('change', async () => { fail(await send({ type: 'GS_BADGER_OVERRIDE', domain: r.domain, action: sel.value })) || toast('Saved'); });
      b.append(el('tr', {}, el('td', {}, r.domain), el('td', {}, r.sites + ' sites'), el('td', {}, tag(r.learned || 'allow')), el('td', {}, sel)));
    }
  }
  $('bgOn').addEventListener('change', async () => { fail(await send({ type: 'GS_SET', path: 'badger.enabled', value: $('bgOn').checked })) || toast('Saved'); });
  $('bgClear').addEventListener('click', async () => { if (confirm('Forget all learned trackers and overrides?')) { await send({ type: 'GS_BADGER_CLEAR' }); load(); } });

  // ---------- logger ----------
  async function loadLog() {
    await loadTabs($('logTab'));
    const r = await send({ type: 'GS_LOG_GET', tabId: $('logTab').value ? Number($('logTab').value) : undefined }); const b = clear($('logBody'));
    if (fail(r)) return;
    $('logInfo').textContent = r.host ? r.host + ': ' + r.blocked + ' blocked (latest 300 shown)' : 'No data for that tab yet.';
    for (const x of r.list) b.append(el('tr', {}, el('td', {}, x.type || ''), el('td', {}, (x.host || '') + (x.path || ''))));
  }
  $('logRefresh').addEventListener('click', loadLog); $('logTab').addEventListener('change', loadLog);

  // ---------- toolkit ----------
  $('hbNav').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-h]'); if (!b) return;
    document.querySelectorAll('#hbNav button').forEach((x) => x.classList.toggle('on', x === b));
    document.querySelectorAll('.hp').forEach((p) => p.classList.toggle('on', p.id === 'h-' + b.dataset.h));
  });
  for (const [k, c] of Object.entries(H.CODECS)) $('ecCodec').append(el('option', { value: k }, c.label));
  const codec = (fn) => () => { try { $('ecOut').value = fn($('ecCodec').value, $('ecIn').value); } catch (e) { $('ecOut').value = 'Error: ' + e.message; } };
  $('ecEnc').addEventListener('click', codec(H.encode)); $('ecDec').addEventListener('click', codec(H.decode));
  $('ecSwap').addEventListener('click', () => { $('ecIn').value = $('ecOut').value; $('ecOut').value = ''; });

  $('hsGo').addEventListener('click', async () => {
    const t = $('hsIn').value, k = $('hsKey').value; const lines = [];
    for (const a of ['md5', 'sha1', 'sha256', 'sha384', 'sha512']) lines.push(a.toUpperCase().padEnd(8) + await H.hash(a, t));
    if (k) for (const a of ['sha1', 'sha256', 'sha512']) lines.push(('HMAC-' + a.toUpperCase().replace('SHA', 'SHA')).padEnd(12) + await H.hmac(a, k, t));
    $('hsOut').textContent = lines.join('\n');
  });

  $('jwGo').addEventListener('click', () => {
    const out = clear($('jwOut')); const r = H.decodeJwt($('jwIn').value);
    if (!r.ok) { out.append(el('div', { class: 'find bad' }, r.error)); return; }
    out.append(el('h3', {}, 'Header'), el('pre', { class: 'out' }, JSON.stringify(r.header, null, 2)), el('h3', {}, 'Payload'), el('pre', { class: 'out' }, JSON.stringify(r.payload, null, 2)));
    for (const [k, v] of Object.entries(r.times)) out.append(el('div', { class: 'hint' }, k + ' = ' + v));
    for (const w of r.warnings) out.append(el('div', { class: 'find warn' }, w));
    out.append(el('div', { class: 'hint' }, 'The signature is not verified by this tool.'));
  });

  // request builder
  let canaryLast = '';
  function readParams() { return Array.from($('rqParams').querySelectorAll('.row')).map((r) => ({ key: r.children[0].value, value: r.children[1].value })); }
  function drawParams(params) {
    const box = clear($('rqParams'));
    for (const p of params) { const row = el('div', { class: 'row' }, el('input', { value: p.key, placeholder: 'name' }), el('input', { value: p.value, placeholder: 'value', class: 'grow' }), el('button', { on: { click: () => row.remove() } }, 'x')); box.append(row); }
  }
  $('rqUrl').addEventListener('change', () => { const s = H.splitUrl($('rqUrl').value); if (s.ok) drawParams(s.params); });
  $('rqAddParam').addEventListener('click', () => drawParams([...readParams(), { key: '', value: '' }]));
  $('rqRebuild').addEventListener('click', () => { const s = H.splitUrl($('rqUrl').value); if (!s.ok) return toast(s.error); s.params = readParams(); $('rqUrl').value = H.joinUrl(s); });
  $('rqCanary').addEventListener('click', () => { canaryLast = H.makeCanary(); const p = readParams(); if (!p.length) return toast('Add a parameter first'); p[0].value = canaryLast; drawParams(p); $('rqRebuild').click(); $('rqNote').textContent = 'Canary ' + canaryLast; });
  function parseHeaders(t) { return t.split('\n').map((l) => { const i = l.indexOf(':'); return i > 0 ? { name: l.slice(0, i).trim(), value: l.slice(i + 1).trim() } : null; }).filter(Boolean); }
  function reqObj() { return { method: $('rqMethod').value, url: $('rqUrl').value.trim(), headers: parseHeaders($('rqHeaders').value), body: $('rqBody').value }; }
  $('rqCurl').addEventListener('click', async () => { try { await navigator.clipboard.writeText(H.buildCurl(reqObj())); toast('Copied'); } catch (_) { toast('Copy failed'); } });
  function validTarget(u) { try { const x = new URL(u); return /^https?:$/.test(x.protocol); } catch (_) { return false; } }
  async function doFetch(r) {
    const { ok, dropped } = H.sanitizeHeaders(r.headers);
    const init = { method: r.method, headers: Object.fromEntries(ok.map((h) => [h.name, h.value])), credentials: 'omit', redirect: 'manual', cache: 'no-store' };
    if (!['GET', 'HEAD'].includes(r.method) && r.body) init.body = r.body;
    const ctl = new AbortController(); const to = setTimeout(() => ctl.abort(), 15000); init.signal = ctl.signal;
    try { const res = await fetch(r.url, init); const text = r.method === 'HEAD' ? '' : (await res.text()).slice(0, 400000); return { res, text, dropped }; } finally { clearTimeout(to); }
  }
  $('rqSend').addEventListener('click', async () => {
    const r = reqObj(); const out = clear($('rqOut')); out.classList.remove('hidden');
    if (!validTarget(r.url)) { out.append('Enter a full http(s) URL.'); return; }
    if (!$('rqAuth').checked) { out.append('Tick the permission box first.'); return; }
    out.append('Sending...');
    try {
      const { res, text, dropped } = await doFetch(r); clear(out);
      const hs = []; res.headers.forEach((v, k) => hs.push(k + ': ' + v));
      out.append(el('b', {}, 'HTTP ' + res.status + ' ' + res.statusText + (res.type === 'opaqueredirect' ? ' (redirect not followed)' : '')),
        dropped.length ? el('div', { class: 'hint' }, 'Browser-controlled headers not sent: ' + dropped.join(', ')) : '',
        el('h3', {}, 'Response headers'), el('pre', { class: 'out' }, hs.join('\n') || '(none readable)'), el('h3', {}, 'Body (first 400 KB)'), el('pre', { class: 'out' }, text));
      if (canaryLast && text.includes(canaryLast)) {
        out.append(el('h3', {}, 'Reflection of your canary'));
        for (const c of H.reflectionContexts(text, canaryLast)) out.append(el('div', { class: 'find info' }, c.context + ': ', el('code', {}, c.snippet)));
      }
    } catch (e) { clear(out).append('Request failed: ' + (e.name === 'AbortError' ? 'timed out after 15 s' : e.message)); }
  });

  // header audit
  $('haGo').addEventListener('click', async () => {
    const out = clear($('haOut')); const url = $('haUrl').value.trim();
    if (!validTarget(url)) { out.append('Enter a full http(s) URL.'); return; }
    if (!$('haAuth').checked) { out.append('Tick the permission box first.'); return; }
    try {
      const { res } = await doFetch({ method: 'GET', url, headers: [], body: '' });
      const hdrs = []; res.headers.forEach((v, k) => hdrs.push({ name: k, value: v }));
      const a = H.auditHeaders(hdrs);
      out.append(el('div', { class: 'stats' }, el('div', { class: 'stat' }, el('b', {}, a.score + '/100'), 'header score')),
        el('p', { class: 'hint' }, 'Set-Cookie headers are hidden from pages by the browser, so cookie flags cannot be checked here.'));
      if (!a.findings.length) out.append(el('div', { class: 'find info' }, 'No issues found in the headers checked.'));
      for (const f of a.findings) out.append(el('div', { class: 'find ' + f.level }, el('b', {}, f.title), el('div', { class: 'hint' }, f.detail)));
    } catch (e) { out.append('Request failed: ' + e.message); }
  });

  // test strings
  function renderLib() {
    const b = clear($('libBody')); b.append(el('p', { class: 'hint' }, 'Harmless probes that show how an input is handled. Click to copy. {canary} is replaced with a fresh random marker.'));
    for (const g of H.TEST_STRINGS) {
      b.append(el('h3', {}, g.cat));
      for (const it of g.items) b.append(el('div', { class: 'row' }, el('button', { on: { click: async () => { canaryLast = H.makeCanary(); try { await navigator.clipboard.writeText(H.expandTestString(it.value, canaryLast)); toast('Copied ' + it.name); } catch (_) { toast('Copy failed'); } } } }, 'Copy'), el('b', {}, it.name), el('code', {}, it.value)));
    }
  }

  function renderAll() { renderToggles(); renderCustom(); renderFw(); renderNs(); renderBadger(); }
  renderLib();
  load().then(() => { const h = location.hash.slice(1); go(['site', 'lists', 'firewall', 'noscript', 'badger', 'guard', 'privacy', 'logger', 'hackbar', 'about'].includes(h) ? h : 'site'); });
})();
