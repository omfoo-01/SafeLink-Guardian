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
  function toggleRow(path, title, sub, value, gate) {
    const cb = el('input', { type: 'checkbox' }); cb.checked = !!value;
    cb.addEventListener('change', async () => {
      if (cb.checked && gate && !(await gate())) { cb.checked = false; return; } const r = await send({ type: 'GS_SET', path, value: cb.checked }); if (!fail(r)) toast('Saved'); else cb.checked = !cb.checked; });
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
    clear($('onlineToggles')).append(
      toggleRow('privacy.refreshLists', 'Online mode', 'Live updates, online checks and the VPN/proxy connector. Off = fully offline (the default).', s.privacy.refreshLists, askConsent));
    clear($('vpnToggles')).append(
      toggleRow('privacy.webrtcShield', 'Stop WebRTC from revealing your real IP', 'Pages can use WebRTC to learn your real IP address even behind a VPN. This limits it to your public connection.', s.privacy.webrtcShield));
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

/* ---------------- Safety Center: scam check, after-a-scam guide, shared computer, browser scan, passwords ---------------- */
(function () {
  'use strict';
  const T = self.SafeLinkScamText, H = self.SafeLinkHackbar;
  const $ = (id) => document.getElementById(id);
  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) { if (k === 'class') n.className = v; else if (k === 'on') for (const [e, f] of Object.entries(v)) n.addEventListener(e, f); else if (v !== undefined && v !== null) n.setAttribute(k, v); }
    for (const k of kids.flat()) if (k !== null && k !== undefined) n.append(k.nodeType ? k : document.createTextNode(String(k)));
    return n;
  }
  const clear = (n) => { while (n.firstChild) n.removeChild(n.firstChild); return n; };
  const toast = (t) => { const n = $('toast'); n.textContent = t; n.classList.add('on'); setTimeout(() => n.classList.remove('on'), 2400); };
  const sub = (navId, prefix) => $(navId).addEventListener('click', (e) => { const b = e.target.closest('button'); if (!b) return; const key = Object.values(b.dataset)[0];
    $(navId).querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b)); document.querySelectorAll('#p-scam .hp').forEach((p) => p.classList.toggle('on', p.id === prefix + key)); clear($('scOut')); });
  sub('scNav', 's-');

  // ---- results ----
  function showResult(res) {
    const out = clear($('scOut'));
    const box = el('div', { class: 'verdict ' + res.verdict }, el('h3', {}, res.label), el('div', {}, res.action));
    box.append(el('div', { class: 'hint' }, res.disclaimer || T.DISCLAIMER));
    out.append(box);
    if (res.reasons && res.reasons.length) { out.append(el('h3', {}, 'Why')); for (const r of res.reasons) out.append(el('div', { class: 'find ' + (r.points >= 35 ? 'bad' : 'warn') }, el('b', {}, r.title), r.detail ? el('div', { class: 'hint' }, r.detail) : null)); }
    const row = el('div', { class: 'row wrap' });
    row.append(el('button', { on: { click: async () => { try { await navigator.clipboard.writeText(T.familyMessage(res, 'en')); toast('Copied for sharing'); } catch (_) { toast('Copy failed'); } } } }, 'Copy a note for family'));
    row.append(el('button', { on: { click: () => { if (!('speechSynthesis' in window)) return toast('Voice not available here'); const u = new SpeechSynthesisUtterance(res.label + '. ' + res.action); speechSynthesis.cancel(); speechSynthesis.speak(u); } } }, 'Read aloud'));
    if (res.verdict !== 'no_signs') row.append(el('a', { class: 'btnlink', href: 'tel:1930' }, 'Call 1930'));
    out.append(row);
  }
  const qa = {};
  for (const q of T.QUICK_QUESTIONS) {
    const cb = el('input', { type: 'checkbox', id: 'q_' + q.id }); cb.addEventListener('change', () => { qa[q.id] = cb.checked; });
    $('qList').append(el('label', { class: 'qrow', for: 'q_' + q.id }, cb, el('span', {}, q.en, el('div', { class: 'hint' }, q.hi + '  |  ' + q.mr))));
  }
  $('qGo').addEventListener('click', () => showResult(T.quickCheck(qa)));
  $('msgGo').addEventListener('click', () => { const r = T.analyzeMessage($('msgIn').value); if (r.empty) return toast('Paste some text first'); showResult(r); });
  $('jobGo').addEventListener('click', () => { const r = T.analyzeJobOffer($('jobIn').value); if (r.empty) return toast('Paste some text first'); showResult(r); });


  // ---- link, QR and file inspector (offline) ----
  const INS = window.SafeLinkInspect;
  $('inNav').addEventListener('click', (e) => { const b = e.target.closest('button'); if (!b) return; $('inNav').querySelectorAll('button').forEach((x) => x.classList.toggle('on', x === b));
    document.querySelectorAll('#p-insp .hp').forEach((p) => p.classList.toggle('on', p.id === 'i-' + b.dataset.s)); clear($('inOut')); });
  function showInspect(res, heading) {
    const out = clear($('inOut'));
    if (res.empty) { toast('Enter something first'); return; }
    out.append(el('div', { class: 'verdict ' + res.verdict }, el('h3', {}, res.label), heading ? el('div', { class: 'hint' }, heading) : null, el('div', { class: 'hint' }, T.DISCLAIMER)));
    if (res.payee) out.append(el('div', { class: 'find warn' }, el('b', {}, 'Pay to: ' + (res.payee.name || '(no name)')), el('div', { class: 'hint' }, 'UPI ID ' + res.payee.vpa + (res.payee.amount ? ' | amount INR ' + res.payee.amount : '') + (res.payee.note ? ' | note: ' + res.payee.note : ''))));
    for (const f of res.findings) out.append(el('div', { class: 'find ' + (f.sev === 'bad' ? 'bad' : 'warn') }, el('b', {}, f.title), f.detail ? el('div', { class: 'hint' }, f.detail) : null));
    if (res.kind === 'file' && res.detected) out.append(el('div', { class: 'hint' }, 'Detected type: ' + res.detected + ' | size ' + res.size + ' bytes'));
    if (res.verdict !== 'no_signs') out.append(el('div', { class: 'row wrap' }, el('a', { class: 'btnlink', href: 'tel:1930' }, 'Call 1930 if money is involved')));
  }
  $('inLinkGo').addEventListener('click', () => showInspect(INS.inspectLink($('inLink').value)));
  $('inQr').addEventListener('change', async (ev) => {
    const file = ev.target.files && ev.target.files[0]; if (!file) return;
    if (!/^image\/(png|jpeg|webp)$/.test(file.type) || file.size > 10 * 1024 * 1024) return toast('Use a PNG, JPG or WebP image under 10 MB');
    try {
      const bmp = await createImageBitmap(file);
      const scale = Math.min(1, 1600 / Math.max(bmp.width, bmp.height));
      const cv = document.createElement('canvas'); cv.width = Math.max(1, Math.round(bmp.width * scale)); cv.height = Math.max(1, Math.round(bmp.height * scale));
      const cx = cv.getContext('2d', { willReadFrequently: true }); cx.drawImage(bmp, 0, 0, cv.width, cv.height);
      const img = cx.getImageData(0, 0, cv.width, cv.height);
      const code = window.jsQR(img.data, img.width, img.height, { inversionAttempts: 'attemptBoth' });
      if (!code || !code.data) { clear($('inOut')).append(el('div', { class: 'warn' }, 'No QR code found. Try a sharper, closer image.')); return; }
      showInspect(INS.inspectLink(code.data), 'The QR code contains (not opened): ' + code.data.slice(0, 300));
    } catch (_) { toast('Could not read that image'); }
    ev.target.value = '';
  });
  $('inFile').addEventListener('change', async (ev) => {
    const file = ev.target.files && ev.target.files[0]; if (!file) return;
    if (file.size > 25 * 1024 * 1024) return toast('File is over 25 MB');
    const buf = new Uint8Array(await file.arrayBuffer());
    showInspect(INS.inspectFile(file.name, buf), file.name);
    ev.target.value = '';
  });

  // ---- after a scam ----
  function drawSteps() {
    const lang = $('afLang').value; const box = clear($('afSteps'));
    T.AFTER_STEPS.forEach((s, i) => { const cb = el('input', { type: 'checkbox' }); box.append(el('label', {}, cb, el('span', {}, (i + 1) + '. ' + s[lang]))); });
  }
  $('afLang').addEventListener('change', drawSteps); drawSteps();
  const EV = [['when', 'Date and time'], ['channel', 'How they contacted you'], ['who', 'Their number / UPI ID / website'], ['amount', 'Amount lost (INR)'], ['bank', 'Your bank or UPI app, last 4 digits'], ['txn', 'Transaction ID / UTR'], ['story', 'What happened, in order'], ['done', 'What you have already done']];
  for (const [k, l] of EV) $('evForm').append(el('label', {}, l, k === 'story' ? el('textarea', { id: 'ev_' + k, rows: 3 }) : el('input', { id: 'ev_' + k, autocomplete: 'off' })));
  $('evBuild').addEventListener('click', () => { const f = {}; for (const [k] of EV) f[k] = $('ev_' + k).value; $('evOut').value = T.evidencePack(f); });
  $('evCopy').addEventListener('click', async () => { try { await navigator.clipboard.writeText($('evOut').value); toast('Copied'); } catch (_) { toast('Copy failed'); } });

  // ---- shared computer ----
  const LAB_SETTINGS = ['passwordSavingEnabled', 'autofillAddressEnabled', 'autofillCreditCardEnabled'];
  const svc = () => (chrome.privacy && chrome.privacy.services) || null;
  const getSetting = (s) => new Promise((res) => { try { s.get({}, (d) => res(d)); } catch (_) { res(null); } });
  async function labInit() {
    const st = await chrome.storage.local.get('labOriginals'); $('labOn').checked = !!st.labOriginals;
    if (!svc()) $('labMsg').textContent = 'This browser does not let extensions change password or autofill saving. The wipe button still works.';
  }
  $('labOn').addEventListener('change', async () => {
    const s = svc(); if (!s) { $('labOn').checked = false; return toast('Not supported in this browser'); }
    if ($('labOn').checked) {
      const orig = {};
      for (const k of LAB_SETTINGS) if (s[k]) { const d = await getSetting(s[k]); orig[k] = { v: d && typeof d.value === 'boolean' ? d.value : true, def: !d || d.levelOfControl === 'controllable_by_this_extension' }; }
      await chrome.storage.local.set({ labOriginals: orig });
      for (const k of LAB_SETTINGS) if (s[k]) try { await s[k].set({ value: false }); } catch (_) { /* controlled by policy */ }
      toast('Safe mode on');
    } else {
      const st = await chrome.storage.local.get('labOriginals'); const orig = st.labOriginals || {};
      for (const k of LAB_SETTINGS) if (s[k] && orig[k] && typeof orig[k].v === 'boolean') try { orig[k].def ? await s[k].clear({}) : await s[k].set({ value: orig[k].v }); } catch (_) { /* ignore */ }
      await chrome.storage.local.remove('labOriginals'); toast('Safe mode off, settings restored');
    }
  });
  $('labWipe').addEventListener('click', async () => {
    if (!confirm('Wipe browsing data for the selected range and close the other tabs?')) return;
    const ok = await chrome.permissions.request({ permissions: ['browsingData'] }).catch(() => false);
    if (!ok || !chrome.browsingData) return toast('Permission needed to wipe');
    const range = Number($('labRange').value); const since = range ? Date.now() - range : 0;
    try {
      await chrome.browsingData.remove({ since }, { cache: true, cookies: true, history: true, formData: true, downloads: true, localStorage: true, indexedDB: true, passwords: true, serviceWorkers: true });
    } catch (_) { try { await chrome.browsingData.remove({ since }, { cache: true, cookies: true, history: true, downloads: true, localStorage: true }); } catch (e) { return toast('Wipe failed: ' + e.message); } }
    const me = await chrome.tabs.getCurrent(); const tabs = await chrome.tabs.query({});
    const ids = tabs.filter((t) => !me || t.id !== me.id).map((t) => t.id);
    if (ids.length) await chrome.tabs.remove(ids).catch(() => {});
    toast('Session wiped');
  });
  labInit();

  // ---- browser scan ----
  function extRisk(e) {
    const perms = new Set(e.permissions || []); const hosts = e.hostPermissions || []; const flags = []; let pts = 0;
    if (hosts.some((h) => h === '<all_urls>' || /^\*:\/\/\*\/\*$|^https?:\/\/\*\/\*$/.test(h))) { flags.push('Can read and change every website you open'); pts += 3; }
    if (perms.has('history') || perms.has('tabs')) { flags.push('Can see your browsing history or open tabs'); pts += 1; }
    if (perms.has('webRequestBlocking') || perms.has('proxy')) { flags.push('Can intercept or redirect your network traffic'); pts += 3; }
    if (perms.has('cookies')) { flags.push('Can read cookies (login sessions)'); pts += 2; }
    if (perms.has('nativeMessaging') || perms.has('debugger')) { flags.push('Can talk to programs on your computer or debug pages'); pts += 3; }
    if (perms.has('clipboardRead')) { flags.push('Can read your clipboard'); pts += 2; }
    if (perms.has('downloads')) { flags.push('Can start and manage downloads'); pts += 1; }
    if (e.installType === 'development') { flags.push('Loaded from a folder, not a store (unreviewed)'); pts += 2; }
    if (e.installType === 'sideload') { flags.push('Installed by another program (sideloaded)'); pts += 3; }
    return { flags, level: pts >= 6 ? 'bad' : pts >= 3 ? 'warn' : 'info' };
  }
  $('scanGo').addEventListener('click', async () => {
    const out = clear($('scanOut'));
    const ok = await chrome.permissions.request({ permissions: ['management'] }).catch(() => false);
    if (!ok || !chrome.management) { out.append(el('div', { class: 'find warn' }, 'Permission to list extensions was not granted.')); }
    else {
      const list = (await chrome.management.getAll()).filter((e) => e.type === 'extension' && e.id !== chrome.runtime.id);
      const rows = list.map((e) => ({ e, r: extRisk(e) })).sort((a, b) => ({ bad: 0, warn: 1, info: 2 }[a.r.level] - { bad: 0, warn: 1, info: 2 }[b.r.level]));
      out.append(el('h3', {}, rows.length + ' other extension(s)'));
      for (const { e, r } of rows) out.append(el('div', { class: 'find ' + r.level }, el('b', {}, e.name + (e.enabled ? '' : ' (disabled)')), el('div', { class: 'hint' }, r.flags.length ? r.flags.join('. ') + '.' : 'No powerful permissions.')));
      out.append(el('p', { class: 'hint' }, 'Powerful permissions are normal for ad blockers and password managers. Remove any extension you do not recognise or no longer use.'));
    }
    out.append(el('h3', {}, 'Browser settings'));
    const checks = [];
    const s = svc();
    if (s && s.safeBrowsingEnabled) { const d = await getSetting(s.safeBrowsingEnabled); checks.push(d && d.value === false ? ['bad', 'Your browser\'s built-in Safe Browsing is turned off.'] : ['info', 'Built-in Safe Browsing is on.']); }
    if (chrome.privacy && chrome.privacy.network && chrome.privacy.network.webRTCIPHandlingPolicy) { const d = await getSetting(chrome.privacy.network.webRTCIPHandlingPolicy); checks.push(d && d.value === 'default' ? ['warn', 'WebRTC may reveal your real IP address behind a VPN (change it in the popup\'s Privacy tab).'] : ['info', 'WebRTC address leaks are limited.']); }
    if (chrome.privacy && chrome.privacy.websites && chrome.privacy.websites.thirdPartyCookiesAllowed) { const d = await getSetting(chrome.privacy.websites.thirdPartyCookiesAllowed); checks.push(d && d.value === true ? ['warn', 'Third-party cookies are allowed.'] : ['info', 'Third-party cookies are restricted.']); }
    if (!checks.length) checks.push(['info', 'This browser does not expose these settings to extensions.']);
    for (const [lvl, t] of checks) out.append(el('div', { class: 'find ' + lvl }, t));
  });

  // ---- passwords ----
  function strength(p) {
    if (!p) return '';
    let pool = 0; if (/[a-z]/.test(p)) pool += 26; if (/[A-Z]/.test(p)) pool += 26; if (/\d/.test(p)) pool += 10; if (/[^A-Za-z0-9]/.test(p)) pool += 32;
    let bits = p.length * Math.log2(Math.max(pool, 2));
    if (/^(.)\1+$/.test(p) || /(password|qwerty|123456|iloveyou|letmein|admin|welcome)/i.test(p)) bits = Math.min(bits, 20);
    const label = bits < 40 ? 'Weak' : bits < 60 ? 'Fair' : bits < 80 ? 'Good' : 'Strong';
    return label + ' (about ' + Math.round(bits) + ' bits, rough estimate). Length matters most.';
  }
  $('pwIn').addEventListener('input', () => { $('pwMeter').textContent = strength($('pwIn').value); });
  $('pwBreach').addEventListener('click', async () => {
    const out = clear($('pwOut')); const pw = $('pwIn').value; if (!pw) return toast('Type a password first');
    const ok = await chrome.permissions.request({ origins: ['https://api.pwnedpasswords.com/*'] }).catch(() => false);
    if (!ok) return out.append(el('div', { class: 'find warn' }, 'Permission not granted, nothing was sent.'));
    try {
      const sha = (await H.hash('sha1', pw)).toUpperCase(); const prefix = sha.slice(0, 5), suffix = sha.slice(5);
      const res = await fetch('https://api.pwnedpasswords.com/range/' + prefix, { headers: { 'Add-Padding': 'true' }, credentials: 'omit', cache: 'no-store' });
      if (!res.ok) throw new Error('service returned ' + res.status);
      const line = (await res.text()).split(/\r?\n/).find((l) => l.startsWith(suffix + ':'));
      const n = line ? Number(line.split(':')[1]) : 0;
      out.append(n > 0 ? el('div', { class: 'find bad' }, 'This password appeared in known breaches ' + n.toLocaleString() + ' times. Do not use it anywhere.') : el('div', { class: 'find info' }, 'Not found in known breaches. That does not make it strong.'));
    } catch (e) { out.append(el('div', { class: 'find warn' }, 'Could not check: ' + e.message)); }
  });
  function genPw(len) {
    const sets = ['abcdefghijkmnopqrstuvwxyz', 'ABCDEFGHJKLMNPQRSTUVWXYZ', '23456789', '!@#$%^&*-_=+?'];
    const all = sets.join(''); const rnd = (n) => { const a = new Uint32Array(1); const lim = 4294967296 - (4294967296 % n); let x; do { crypto.getRandomValues(a); x = a[0]; } while (x >= lim); return x % n; };
    const out = sets.map((s) => s[rnd(s.length)]); while (out.length < len) out.push(all[rnd(all.length)]);
    for (let i = out.length - 1; i > 0; i--) { const j = rnd(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
    return out.join('');
  }
  $('gnGo').addEventListener('click', () => { const n = Math.min(64, Math.max(12, Number($('gnLen').value) || 20)); $('gnOut').value = genPw(n); });
  $('gnCopy').addEventListener('click', async () => { try { await navigator.clipboard.writeText($('gnOut').value); toast('Copied'); } catch (_) { toast('Copy failed'); } });
  $('gnGo').click();
})();

(function () {
  const q = document.getElementById('navSearch'); if (!q) return;
  q.addEventListener('input', () => {
    const v = q.value.trim().toLowerCase(); let grp = null, any = false;
    const items = Array.from(document.querySelectorAll('#nav > *'));
    items.forEach((el) => {
      if (el.classList.contains('grp')) { if (grp) grp.hidden = !any; grp = el; any = false; return; }
      const show = !v || el.textContent.toLowerCase().includes(v) || (el.dataset.en || '').toLowerCase().includes(v);
      el.hidden = !show; if (show) any = true;
    });
    if (grp) grp.hidden = !any;
  });
})();

(function () {
  const $ = (id) => document.getElementById(id);
  const when = (t) => t ? new Date(t).toLocaleString() : 'never';
  async function status() {
    const r = await chrome.runtime.sendMessage({ type: 'GS_ONLINE_STATUS' }).catch(() => null); if (!r || !r.ok) return;
    $('onlineState').textContent = r.online ? 'Online mode is ON' : 'Offline (default)';
    ['btnUpdateNow', 'btnOnlineCheck', 'btnVpnConnect'].forEach((k) => { $(k).disabled = !r.online; });
    $('onlineInfo').textContent = r.online ? ('Last updated: ' + when(r.updated) + '. ' + r.count.toLocaleString() + ' extra threat sites loaded' + (r.counts && r.counts.phishing ? ' (' + r.counts.phishing + ' fresh phishing)' : '') + '.') : 'Using only the data bundled with the extension.';
    $('recentSamples').textContent = r.samples && r.samples.length ? r.samples.join(', ') : (r.online ? 'None captured yet.' : '');
  }
  document.addEventListener('click', (e) => {
    if (e.target.closest('#nav button[data-p="online"]')) status();
    if (e.target.closest('#onlineToggles')) [400, 2500, 6000].forEach((ms) => setTimeout(status, ms));
  });
  $('btnUpdateNow').addEventListener('click', async () => {
    $('btnUpdateNow').disabled = true; $('onlineInfo').textContent = 'Updating...';
    const r = await chrome.runtime.sendMessage({ type: 'GS_ONLINE_UPDATE' }).catch(() => null);
    await status(); if (r && r.error) $('onlineInfo').textContent += ' ' + r.error;
  });
  async function check() {
    const list = $('onlineList'); list.textContent = ''; const add = (lvl, txt) => { const li = document.createElement('li'); li.className = lvl; li.textContent = txt; list.append(li); };
    add('info', 'Checking...');
    const r = await chrome.runtime.sendMessage({ type: 'GS_ONLINE_ANALYZE', input: $('onlineHost').value }).catch(() => null);
    list.textContent = '';
    if (!r) return add('info', 'No answer.'); if (!r.ok) return add('warn', r.error);
    r.steps.forEach((x) => add(x.level, x.text));
    try {
      const a = window.SafeLinkAnalyzer && SafeLinkAnalyzer.analyzeUrl(r.finalUrl, {});
      if (a) add(a.score >= 50 ? 'bad' : a.score >= 25 ? 'warn' : 'ok', 'SafeLink checks: risk ' + a.score + '/100' + (a.reasons && a.reasons.length ? ' - ' + a.reasons.slice(0, 3).map((x) => x.title).join('; ') : ' - nothing suspicious in the address itself.'));
    } catch (_) { /* local check optional */ }
    add('info', 'These are guesses from public data and programmed rules. They can be wrong.');
    window.__slLastUrl = r.finalUrl; window.__slLastHost = r.reportHost || '';
    const vu = $('vtUrl'); if (vu && !vu.value) vu.value = r.finalUrl;
  }
  $('btnOnlineCheck').addEventListener('click', check);
  $('onlineHost').addEventListener('keydown', (e) => { if (e.key === 'Enter') check(); });
  $('btnMyIp').addEventListener('click', async () => {
    const out = $('vpnInfo');
    try {
      if (!(await chrome.permissions.contains({ origins: ['https://api64.ipify.org/*'] }))) { out.textContent = 'This browser needs to allow contacting api64.ipify.org; use the popup\'s Privacy tab to check your IP.'; return; }
      const r = await fetch('https://api64.ipify.org?format=json', { credentials: 'omit', cache: 'no-store' }); const j = await r.json();
      out.textContent = 'Your public IP is ' + j.ip + '. If you use a VPN, this should be the VPN\'s address, not your own. Only you see this; it is not stored.';
    } catch (_) { out.textContent = 'Could not look up your IP. Check your connection.'; }
  });
  $('btnSecureDns').addEventListener('click', () => { chrome.tabs.create({ url: 'chrome://settings/security' }).catch(() => { $('vpnInfo').textContent = 'Open your browser settings > Privacy and security > Security > "Use secure DNS".'; }); });
})();

function askConsent() {
  return new Promise((resolve) => {
    const d = document.getElementById('consentDlg'); if (!d || !d.showModal) return resolve(true);
    const done = (ok) => { d.close(); resolve(ok); };
    document.getElementById('consentYes').onclick = async () => { const r = await chrome.runtime.sendMessage({ type: 'GS_ONLINE_CONSENT', accept: true }).catch(() => null); done(!!(r && r.ok)); };
    document.getElementById('consentNo').onclick = () => done(false);
    d.addEventListener('cancel', () => resolve(false), { once: true });
    d.showModal();
  });
}
(function () {
  const $ = (id) => document.getElementById(id);
  $('btnReadNotice').addEventListener('click', () => { $('consentYes').textContent = 'Close'; const d = $('consentDlg'); $('consentYes').onclick = () => { d.close(); $('consentYes').textContent = 'I understand, turn on'; }; $('consentNo').onclick = () => d.close(); d.showModal(); });
  async function vpn() {
    const r = await chrome.runtime.sendMessage({ type: 'GS_VPN_STATUS' }).catch(() => null);
    if (!r || !r.supported) { $('vpnBox').hidden = true; $('vpnUnsupported').hidden = false; return; }
    if (r.config) { $('vpnScheme').value = r.config.scheme; $('vpnHost').value = r.config.host; $('vpnPort').value = r.config.port; }
    $('vpnState').textContent = r.connected ? 'Connected through ' + (r.config ? r.config.host + ':' + r.config.port : 'your server') + '. All browser traffic uses it. Tip: also turn on the WebRTC shield below.' : 'Not connected. Your browser connects directly.';
    $('btnVpnDisconnect').disabled = !r.connected;
  }
  document.addEventListener('click', (e) => { if (e.target.closest('#nav button[data-p="online"]')) vpn(); });
  $('btnVpnConnect').addEventListener('click', async () => {
    const out = $('vpnState');
    let granted = false; try { granted = await chrome.permissions.request({ permissions: ['proxy'] }); } catch (_) { /* unsupported */ }
    if (!granted) { out.textContent = 'The browser needs your permission to route traffic through a proxy. Nothing changed.'; return; }
    const r = await chrome.runtime.sendMessage({ type: 'GS_VPN_CONNECT', scheme: $('vpnScheme').value, host: $('vpnHost').value, port: $('vpnPort').value }).catch(() => null);
    if (!r || !r.ok) { out.textContent = (r && r.error) || 'Could not connect.'; return; }
    await vpn();
  });
  $('btnVpnDisconnect').addEventListener('click', async () => { await chrome.runtime.sendMessage({ type: 'GS_VPN_DISCONNECT' }).catch(() => null); await vpn(); });
})();

(function () {
  const $ = (id) => document.getElementById(id);
  $('btnNetInfo').addEventListener('click', async () => {
    const out = $('netInfo'); out.textContent = 'Checking...';
    const r = await chrome.runtime.sendMessage({ type: 'GS_NETWORK_INFO' }).catch(() => null);
    out.textContent = !r ? 'No answer.' : r.ok ? (r.org + (r.city ? ' - ' + r.city : '') + '. ' + r.hint) : r.error;
  });
  $('btnSpeedTest').addEventListener('click', async () => {
    const out = $('speedInfo'); out.textContent = 'Testing...';
    const r = await chrome.runtime.sendMessage({ type: 'GS_VPN_SPEEDTEST' }).catch(() => null);
    out.textContent = !r ? 'No answer.' : r.ok ? ('Round trip: ' + r.ms + ' ms to a public test server (through your current connection, VPN/proxy included if connected).') : r.error;
  });
  $('btnGoogleCheckup').addEventListener('click', () => chrome.tabs.create({ url: 'https://myaccount.google.com/security-checkup' }).catch(() => {}));
  $('btnMsCheckup').addEventListener('click', () => chrome.tabs.create({ url: 'https://account.microsoft.com/security' }).catch(() => {}));

  function openReport(build) {
    const host = window.__slLastHost || ($('onlineHost') && $('onlineHost').value.trim());
    const url = window.__slLastUrl || host;
    if (!url) { toastMaybe('Check a link or site first.'); return; }
    chrome.tabs.create({ url: build(url, host) }).catch(() => {});
  }
  function toastMaybe(t) { const n = $('toast'); if (n) { n.textContent = t; n.classList.add('on'); setTimeout(() => n.classList.remove('on'), 2200); } }
  $('btnOpenVt').addEventListener('click', () => openReport((u) => 'https://www.virustotal.com/gui/url/search/' + encodeURIComponent(u)));
  $('btnOpenGsb').addEventListener('click', () => openReport((u) => 'https://transparencyreport.google.com/safe-browsing/search?url=' + encodeURIComponent(u)));
  $('btnOpenUrlscan').addEventListener('click', () => openReport((u, h) => 'https://urlscan.io/search/#domain%3A' + encodeURIComponent(h || u)));

  async function refreshKeyState() {
    const r = await chrome.runtime.sendMessage({ type: 'GS_API_KEY_STATUS' }).catch(() => null);
    if (!r || !r.ok) return;
    $('vtKeyState').textContent = r.keys.vt ? 'Key saved' : 'No key saved';
    $('hibpKeyState').textContent = r.keys.hibp ? 'Key saved' : 'No key saved';
    $('btnVtCheck').disabled = !r.keys.vt; $('btnHibpCheck').disabled = !r.keys.hibp;
  }
  document.addEventListener('click', (e) => { if (e.target.closest('#nav button[data-p="online"]')) refreshKeyState(); });
  $('btnVtSave').addEventListener('click', async () => {
    const r = await chrome.runtime.sendMessage({ type: 'GS_API_KEY_SET', name: 'vt', value: $('vtKey').value }).catch(() => null);
    if (r && r.ok) { $('vtKey').value = ''; toastMaybe('Saved'); } else toastMaybe((r && r.error) || 'Could not save.');
    await refreshKeyState();
  });
  $('btnVtClear').addEventListener('click', async () => { await chrome.runtime.sendMessage({ type: 'GS_API_KEY_SET', name: 'vt', value: '' }).catch(() => null); await refreshKeyState(); });
  $('btnHibpSave').addEventListener('click', async () => {
    const r = await chrome.runtime.sendMessage({ type: 'GS_API_KEY_SET', name: 'hibp', value: $('hibpKey').value }).catch(() => null);
    if (r && r.ok) { $('hibpKey').value = ''; toastMaybe('Saved'); } else toastMaybe((r && r.error) || 'Could not save.');
    await refreshKeyState();
  });
  $('btnHibpClear').addEventListener('click', async () => { await chrome.runtime.sendMessage({ type: 'GS_API_KEY_SET', name: 'hibp', value: '' }).catch(() => null); await refreshKeyState(); });
  $('btnVtCheck').addEventListener('click', async () => {
    const out = $('vtResult'); out.textContent = 'Checking...';
    const r = await chrome.runtime.sendMessage({ type: 'GS_VT_CHECK', url: $('vtUrl').value }).catch(() => null);
    out.textContent = !r ? 'No answer.' : r.ok ? r.text : r.error;
  });
  $('btnHibpCheck').addEventListener('click', async () => {
    const out = $('hibpResult'); out.textContent = 'Checking...';
    const r = await chrome.runtime.sendMessage({ type: 'GS_HIBP_CHECK', email: $('hibpEmail').value }).catch(() => null);
    out.textContent = !r ? 'No answer.' : r.ok ? r.text : r.error;
  });
})();
