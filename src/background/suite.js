/* SafeLink Guardian — Guard Suite (background).
 * uBlock-style filter lists + dynamic firewall + logger, NoScript-style per-site script control,
 * Privacy Badger-style learning, privacy headers, cosmetic filtering and page-guard signals.
 * Loaded into the service worker with importScripts(). All state stays on the device.
 */
'use strict';

if (typeof importScripts === 'function') importScripts('../core/filter-parser.js', '../core/suite-rules.js'); // Firefox loads these through manifest background.scripts

(function () {
  const S = self.SafeLinkSuite;
  const FP = self.SafeLinkFilterParser;
  const dnr = chrome.declarativeNetRequest;

  // Dynamic rule id ranges (the older Shields code uses 100000-300000)
  const RANGES = {
    custom: { base: 1000000, size: 8000 },
    paused: { base: 1010000, size: 500 },
    firewall: { base: 1020000, size: 3000 },
    noscript: { base: 1030000, size: 2000 },
    badger: { base: 1040000, size: 3000 },
    privacy: { base: 1050000, size: 20 }
  };
  const STATIC_SETS = { easylist: 'safelink_easylist', easyprivacy: 'safelink_easyprivacy', miners: 'safelink_miners' };

  const DEFAULT_STATE = {
    lists: { easylist: true, easyprivacy: true, miners: true, cosmetic: true },
    customFilters: { text: '', rules: 0, cosmetic: 0, unsupported: 0, error: '' },
    pausedSites: [],
    firewall: [],
    noscript: { defaultMode: 'default', sites: {} },
    badger: { enabled: true, state: S.newBadgerState() },
    privacy: { gpc: true, dnt: false, trimReferrer: false, linkCleaner: true, canvasDetect: true, fpShield: true, refreshLists: false, webrtcShield: false },
    guard: { techSupport: true, phishingForm: true, notificationGuard: true, cryptominer: true, bitb: true, fakeUpdate: true }
  };

  let state = null;
  let readyPromise = null;
  let userCosmeticIndex = null;
  let cosmetic = null; // lazily loaded rules/cosmetic.json -> token maps
  const tabs = {};       // tabId -> request log
  const frameCss = {};   // `${tabId}:${frameId}` -> Set(selectors) already injected
  let tabsDirty = false;
  let saveTimer = null;
  let syncTimer = null;
  let queue = Promise.resolve();

  function clone(o) { return JSON.parse(JSON.stringify(o)); }
  function deepMerge(base, extra) {
    const out = Array.isArray(base) ? base.slice() : Object.assign({}, base);
    if (!extra || typeof extra !== 'object') return out;
    for (const k of Object.keys(extra)) {
      if (extra[k] && typeof extra[k] === 'object' && !Array.isArray(extra[k]) && base && typeof base[k] === 'object' && !Array.isArray(base[k])) out[k] = deepMerge(base[k], extra[k]);
      else out[k] = extra[k];
    }
    return out;
  }
  function enqueue(fn) { queue = queue.then(fn, fn).catch((e) => console.warn('[SafeLink suite]', e && e.message)); return queue; }

  // ---------------- state ----------------
  async function load() {
    const stored = await chrome.storage.local.get('suiteState');
    state = deepMerge(clone(DEFAULT_STATE), stored.suiteState || {});
    if (!state.badger.state || !state.badger.state.observed) state.badger.state = S.newBadgerState();
    if (chrome.storage.session) {
      try {
        const t = await chrome.storage.session.get(['gsTabs', 'gsObserved']);
        if (t.gsTabs) Object.assign(tabs, t.gsTabs);
        if (t.gsObserved && typeof t.gsObserved === 'object') state.badger.state.observed = t.gsObserved;
      } catch (_) { /* ignore */ }
    }
    rebuildUserCosmetic();
  }
  function ready() { if (!readyPromise) readyPromise = load().then(() => syncAll()); return readyPromise; }
  function scheduleSave() {
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => {
      // Privacy: which sites you visited (the per-tracker "seen on" lists) is kept in session storage only and is wiped when the browser closes.
      // Only your own settings and the learned tracker domains (public infrastructure, not your history) are written to disk.
      const b = state.badger.state;
      const persisted = Object.assign({}, state, { badger: Object.assign({}, state.badger, { state: Object.assign({}, b, { observed: {} }) }) });
      chrome.storage.local.set({ suiteState: persisted }).catch(() => {});
      if (chrome.storage.session) chrome.storage.session.set({ gsObserved: b.observed }).catch(() => {});
    }, 400);
  }
  function scheduleSync() { clearTimeout(syncTimer); syncTimer = setTimeout(() => { syncAll(); }, 300); }
  function persistTabsSoon() {
    if (tabsDirty || !chrome.storage.session) return;
    tabsDirty = true;
    setTimeout(() => { tabsDirty = false; chrome.storage.session.set({ gsTabs: tabs }).catch(() => {}); }, 1500);
  }

  // ---------------- DNR sync ----------------
  async function replaceRange(range, specs) {
    const existing = await dnr.getDynamicRules();
    const remove = existing.filter((r) => r.id >= range.base && r.id < range.base + range.size).map((r) => r.id);
    const rules = S.assignIds(specs, range.base, range.size);
    try {
      await dnr.updateDynamicRules({ removeRuleIds: remove, addRules: rules });
      return { applied: rules.length, rejected: 0 };
    } catch (err) {
      // Some user-supplied rules may be invalid: keep the valid ones by bisecting.
      await dnr.updateDynamicRules({ removeRuleIds: remove, addRules: [] });
      let good = [], bad = 0;
      async function tryAdd(list) {
        if (!list.length) return;
        try { await dnr.updateDynamicRules({ addRules: list }); good = good.concat(list); }
        catch (e) {
          if (list.length === 1) { bad++; return; }
          const mid = list.length >> 1; await tryAdd(list.slice(0, mid)); await tryAdd(list.slice(mid));
        }
      }
      await tryAdd(rules);
      return { applied: good.length, rejected: bad };
    }
  }

  function customRules() {
    const t = state.customFilters.text || '';
    if (!t.trim()) return { rules: [], stats: null };
    const parsed = FP.parseList(t, { allowBareDomains: true });
    const conv = FP.toDnrRules(parsed.network, { maxRules: RANGES.custom.size });
    return { rules: conv.rules.map((r) => { const { id, ...rest } = r; return rest; }), stats: parsed.stats, parsed };
  }

  function rebuildUserCosmetic() {
    const t = (state && state.customFilters.text) || '';
    userCosmeticIndex = null;
    if (!t.trim()) return;
    userCosmeticIndex = FP.buildCosmeticIndex(FP.parseList(t, { allowBareDomains: true }).cosmetic);
  }

  async function syncStatic() {
    if (!state) await ready();
    if (!dnr) return;
    let masterOn = true;
    try { const s = await chrome.storage.local.get('settings'); masterOn = !s.settings || s.settings.adBlockEnabled !== false; } catch (_) {}
    const enable = [], disable = [];
    const active = await dnr.getEnabledRulesets();
    for (const key of Object.keys(STATIC_SETS)) {
      const want = !!state.lists[key] && (key === 'miners' ? true : masterOn);
      const id = STATIC_SETS[key];
      if (want && !active.includes(id)) enable.push(id); else if (!want && active.includes(id)) disable.push(id);
    }
    if (enable.length || disable.length) await dnr.updateEnabledRulesets({ enableRulesetIds: enable, disableRulesetIds: disable });
  }


  // Page-world settings must apply *synchronously*, because a page's own inline script can run before any message round-trip finishes,
  // and they must not be forgeable by the page. So small MAIN-world scripts are registered that set locked flags; guard-lock.js runs last.
  async function syncGuardFlags() {
    const sc = chrome.scripting;
    if (!sc || !sc.registerContentScripts) return;
    const file = (n) => 'src/content/' + n + '.js';
    const ALL = ['http://*/*', 'https://*/*'];
    const off = [];
    if (!state.guard.notificationGuard) off.push(file('notif-off'));
    if (!state.privacy.canvasDetect) off.push(file('canvas-off'));
    if (!state.privacy.gpc) off.push(file('gpc-off'));
    const paused = state.pausedSites.slice(0, 200).flatMap((h) => ['*://' + h + '/*', '*://*.' + h + '/*']);
    const fpOff = state.privacy.fpShield ? [] : [file('fp-off')];
    const base = { runAt: 'document_start', allFrames: true, world: 'MAIN', persistAcrossSessions: true };
    const defs = [Object.assign({ id: 'sg-flags', js: [...fpOff, ...off, file('guard-lock')], matches: ALL, excludeMatches: paused }, base)];
    if (paused.length) defs.push(Object.assign({ id: 'sg-flags-paused', js: [file('fp-off'), ...off, file('guard-lock')], matches: paused }, base));
    try {
      // 'sg-fp-off' is the registration used by earlier versions.
      const have = (await sc.getRegisteredContentScripts({ ids: ['sg-fp-off', 'sg-flags', 'sg-flags-paused'] })) || [];
      if (have.length) await sc.unregisterContentScripts({ ids: have.map((d) => d.id) });
      await sc.registerContentScripts(defs);
    } catch (e) { console.warn('[SafeLink suite] guard flag scripts:', e && e.message); }
  }

  function syncAll() {
    return enqueue(async () => {
      if (!state) await load();
      if (!dnr) return;
      await syncStatic();
      const out = {};
      const cr = customRules();
      out.custom = await replaceRange(RANGES.custom, cr.rules);
      if (cr.stats) {
        state.customFilters.rules = out.custom.applied;
        state.customFilters.cosmetic = cr.stats.cosmeticGeneric + cr.stats.cosmeticSpecific;
        state.customFilters.unsupported = cr.stats.unsupported + out.custom.rejected;
      } else { state.customFilters.rules = 0; state.customFilters.cosmetic = 0; state.customFilters.unsupported = 0; }
      await replaceRange(RANGES.paused, S.buildPausedRules(state.pausedSites));
      await replaceRange(RANGES.firewall, S.buildFirewallRules(state.firewall));
      await replaceRange(RANGES.noscript, S.buildNoscriptRules(state.noscript));
      await replaceRange(RANGES.badger, state.badger.enabled ? S.buildBadgerRules(state.badger.state) : []);
      await replaceRange(RANGES.privacy, S.buildPrivacyHeaderRules(state.privacy));
      await syncGuardFlags();
      scheduleSave();
    });
  }

  // ---------------- per-tab request log (logger + NoScript domain table) ----------------
  function newTab(host, url) { return { host, url, t: Date.now(), blocked: 0, domains: {}, blockedList: [], signals: { fp: 0, notif: 0 }, guard: null, hidden: 0 }; }
  function tabTop(tabId) { return tabs[tabId] ? tabs[tabId].host : ''; }

  const TYPE_LABEL = { script: 'script', image: 'image', stylesheet: 'css', xmlhttprequest: 'xhr', sub_frame: 'frame', media: 'media', font: 'font', ping: 'ping', websocket: 'xhr', object: 'other', other: 'other' };

  if (chrome.webRequest) {
    const filter = { urls: ['http://*/*', 'https://*/*'] };
    chrome.webRequest.onBeforeRequest.addListener((d) => {
      if (d.tabId < 0) return;
      let u; try { u = new URL(d.url); } catch (_) { return; }
      const host = u.hostname.toLowerCase().replace(/^www\./, '');
      if (d.type === 'main_frame') {
        tabs[d.tabId] = newTab(host, d.url);
        for (const k of Object.keys(frameCss)) if (k.startsWith(d.tabId + ':')) delete frameCss[k];
        persistTabsSoon();
        return;
      }
      const t = tabs[d.tabId];
      if (!t) return;
      const e = t.domains[host] || (t.domains[host] = { third: S.isThirdParty(host, t.host), types: {}, blocked: 0 });
      const label = TYPE_LABEL[d.type] || 'other';
      e.types[label] = (e.types[label] || 0) + 1;
      persistTabsSoon();
    }, filter);

    chrome.webRequest.onErrorOccurred.addListener((d) => {
      if (d.tabId < 0 || d.error !== 'net::ERR_BLOCKED_BY_CLIENT') return;
      const t = tabs[d.tabId];
      if (!t) return;
      let u; try { u = new URL(d.url); } catch (_) { return; }
      const host = u.hostname.toLowerCase().replace(/^www\./, '');
      t.blocked++;
      if (t.domains[host]) t.domains[host].blocked++;
      if (t.blockedList.length < 300) t.blockedList.push({ host, path: (u.pathname + u.search).slice(0, 80), type: TYPE_LABEL[d.type] || 'other', ts: Date.now() });
      persistTabsSoon();
    }, filter);

    // Privacy Badger-style evidence: identifying cookies in third-party requests/responses
    function evidence(d, isSet) {
      if (!state || !state.badger.enabled || d.tabId < 0 || d.type === 'main_frame') return;
      const t = tabs[d.tabId];
      if (!t) return;
      let host; try { host = new URL(d.url).hostname; } catch (_) { return; }
      if (!S.isThirdParty(host, t.host)) return;
      const headers = (isSet ? d.responseHeaders : d.requestHeaders) || [];
      const want = isSet ? 'set-cookie' : 'cookie';
      const found = headers.some((h) => h.name && h.name.toLowerCase() === want && S.hasIdentifyingCookie(h.value, isSet));
      if (found) learn(t.host, host);
    }
    try {
      chrome.webRequest.onSendHeaders.addListener((d) => evidence(d, false), filter, ['requestHeaders', 'extraHeaders']);
      chrome.webRequest.onHeadersReceived.addListener((d) => evidence(d, true), filter, ['responseHeaders', 'extraHeaders']);
    } catch (e) { console.warn('[SafeLink suite] cookie evidence listeners unavailable', e && e.message); }
  }

  function learn(firstHost, thirdHost) {
    const res = S.recordTracking(state.badger.state, firstHost, thirdHost);
    if (res.changed) scheduleSave();
    if (res.decision) scheduleSync();
  }

  if (chrome.tabs && chrome.tabs.onRemoved) chrome.tabs.onRemoved.addListener((tabId) => { delete tabs[tabId]; persistTabsSoon(); });

  // ---------------- cosmetic filtering ----------------
  async function loadCosmetic() {
    if (cosmetic) return cosmetic;
    try {
      const res = await fetch(chrome.runtime.getURL('rules/cosmetic.json'));
      const j = await res.json();
      const byId = new Map(), byClass = new Map();
      const add = (m, k, sel) => { let a = m.get(k); if (!a) m.set(k, a = []); a.push(sel); };
      for (const sel of j.generic || []) {
        let m;
        if ((m = /^(?:[a-z]+)?\.([A-Za-z0-9_-]+)$/.exec(sel))) add(byClass, m[1], sel);
        else if ((m = /^(?:[a-z]+)?#([A-Za-z0-9_-]+)$/.exec(sel))) add(byId, m[1], sel);
      }
      cosmetic = { index: j, byId, byClass };
    } catch (e) { cosmetic = { index: { generic: [], specific: {}, unhideGeneric: [], unhideSpecific: {}, exceptHosts: {} }, byId: new Map(), byClass: new Map() }; }
    return cosmetic;
  }

  // Anti-anti-adblock: many sites add an invisible "bait" element with an ad-looking class and show a "please disable your ad blocker" wall if it ends up hidden.
  // Never hiding these exact bait names keeps those walls from appearing, while real ad containers are still hidden.
  const BAIT_RE = /^(?:[a-z]*)[.#](?:adsbox|ad-placement|ad-banner|adbanner|ad_banner|banner_ad|textads?|text-ads?|text_ads?|text-ad-links|pub_300x250m?|pub_728x90|ad-box|adbox|ads-box|adsense-ad|google-ad-unit)$/i;
  async function handleCosmetic(sender, msg) {
    if (!state.lists.cosmetic || !sender.tab) return { ok: true, count: 0 };
    let host = '';
    try { host = new URL(sender.url || sender.tab.url).hostname.toLowerCase().replace(/^www\./, ''); } catch (_) { return { ok: false }; }
    let topHost = tabTop(sender.tab.id) || host;
    if (state.pausedSites.some((p) => topHost === p || topHost.endsWith('.' + p))) return { ok: true, count: 0 };
    const c = await loadCosmetic();
    const key = sender.tab.id + ':' + (sender.frameId || 0);
    const done = frameCss[key] || (frameCss[key] = new Set());
    const want = new Set();
    if (msg.first) {
      FP.selectorsForHost(c.index, host, { includeGeneric: false }).forEach((s) => want.add(s));
      if (userCosmeticIndex) FP.selectorsForHost(userCosmeticIndex, host, { includeGeneric: true }).forEach((s) => want.add(s));
    }
    const hidden = new Set((c.index.unhideGeneric || []).concat(...Object.keys(c.index.unhideSpecific || {}).filter((d) => host === d || host.endsWith('.' + d)).map((d) => c.index.unhideSpecific[d])));
    for (const id of (msg.ids || []).slice(0, 3000)) (c.byId.get(id) || []).forEach((s) => want.add(s));
    for (const cl of (msg.classes || []).slice(0, 3000)) (c.byClass.get(cl) || []).forEach((s) => want.add(s));
    const all = Array.from(want).filter((s) => !done.has(s) && !hidden.has(s) && !/[{};\\]/.test(s) && !BAIT_RE.test(s));
    // "css\u0001text" entries are text-matching rules: the page script applies them (CSS alone cannot match text)
    const proc = all.filter((s) => s.indexOf('\u0001') >= 0).slice(0, 50).map((s) => s.split('\u0001'));
    const fresh = all.filter((s) => s.indexOf('\u0001') < 0);
    if (!fresh.length) return { ok: true, count: 0, proc };
    fresh.forEach((s) => done.add(s));
    try {
      await chrome.scripting.insertCSS({ target: { tabId: sender.tab.id, frameIds: [sender.frameId || 0] }, origin: 'USER', css: FP.selectorsToCss(fresh) });
    } catch (e) { return { ok: false, error: e.message }; }
    const t = tabs[sender.tab.id]; if (t) { t.hidden += fresh.length; persistTabsSoon(); }
    return { ok: true, count: fresh.length, proc };
  }

  // ---------------- messages ----------------
  function isExtensionPage(sender) {
    return !!sender && sender.id === chrome.runtime.id && (!sender.tab || (typeof sender.url === 'string' && sender.url.startsWith(chrome.runtime.getURL(''))));
  }
  function siteOfTab(tab) {
    try { const u = new URL(tab.url); return /^https?:$/.test(u.protocol) ? u.hostname.toLowerCase().replace(/^www\./, '') : ''; } catch (_) { return ''; }
  }
  async function activeTab(tabId) {
    if (Number.isInteger(tabId) && tabId >= 0) { try { return await chrome.tabs.get(tabId); } catch (_) { return null; } }
    const list = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    return list.find((t) => /^https?:/.test(t.url || '')) || list[0] || null;
  }
  function cleanHost(h) { return S.sanitizeDomain(h); }

  function siteSummary(tab) {
    const host = siteOfTab(tab);
    const t = tabs[tab.id];
    const ns = state.noscript.sites[host] || { mode: 'default' };
    const rows = [];
    if (t) {
      for (const [d, e] of Object.entries(t.domains)) rows.push({ host: d, third: e.third, blocked: e.blocked, types: e.types,
        fw: state.firewall.filter((f) => f.site === host && f.dest === d).map((f) => ({ type: f.type, action: f.action })),
        badger: S.badgerDecision(state.badger.state, d) });
      rows.sort((a, b) => (b.third - a.third) || (b.blocked - a.blocked) || a.host.localeCompare(b.host));
    }
    return { ok: true, tabId: tab.id, host, url: tab.url, supported: !!host, paused: state.pausedSites.includes(host),
      noscript: { mode: ns.mode || 'default', custom: ns.custom || null, defaultMode: state.noscript.defaultMode },
      blocked: t ? t.blocked : 0, hidden: t ? t.hidden : 0, thirdParties: rows.filter((r) => r.third).length, domains: rows.slice(0, 80),
      signals: t ? t.signals : { fp: 0, notif: 0 }, guard: t ? t.guard : null };
  }

  const SETTABLE = {
    'lists.easylist': 'boolean', 'lists.easyprivacy': 'boolean', 'lists.miners': 'boolean', 'lists.cosmetic': 'boolean',
    'badger.enabled': 'boolean', 'privacy.gpc': 'boolean', 'privacy.dnt': 'boolean', 'privacy.trimReferrer': 'boolean',
    'privacy.linkCleaner': 'boolean', 'privacy.canvasDetect': 'boolean', 'privacy.fpShield': 'boolean', 'privacy.refreshLists': 'boolean', 'privacy.webrtcShield': 'boolean',
    'guard.techSupport': 'boolean', 'guard.phishingForm': 'boolean', 'guard.notificationGuard': 'boolean', 'guard.cryptominer': 'boolean',
    'guard.bitb': 'boolean', 'guard.fakeUpdate': 'boolean'
  };
  function setPath(path, value) {
    const parts = path.split('.');
    let o = state;
    for (let i = 0; i < parts.length - 1; i++) o = o[parts[i]];
    o[parts[parts.length - 1]] = value;
  }

  function addToList(list, value, max) { if (!list.includes(value)) { if (list.length >= max) return false; list.push(value); } return true; }

  async function handle(message, sender) {
    await ready();
    const type = message.type;
    const privileged = isExtensionPage(sender);

    // content-script messages
    if (type === 'GS_COSMETIC') return handleCosmetic(sender, message);
    if (type === 'GS_PAGE_CONFIG') {
      let host = ''; try { host = new URL(sender.tab.url).hostname.toLowerCase().replace(/^www\./, ''); } catch (_) {}
      const paused = state.pausedSites.includes(host);
      let trusted = false, urlRisk = 0;
      try {
        if (typeof ensureInitialized === 'function') await ensureInitialized();
        if (typeof cachedTrustedData !== 'undefined' && cachedTrustedData) {
          const a = SafeLinkAnalyzer.analyzeUrl(sender.tab.url, { threatList: getEffectiveThreatList(), trustedData: cachedTrustedData });
          trusted = !!a.isTrusted || (typeof isHostAllowlisted === 'function' && isHostAllowlisted(host));
          urlRisk = a.score || 0;
        }
      } catch (_) { /* best effort */ }
      return { ok: true, guard: state.guard, privacy: state.privacy, paused, cosmeticEnabled: state.lists.cosmetic && !paused, trusted, urlRisk };
    }
    if (type === 'GS_RATE_URLS') {
      // Search-result badges. Only accepts a bounded list of http(s) URLs from a content script; nothing is stored or sent anywhere.
      if (!sender.tab || !Array.isArray(message.urls)) return { ok: false };
      try { if (typeof ensureInitialized === 'function') await ensureInitialized(); } catch (_) { /* ignore */ }
      if (typeof cachedTrustedData === 'undefined' || !cachedTrustedData) return { ok: false };
      const threatList = getEffectiveThreatList();
      const ratings = message.urls.slice(0, 60).map((u) => {
        try {
          if (typeof u !== 'string' || u.length > 2000 || !/^https?:\/\//i.test(u)) return { level: '' };
          const a = SafeLinkAnalyzer.analyzeUrl(u, { threatList, trustedData: cachedTrustedData, domainIndex: typeof cachedDomainIndex !== 'undefined' ? cachedDomainIndex : undefined });
          const level = a.score >= 45 ? 'bad' : a.score >= 20 ? 'warn' : a.isTrusted ? 'ok' : '';
          return { level, reasons: level === 'ok' ? [] : (a.reasons || []).slice(0, 2).map((r) => String(r.title).slice(0, 100)) };
        } catch (_) { return { level: '' }; }
      });
      return { ok: true, ratings };
    }
    if (type === 'GS_PAGE_SIGNAL') {
      if (!sender.tab) return { ok: false };
      const t = tabs[sender.tab.id];
      if (!t) return { ok: true };
      if (message.kind === 'fp' && typeof message.scriptUrl === 'string') {
        let h = ''; try { h = new URL(message.scriptUrl).hostname.toLowerCase(); } catch (_) {}
        // The page can forge this message, so treat it as weak evidence: the named host must really have served a script
        // to this tab, and one page load can report only a few hosts.
        const seen = t.domains[h.replace(/^www\./, '')];
        if (!seen || !seen.types.script || t.signals.fp >= 3) return { ok: true };
        t.signals.fp++;
        if (h && state.badger.enabled && state.privacy.canvasDetect && S.isThirdParty(h, t.host)) learn(t.host, h);
      } else if (message.kind === 'notif-blocked') t.signals.notif++;
      else if (message.kind === 'guard' && message.report && typeof message.report === 'object') {
        t.guard = { score: Number(message.report.score) || 0, reasons: (message.report.reasons || []).slice(0, 6).map((r) => ({ code: String(r.code || '').slice(0, 40), title: String(r.title || '').slice(0, 120) })), ts: Date.now() };
      }
      persistTabsSoon();
      return { ok: true };
    }

    if (!privileged) return { ok: false, error: 'Unauthorized sender.' };

    switch (type) {
      case 'GS_GET_STATE': {
        return { ok: true, state: { lists: state.lists, customFilters: state.customFilters, pausedSites: state.pausedSites, firewall: state.firewall,
          noscript: state.noscript, badger: { enabled: state.badger.enabled, rows: S.badgerSummary(state.badger.state).slice(0, 500), threshold: S.BADGER_THRESHOLD },
          privacy: state.privacy, guard: state.guard } };
      }
      case 'GS_GET_SITE': { const tab = await activeTab(message.tabId); return tab ? siteSummary(tab) : { ok: false, error: 'No active tab.' }; }
      case 'GS_SET': {
        const kind = SETTABLE[message.path];
        if (!kind || typeof message.value !== kind) return { ok: false, error: 'Invalid setting.' };
        if (message.path === 'privacy.refreshLists' && message.value && !(await hasConsent())) return { ok: false, error: 'Please read and accept the Online mode notice first.' };
        setPath(message.path, message.value);
        scheduleSave(); scheduleSync();
        if (message.path === 'privacy.webrtcShield') {
          try {
            const st = chrome.privacy.network.webRTCIPHandlingPolicy;
            if (message.value) await st.set({ value: 'default_public_interface_only' }); else await st.clear({});
          } catch (e) { return { ok: false, error: 'This browser does not allow changing the WebRTC setting.' }; }
        }
        if (message.path === 'privacy.refreshLists') {
          armRefresh(message.value);
          if (message.value) { const r = await refreshThreats(true); return Object.assign({ ok: true }, r); }
          await chrome.storage.local.remove('refreshedThreats').catch(() => {});
        }
        return { ok: true };
      }
      case 'GS_NETWORK_INFO': return networkInfo();
      case 'GS_VPN_SPEEDTEST': return speedTest();
      case 'GS_API_KEY_STATUS': return apiKeyStatus();
      case 'GS_API_KEY_SET': return apiKeySet(message.name, message.value);
      case 'GS_VT_CHECK': return vtCheck(message.url);
      case 'GS_HIBP_CHECK': return hibpCheck(message.email);
      case 'GS_ONLINE_CONSENT': { if (message.accept === true) { await chrome.storage.local.set({ onlineConsent: CONSENT_VERSION }); return { ok: true }; } return { ok: false }; }
      case 'GS_ONLINE_ANALYZE': return onlineAnalyze(message.input);
      case 'GS_VPN_STATUS': return vpnStatus();
      case 'GS_VPN_CONNECT': return vpnConnect(message);
      case 'GS_VPN_DISCONNECT': return vpnDisconnect();
      case 'GS_ONLINE_STATUS': return refreshStatus();
      case 'GS_ONLINE_UPDATE': { const r = await refreshThreats(true); return Object.assign({ ok: true }, r); }
      case 'GS_ONLINE_CHECK': return onlineCheck(message.host);
      case 'GS_SET_PAUSED': {
        const h = cleanHost(message.host); if (!h) return { ok: false, error: 'Invalid site.' };
        state.pausedSites = state.pausedSites.filter((x) => x !== h);
        if (message.paused) addToList(state.pausedSites, h, RANGES.paused.size);
        scheduleSave(); await syncAll(); return { ok: true };
      }
      case 'GS_SET_NOSCRIPT': {
        const h = cleanHost(message.host); if (!h) return { ok: false, error: 'Invalid site.' };
        const mode = message.mode;
        if (!['trusted', 'default', 'untrusted', 'custom'].includes(mode)) return { ok: false, error: 'Invalid mode.' };
        if (mode === 'default') delete state.noscript.sites[h];
        else {
          const entry = { mode };
          if (mode === 'custom') {
            const c = message.custom || {};
            entry.custom = { scriptsFirstParty: c.scriptsFirstParty !== false, scriptsThirdParty: !!c.scriptsThirdParty, inline: c.inline !== false, eval: c.eval !== false,
              objects: !!c.objects, frames: c.frames !== false, media: c.media !== false, fonts: c.fonts !== false,
              allowDomains: (Array.isArray(c.allowDomains) ? c.allowDomains : []).map(cleanHost).filter(Boolean).slice(0, 50) };
          }
          if (Object.keys(state.noscript.sites).length >= RANGES.noscript.size / 2 && !state.noscript.sites[h]) return { ok: false, error: 'Too many site rules.' };
          state.noscript.sites[h] = entry;
        }
        scheduleSave(); await syncAll(); return { ok: true };
      }
      case 'GS_SET_NS_DEFAULT': {
        if (!['default', 'strict'].includes(message.mode)) return { ok: false, error: 'Invalid mode.' };
        state.noscript.defaultMode = message.mode; scheduleSave(); await syncAll(); return { ok: true };
      }
      case 'GS_FIREWALL_SET': {
        const e = message.entry || {};
        const entry = { site: e.site === '*' ? '*' : cleanHost(e.site), dest: e.dest === '*' ? '*' : cleanHost(e.dest), type: e.type, party: e.party || 'any', action: e.action };
        if (!entry.site || !entry.dest || !S.buildFirewallRules([entry]).length) return { ok: false, error: 'Invalid rule.' };
        // one cell per site/dest/type
        state.firewall = state.firewall.filter((x) => !(x.site === entry.site && x.dest === entry.dest && x.type === entry.type));
        if (message.remove !== true) { if (state.firewall.length >= RANGES.firewall.size) return { ok: false, error: 'Too many firewall rules.' }; state.firewall.push(entry); }
        scheduleSave(); await syncAll(); return { ok: true };
      }
      case 'GS_FIREWALL_CLEAR': { state.firewall = []; scheduleSave(); await syncAll(); return { ok: true }; }
      case 'GS_BADGER_OVERRIDE': {
        const d = S.registrableDomain(cleanHost(message.domain)); if (!d) return { ok: false, error: 'Invalid domain.' };
        if (!message.action) delete state.badger.state.overrides[d];
        else if (['allow', 'block', 'cookieblock'].includes(message.action)) state.badger.state.overrides[d] = message.action;
        else return { ok: false, error: 'Invalid action.' };
        scheduleSave(); await syncAll(); return { ok: true };
      }
      case 'GS_BADGER_CLEAR': { state.badger.state = S.newBadgerState(); scheduleSave(); await syncAll(); return { ok: true }; }
      case 'GS_CUSTOM_FILTERS_SET': {
        const text = String(message.text || '');
        if (text.length > 400000) return { ok: false, error: 'Filter text is too large (400 KB max).' };
        state.customFilters.text = text; rebuildUserCosmetic(); await syncAll();
        return { ok: true, customFilters: state.customFilters };
      }
      case 'GS_LOG_GET': {
        const tab = await activeTab(message.tabId); const t = tab && tabs[tab.id];
        return { ok: true, host: t ? t.host : '', blocked: t ? t.blocked : 0, list: t ? t.blockedList.slice(-300).reverse() : [] };
      }
      case 'GS_LOG_TABS': {
        const all = await chrome.tabs.query({});
        return { ok: true, tabs: all.filter((x) => /^https?:/.test(x.url || '')).map((x) => ({ id: x.id, title: (x.title || x.url).slice(0, 60), host: siteOfTab(x) })) };
      }
      default: return { ok: false, error: 'Unsupported suite message.' };
    }
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!message || typeof message.type !== 'string' || !message.type.startsWith('GS_')) return false;
    handle(message, sender).then(sendResponse, (e) => sendResponse({ ok: false, error: (e && e.message) || 'Suite error' }));
    return true;
  });

  // ---------- opt-in threat-list refresh ----------
  // Off by default. Downloads ONE public list (URLhaus malware hostnames, CC0) once a day. Nothing about the user is sent;
  // the host only sees an ordinary request from the user's IP. The result is public threat data, not user data.
  const REFRESH_ALARM = 'sl-refresh-threats';
  const GH = 'https://raw.githubusercontent.com/';
  const URLHAUS_URL = GH + 'curbengh/urlhaus-filter/gh-pages/urlhaus-filter-domains.txt';
  const PHISH_BASE = GH + 'mitchellkrogza/Phishing.Database/master/';
  const PHISH_FEEDS = ['phishing-domains-NEW-today', 'phishing-domains-NEW-last-hour'];
  const REFRESH_MAX_LINES = 200000, REFRESH_MAX_CHARS = 5 * 1024 * 1024, REFRESH_STALE_MS = 5 * 3600 * 1000;
  const HOST_RE = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/;
  function parseThreatDomains(text) {
    const out = new Set();
    if (typeof text !== 'string') return [];
    const lines = text.split('\n', REFRESH_MAX_LINES + 1).slice(0, REFRESH_MAX_LINES);
    for (const raw of lines) {
      const l = raw.trim().toLowerCase();
      if (!l || l[0] === '#' || l.length > 253) continue;
      if (HOST_RE.test(l)) out.add(l);
    }
    return Array.from(out);
  }
  async function getText(url) {
    const res = await fetch(url, { credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const text = await res.text();
    if (text.length > REFRESH_MAX_CHARS) throw new Error('too large');
    return text;
  }
  // Online mode: public threat feeds only. Nothing about the user is sent; the hosts see an ordinary request from the user's IP.
  async function refreshThreats(force) {
    await ready();
    if (!state.privacy.refreshLists) return { refreshed: false };
    try {
      const prev = (await chrome.storage.local.get('refreshedThreats')).refreshedThreats;
      if (!force && prev && Date.now() - prev.updated < REFRESH_STALE_MS) return { refreshed: false };
      const all = new Set(); const counts = {}; const errors = [];
      try { const d = parseThreatDomains(await getText(URLHAUS_URL)); counts.malware = d.length; d.forEach((x) => all.add(x)); } catch (e) { errors.push('malware list'); }
      let phish = 0; const samples = [];
      for (const feed of PHISH_FEEDS) {
        try {
          const names = (await getText(PHISH_BASE + feed + '/' + feed + '.manifest.txt')).split('\n').map((x) => x.trim()).filter((x) => /^[A-Za-z0-9._-]+\.txt$/.test(x)).slice(0, 6);
          for (const n of names) for (const d of parseThreatDomains(await getText(PHISH_BASE + feed + '/' + n))) { if (!all.has(d)) { phish++; if (samples.length < 5) samples.push(d); } all.add(d); }
        } catch (e) { errors.push('phishing feed'); }
      }
      counts.phishing = phish;
      if (all.size < 100 && prev) return { refreshed: false, error: 'Could not update (' + errors.join(', ') + '). Using the last saved data.' };
      if (all.size < 100) return { refreshed: false, error: 'Could not download the lists. Check your connection.' };
      await chrome.storage.local.set({ refreshedThreats: { updated: Date.now(), domains: Array.from(all).slice(0, REFRESH_MAX_LINES), counts, samples } });
      return { refreshed: true, count: all.size, counts, partial: errors.length > 0 };
    } catch (e) { return { refreshed: false, error: 'Could not download the lists.' }; }
  }
  async function refreshStatus() {
    await ready();
    const v = (await chrome.storage.local.get('refreshedThreats')).refreshedThreats;
    return { ok: true, online: !!state.privacy.refreshLists, updated: v ? v.updated : 0, count: v ? v.domains.length : 0, counts: v ? v.counts || {} : {}, samples: v ? v.samples || [] : [] };
  }
  // One-off, user-started lookup: asks Cloudflare's malware-blocking DNS whether it blocks a hostname. Sends only that hostname.
  async function onlineCheck(host) {
    await ready();
    if (!state.privacy.refreshLists) return { ok: false, error: 'Turn on Online mode first.' };
    const h = String(host || '').trim().toLowerCase();
    if (!HOST_RE.test(h)) return { ok: false, error: 'Enter a site name like example.com (no https:// or path).' };
    try {
      const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), 7000);
      const res = await fetch('https://security.cloudflare-dns.com/dns-query?name=' + encodeURIComponent(h) + '&type=A', { headers: { accept: 'application/dns-json' }, credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer', signal: ctl.signal });
      clearTimeout(timer);
      if (!res.ok) return { ok: false, error: 'The lookup service did not answer (' + res.status + ').' };
      const j = await res.json();
      const answers = Array.isArray(j.Answer) ? j.Answer.map((a) => String(a.data)) : [];
      if (j.Status === 3) return { ok: true, verdict: 'missing', text: 'This name does not exist.' };
      if (answers.length && answers.every((a) => a === '0.0.0.0' || a === '::')) return { ok: true, verdict: 'blocked', text: "Cloudflare's malware filter blocks this site. Treat it as dangerous." };
      return { ok: true, verdict: 'clear', text: "Cloudflare's malware filter does not list this site. That does not prove it is safe." };
    } catch (e) { return { ok: false, error: 'Could not reach the lookup service. Check your connection.' }; }
  }

  // ---------- online mode: consent, link follow-up, domain age, proxy/VPN connector ----------
  const CONSENT_VERSION = 3;
  async function hasConsent() { return (await chrome.storage.local.get('onlineConsent')).onlineConsent === CONSENT_VERSION; }
  const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at', 'rb.gy', 'tiny.cc', 't.ly', 'lnkd.in', 'bl.ink', 'v.gd'];
  const isPrivateHost = (h) => h === 'localhost' || /\.(local|internal|lan)$/.test(h) || /^(127\.|10\.|192\.168\.|169\.254\.|0\.)/.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h) || h.includes(':') || /^\[/.test(h);
  function registrable(host) {
    const p = host.split('.');
    if (p.length <= 2) return host;
    const sld = ['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'nic'];
    return p[p.length - 1].length === 2 && sld.includes(p[p.length - 2]) ? p.slice(-3).join('.') : p.slice(-2).join('.');
  }
  async function timed(url, init, ms) {
    const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), ms || 8000);
    try { return await fetch(url, Object.assign({ credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer', signal: ctl.signal }, init || {})); } finally { clearTimeout(timer); }
  }
  // One user-started lookup that combines: follow a short link (HEAD only), Cloudflare malware DNS, domain age (RDAP).
  async function onlineAnalyze(input) {
    await ready();
    if (!state.privacy.refreshLists) return { ok: false, error: 'Turn on Online mode first.' };
    let raw = String(input || '').trim(); if (!raw || raw.length > 2000) return { ok: false, error: 'Enter a link or a site name.' };
    let u; try { u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : 'https://' + raw); } catch (_) { return { ok: false, error: 'That does not look like a link.' }; }
    if (!/^https?:$/.test(u.protocol)) return { ok: false, error: 'Only http and https links can be checked.' };
    const out = { ok: true, steps: [], finalUrl: u.href };
    const hostOf = (x) => x.hostname.replace(/\.$/, '').toLowerCase();
    if (SHORTENERS.includes(hostOf(u)) || SHORTENERS.some((x) => hostOf(u).endsWith('.' + x))) {
      if (isPrivateHost(hostOf(u))) return { ok: false, error: 'That address is not allowed.' };
      try {
        const r = await timed(u.href, { method: 'HEAD', redirect: 'follow' }, 8000);
        if (r.url && r.url !== u.href) { out.finalUrl = r.url; out.steps.push({ level: 'info', text: 'Short link leads to: ' + r.url }); u = new URL(r.url); }
        else out.steps.push({ level: 'info', text: 'The short link did not redirect, or the service blocked the lookup.' });
      } catch (_) { out.steps.push({ level: 'info', text: 'Could not follow the short link (timed out or blocked).' }); }
    }
    const host = hostOf(u);
    if (!HOST_RE.test(host)) { out.steps.push({ level: 'info', text: 'Address uses an IP or unusual host; online checks skipped. Be careful with links that show a number instead of a name.' }); return out; }
    const dns = await onlineCheck(host);
    out.steps.push(dns.ok ? { level: dns.verdict === 'blocked' ? 'bad' : 'ok', text: dns.text } : { level: 'info', text: 'Malware DNS check unavailable: ' + dns.error });
    try {
      const r = await timed('https://rdap.org/domain/' + encodeURIComponent(registrable(host)), { headers: { accept: 'application/rdap+json, application/json' } }, 9000);
      if (r.ok) {
        const j = await r.json(); const ev = (j.events || []).find((e) => e.eventAction === 'registration');
        if (ev && ev.eventDate) {
          const days = Math.floor((Date.now() - new Date(ev.eventDate).getTime()) / 86400000);
          out.ageDays = days;
          const text = days < 30 ? 'Registered only ' + days + ' days ago. Brand-new sites are common in scams (not proof).' : days < 180 ? 'Registered about ' + Math.round(days / 30) + ' months ago. Fairly new.' : 'Registered ' + (days >= 730 ? Math.floor(days / 365) + ' years' : Math.round(days / 30) + ' months') + ' ago. Established domain.';
          out.steps.push({ level: days < 30 ? 'bad' : days < 180 ? 'warn' : 'ok', text });
        } else out.steps.push({ level: 'info', text: 'No registration date was published for this domain.' });
      } else out.steps.push({ level: 'info', text: 'Domain age is not available for this domain.' });
    } catch (_) { out.steps.push({ level: 'info', text: 'Domain age lookup unavailable right now.' }); }
    try {
      const r = await timed('https://urlscan.io/api/v1/search/?q=domain:%22' + encodeURIComponent(host) + '%22&size=5', {}, 8000);
      if (r.ok) {
        const j = await r.json(); const n = (j.results || []).length;
        out.steps.push({ level: 'info', text: n ? ('Publicly scanned ' + n + '+ time(s) before on urlscan.io (a public scan archive).') : 'No public urlscan.io record found for this domain yet.' });
      }
    } catch (_) { /* optional extra signal */ }
    out.reportHost = host;
    return out;
  }

  // One-off, user-started lookup: identifies the network you're on (ISP/org name) so you can judge whether
  // it looks like a shared/public connection. Only your own public IP is looked up, by the lookup service itself.
  async function networkInfo() {
    await ready();
    if (!state.privacy.refreshLists) return { ok: false, error: 'Turn on Online mode first.' };
    try {
      const r = await timed('https://ipwho.is/', {}, 8000);
      const j = await r.json();
      if (!j || j.success === false) return { ok: false, error: 'Could not identify this network right now.' };
      const org = String(j.connection && (j.connection.org || j.connection.isp) || 'Unknown network');
      const asn = j.connection && j.connection.asn;
      const city = [j.city, j.country].filter(Boolean).join(', ');
      const hint = /hotel|guest|wifi|wi-fi|hotspot|airport|caf[ée]|library|campus|free|public/i.test(org)
        ? 'This looks like a shared or public network. Consider the VPN connector above.'
        : /mobile|cellular|wireless broadband/i.test(org)
        ? 'This looks like a mobile data connection.'
        : 'This looks like a home or office internet connection.';
      return { ok: true, org, asn, city, hint };
    } catch (e) { return { ok: false, error: 'Could not reach the lookup service.' }; }
  }
  // Round-trip time to a small, fixed public endpoint. Measures through whatever proxy/VPN is currently set.
  async function speedTest() {
    await ready();
    if (!state.privacy.refreshLists) return { ok: false, error: 'Turn on Online mode first.' };
    try {
      const t0 = Date.now();
      const r = await timed('https://cloudflare.com/cdn-cgi/trace', { cache: 'no-store' }, 9000);
      if (!r.ok) return { ok: false, error: 'No answer from the test server.' };
      await r.text();
      return { ok: true, ms: Date.now() - t0 };
    } catch (e) { return { ok: false, error: 'Timed out or blocked — the current server may be slow or down.' }; }
  }
  // ---------- bring-your-own API keys (optional, stored locally only, used only as typed, never modified) ----------
  const API_KEYS = ['vt', 'hibp'];
  async function apiKeyStatus() {
    const k = (await chrome.storage.local.get('apiKeys')).apiKeys || {};
    const out = {}; for (const name of API_KEYS) out[name] = !!(k[name] && k[name].length > 8);
    return { ok: true, keys: out };
  }
  async function apiKeySet(name, value) {
    if (!API_KEYS.includes(name)) return { ok: false, error: 'Unknown key.' };
    const v = String(value || '').trim();
    if (v && (v.length < 8 || v.length > 200)) return { ok: false, error: 'That does not look like a valid key.' };
    const k = (await chrome.storage.local.get('apiKeys')).apiKeys || {};
    if (v) k[name] = v; else delete k[name];
    await chrome.storage.local.set({ apiKeys: k });
    return { ok: true };
  }
  // VirusTotal: looks up an EXISTING public report only (no new scan is submitted, so no file/URL content of yours
  // is uploaded to VirusTotal — only the address is sent, exactly like the other checks above). Needs your own
  // free API key (virustotal.com/gui/join-us), entered below; SafeLink never sees or stores it anywhere but your browser.
  function b64url(s) { return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  async function vtCheck(url) {
    await ready();
    if (!state.privacy.refreshLists) return { ok: false, error: 'Turn on Online mode first.' };
    const keys = (await chrome.storage.local.get('apiKeys')).apiKeys || {};
    if (!keys.vt) return { ok: false, error: 'Add your own free VirusTotal API key below first.' };
    let u; try { u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : 'https://' + url); } catch (_) { return { ok: false, error: 'Not a valid link.' }; }
    try {
      const id = b64url(u.href);
      const r = await timed('https://www.virustotal.com/api/v3/urls/' + id, { headers: { 'x-apikey': keys.vt } }, 9000);
      if (r.status === 404) return { ok: true, found: false, text: 'Not in VirusTotal\u2019s database yet (no existing report).' };
      if (r.status === 401) return { ok: false, error: 'VirusTotal rejected that API key.' };
      if (!r.ok) return { ok: false, error: 'VirusTotal did not answer (' + r.status + ').' };
      const j = await r.json(); const st = j.data && j.data.attributes && j.data.attributes.last_analysis_stats;
      if (!st) return { ok: true, found: false, text: 'No analysis stats in the report.' };
      const flagged = (st.malicious || 0) + (st.suspicious || 0);
      return { ok: true, found: true, malicious: st.malicious || 0, suspicious: st.suspicious || 0, harmless: st.harmless || 0,
        text: flagged ? (flagged + ' security vendor(s) flag this URL on VirusTotal.') : 'No security vendors flag this URL on VirusTotal.' };
    } catch (e) { return { ok: false, error: 'Could not reach VirusTotal.' }; }
  }
  // Have I Been Pwned: checks one email against known public breaches. Needs your own paid API key
  // (haveibeenpwned.com/API/Key); SafeLink never sees or stores it anywhere but your browser.
  async function hibpCheck(email) {
    await ready();
    if (!state.privacy.refreshLists) return { ok: false, error: 'Turn on Online mode first.' };
    const keys = (await chrome.storage.local.get('apiKeys')).apiKeys || {};
    if (!keys.hibp) return { ok: false, error: 'Add your own Have I Been Pwned API key below first.' };
    const e = String(email || '').trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) || e.length > 254) return { ok: false, error: 'Enter a valid email address.' };
    try {
      const r = await timed('https://haveibeenpwned.com/api/v3/breachedaccount/' + encodeURIComponent(e) + '?truncateResponse=true', { headers: { 'hibp-api-key': keys.hibp } }, 9000);
      if (r.status === 404) return { ok: true, breaches: [], text: 'No breaches found for this address.' };
      if (r.status === 401) return { ok: false, error: 'Have I Been Pwned rejected that API key.' };
      if (r.status === 429) return { ok: false, error: 'Too many requests — wait a minute and try again.' };
      if (!r.ok) return { ok: false, error: 'Have I Been Pwned did not answer (' + r.status + ').' };
      const j = await r.json(); const names = j.map((b) => b.Name);
      return { ok: true, breaches: names, text: names.length + ' known breach(es) include this address: ' + names.slice(0, 8).join(', ') + (names.length > 8 ? '\u2026' : '') };
    } catch (e2) { return { ok: false, error: 'Could not reach Have I Been Pwned.' }; }
  }

  // Proxy connector ("bring your own VPN/proxy"): routes this browser through a server the user supplies. SafeLink provides no servers.
  const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
  const pacFor = (scheme, host, port) => {
    const hop = (scheme === 'socks5' ? 'SOCKS5 ' : scheme === 'https' ? 'HTTPS ' : 'PROXY ') + host + ':' + port;
    return 'function FindProxyForURL(url, host) {\n' +
      "  if (isPlainHostName(host) || host === 'localhost' || shExpMatch(host, '*.local') || shExpMatch(host, '127.*') || shExpMatch(host, '10.*') || shExpMatch(host, '192.168.*')) return 'DIRECT';\n" +
      "  return '" + hop + "';\n}"; // no DIRECT fallback on purpose: if the proxy is down, traffic stops instead of leaking
  };
  async function vpnStatus() {
    await ready();
    if (typeof browser !== 'undefined' && browser.runtime && browser.runtime.getBrowserInfo) return { ok: true, supported: false };
    if (!(chrome.proxy && chrome.proxy.settings)) return { ok: true, supported: false };
    const cfg = (await chrome.storage.local.get('vpnConfig')).vpnConfig || null;
    let connected = false;
    try { const g = await chrome.proxy.settings.get({ incognito: false }); connected = g.levelOfControl === 'controlled_by_this_extension' && g.value && g.value.mode === 'pac_script'; } catch (_) { /* no permission yet */ }
    return { ok: true, supported: true, connected, config: cfg };
  }
  async function vpnConnect(m) {
    await ready();
    if (!state.privacy.refreshLists || !(await hasConsent())) return { ok: false, error: 'Turn on Online mode first.' };
    const scheme = ['https', 'http', 'socks5'].includes(m.scheme) ? m.scheme : null;
    const host = String(m.host || '').trim().toLowerCase(), port = Number(m.port);
    if (!scheme || !(HOST_RE.test(host) || (IPV4_RE.test(host) && host.split('.').every((n) => Number(n) <= 255))) || !Number.isInteger(port) || port < 1 || port > 65535) return { ok: false, error: 'Check the server name and port.' };
    try {
      await chrome.proxy.settings.set({ value: { mode: 'pac_script', pacScript: { data: pacFor(scheme, host, port) } }, scope: 'regular' });
      await chrome.storage.local.set({ vpnConfig: { scheme, host, port } });
      return { ok: true };
    } catch (e) { return { ok: false, error: 'The browser refused the proxy setting. Another extension may control it.' }; }
  }
  async function vpnDisconnect() {
    try { await chrome.proxy.settings.clear({ scope: 'regular' }); return { ok: true }; } catch (e) { return { ok: false, error: 'Could not turn the proxy off.' }; }
  }
  function armRefresh(on) {
    if (!chrome.alarms) return;
    if (on) chrome.alarms.create(REFRESH_ALARM, { periodInMinutes: 360 }); else chrome.alarms.clear(REFRESH_ALARM);
  }
  if (chrome.alarms) chrome.alarms.onAlarm.addListener((a) => { if (a && a.name === REFRESH_ALARM) refreshThreats(false); });
  // Whenever the browser comes back online or starts, top up the data (only if Online mode is on and the data is stale).
  try { self.addEventListener('online', () => { refreshThreats(false); }); } catch (_) { /* not a worker */ }
  if (chrome.runtime.onStartup) chrome.runtime.onStartup.addListener(() => { ready().then(() => { armRefresh(!!state.privacy.refreshLists); refreshThreats(false); }); });

  chrome.runtime.onInstalled.addListener(() => { ready(); });
  ready();
  self.SafeLinkSuiteBg = { syncStatic, syncAll, ready, parseThreatDomains, refreshThreats, onlineCheck, networkInfo, vtCheck, hibpCheck };
})();
