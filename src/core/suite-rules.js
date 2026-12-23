/* SafeLink Guardian — pure rule builders and learning logic for the "Guard Suite"
 * (uBlock-style firewall, NoScript-style script control, Privacy Badger-style learning, privacy headers).
 * No browser APIs: used by the service worker and unit-tested in Node.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SafeLinkSuite = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const SUBRESOURCE_TYPES = ['script', 'image', 'stylesheet', 'xmlhttprequest', 'sub_frame', 'media', 'font', 'ping', 'websocket', 'object', 'other'];
  const FRAME_TYPES = ['main_frame', 'sub_frame'];

  // Public-suffix approximation (enough for first/third-party decisions; not a full PSL).
  const TWO_LEVEL_SUFFIXES = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'com.au', 'net.au', 'org.au', 'edu.au', 'co.in', 'ac.in', 'gov.in', 'org.in',
    'net.in', 'edu.in', 'res.in', 'nic.in', 'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'com.br', 'com.cn', 'com.mx', 'co.za', 'co.nz', 'com.sg', 'com.hk', 'com.tw',
    'com.tr', 'co.kr', 'com.ar', 'com.pk', 'com.bd', 'com.my', 'co.id', 'com.vn', 'com.ph', 'com.ng', 'co.ke', 'com.eg', 'com.sa', 'com.ua', 'com.pl',
    // shared hosting platforms where every subdomain is a different owner
    'github.io', 'gitlab.io', 'herokuapp.com', 'vercel.app', 'netlify.app', 'pages.dev', 'workers.dev', 'web.app', 'firebaseapp.com', 'blogspot.com',
    'wordpress.com', 'azurewebsites.net', 'cloudfront.net', 'amazonaws.com', 'appspot.com', 'onrender.com', 'surge.sh', 'glitch.me', 'repl.co', 'ngrok.io',
    'ngrok-free.app', 'trycloudflare.com', 'duckdns.org', 'weebly.com', 'wixsite.com', 'myshopify.com']);

  function normHost(h) { return String(h || '').trim().toLowerCase().replace(/^www\./, '').replace(/\.$/, ''); }

  function registrableDomain(host) {
    const h = normHost(host);
    if (!h) return '';
    if (/^[\d.]+$/.test(h) || h.includes(':') || !h.includes('.')) return h;
    const parts = h.split('.');
    if (parts.length <= 2) return h;
    const last2 = parts.slice(-2).join('.');
    if (TWO_LEVEL_SUFFIXES.has(last2)) return parts.slice(-3).join('.');
    return last2;
  }

  function isThirdParty(requestHost, firstPartyHost) {
    const a = registrableDomain(requestHost), b = registrableDomain(firstPartyHost);
    return !!a && !!b && a !== b;
  }

  // ---------- NoScript-style CSP ----------
  function sanitizeDomain(d) {
    const x = normHost(d);
    return /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(x) && x.length <= 253 ? x : '';
  }

  /** Build a Content-Security-Policy value from a NoScript-style policy. Returns '' when nothing is restricted. */
  function buildCsp(policy) {
    const p = Object.assign({ scriptsFirstParty: true, scriptsThirdParty: true, inline: true, eval: true, allowDomains: [],
      objects: true, frames: true, media: true, fonts: true }, policy || {});
    const directives = [];
    const src = [];
    if (p.scriptsFirstParty) src.push("'self'");
    if (p.scriptsThirdParty) src.push('https:', 'http:');
    for (const d of (p.allowDomains || []).map(sanitizeDomain).filter(Boolean)) src.push('https://' + d, 'https://*.' + d);
    if (src.length && p.inline) src.push("'unsafe-inline'");
    if (src.length && p.eval) src.push("'unsafe-eval'");
    if (!(p.scriptsFirstParty && p.scriptsThirdParty && p.inline && p.eval)) {
      directives.push('script-src ' + (src.length ? Array.from(new Set(src)).join(' ') : "'none'"));
    }
    if (!p.objects) directives.push("object-src 'none'");
    if (!p.frames) directives.push("frame-src 'none'");
    if (!p.media) directives.push("media-src 'none'");
    if (!p.fonts) directives.push("font-src 'none'");
    return directives.join('; ');
  }

  const UNTRUSTED_POLICY = { scriptsFirstParty: false, scriptsThirdParty: false, inline: false, eval: false, allowDomains: [], objects: false, frames: true, media: true, fonts: true };

  function cspRule(csp, condition, priority) {
    return { priority, action: { type: 'modifyHeaders', responseHeaders: [{ header: 'content-security-policy', operation: 'append', value: csp }] }, condition };
  }

  /** ns = { defaultMode: 'default'|'strict', sites: { host: { mode: 'trusted'|'default'|'untrusted'|'custom', custom: {...} } } } */
  function buildNoscriptRules(ns) {
    const rules = [];
    const sites = (ns && ns.sites) || {};
    const strict = ns && ns.defaultMode === 'strict';
    const exempt = [];
    for (const raw of Object.keys(sites)) {
      const host = sanitizeDomain(raw);
      if (!host) continue;
      const s = sites[raw] || {};
      const cond = { requestDomains: [host], resourceTypes: FRAME_TYPES };
      if (s.mode === 'untrusted') {
        rules.push(cspRule(buildCsp(UNTRUSTED_POLICY), cond, 20));
      } else if (s.mode === 'custom') {
        exempt.push(host);
        const csp = buildCsp(s.custom);
        if (csp) rules.push(cspRule(csp, cond, 20));
      } else if (strict) {
        exempt.push(host); // trusted/default sites keep JS in strict mode
      }
    }
    if (strict) {
      const cond = { resourceTypes: FRAME_TYPES };
      if (exempt.length) cond.excludedRequestDomains = Array.from(new Set(exempt)).slice(0, 1000);
      // catch-all (lowest of the NoScript priorities); untrusted sites also match, which only repeats the same restriction
      rules.push(cspRule(buildCsp(UNTRUSTED_POLICY), cond, 10));
    }
    return rules;
  }

  // ---------- uBlock-style dynamic firewall ----------
  const FW_TYPES = { script: ['script'], frame: ['sub_frame'], image: ['image'], media: ['media'], font: ['font'], css: ['stylesheet'],
    xhr: ['xmlhttprequest', 'websocket', 'ping'], other: ['other', 'object'], '*': SUBRESOURCE_TYPES };

  /** entries: [{site:'*'|host, dest:'*'|domain, type:'*'|script|frame|image|media|font|css|xhr|other, party:'3p'|'1p'|'any', action:'block'|'allow'}] */
  function buildFirewallRules(entries) {
    const out = [];
    const seen = new Set();
    for (const e of entries || []) {
      if (!e) continue;
      const site = e.site === '*' ? '*' : sanitizeDomain(e.site);
      const dest = e.dest === '*' ? '*' : sanitizeDomain(e.dest);
      const types = FW_TYPES[e.type];
      if (!site || !dest || !types || !['block', 'allow'].includes(e.action)) continue;
      if (site === '*' && dest === '*' && e.action === 'block' && e.party !== '3p') continue; // refuse "block everything everywhere"
      const cond = { resourceTypes: types.slice() };
      if (site !== '*') cond.initiatorDomains = [site];
      if (dest !== '*') cond.requestDomains = [dest];
      if (e.party === '3p') cond.domainType = 'thirdParty'; else if (e.party === '1p') cond.domainType = 'firstParty';
      const key = JSON.stringify([cond, e.action]);
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ priority: e.action === 'allow' ? 200 : 100, action: { type: e.action }, condition: cond });
    }
    return out;
  }

  /** Per-site "power off": allow everything initiated by these sites (above all blocking rules except allowAllRequests). */
  function buildPausedRules(hosts) {
    const out = [];
    for (const raw of hosts || []) {
      const h = sanitizeDomain(raw);
      if (h) out.push({ priority: 1000, action: { type: 'allow' }, condition: { initiatorDomains: [h], resourceTypes: SUBRESOURCE_TYPES } });
    }
    return out;
  }

  // ---------- Privacy headers ----------
  function buildPrivacyHeaderRules(p) {
    const rules = [];
    const headers = [];
    if (!p) return rules;
    if (p.gpc) headers.push({ header: 'Sec-GPC', operation: 'set', value: '1' });
    if (p.dnt) headers.push({ header: 'DNT', operation: 'set', value: '1' });
    if (headers.length) rules.push({ priority: 1, action: { type: 'modifyHeaders', requestHeaders: headers },
      condition: { resourceTypes: ['main_frame'].concat(SUBRESOURCE_TYPES), excludedRequestDomains: ['localhost', '127.0.0.1'] } });
    if (p.trimReferrer) rules.push({ priority: 1, action: { type: 'modifyHeaders', requestHeaders: [{ header: 'referer', operation: 'remove' }] },
      condition: { domainType: 'thirdParty', resourceTypes: SUBRESOURCE_TYPES } });
    return rules;
  }

  // ---------- Privacy Badger-style learning ----------
  const BADGER_THRESHOLD = 3;
  const MAX_SITES_STORED = 5;
  const MAX_OBSERVED = 4000;

  // Domains that many sites need to function: never fully blocked, only stripped of cookies.
  const YELLOWLIST = new Set(['google.com', 'googleapis.com', 'gstatic.com', 'googleusercontent.com', 'youtube.com', 'ytimg.com', 'ggpht.com', 'gmail.com',
    'cloudflare.com', 'cloudflare.net', 'jsdelivr.net', 'unpkg.com', 'bootstrapcdn.com', 'jquery.com', 'fontawesome.com', 'typekit.net', 'hcaptcha.com',
    'recaptcha.net', 'stripe.com', 'stripe.network', 'paypal.com', 'paypalobjects.com', 'cloudfront.net', 'akamaihd.net', 'akamaized.net', 'fastly.net',
    'azureedge.net', 'wp.com', 'wordpress.com', 'gravatar.com', 'githubusercontent.com', 'github.io', 'github.com', 'twimg.com', 'fbcdn.net', 'licdn.com',
    'microsoft.com', 'live.com', 'office.com', 'office365.com', 'windows.net', 'msecnd.net', 'apple.com', 'icloud.com', 'amazonaws.com', 'razorpay.com',
    'cdnjs.com', 'polyfill.io', 'vimeo.com', 'vimeocdn.com', 'bing.com', 'yandex.net', 'disqus.com', 'disquscdn.com']);

  function newBadgerState() { return { observed: {}, learned: {}, overrides: {}, disabledSites: [] }; }

  /**
   * Record evidence that `thirdPartyHost` tracked the user on `firstPartyHost`.
   * Returns { changed, decision } where decision is the new learned action (or '' if unchanged).
   */
  function recordTracking(state, firstPartyHost, thirdPartyHost) {
    const fp = registrableDomain(firstPartyHost), tp = registrableDomain(thirdPartyHost);
    if (!fp || !tp || fp === tp) return { changed: false, decision: '' };
    if (state.disabledSites && state.disabledSites.includes(fp)) return { changed: false, decision: '' };
    if (state.overrides[tp]) return { changed: false, decision: '' };
    let o = state.observed[tp];
    if (!o) {
      if (Object.keys(state.observed).length >= MAX_OBSERVED) return { changed: false, decision: '' };
      o = state.observed[tp] = { sites: [], count: 0 };
    }
    if (o.sites.includes(fp)) return { changed: false, decision: '' };
    o.count++;
    if (o.sites.length < MAX_SITES_STORED) o.sites.push(fp);
    if (o.count >= BADGER_THRESHOLD && !state.learned[tp]) {
      state.learned[tp] = YELLOWLIST.has(tp) ? 'cookieblock' : 'block';
      return { changed: true, decision: state.learned[tp] };
    }
    return { changed: true, decision: '' };
  }

  /** Does a cookie value look like a per-user identifier (not a flag like "1" or "en")? */
  function cookieLooksLikeId(value) {
    const v = String(value || '').replace(/^"|"$/g, '');
    if (v.length < 8) return false;
    if (!/^[A-Za-z0-9._%+\-=~:]+$/.test(v)) return false;
    return new Set(v).size >= 6 && (/\d/.test(v) || /[A-Z]/.test(v));
  }
  /** Request Cookie header ("a=1; b=xyz") or a Set-Cookie header ("sid=abc; Path=/"). */
  function hasIdentifyingCookie(headerValue, isSetCookie) {
    const parts = isSetCookie ? [String(headerValue || '').split(';')[0]] : String(headerValue || '').split(';');
    return parts.some((p) => { const i = p.indexOf('='); return i > 0 && cookieLooksLikeId(p.slice(i + 1).trim()); });
  }

  function badgerDecision(state, thirdPartyHost) {
    const tp = registrableDomain(thirdPartyHost);
    return state.overrides[tp] || state.learned[tp] || 'allow';
  }

  /** Decisions as rules. override 'allow' wins over learned decisions. */
  function buildBadgerRules(state, opts) {
    const o = Object.assign({ maxDomains: 4000, chunk: 200 }, opts || {});
    const blocks = [], cookie = [], allow = [];
    const all = Object.assign({}, state.learned, state.overrides);
    for (const d of Object.keys(all)) {
      const dom = sanitizeDomain(d);
      if (!dom) continue;
      const action = all[d];
      if (action === 'block') blocks.push(dom);
      else if (action === 'cookieblock') cookie.push(dom);
      else if (action === 'allow') allow.push(dom);
    }
    const rules = [];
    const chunks = (arr) => { const r = []; for (let i = 0; i < arr.length; i += o.chunk) r.push(arr.slice(i, i + o.chunk)); return r; };
    let budget = o.maxDomains;
    for (const c of chunks(blocks.slice(0, budget))) rules.push({ priority: 50, action: { type: 'block' }, condition: { requestDomains: c, domainType: 'thirdParty', resourceTypes: SUBRESOURCE_TYPES } });
    budget -= Math.min(blocks.length, budget);
    for (const c of chunks(cookie.slice(0, Math.max(0, budget)))) rules.push({ priority: 50,
      action: { type: 'modifyHeaders', requestHeaders: [{ header: 'cookie', operation: 'remove' }], responseHeaders: [{ header: 'set-cookie', operation: 'remove' }] },
      condition: { requestDomains: c, domainType: 'thirdParty', resourceTypes: SUBRESOURCE_TYPES } });
    for (const c of chunks(allow.slice(0, 500))) rules.push({ priority: 60, action: { type: 'allow' }, condition: { requestDomains: c, domainType: 'thirdParty', resourceTypes: SUBRESOURCE_TYPES } });
    return rules;
  }

  function badgerSummary(state) {
    const rows = [];
    const keys = new Set([...Object.keys(state.observed), ...Object.keys(state.overrides), ...Object.keys(state.learned)]);
    for (const d of keys) {
      rows.push({ domain: d, sites: (state.observed[d] && state.observed[d].count) || 0, learned: state.learned[d] || '', override: state.overrides[d] || '',
        effective: state.overrides[d] || state.learned[d] || 'allow' });
    }
    rows.sort((a, b) => (b.effective !== 'allow') - (a.effective !== 'allow') || b.sites - a.sites || a.domain.localeCompare(b.domain));
    return rows;
  }

  // ---------- Link tracking cleaner (content-side redirectors) ----------
  const REDIRECTORS = [
    { host: /(^|\.)google\.[a-z.]+$/, path: /^\/url$/, params: ['q', 'url'] },
    { host: /(^|\.)facebook\.com$/, path: /^\/l\.php$/, params: ['u'] },
    { host: /^l\.messenger\.com$/, path: /^\/l\.php$/, params: ['u'] },
    { host: /^l\.instagram\.com$/, path: /^\/$/, params: ['u'] },
    { host: /^out\.reddit\.com$/, path: /^\//, params: ['url'] },
    { host: /(^|\.)youtube\.com$/, path: /^\/redirect$/, params: ['q'] },
    { host: /(^|\.)linkedin\.com$/, path: /^\/safety\/go/, params: ['url'] },
    { host: /^(www\.)?bing\.com$/, path: /^\/ck\/a$/, params: [] },
    { host: /^(www\.)?slack-redir\.net$/, path: /^\/link$/, params: ['url'] },
    { host: /^steamcommunity\.com$/, path: /^\/linkfilter\//, params: ['u', 'url'] }
  ];

  /** If `href` is a known tracking redirector pointing at an http(s) URL, return the destination; else ''. */
  function unwrapRedirector(href) {
    let u;
    try { u = new URL(href); } catch (_) { return ''; }
    if (!/^https?:$/.test(u.protocol)) return '';
    for (const r of REDIRECTORS) {
      if (!r.host.test(u.hostname) || !r.path.test(u.pathname)) continue;
      for (const p of r.params) {
        const v = u.searchParams.get(p);
        if (v && /^https?:\/\//i.test(v)) { try { return new URL(v).href; } catch (_) { /* ignore */ } }
      }
    }
    return '';
  }

  /** Assign sequential ids and a stable shape. */
  function assignIds(rules, startId, max) {
    const out = [];
    let id = startId;
    for (const r of rules.slice(0, max)) { out.push(Object.assign({ id: id++ }, r)); }
    return out;
  }

  return { SUBRESOURCE_TYPES, FRAME_TYPES, registrableDomain, isThirdParty, buildCsp, UNTRUSTED_POLICY, buildNoscriptRules, buildFirewallRules, buildPausedRules,
    buildPrivacyHeaderRules, newBadgerState, recordTracking, badgerDecision, buildBadgerRules, badgerSummary, cookieLooksLikeId, hasIdentifyingCookie, unwrapRedirector, assignIds, sanitizeDomain,
    YELLOWLIST, BADGER_THRESHOLD };
});
