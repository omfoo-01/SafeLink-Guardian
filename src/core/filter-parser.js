/* SafeLink Guardian — filter-list engine (uBlock/AdBlock-style syntax -> Chrome declarativeNetRequest + cosmetic CSS)
 * Pure functions, no browser APIs: usable in the service worker, the build script and unit tests.
 *
 * Supported network syntax: ||domain^  |http://  plain substrings  * wildcards  ^ separators  @@ exceptions
 *   options: third-party/3p, ~third-party/1p, script, image, stylesheet/css, xmlhttprequest/xhr, subdocument/frame,
 *            media, font, ping, websocket, object, other, document (exceptions), domain=a.com|~b.com,
 *            denyallow=, important, match-case, and ~type negations.
 * Supported cosmetic syntax: ##selector, domain##selector, ~domain##selector, #@# (unhide). Hosts-file lines and bare domains too.
 * NOT supported (counted in stats.unsupported and skipped): regex filters, scriptlets (+js), procedural cosmetics
 *   (:has-text, :xpath, :matches-css ...), $redirect, $removeparam, $csp, $replace, $badfilter, popup rules.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SafeLinkFilterParser = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const TYPE_MAP = {
    script: 'script', image: 'image', stylesheet: 'stylesheet', css: 'stylesheet',
    xmlhttprequest: 'xmlhttprequest', xhr: 'xmlhttprequest', subdocument: 'sub_frame', frame: 'sub_frame',
    media: 'media', font: 'font', ping: 'ping', websocket: 'websocket', object: 'object', other: 'other'
  };
  const ALL_SUBRESOURCE_TYPES = ['script', 'image', 'stylesheet', 'xmlhttprequest', 'sub_frame', 'media', 'font', 'ping', 'websocket', 'object', 'other'];
  const UNSUPPORTED_OPTIONS = ['redirect', 'redirect-rule', 'removeparam', 'queryprune', 'csp', 'replace', 'rewrite', 'badfilter', 'popup', 'popunder',
    'generichide', 'elemhide', 'specifichide', 'inline-script', 'inline-font', 'header', 'permissions', 'cname', 'to', 'from', 'method', 'all'];
  const PROCEDURAL = /:(has-text|-abp-|xpath|matches-css|matches-attr|matches-path|min-text-length|upward|watch-attr|remove|style|others|nth-ancestor|contains|properties|if|if-not|not-has)\(|\+js\(|\{|\}|;|\\/i;
  const HOST_ONLY = /^[a-z0-9]([a-z0-9._-]*[a-z0-9])?\.[a-z]{2,}$/i;
  const DOMAIN_CHARS = /^[a-z0-9.-]+$/i;

  function emptyStats() {
    return { lines: 0, network: 0, networkBlock: 0, networkAllow: 0, cosmeticGeneric: 0, cosmeticSpecific: 0, cosmeticUnhide: 0, unsupported: 0, invalid: 0 };
  }

  function normDomain(d) {
    return String(d || '').trim().toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
  }

  function parseCosmetic(line) {
    // returns {selector, include[], exclude[], unhide} | null (not cosmetic) | 'unsupported'
    let idx = line.indexOf('#@#');
    let unhide = false;
    if (idx >= 0) unhide = true;
    else idx = line.indexOf('##');
    let procedural = false;
    if (idx < 0 && !unhide) { const q = line.indexOf('#?#'); if (q >= 0) { idx = q; procedural = true; } }
    if (idx < 0) {
      if (/#[?$%]#|#@[?$%]#/.test(line)) return 'unsupported';
      return null;
    }
    const domainPart = line.slice(0, idx);
    let selector = line.slice(idx + (unhide || procedural ? 3 : 2)).trim();
    // Supported procedural form: "site.com##css:has-text(plain words)" (hides elements whose text contains the words). Needs a site name.
    const ht = /^([^{};\\]{1,200}?):has-text\(([^()\/\\]{1,60})\)$/.exec(selector);
    if (ht && domainPart && !unhide && !PROCEDURAL.test(ht[1])) selector = ht[1].trim() + '\u0001' + ht[2];
    else if (procedural) return 'unsupported';
    if (!selector || (selector.indexOf('\u0001') < 0 && PROCEDURAL.test(selector)) || selector.length > 400) return 'unsupported';
    if (/^\^|^\+js/.test(selector)) return 'unsupported';
    const include = [], exclude = [];
    if (domainPart) {
      for (const raw of domainPart.split(',')) {
        const d = raw.trim();
        if (!d) continue;
        if (d.startsWith('~')) exclude.push(normDomain(d.slice(1))); else include.push(normDomain(d));
      }
      if ([...include, ...exclude].some((d) => !DOMAIN_CHARS.test(d))) return 'unsupported';
    }
    return { selector, include, exclude, unhide };
  }

  function parseOptions(optString) {
    const o = { types: [], excludedTypes: [], thirdParty: null, domains: [], excludedDomains: [], denyallow: [],
      important: false, matchCase: false, document: false, removeparam: '', unsupported: false };
    for (const raw of optString.split(',')) {
      const opt = raw.trim().toLowerCase();
      if (!opt) continue;
      const neg = opt.startsWith('~');
      const nameVal = (neg ? opt.slice(1) : opt);
      const eq = nameVal.indexOf('=');
      const name = eq >= 0 ? nameVal.slice(0, eq) : nameVal;
      const value = eq >= 0 ? nameVal.slice(eq + 1) : '';
      if (name === 'third-party' || name === '3p') o.thirdParty = !neg;
      else if (name === 'first-party' || name === '1p') o.thirdParty = neg;
      else if (name === 'important') o.important = true;
      else if (name === 'match-case') o.matchCase = true;
      else if (name === 'document' || name === 'doc') o.document = !neg;
      else if (name === 'removeparam' || name === 'queryprune') { if (!neg && /^[a-z0-9_.-]{1,60}$/.test(value)) o.removeparam = value; else o.unsupported = true; }
      else if (name === 'domain') {
        for (const d of value.split('|')) {
          const nd = normDomain(d.replace(/^~/, ''));
          if (!nd || !DOMAIN_CHARS.test(nd)) { o.unsupported = true; continue; }
          if (d.startsWith('~')) o.excludedDomains.push(nd); else o.domains.push(nd);
        }
      } else if (name === 'denyallow') {
        for (const d of value.split('|')) { const nd = normDomain(d); if (nd && DOMAIN_CHARS.test(nd)) o.denyallow.push(nd); else o.unsupported = true; }
      } else if (TYPE_MAP[name]) {
        (neg ? o.excludedTypes : o.types).push(TYPE_MAP[name]);
      } else if (UNSUPPORTED_OPTIONS.includes(name) || name) {
        o.unsupported = true;
      }
    }
    return o;
  }

  function parseNetwork(line) {
    let exception = false;
    let body = line;
    if (body.startsWith('@@')) { exception = true; body = body.slice(2); }
    let optString = '';
    const dollar = body.lastIndexOf('$');
    if (dollar >= 0) {
      const maybe = body.slice(dollar + 1);
      // options never contain '/' (except domain= values never do either) — guards against '$' inside URLs
      if (/^[~a-z0-9_,=|.*:-]+$/i.test(maybe) && !maybe.includes('/')) { optString = maybe; body = body.slice(0, dollar); }
    }
    const opts0 = parseOptions(optString);
    if (opts0.unsupported) return 'unsupported';
    // $removeparam=name with no address pattern: strip that query parameter everywhere (page loads only)
    if (opts0.removeparam && !exception && (body === '*' || body === '')) return { exception, pattern: '', removeparam: opts0.removeparam, opts: opts0 };
    if (!body) return 'invalid';
    if (opts0.removeparam) {
      if (exception || body.startsWith('/') || /[^\x20-\x7e]/.test(body)) return 'unsupported';
      return { exception, pattern: body, removeparam: opts0.removeparam, opts: opts0 };
    }
    if (body.length > 2 && body.startsWith('/') && body.endsWith('/')) {
      // regex filter: keep only what Chrome's RE2 engine accepts (no look-around, no back-references)
      const re = body.slice(1, -1);
      if (re.length > 250 || /\(\?|\\[1-9]|\\[kK]</.test(re) || /[^\x20-\x7e]/.test(re)) return 'unsupported';
      // Chrome's regex engine has a memory cap: skip big counted repeats and wide alternations (checked against Chrome's isRegexSupported)
      if (/\{\d{2,}/.test(re) || /\{\d+,\d{2,}\}/.test(re) || (re.includes('|') && /\.[*+]/.test(re))) return 'unsupported';
      try { new RegExp(re); } catch (_) { return 'unsupported'; }
      return { exception, pattern: '', regex: re, opts: opts0 };
    }
    if (/[^\x20-\x7e]/.test(body)) return 'unsupported'; // IDN / non-ASCII: DNR needs punycode
    return { exception, pattern: body, opts: opts0 };
  }

  function parseHostsLine(line) {
    const m = /^(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\s+([a-z0-9._-]+)\s*(?:#.*)?$/i.exec(line);
    if (m) {
      const h = normDomain(m[1]);
      if (['localhost', 'localhost.localdomain', 'local', 'broadcasthost', 'ip6-localhost', 'ip6-loopback', '0.0.0.0'].includes(h)) return null;
      return HOST_ONLY.test(h) ? h : null;
    }
    return null;
  }

  /** Parse a list into network + cosmetic structures. */
  function parseList(text, options) {
    const opts = options || {};
    const network = [];
    const cosmetic = [];
    const stats = emptyStats();
    for (const raw of String(text || '').split(/\r?\n/)) {
      stats.lines++;
      const line = raw.trim();
      if (!line || line[0] === '!' || line.startsWith('[') || (line[0] === '#' && !/^#[@?$%]?#/.test(line))) continue;

      const host = parseHostsLine(line);
      if (host) { network.push({ exception: false, domain: host, opts: parseOptions('') }); stats.network++; stats.networkBlock++; continue; }
      if (!/\s/.test(line) && HOST_ONLY.test(line) && !line.includes('/') && opts.allowBareDomains) {
        network.push({ exception: false, domain: normDomain(line), opts: parseOptions('') }); stats.network++; stats.networkBlock++; continue;
      }

      const cos = parseCosmetic(line);
      if (cos === 'unsupported') { stats.unsupported++; continue; }
      if (cos) {
        if (cos.unhide) stats.cosmeticUnhide++; else if (cos.include.length) stats.cosmeticSpecific++; else stats.cosmeticGeneric++;
        cosmetic.push(cos);
        continue;
      }

      const net = parseNetwork(line);
      if (net === 'invalid') { stats.invalid++; continue; }
      if (net === 'unsupported') { stats.unsupported++; continue; }

      // domain-only form: ||example.com^  (optionally without ^)
      let domain = null;
      const m = /^\|\|([a-z0-9.-]+)\^?$/i.exec(net.pattern);
      if (m && HOST_ONLY.test(m[1])) domain = normDomain(m[1]);
      network.push({ exception: net.exception, domain: net.removeparam ? null : domain, pattern: net.regex || (domain && !net.removeparam) ? null : net.pattern, regex: net.regex || '', removeparam: net.removeparam || '', opts: net.opts });
      stats.network++;
      if (net.exception) stats.networkAllow++; else stats.networkBlock++;
    }
    return { network, cosmetic, stats };
  }

  function validUrlFilter(p) {
    if (!p || p.length > 1000) return false;
    if (p === '*' || p === '||' || p === '|') return false;
    return true;
  }

  /** Convert parsed network filters to DNR rules. Domain-only filters with identical options are merged into one rule. */
  function toDnrRules(networkFilters, config) {
    const cfg = Object.assign({ startId: 1, maxRules: 30000, chunk: 400 }, config || {});
    const groups = new Map();
    const singles = [];
    let dropped = 0;

    function base(f) {
      const o = f.opts;
      const cond = {};
      if (o.thirdParty === true) cond.domainType = 'thirdParty';
      else if (o.thirdParty === false) cond.domainType = 'firstParty';
      if (o.types.length) cond.resourceTypes = Array.from(new Set(o.types));
      else if (o.excludedTypes.length) cond.excludedResourceTypes = Array.from(new Set(o.excludedTypes));
      if (o.domains.length) cond.initiatorDomains = Array.from(new Set(o.domains));
      if (o.excludedDomains.length) cond.excludedInitiatorDomains = Array.from(new Set(o.excludedDomains));
      if (o.denyallow.length) cond.excludedRequestDomains = Array.from(new Set(o.denyallow));
      if (o.matchCase) cond.isUrlFilterCaseSensitive = true;
      let action, priority;
      if (f.exception) {
        if (o.document && !o.types.length) {
          action = { type: 'allowAllRequests' };
          cond.resourceTypes = ['main_frame', 'sub_frame'];
          priority = 5;
        } else { action = { type: 'allow' }; priority = 2; }
      } else {
        action = { type: 'block' };
        priority = o.important ? 4 : 1;
        // a block with $document would block the page itself: keep default (sub-resources) semantics
      }
      return { action, priority, cond };
    }

    const removeGlobal = new Set();
    const regexRules = [];
    for (const f of networkFilters) {
      if (f.removeparam) {
        // strip a tracking parameter from page loads; address-specific ones become their own rule
        if (!f.pattern && !f.opts.domains.length) { removeGlobal.add(f.removeparam); continue; }
        if (f.pattern && validUrlFilter(f.pattern)) singles.push({ remove: f.removeparam, pattern: f.pattern, opts: f.opts });
        else dropped++;
        continue;
      }
      if (f.regex) { if (regexRules.length < 400) regexRules.push(f); else dropped++; continue; }
      const b = base(f);
      if (f.domain) {
        const key = JSON.stringify([b.action.type, b.priority, b.cond]);
        let g = groups.get(key);
        if (!g) { g = { b, domains: new Set() }; groups.set(key, g); }
        g.domains.add(f.domain);
      } else {
        if (!validUrlFilter(f.pattern)) { dropped++; continue; }
        singles.push({ b, pattern: f.pattern });
      }
    }

    const rules = [];
    let id = cfg.startId;
    for (const g of groups.values()) {
      const domains = Array.from(g.domains);
      for (let i = 0; i < domains.length; i += cfg.chunk) {
        rules.push({ id: id++, priority: g.b.priority, action: g.b.action,
          condition: Object.assign({ requestDomains: domains.slice(i, i + cfg.chunk) }, g.b.cond) });
      }
    }
    const seen = new Set();
    if (removeGlobal.size) {
      const names = Array.from(removeGlobal);
      for (let i = 0; i < names.length; i += 100) {
        rules.push({ id: id++, priority: 1, action: { type: 'redirect', redirect: { transform: { queryTransform: { removeParams: names.slice(i, i + 100) } } } },
          condition: { resourceTypes: ['main_frame', 'sub_frame'] } });
      }
    }
    for (const f of regexRules) {
      const b = base(f);
      rules.push({ id: id++, priority: b.priority, action: b.action, condition: Object.assign({ regexFilter: f.regex }, b.cond) });
    }
    for (const s of singles) {
      if (s.remove) {
        const key = 'rm|' + s.pattern + '|' + s.remove; if (seen.has(key)) continue; seen.add(key);
        rules.push({ id: id++, priority: 1, action: { type: 'redirect', redirect: { transform: { queryTransform: { removeParams: [s.remove] } } } },
          condition: Object.assign({ urlFilter: s.pattern, resourceTypes: ['main_frame', 'sub_frame'] }, s.opts.domains.length ? { initiatorDomains: s.opts.domains } : {}) });
        continue;
      }
      const key = JSON.stringify([s.pattern, s.b]);
      if (seen.has(key)) continue;
      seen.add(key);
      rules.push({ id: id++, priority: s.b.priority, action: s.b.action,
        condition: Object.assign({ urlFilter: s.pattern }, s.b.cond) });
    }
    let truncated = 0;
    if (rules.length > cfg.maxRules) { truncated = rules.length - cfg.maxRules; rules.length = cfg.maxRules; }
    return { rules, dropped, truncated };
  }

  /** Build the cosmetic index: generic selectors + per-domain map + unhide map. */
  function buildCosmeticIndex(cosmeticFilters) {
    const generic = new Set();
    const specific = {}; // domain -> Set(selectors)
    const unhideGeneric = new Set();
    const unhideSpecific = {};
    const exceptHosts = {}; // selector -> excluded domains (for generic with ~domain)
    for (const c of cosmeticFilters) {
      if (c.unhide) {
        if (!c.include.length) unhideGeneric.add(c.selector);
        else for (const d of c.include) (unhideSpecific[d] = unhideSpecific[d] || new Set()).add(c.selector);
        continue;
      }
      if (c.include.length) { for (const d of c.include) (specific[d] = specific[d] || new Set()).add(c.selector); }
      else {
        generic.add(c.selector);
        if (c.exclude.length) exceptHosts[c.selector] = c.exclude;
      }
    }
    const toArr = (o) => { const r = {}; for (const k of Object.keys(o)) r[k] = Array.from(o[k]); return r; };
    return { generic: Array.from(generic), specific: toArr(specific), unhideGeneric: Array.from(unhideGeneric), unhideSpecific: toArr(unhideSpecific), exceptHosts };
  }

  function hostMatches(host, domain) {
    return host === domain || host.endsWith('.' + domain);
  }

  /** Selectors that apply to `host` given an index from buildCosmeticIndex. */
  function selectorsForHost(index, host, options) {
    const h = normDomain(host);
    const opts = Object.assign({ includeGeneric: true }, options || {});
    const out = new Set();
    const hidden = new Set();
    for (const d of Object.keys(index.unhideSpecific || {})) if (hostMatches(h, d)) index.unhideSpecific[d].forEach((s) => hidden.add(s));
    (index.unhideGeneric || []).forEach((s) => hidden.add(s));
    if (opts.includeGeneric) {
      for (const s of index.generic || []) {
        const ex = index.exceptHosts && index.exceptHosts[s];
        if (ex && ex.some((d) => hostMatches(h, d))) continue;
        out.add(s);
      }
    }
    // walk up the domain chain for specific selectors
    const parts = h.split('.');
    for (let i = 0; i <= parts.length - 2; i++) {
      const cand = parts.slice(i).join('.');
      const list = index.specific && index.specific[cand];
      if (list) list.forEach((s) => out.add(s));
    }
    return Array.from(out).filter((s) => !hidden.has(s));
  }

  function selectorsToCss(selectors) {
    return selectors.map((s) => s + '{display:none!important}').join('\n');
  }

  return { parseList, toDnrRules, buildCosmeticIndex, selectorsForHost, selectorsToCss, normDomain, TYPE_MAP, ALL_SUBRESOURCE_TYPES };
});
