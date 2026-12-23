/* SafeLink Guardian - HackBar-style toolkit core (pure functions, UMD, unit-tested).
 * Everything here runs locally. Nothing is sent anywhere. The payload library holds
 * harmless canary / test strings meant for sites you own or are authorised to test. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SafeLinkHackbar = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ---------- URL ----------
  function splitUrl(raw) {
    let u;
    try { u = new URL(String(raw).trim()); } catch (_) { return { ok: false, error: 'Not a valid absolute URL.' }; }
    const params = [];
    u.searchParams.forEach((v, k) => params.push({ key: k, value: v }));
    return { ok: true, protocol: u.protocol, username: u.username, password: u.password, host: u.hostname, port: u.port, path: u.pathname, hash: u.hash, params };
  }
  function joinUrl(parts) {
    const u = new URL(parts.protocol + '//' + parts.host);
    if (parts.port) u.port = parts.port;
    if (parts.username) u.username = parts.username;
    if (parts.password) u.password = parts.password;
    u.pathname = parts.path || '/';
    u.search = '';
    for (const p of parts.params || []) if (p.key !== '') u.searchParams.append(p.key, p.value);
    u.hash = parts.hash || '';
    return u.toString();
  }

  // ---------- encoders / decoders ----------
  const utf8 = (s) => new TextEncoder().encode(s);
  function bytesToB64(bytes) {
    let bin = ''; for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin);
  }
  function b64ToBytes(s) {
    const clean = String(s).trim().replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
    const padded = clean + '='.repeat((4 - (clean.length % 4)) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  function fromHex(s) {
    const c = String(s).replace(/0x/gi, '').replace(/[^0-9a-fA-F]/g, '');
    if (c.length % 2) throw new Error('Odd number of hex digits.');
    const out = new Uint8Array(c.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(c.substr(i * 2, 2), 16);
    return out;
  }
  const HTML_ENT = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

  const CODECS = {
    url: { label: 'URL (component)', enc: (s) => encodeURIComponent(s), dec: (s) => decodeURIComponent(s) },
    url2: { label: 'URL (double)', enc: (s) => encodeURIComponent(encodeURIComponent(s)), dec: (s) => decodeURIComponent(decodeURIComponent(s)) },
    urlall: { label: 'URL (every byte %XX)', enc: (s) => Array.from(utf8(s), (b) => '%' + b.toString(16).padStart(2, '0').toUpperCase()).join(''), dec: (s) => decodeURIComponent(s) },
    base64: { label: 'Base64', enc: (s) => bytesToB64(utf8(s)), dec: (s) => new TextDecoder().decode(b64ToBytes(s)) },
    base64url: { label: 'Base64URL', enc: (s) => bytesToB64(utf8(s)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''), dec: (s) => new TextDecoder().decode(b64ToBytes(s)) },
    hex: { label: 'Hex', enc: (s) => hex(utf8(s)), dec: (s) => new TextDecoder().decode(fromHex(s)) },
    html: { label: 'HTML entities (named)', enc: (s) => s.replace(/[&<>"']/g, (c) => HTML_ENT[c]),
      dec: (s) => s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (m, e) => {
        const l = e.toLowerCase();
        if (l === 'amp') return '&'; if (l === 'lt') return '<'; if (l === 'gt') return '>'; if (l === 'quot') return '"'; if (l === 'apos') return "'";
        const code = l[1] === 'x' ? parseInt(l.slice(2), 16) : parseInt(l.slice(1), 10);
        try { return String.fromCodePoint(code); } catch (_) { return m; }
      }) },
    htmlnum: { label: 'HTML entities (numeric)', enc: (s) => Array.from(s, (c) => '&#' + c.codePointAt(0) + ';').join(''), dec: (s) => CODECS.html.dec(s) },
    unicode: { label: 'Unicode \\uXXXX', enc: (s) => Array.from(s, (c) => { const cp = c.codePointAt(0); return cp > 0xffff ? '\\u{' + cp.toString(16) + '}' : '\\u' + cp.toString(16).padStart(4, '0'); }).join(''),
      dec: (s) => s.replace(/\\u\{([0-9a-f]+)\}|\\u([0-9a-f]{4})/gi, (m, a, b) => String.fromCodePoint(parseInt(a || b, 16))) },
    rot13: { label: 'ROT13', enc: (s) => s.replace(/[a-z]/gi, (c) => String.fromCharCode((c <= 'Z' ? 90 : 122) >= (c = c.charCodeAt(0) + 13) ? c : c - 26)), dec: null },
    binary: { label: 'Binary', enc: (s) => Array.from(utf8(s), (b) => b.toString(2).padStart(8, '0')).join(' '),
      dec: (s) => new TextDecoder().decode(Uint8Array.from(String(s).trim().split(/\s+/).map((x) => parseInt(x, 2)))) }
  };
  CODECS.rot13.dec = CODECS.rot13.enc;

  function encode(codec, text) { const c = CODECS[codec]; if (!c) throw new Error('Unknown codec.'); return c.enc(String(text)); }
  function decode(codec, text) { const c = CODECS[codec]; if (!c || !c.dec) throw new Error('Unknown codec.'); return c.dec(String(text)); }

  // ---------- hashes ----------
  function md5(bytes) {
    const K = new Uint32Array(64), S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
    for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0;
    const len = bytes.length, padLen = (((len + 8) >> 6) + 1) << 6;
    const buf = new Uint8Array(padLen); buf.set(bytes); buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, (len << 3) >>> 0, true); dv.setUint32(padLen - 4, Math.floor(len / 536870912), true);
    let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    for (let off = 0; off < padLen; off += 64) {
      const M = new Uint32Array(16); for (let i = 0; i < 16; i++) M[i] = dv.getUint32(off + i * 4, true);
      let A = a0, B = b0, C = c0, D = d0;
      for (let i = 0; i < 64; i++) {
        let F, g;
        if (i < 16) { F = (B & C) | (~B & D); g = i; }
        else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
        else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
        else { F = C ^ (B | ~D); g = (7 * i) % 16; }
        F = (F + A + K[i] + M[g]) >>> 0;
        A = D; D = C; C = B;
        const s = S[(i >> 4) * 4 + (i % 4)];
        B = (B + ((F << s) | (F >>> (32 - s)))) >>> 0;
      }
      a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
    }
    const out = new Uint8Array(16), o = new DataView(out.buffer);
    o.setUint32(0, a0, true); o.setUint32(4, b0, true); o.setUint32(8, c0, true); o.setUint32(12, d0, true);
    return hex(out);
  }
  const SHA_NAMES = { sha1: 'SHA-1', sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512' };
  async function hash(algo, text) {
    const data = utf8(String(text));
    if (algo === 'md5') return md5(data);
    if (!SHA_NAMES[algo]) throw new Error('Unknown hash.');
    return hex(new Uint8Array(await crypto.subtle.digest(SHA_NAMES[algo], data)));
  }
  async function hmac(algo, key, text) {
    if (!SHA_NAMES[algo]) throw new Error('HMAC supports sha1/sha256/sha384/sha512.');
    const k = await crypto.subtle.importKey('raw', utf8(String(key)), { name: 'HMAC', hash: SHA_NAMES[algo] }, false, ['sign']);
    return hex(new Uint8Array(await crypto.subtle.sign('HMAC', k, utf8(String(text)))));
  }

  // ---------- JWT ----------
  function decodeJwt(token) {
    const parts = String(token).trim().split('.');
    if (parts.length < 2 || parts.length > 3) return { ok: false, error: 'A JWT has 2 or 3 dot-separated parts.' };
    let header, payload;
    try { header = JSON.parse(new TextDecoder().decode(b64ToBytes(parts[0]))); payload = JSON.parse(new TextDecoder().decode(b64ToBytes(parts[1]))); }
    catch (_) { return { ok: false, error: 'Header or payload is not valid Base64URL JSON.' }; }
    const warnings = [];
    const alg = String(header.alg || '');
    if (/^none$/i.test(alg)) warnings.push('alg is "none": the token is unsigned. A server that accepts this has no integrity protection.');
    if (!parts[2] || parts[2] === '') warnings.push('There is no signature part.');
    if (/^HS/i.test(alg)) warnings.push('HMAC algorithm: a weak shared secret can be brute-forced offline. This tool does not verify signatures.');
    if (payload.exp && typeof payload.exp === 'number') { if (payload.exp * 1000 < Date.now()) warnings.push('Token is expired (exp is in the past).'); }
    else warnings.push('No exp claim: the token never expires on its own.');
    const times = {};
    for (const k of ['iat', 'nbf', 'exp']) if (typeof payload[k] === 'number') times[k] = new Date(payload[k] * 1000).toISOString();
    return { ok: true, header, payload, signaturePresent: !!parts[2], times, warnings, verified: false };
  }

  // ---------- security header audit ----------
  function auditHeaders(input) {
    const h = {};
    const entries = Array.isArray(input) ? input : Object.entries(input || {}).map(([name, value]) => ({ name, value }));
    for (const e of entries) h[String(e.name).toLowerCase()] = String(e.value);
    const findings = [];
    const add = (id, level, title, detail) => findings.push({ id, level, title, detail });
    const csp = h['content-security-policy'];
    if (!csp) add('csp', 'warn', 'No Content-Security-Policy', 'No CSP means an injected script can run freely. A CSP is the strongest defence-in-depth against XSS.');
    else {
      if (/script-src[^;]*'unsafe-inline'/.test(csp) && !/'nonce-|'sha(256|384|512)-/.test(csp)) add('csp-inline', 'warn', 'CSP allows unsafe-inline scripts', 'script-src contains \'unsafe-inline\' without a nonce or hash, which removes most XSS protection.');
      if (/script-src[^;]*'unsafe-eval'/.test(csp)) add('csp-eval', 'info', 'CSP allows unsafe-eval', 'eval() and similar are permitted.');
      if (/(script-src|default-src)[^;]*(\s|^)\*(\s|;|$)/.test(csp)) add('csp-wild', 'warn', 'CSP allows scripts from any host', 'A bare * in script-src/default-src allows any origin.');
      if (!/frame-ancestors/.test(csp) && !h['x-frame-options']) add('clickjack', 'warn', 'Page can be framed (clickjacking)', 'Neither frame-ancestors nor X-Frame-Options is set.');
      if (!/object-src/.test(csp) && !/default-src/.test(csp)) add('csp-object', 'info', 'No object-src', 'Plugins/objects are not restricted by this CSP.');
    }
    if (!csp && !h['x-frame-options']) add('clickjack', 'warn', 'Page can be framed (clickjacking)', 'No X-Frame-Options or frame-ancestors.');
    if (!h['strict-transport-security']) add('hsts', 'warn', 'No Strict-Transport-Security', 'Without HSTS a first visit can be downgraded to HTTP. (Only meaningful on HTTPS responses.)');
    else { const m = /max-age=(\d+)/i.exec(h['strict-transport-security']); if (!m || Number(m[1]) < 15552000) add('hsts-short', 'info', 'HSTS max-age is short', 'Use at least 6 months (15552000s); 1 year is typical.'); }
    if ((h['x-content-type-options'] || '').toLowerCase() !== 'nosniff') add('nosniff', 'warn', 'Missing X-Content-Type-Options: nosniff', 'Browsers may sniff a response into a different type.');
    if (!h['referrer-policy']) add('referrer', 'info', 'No Referrer-Policy', 'Full URLs may leak in the Referer header to other sites.');
    if (!h['permissions-policy']) add('perm', 'info', 'No Permissions-Policy', 'Powerful features (camera, geolocation...) are not explicitly limited.');
    if (h['server'] && /\d+\.\d+/.test(h['server'])) add('server', 'info', 'Server header reveals a version', h['server']);
    if (h['x-powered-by']) add('powered', 'info', 'X-Powered-By present', h['x-powered-by']);
    if (h['access-control-allow-origin'] === '*' && /true/i.test(h['access-control-allow-credentials'] || '')) add('cors', 'bad', 'CORS: wildcard origin with credentials', 'Browsers reject this combination, but it signals a misconfiguration.');
    else if (h['access-control-allow-origin'] === '*') add('cors-any', 'info', 'CORS allows any origin', 'Fine for public data, risky for anything user-specific.');
    const cookies = entries.filter((e) => String(e.name).toLowerCase() === 'set-cookie').map((e) => String(e.value));
    for (const c of cookies) {
      const nm = c.split('=')[0];
      const miss = [];
      if (!/;\s*secure/i.test(c)) miss.push('Secure');
      if (!/;\s*httponly/i.test(c)) miss.push('HttpOnly');
      if (!/;\s*samesite=/i.test(c)) miss.push('SameSite');
      if (miss.length) add('cookie-' + nm, 'info', 'Cookie "' + nm + '" lacks ' + miss.join(', '), 'Session cookies should normally set all three.');
    }
    const order = { bad: 0, warn: 1, info: 2 };
    findings.sort((a, b) => order[a.level] - order[b.level]);
    const score = Math.max(0, 100 - findings.reduce((s, f) => s + (f.level === 'bad' ? 25 : f.level === 'warn' ? 12 : 4), 0));
    return { score, findings };
  }

  // ---------- canary / reflection ----------
  function makeCanary() {
    const a = new Uint8Array(6);
    (globalThis.crypto || self.crypto).getRandomValues(a);
    return 'slg' + hex(a);
  }
  function reflectionContexts(body, canary) {
    const out = [];
    const text = String(body); let i = -1; let n = 0;
    while ((i = text.indexOf(canary, i + 1)) !== -1 && n < 20) {
      n++;
      const before = text.slice(Math.max(0, i - 80), i), after = text.slice(i + canary.length, i + canary.length + 40);
      let ctx = 'HTML text';
      const lastLt = before.lastIndexOf('<'), lastGt = before.lastIndexOf('>');
      if (/<script[^>]*>[^]*$/i.test(before) && !/<\/script>/i.test(before.slice(before.search(/<script[^>]*>[^]*$/i)))) ctx = 'inside a <script> block';
      else if (/<!--(?![^]*-->)[^]*$/.test(before)) ctx = 'inside an HTML comment';
      else if (lastLt > lastGt) {
        const q = /=\s*(["'])[^"']*$/.exec(before);
        ctx = q ? 'inside a quoted attribute value (' + q[1] + ')' : (/=\s*[^\s"'>]*$/.test(before) ? 'inside an unquoted attribute' : 'inside a tag');
      }
      out.push({ index: i, context: ctx, snippet: (before.slice(-40) + '[[' + canary + ']]' + after.slice(0, 30)).replace(/\s+/g, ' ') });
    }
    return out;
  }
  // which special characters survive unescaped in a reflected probe
  const PROBE_CHARS = ['<', '>', '"', "'", '`', '&', '/', '\\', '(', ')', '{', '}'];
  function charSurvival(body, canary) {
    const result = {};
    for (const ch of PROBE_CHARS) result[ch] = String(body).includes(canary + 'x' + ch + 'x');
    return result;
  }
  function probeString(canary) { return PROBE_CHARS.map((c) => canary + 'x' + c + 'x').join(''); }

  // ---------- benign test strings ----------
  const TEST_STRINGS = [
    { cat: 'Reflection (XSS check)', items: [
      { name: 'Canary text', value: '{canary}' },
      { name: 'Harmless HTML tag', value: '<b>{canary}</b>' },
      { name: 'Attribute break test', value: '"\'{canary}' },
      { name: 'Harmless console marker', value: '<img src=x onerror=console.log("{canary}")>' } ] },
    { cat: 'SQL error detection', items: [
      { name: 'Single quote', value: "'" },
      { name: 'Boolean pair (true)', value: "' AND '1'='1" },
      { name: 'Boolean pair (false)', value: "' AND '1'='2" },
      { name: 'Comment tail', value: "'-- -" } ] },
    { cat: 'Path / file handling', items: [
      { name: 'Dot-dot probe', value: '../' },
      { name: 'Encoded dot-dot', value: '..%2f' },
      { name: 'Null byte', value: '%00' } ] },
    { cat: 'Open redirect', items: [
      { name: 'External URL', value: 'https://example.org/' },
      { name: 'Protocol-relative', value: '//example.org/' } ] },
    { cat: 'Template / format', items: [
      { name: 'Arithmetic marker', value: '{{7*7}}' },
      { name: 'Dollar-brace marker', value: '${7*7}' },
      { name: 'Format specifier', value: '%s%s%s' } ] }
  ];
  function expandTestString(v, canary) { return String(v).replace(/\{canary\}/g, canary); }

  // ---------- request builder ----------
  function buildCurl(req) {
    const q = (s) => "'" + String(s).replace(/'/g, "'\\''") + "'";
    const parts = ['curl', '-i', '-X', req.method || 'GET'];
    for (const h of req.headers || []) if (h.name) parts.push('-H', q(h.name + ': ' + h.value));
    if (req.body) parts.push('--data-raw', q(req.body));
    parts.push(q(req.url));
    return parts.join(' ');
  }
  const FORBIDDEN_HEADERS = /^(host|content-length|connection|origin|referer|user-agent|cookie|accept-encoding|sec-.*|proxy-.*)$/i;
  function sanitizeHeaders(headers) {
    const ok = [], dropped = [];
    for (const h of headers || []) {
      if (!h || !h.name) continue;
      if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(h.name)) { dropped.push(h.name); continue; }
      if (FORBIDDEN_HEADERS.test(h.name)) dropped.push(h.name); else ok.push({ name: h.name, value: String(h.value) });
    }
    return { ok, dropped };
  }

  return { splitUrl, joinUrl, CODECS, encode, decode, md5, hash, hmac, decodeJwt, auditHeaders, makeCanary, reflectionContexts, charSurvival, probeString,
    PROBE_CHARS, TEST_STRINGS, expandTestString, buildCurl, sanitizeHeaders, FORBIDDEN_HEADERS, bytesToB64, b64ToBytes };
});
