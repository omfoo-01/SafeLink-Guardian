'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const P = require('../src/core/filter-parser.js');
const S = require('../src/core/suite-rules.js');
const C = require('../src/core/scam-heuristics.js');
const H = require('../src/core/hackbar-core.js');
const fs = require('node:fs');
const path = require('node:path');
const utf8 = (s) => new TextEncoder().encode(s);

test('filter parser: network, exceptions, options, hosts lines', () => {
  const r = P.parseList('||ads.example.com^\n@@||ads.example.com/ok^\n||t.example.net^$third-party,script\n127.0.0.1 bad.test\n! comment\n');
  const d = P.toDnrRules(r.network).rules;
  assert.ok(d.find((x) => x.action.type === 'block' && x.condition.requestDomains.includes('ads.example.com') && x.condition.requestDomains.includes('bad.test')));
  const t = d.find((x) => x.condition.requestDomains && x.condition.requestDomains.includes('t.example.net'));
  assert.equal(t.condition.domainType, 'thirdParty');
  assert.deepEqual(t.condition.resourceTypes, ['script']);
  assert.ok(d.some((x) => x.action.type === 'allow'));
});

test('filter parser: cosmetic rules and unsupported syntax is skipped, not mis-parsed', () => {
  const r = P.parseList('example.com##.banner\n##.adbox\n/ads[0-9]+/$script\nexample.com##+js(abort-on-property-read, x)\n');
  const idx = P.buildCosmeticIndex(r.cosmetic);
  assert.deepEqual(idx.generic, ['.adbox']);
  assert.deepEqual(idx.specific['example.com'], ['.banner']);
  assert.equal(P.toDnrRules(r.network).rules.length, 0);
});

test('suite rules: third-party and registrable domain logic', () => {
  assert.equal(S.registrableDomain('a.b.example.co.uk'), 'example.co.uk');
  assert.equal(S.isThirdParty('cdn.x.com', 'x.com'), false);
  assert.equal(S.isThirdParty('y.com', 'x.com'), true);
});

test('suite rules: noscript untrusted site gets a CSP rule; trusted gets none', () => {
  const rules = S.buildNoscriptRules({ defaultMode: 'default', sites: { 'a.com': { mode: 'untrusted' }, 'b.com': { mode: 'trusted' } } });
  assert.equal(rules.length, 1);
  assert.match(rules[0].action.responseHeaders[0].value, /script-src 'none'/);
  assert.deepEqual(rules[0].condition.requestDomains, ['a.com']);
});

test('suite rules: strict mode excludes trusted sites from the catch-all', () => {
  const rules = S.buildNoscriptRules({ defaultMode: 'strict', sites: { 'b.com': { mode: 'trusted' } } });
  const catchAll = rules.find((r) => !r.condition.requestDomains);
  assert.ok(catchAll.condition.excludedRequestDomains.includes('b.com'));
});

test('firewall: allow outranks block; blanket block-everything is refused', () => {
  const rules = S.buildFirewallRules([{ site: '*', dest: '*', type: '*', action: 'block' }, { site: 'a.com', dest: 'x.net', type: 'script', action: 'block' }, { site: 'a.com', dest: 'x.net', type: 'image', action: 'allow' }]);
  assert.equal(rules.length, 2);
  assert.ok(rules.find((r) => r.action.type === 'allow').priority > rules.find((r) => r.action.type === 'block').priority);
});

test('badger: blocks after 3 sites, cookieblocks yellowlisted, ignores same-site', () => {
  const st = S.newBadgerState();
  for (const s of ['a.com', 'b.com', 'c.com']) S.recordTracking(st, s, 'trk.com');
  assert.equal(S.badgerDecision(st, 'trk.com'), 'block');
  assert.equal(S.badgerDecision(st, 'other.com'), 'allow');
  const y = S.newBadgerState();
  for (const s of ['a.com', 'b.com', 'c.com']) S.recordTracking(y, s, 'fonts.gstatic.com');
  assert.equal(S.badgerDecision(y, 'fonts.gstatic.com'), 'cookieblock');
  const same = S.newBadgerState();
  for (const s of ['a.com', 'a.com', 'a.com']) S.recordTracking(same, s, 'cdn.a.com');
  assert.equal(S.badgerDecision(same, 'a.com'), 'allow');
});

test('badger: only identifying-looking cookies count', () => {
  assert.equal(S.cookieLooksLikeId('uid=Ab12Cd34Ef56Gh78'), true);
  assert.equal(S.cookieLooksLikeId('lang=en'), false);
});

test('link cleaner unwraps known redirectors only', () => {
  assert.equal(S.unwrapRedirector('https://www.google.com/url?q=https%3A%2F%2Fexample.org%2Fp&sa=t'), 'https://example.org/p');
  assert.ok(!S.unwrapRedirector('https://example.com/url?q=https%3A%2F%2Fevil.test'));
});

test('scam heuristics: tech-support scam flagged, ordinary page not', () => {
  const bad = C.analyzePage({ host: 'x.test', title: 'Security Warning', text: 'Your computer has been infected. Call Microsoft support toll free 1-800-555-0142. Do not close this window' });
  assert.ok(bad.score >= 45);
  const ok = C.analyzePage({ host: 'news.test', title: 'Local news', text: 'The council met on Tuesday to discuss the new library budget and road works.' });
  assert.equal(ok.score, 0);
});

test('scam heuristics: official sign-in host is not flagged as brand mismatch', () => {
  const r = C.analyzePage({ host: 'accounts.google.com', title: 'Sign in - Google Accounts', text: 'Sign in to continue', hasPasswordField: true });
  assert.equal(r.score, 0);
});

test('hackbar: md5 / sha known vectors', async () => {
  assert.equal(H.md5(utf8('')), 'd41d8cd98f00b204e9800998ecf8427e');
  assert.equal(H.md5(utf8('abc')), '900150983cd24fb0d6963f7d28e17f72');
  assert.equal(H.md5(utf8('a'.repeat(1000))), 'cabe45dcc9ae5b66ba86600cca6b8ba8');
  assert.equal(await H.hash('sha256', 'abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(await H.hmac('sha256', 'key', 'The quick brown fox jumps over the lazy dog'), 'f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8');
});

test('hackbar: encoders round-trip', () => {
  for (const k of ['url', 'url2', 'urlall', 'base64', 'base64url', 'hex', 'html', 'htmlnum', 'unicode', 'rot13', 'binary']) {
    const s = 'a<b>"c\'&é😀 ?x=1';
    assert.equal(H.decode(k, H.encode(k, s)), s, k);
  }
  assert.equal(H.encode('rot13', 'Hello'), 'Uryyb');
});

test('hackbar: URL split/join keeps parameters', () => {
  const p = H.splitUrl('https://example.com:8443/a/b?x=1&y=a%20b#frag');
  assert.deepEqual(p.params, [{ key: 'x', value: '1' }, { key: 'y', value: 'a b' }]);
  assert.equal(H.joinUrl(p), 'https://example.com:8443/a/b?x=1&y=a+b#frag');
  assert.equal(H.splitUrl('nope').ok, false);
});

test('hackbar: JWT decode warns on alg none and missing exp, never claims verification', () => {
  const r = H.decodeJwt('eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.');
  assert.equal(r.ok, true); assert.equal(r.verified, false);
  assert.ok(r.warnings.some((w) => /none/.test(w)));
  assert.equal(H.decodeJwt('abc').ok, false);
});

test('hackbar: header audit', () => {
  const bad = H.auditHeaders({ server: 'nginx/1.18.0' });
  assert.ok(bad.findings.some((f) => f.id === 'csp') && bad.findings.some((f) => f.id === 'hsts'));
  const good = H.auditHeaders({ 'content-security-policy': "default-src 'self'; frame-ancestors 'none'", 'strict-transport-security': 'max-age=31536000', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'permissions-policy': 'camera=()' });
  assert.equal(good.findings.length, 0); assert.equal(good.score, 100);
});

test('hackbar: reflection contexts and header sanitising', () => {
  const c = 'slgabc123';
  const ctx = H.reflectionContexts('<p>' + c + '</p><input value="' + c + '"><script>var a="' + c + '";</script>', c);
  assert.deepEqual(ctx.map((x) => x.context), ['HTML text', 'inside a quoted attribute value (")', 'inside a <script> block']);
  const s = H.sanitizeHeaders([{ name: 'X-Test', value: '1' }, { name: 'Host', value: 'x' }, { name: 'Bad Name', value: '1' }]);
  assert.deepEqual(s.ok, [{ name: 'X-Test', value: '1' }]); assert.equal(s.dropped.length, 2);
});

test('generated rulesets are valid DNR: unique ids, within static limits, referenced by manifest', () => {
  const root = path.join(__dirname, '..');
  const m = JSON.parse(fs.readFileSync(path.join(root, 'manifest.json'), 'utf8'));
  const ids = m.declarative_net_request.rule_resources.map((r) => r.id);
  for (const id of ['safelink_easylist', 'safelink_easyprivacy', 'safelink_miners']) assert.ok(ids.includes(id), id);
  let total = 0;
  for (const r of m.declarative_net_request.rule_resources) {
    const rules = JSON.parse(fs.readFileSync(path.join(root, r.path), 'utf8'));
    assert.equal(new Set(rules.map((x) => x.id)).size, rules.length, r.id + ' ids unique');
    for (const x of rules) assert.ok(x.condition && x.action && Number.isInteger(x.id) && x.id > 0);
    total += rules.length;
  }
  assert.ok(total < 30000, 'within the guaranteed static rule budget, got ' + total);
});

test('fingerprint shield: off-switch script exists and the shield honours it', () => {
  const root = path.join(__dirname, '..');
  assert.ok(fs.existsSync(path.join(root, 'src', 'content', 'fp-off.js')));
  const main = fs.readFileSync(path.join(root, 'src', 'content', 'guard-main.js'), 'utf8');
  assert.ok((main.match(/__sgFpOff/g) || []).length >= 3, 'canvas, getImageData and audio must all check the flag');
  const suite = fs.readFileSync(path.join(root, 'src', 'background', 'suite.js'), 'utf8');
  assert.match(suite, /registerContentScripts/);
});
