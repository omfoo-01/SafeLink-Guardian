'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Bloom = require('../src/core/bloom.js');
const A = require('../src/core/analyzer.js');
const root = path.join(__dirname, '..');
const bin = new Uint8Array(fs.readFileSync(path.join(root, 'data', 'phishing-filter.bin')));
const meta = JSON.parse(fs.readFileSync(path.join(root, 'data', 'phishing-filter.meta.json'), 'utf8'));

test('bloom: no false negatives, tiny false-positive rate on a fresh filter', () => {
  const f = Bloom.create(5000, 1e-4);
  for (let i = 0; i < 5000; i++) f.add('host' + i + '.example');
  for (let i = 0; i < 5000; i++) assert.ok(f.has('host' + i + '.example'));
  let fp = 0; for (let i = 0; i < 20000; i++) if (f.has('other' + i + '.test')) fp++;
  assert.ok(fp < 20, 'false positives: ' + fp);
  const g = Bloom.fromBytes(f.bytes); assert.ok(g.has('host42.example')); assert.equal(g.count, 5000);
});

test('bloom: rejects corrupt data', () => {
  assert.throws(() => Bloom.fromBytes(new Uint8Array(5)));
  const bad = bin.slice(); bad[0] = 0; assert.throws(() => Bloom.fromBytes(bad));
  assert.throws(() => Bloom.fromBytes(bin.slice(0, bin.length - 1)));
});

test('bundled phishing filter matches its metadata and flags a listed host', () => {
  const f = Bloom.fromBytes(bin);
  assert.equal(f.count, meta.hostnames);
  assert.ok(meta.hostnames > 100000);
  // pick a real entry back out of the source list when available, else skip the hit check
  const src = '/home/claude/mitchellkrogza/phishing.database/phishing-domains-ACTIVE/phishing-domains-ACTIVE2.txt';
  if (fs.existsSync(src)) {
    const hosts = fs.readFileSync(src, 'utf8').split(/\r?\n/).filter((h) => /^[a-z0-9.-]+\.[a-z]{2,}$/.test(h)).slice(0, 200);
    const hit = hosts.filter((h) => f.has(h)).length;
    assert.ok(hit >= 190, 'known entries found: ' + hit + '/200');
  }
});

test('analyzer: filter adds a strong warning for a listed host, not for trusted or unlisted hosts', () => {
  const fake = { has: (h) => h === 'evil-login.example' || h === 'accounts.google.com' };
  A.setPhishFilter(fake);
  try {
    const r = A.analyzeUrl('https://evil-login.example/verify', {});
    assert.ok(r.reasons.some((x) => x.code === 'PHISHING_DB_HOST'));
    assert.ok(r.score >= 45);
    assert.ok(!A.analyzeUrl('https://accounts.google.com/', {}).reasons.some((x) => x.code === 'PHISHING_DB_HOST'), 'trusted hosts are never flagged by the list');
    assert.ok(!A.analyzeUrl('https://example.org/', {}).reasons.some((x) => x.code === 'PHISHING_DB_HOST'));
  } finally { A.setPhishFilter(null); }
});

test('bundled filter does not flag well-known legitimate sites', () => {
  const f = Bloom.fromBytes(bin);
  const sites = ['google.com', 'www.google.com', 'github.com', 'wikipedia.org', 'en.wikipedia.org', 'microsoft.com', 'amazon.in', 'www.amazon.com', 'flipkart.com', 'sbi.co.in', 'onlinesbi.sbi', 'hdfcbank.com', 'icicibank.com', 'paytm.com', 'irctc.co.in', 'aissmsioit.org', 'mozilla.org', 'stackoverflow.com', 'youtube.com', 'facebook.com', 'instagram.com', 'whatsapp.com', 'linkedin.com', 'apple.com', 'cloudflare.com', 'npmjs.com', 'python.org', 'nodejs.org', 'reddit.com', 'bing.com', 'duckduckgo.com', 'gov.in', 'nic.in', 'digilocker.gov.in', 'incometax.gov.in', 'uidai.gov.in', 'netflix.com', 'spotify.com', 'zoom.us', 'office.com', 'live.com', 'outlook.com', 'dropbox.com', 'drive.google.com', 'docs.google.com', 'mail.google.com', 'accounts.google.com', 'login.microsoftonline.com', 'paypal.com', 'chase.com'];
  const flagged = sites.filter((s) => f.has(s));
  assert.deepEqual(flagged, []);
});
