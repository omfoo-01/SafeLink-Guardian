#!/usr/bin/env node
/* Builds data/phishing-filter.bin from the Phishing.Database project (MIT, https://github.com/mitchellkrogza/Phishing.Database).
 *   git clone --depth 1 https://github.com/mitchellkrogza/Phishing.Database /tmp/pdb
 *   node scripts/build-phishing-filter.js /tmp/pdb
 * Only exact hostnames are stored. Hostnames under domains in data/trusted-sources.json are dropped to avoid false alarms. */
'use strict';
const fs = require('fs');
const path = require('path');
const Bloom = require('../src/core/bloom.js');
const dir = process.argv[2];
if (!dir) { console.error('usage: node scripts/build-phishing-filter.js <Phishing.Database folder>'); process.exit(1); }
const root = path.join(__dirname, '..');
const trusted = JSON.parse(fs.readFileSync(path.join(root, 'data', 'trusted-sources.json'), 'utf8'));
const protectedDomains = (trusted.protectedDomains || []).map((d) => String(d).toLowerCase());
const sub = path.join(dir, 'phishing-domains-ACTIVE');
const files = fs.readdirSync(sub).filter((f) => /^phishing-domains-ACTIVE\d+\.txt$/.test(f));
if (!files.length) { console.error('No phishing-domains-ACTIVE*.txt files found in ' + sub); process.exit(1); }
const HOST = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;
const seen = new Set(); let dropped = 0, bad = 0;
for (const f of files) for (const line of fs.readFileSync(path.join(sub, f), 'utf8').split(/\r?\n/)) {
  const h = line.trim().toLowerCase();
  if (!h || h[0] === '#') continue;
  if (!HOST.test(h) || /^\d+\.\d+\.\d+\.\d+$/.test(h)) { bad++; continue; }
  if (protectedDomains.some((d) => h === d || h.endsWith('.' + d))) { dropped++; continue; }
  seen.add(h);
}
if (seen.size < 10000) { console.error('Refusing to write: only ' + seen.size + ' hostnames parsed'); process.exit(1); }
const f = Bloom.create(seen.size, 1e-6);
for (const h of seen) f.add(h);
fs.writeFileSync(path.join(root, 'data', 'phishing-filter.bin'), f.bytes);
let commit = ''; try { commit = require('child_process').execSync('git -C "' + dir + '" rev-parse --short HEAD').toString().trim(); } catch (_) {}
const meta = { source: 'Phishing.Database (MIT) phishing-domains-ACTIVE', commit, builtAt: new Date().toISOString().slice(0, 10), hostnames: seen.size, falsePositiveRate: 1e-6, bytes: f.bytes.length, droppedTrusted: dropped, skippedInvalid: bad };
fs.writeFileSync(path.join(root, 'data', 'phishing-filter.meta.json'), JSON.stringify(meta, null, 2) + '\n');
console.log(meta);
