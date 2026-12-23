#!/usr/bin/env node
/* Build bundled filter rulesets from EasyList / EasyPrivacy.
 *   node scripts/build-filter-rulesets.js [--dir <folder-with-downloaded-lists>] [--max-per-ruleset 15000]
 * Downloads the component lists from GitHub (easylist/easylist) unless --dir is given, converts the supported
 * network filters to declarativeNetRequest static rulesets and cosmetic filters to a host index.
 * EasyList and EasyPrivacy are dual-licensed GPLv3+ / CC BY-SA 3.0; see THIRD_PARTY_NOTICES.md.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const P = require('../src/core/filter-parser.js');
const root = path.join(__dirname, '..');
const argv = process.argv.slice(2);
const arg = (n, d) => { const i = argv.indexOf(n); return i >= 0 && argv[i + 1] ? argv[i + 1] : d; };
const dir = arg('--dir', '');
const maxPer = Number(arg('--max-per-ruleset', 14000));
const BASE = 'https://raw.githubusercontent.com/easylist/easylist/master/';

const SETS = {
  ads: ['easylist/easylist_general_block.txt', 'easylist/easylist_thirdparty.txt', 'easylist/easylist_adservers.txt', 'easylist/easylist_specific_block.txt'],
  privacy: ['easyprivacy/easyprivacy_general.txt', 'easyprivacy/easyprivacy_thirdparty.txt', 'easyprivacy/easyprivacy_trackingservers.txt', 'easyprivacy/easyprivacy_specific.txt',
    'easyprivacy/easyprivacy_trackingservers_international.txt', 'easyprivacy/easyprivacy_thirdparty_international.txt', 'easyprivacy/easyprivacy_specific_international.txt'],
  cosmetic: ['easylist/easylist_general_hide.txt', 'easylist/easylist_specific_hide.txt']
};

async function load(rel) {
  if (dir) return fs.readFileSync(path.join(dir, path.basename(rel)), 'utf8');
  const res = await fetch(BASE + rel);
  if (!res.ok) throw new Error(`Download failed (${res.status}): ${rel}`);
  return res.text();
}

(async () => {
  const outDir = path.join(root, 'rules', 'lists');
  fs.mkdirSync(outDir, { recursive: true });
  const report = {};
  let nextId = 1;
  for (const name of ['ads', 'privacy']) {
    let network = [];
    const stats = { lines: 0, unsupported: 0, invalid: 0 };
    for (const rel of SETS[name]) {
      const text = await load(rel);
      const r = P.parseList(text);
      network = network.concat(r.network);
      stats.lines += r.stats.lines; stats.unsupported += r.stats.unsupported; stats.invalid += r.stats.invalid;
    }
    const conv = P.toDnrRules(network, { startId: 1, maxRules: maxPer });
    fs.writeFileSync(path.join(outDir, `${name}.json`), JSON.stringify(conv.rules));
    report[name] = { filters: network.length, rules: conv.rules.length, dropped: conv.dropped, truncatedByLimit: conv.truncated, ...stats };
  }
  // cosmetic
  let cos = [];
  const cstats = { lines: 0, unsupported: 0 };
  for (const rel of SETS.cosmetic) {
    const r = P.parseList(await load(rel));
    cos = cos.concat(r.cosmetic); cstats.lines += r.stats.lines; cstats.unsupported += r.stats.unsupported;
  }
  const idx = P.buildCosmeticIndex(cos);
  // keep the generic list to simple id/class selectors to keep per-page CSS small and safe
  idx.generic = idx.generic.filter((s) => /^[.#][A-Za-z0-9_-]+$/.test(s) || /^[a-z]+[.#][A-Za-z0-9_-]+$/.test(s) || /^\[(id|class)[*^$]?=["'][A-Za-z0-9_-]+["']\]$/.test(s));
  fs.writeFileSync(path.join(root, 'rules', 'cosmetic.json'), JSON.stringify({
    generatedAt: new Date().toISOString(), source: 'EasyList (CC BY-SA 3.0 / GPLv3+)', ...idx }));
  report.cosmetic = { generic: idx.generic.length, hosts: Object.keys(idx.specific).length, ...cstats };
  fs.writeFileSync(path.join(outDir, 'build-report.json'), JSON.stringify({ generatedAt: new Date().toISOString(), ...report }, null, 2));
  console.log(JSON.stringify(report, null, 2));
})().catch((e) => { console.error(e.message); process.exit(1); });
