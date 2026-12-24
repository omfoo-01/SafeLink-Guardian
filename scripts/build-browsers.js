#!/usr/bin/env node
/* Builds store-ready folders for other browsers from the single source tree.
 *   node scripts/build-browsers.js            -> dist/chromium (Chrome, Edge, Brave, Opera, Vivaldi, Kiwi on Android) and dist/firefox (desktop + Android)
 * Nothing is downloaded; no code is changed, only the manifest. */
'use strict';
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..');
const out = path.join(root, 'dist');
const INCLUDE = ['manifest.json', 'src', 'rules', 'data', 'icons', 'LICENSE', 'THIRD_PARTY_NOTICES.md', 'README.md'];

function copy(src, dst) {
  const st = fs.statSync(src);
  if (st.isDirectory()) {
    if (path.basename(src) === '_metadata') return;
    fs.mkdirSync(dst, { recursive: true });
    for (const f of fs.readdirSync(src)) copy(path.join(src, f), path.join(dst, f));
  } else { fs.mkdirSync(path.dirname(dst), { recursive: true }); fs.copyFileSync(src, dst); }
}
function build(name, mutate) {
  const dir = path.join(out, name);
  fs.rmSync(dir, { recursive: true, force: true });
  for (const f of INCLUDE) if (fs.existsSync(path.join(root, f))) copy(path.join(root, f), path.join(dir, f));
  const mp = path.join(dir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mp, 'utf8'));
  mutate(m);
  fs.writeFileSync(mp, JSON.stringify(m, null, 2) + '\n');
  return dir;
}

const sw = JSON.parse(fs.readFileSync(path.join(root, 'manifest.json'), 'utf8')).background.service_worker;
build('chromium', () => {});
build('firefox', (m) => {
  // Firefox MV3 uses event/background scripts (no service worker). Order matters: dependencies first, then the files that use them.
  m.background = { scripts: ['src/core/analyzer.js', 'src/core/bloom.js', 'src/core/filter-parser.js', 'src/core/suite-rules.js', 'src/background/suite.js', sw], type: 'classic' };
  const id = 'safelink-guardian@omfoo-01.github.io';
  m.browser_specific_settings = {
    gecko: { id, strict_min_version: '128.0', data_collection_permissions: { required: ['none'] } },
    gecko_android: { strict_min_version: '128.0' }
  };
});
console.log('Built dist/chromium and dist/firefox');
