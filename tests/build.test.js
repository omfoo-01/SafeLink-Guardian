'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const root = path.join(__dirname, '..');

execFileSync(process.execPath, [path.join(root, 'scripts', 'build-browsers.js')], { stdio: 'pipe' });

function referencedFiles(m) {
  const out = new Set();
  const add = (p) => p && out.add(p);
  if (m.background) { add(m.background.service_worker); (m.background.scripts || []).forEach(add); }
  add(m.action && m.action.default_popup);
  for (const cs of m.content_scripts || []) (cs.js || []).forEach(add);
  for (const r of (m.declarative_net_request && m.declarative_net_request.rule_resources) || []) add(r.path);
  Object.values(m.icons || {}).forEach(add);
  return [...out];
}

for (const name of ['chromium', 'firefox']) {
  test(name + ' build: every file the manifest references exists', () => {
    const dir = path.join(root, 'dist', name);
    const m = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
    for (const f of referencedFiles(m)) assert.ok(fs.existsSync(path.join(dir, f)), name + ' is missing ' + f);
  });
}

test('firefox build: background scripts, gecko id, no service worker, declares no data collection', () => {
  const m = JSON.parse(fs.readFileSync(path.join(root, 'dist', 'firefox', 'manifest.json'), 'utf8'));
  assert.equal(m.background.service_worker, undefined);
  const s = m.background.scripts;
  assert.ok(s.indexOf('src/core/analyzer.js') < s.indexOf('src/background/service-worker.js'));
  assert.ok(s.indexOf('src/background/suite.js') < s.indexOf('src/background/service-worker.js'));
  assert.ok(s.indexOf('src/core/suite-rules.js') < s.indexOf('src/background/suite.js'));
  assert.match(m.browser_specific_settings.gecko.id, /@/);
  assert.deepEqual(m.browser_specific_settings.gecko.data_collection_permissions.required, ['none']);
});

test('chromium build keeps the service worker and has no gecko-only keys', () => {
  const m = JSON.parse(fs.readFileSync(path.join(root, 'dist', 'chromium', 'manifest.json'), 'utf8'));
  assert.ok(m.background.service_worker);
  assert.equal(m.browser_specific_settings, undefined);
});

test('privacy: nothing browsing-derived is written to persistent storage', () => {
  const sw = fs.readFileSync(path.join(root, 'src', 'background', 'service-worker.js'), 'utf8');
  assert.ok(!/storage\.local\.set\(\{\s*downloadWarnings/.test(sw), 'download history must stay in session storage');
  const suite = fs.readFileSync(path.join(root, 'src', 'background', 'suite.js'), 'utf8');
  assert.match(suite, /observed: \{\}/, 'tracker "seen on" lists must not be persisted');
});
