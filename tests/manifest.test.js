'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const manifest = JSON.parse(fs.readFileSync(path.join(root, 'manifest.json'), 'utf8'));

test('Manifest V3 references existing extension assets', () => {
  assert.equal(manifest.manifest_version, 3);
  const paths = [
    manifest.action?.default_popup,
    manifest.background?.service_worker,
    ...Object.values(manifest.icons || {}),
    ...((manifest.action && Object.values(manifest.action.default_icon || {})) || [])
  ].filter(Boolean);
  for (const entry of manifest.content_scripts || []) {
    paths.push(...(entry.js || []), ...(entry.css || []));
  }
  for (const resource of paths) {
    assert.ok(fs.existsSync(path.join(root, resource)), 'missing manifest asset: ' + resource);
  }
});

test('QA toolkit and diagnostics files are included', () => {
  for (const file of [
    'src/toolkit/toolkit.html',
    'src/toolkit/toolkit.css',
    'src/toolkit/toolkit.js',
    'src/content/diagnostics-main.js',
    'src/content/content-script.js'
  ]) {
    assert.ok(fs.existsSync(path.join(root, file)), 'missing QA toolkit file: ' + file);
  }
});

test('Ad and tracker ruleset is declared and enabled by default', () => {
  assert.ok((manifest.permissions || []).includes('declarativeNetRequest'));
  const ruleset = manifest.declarative_net_request?.rule_resources?.find(item => item.id === 'safelink_ads_trackers');
  assert.ok(ruleset, 'ad/tracker ruleset should be declared');
  assert.equal(ruleset.enabled, true);
  assert.ok(fs.existsSync(path.join(root, ruleset.path)), 'ad/tracker rules file should exist');
});

test('Ad and tracker rules use third-party request filtering', () => {
  const ruleset = manifest.declarative_net_request.rule_resources.find(item => item.id === 'safelink_ads_trackers');
  const rules = JSON.parse(fs.readFileSync(path.join(root, ruleset.path), 'utf8'));
  assert.ok(Array.isArray(rules) && rules.length > 0);
  for (const rule of rules) {
    assert.equal(rule.action.type, 'block');
    assert.equal(rule.condition.domainType, 'thirdParty');
    assert.ok(rule.condition.requestDomains.length > 0);
    assert.ok(rule.condition.resourceTypes.includes('script'));
  }
});

test('Sensitive site permissions are optional, not required at install', () => {
  assert.ok((manifest.optional_permissions || []).includes('cookies'));
  assert.ok((manifest.optional_permissions || []).includes('browsingData'));
  assert.ok(!(manifest.permissions || []).includes('cookies'));
  assert.ok(!(manifest.permissions || []).includes('browsingData'));
});

test('Tracking cleaner ruleset is declared and has bounded navigation scope', () => {
  const ruleset = manifest.declarative_net_request.rule_resources.find(item => item.id === 'safelink_tracking_cleaner');
  assert.ok(ruleset);
  const rules = JSON.parse(fs.readFileSync(path.join(root, ruleset.path), 'utf8'));
  assert.equal(rules[0].action.type, 'redirect');
  assert.ok(rules[0].action.redirect.transform.queryTransform.removeParams.includes('utm_source'));
  assert.deepEqual(rules[0].condition.resourceTypes, ['main_frame']);
});


test('All declared DNR rulesets exist and use unique ids', () => {
  const resources = manifest.declarative_net_request.rule_resources;
  assert.equal(new Set(resources.map(item => item.id)).size, resources.length);
  for (const item of resources) {
    assert.ok(fs.existsSync(path.join(root, item.path)), 'missing DNR ruleset: ' + item.path);
    const rules = JSON.parse(fs.readFileSync(path.join(root, item.path), 'utf8'));
    assert.ok(Array.isArray(rules) && rules.length > 0);
    assert.ok(rules.every(rule => Number.isInteger(rule.id) && rule.id > 0));
  }
});

test('Browser-wide cookie control is declared through privacy permission', () => {
  assert.ok(manifest.permissions.includes('privacy'));
});


test('Redirect-based rulesets have the host access Chrome requires', () => {
  // Chrome only applies declarativeNetRequest redirect/upgradeScheme actions to hosts the extension can access.
  assert.ok((manifest.host_permissions || []).includes('https://*/*'));
  assert.ok((manifest.host_permissions || []).includes('http://*/*'));
  for (const p of ['https://*/*', 'http://*/*']) {
    assert.ok(!(manifest.optional_host_permissions || []).includes(p), 'duplicate of required host permission: ' + p);
  }
});
