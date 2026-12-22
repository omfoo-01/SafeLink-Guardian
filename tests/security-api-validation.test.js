'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { isIP } = require('node:net');

function validateUrl(value) {
  if (typeof value !== 'string' || value.length > 4096) throw new Error('invalid');
  const url = new URL(value);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw new Error('invalid');
  return url.href;
}

function validateIp(value) {
  if (typeof value !== 'string' || value.length > 64 || isIP(value.trim()) === 0) throw new Error('invalid');
  return value.trim();
}

test('accepts only HTTP(S) URLs without embedded credentials', () => {
  assert.equal(validateUrl('https://example.com/a'), 'https://example.com/a');
  assert.throws(() => validateUrl('javascript:alert(1)'));
  assert.throws(() => validateUrl('https://user:pass@example.com'));
  assert.throws(() => validateUrl('not a URL'));
  assert.throws(() => validateUrl('x'.repeat(4097)));
});

test('validates IPv4 and IPv6 addresses', () => {
  assert.equal(validateIp('8.8.8.8'), '8.8.8.8');
  assert.equal(validateIp('2001:4860:4860::8888'), '2001:4860:4860::8888');
  assert.throws(() => validateIp('999.999.999.999'));
  assert.throws(() => validateIp('example.com'));
});
