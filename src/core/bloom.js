/* Tiny Bloom filter (UMD). Used to ship ~700k known phishing hostnames in about 2.5 MB and look them up in microseconds.
 * A Bloom filter can say "maybe listed" for an unlisted name (about 1 in a million with the bundled settings) but never misses a listed one. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SafeLinkBloom = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';
  const MAGIC = [0x53, 0x4c, 0x42, 0x31]; // "SLB1"
  const HEADER = 13; // magic(4) k(1) bits(4) count(4)

  function fnv(str, seed) {
    let h = (0x811c9dc5 ^ seed) >>> 0;
    for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
    h ^= h >>> 15; h = Math.imul(h, 0x2c1b3c6d) >>> 0; h ^= h >>> 12; h = Math.imul(h, 0x297a2d39) >>> 0; h ^= h >>> 15;
    return h >>> 0;
  }
  function positions(str, k, bits) {
    const a = fnv(str, 0x9e3779b1), b = (fnv(str, 0x85ebca6b) | 1) >>> 0;
    const out = new Array(k);
    for (let i = 0; i < k; i++) out[i] = ((a + Math.imul(i, b)) >>> 0) % bits;
    return out;
  }

  function create(count, errorRate) {
    const n = Math.max(1, count), p = errorRate || 1e-6;
    const bits = Math.ceil((-n * Math.log(p)) / (Math.LN2 * Math.LN2));
    const k = Math.max(1, Math.round((bits / n) * Math.LN2));
    return wrap(new Uint8Array(HEADER + Math.ceil(bits / 8)), k, bits, 0, true);
  }
  function wrap(bytes, k, bits, count, fresh) {
    if (fresh) { bytes.set(MAGIC, 0); bytes[4] = k; new DataView(bytes.buffer, bytes.byteOffset).setUint32(5, bits); new DataView(bytes.buffer, bytes.byteOffset).setUint32(9, count); }
    return {
      bytes, k, bits,
      get count() { return new DataView(bytes.buffer, bytes.byteOffset).getUint32(9); },
      add(s) {
        for (const p of positions(String(s), k, bits)) bytes[HEADER + (p >>> 3)] |= 1 << (p & 7);
        const dv = new DataView(bytes.buffer, bytes.byteOffset); dv.setUint32(9, dv.getUint32(9) + 1);
      },
      has(s) {
        for (const p of positions(String(s), k, bits)) if (!(bytes[HEADER + (p >>> 3)] & (1 << (p & 7)))) return false;
        return true;
      }
    };
  }
  function fromBytes(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length < HEADER) throw new Error('Bad filter data');
    for (let i = 0; i < 4; i++) if (bytes[i] !== MAGIC[i]) throw new Error('Bad filter header');
    const dv = new DataView(bytes.buffer, bytes.byteOffset);
    const k = bytes[4], bits = dv.getUint32(5);
    if (!k || k > 32 || !bits || HEADER + Math.ceil(bits / 8) !== bytes.length) throw new Error('Filter size mismatch');
    return wrap(bytes, k, bits, dv.getUint32(9), false);
  }
  return { create, fromBytes, positions };
});
