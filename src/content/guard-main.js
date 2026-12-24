/* SafeLink Guardian — page-world guard (MAIN world, document_start, all frames).
 * - Advertises Global Privacy Control (navigator.globalPrivacyControl)
 * - Detects canvas fingerprinting scripts (reports the script host; used as tracking evidence)
 * - Blocks notification-permission prompts that are not triggered by a user click
 * - Counts scam-style behaviours (blocking page exit, alert loops, back-button traps, fullscreen without a click)
 * Messages to the content script are hints, not proof: a hostile page can fake them, so they only ever drive warnings and counters.
 */
(function () {
  'use strict';
  if (window.__safelinkGuardMain) return;
  Object.defineProperty(window, '__safelinkGuardMain', { value: true });

  const cfg = { gpc: true, canvasDetect: true, notificationGuard: true, fpShield: true };
  const signals = { beforeunload: false, alerts: 0, fullscreen: false, pushState: 0 };
  let sigTimer = 0;
  const reportedFp = new Set();
  const post = (data) => { try { window.postMessage(Object.assign({ __sg: 1 }, data), location.origin === 'null' ? '*' : location.origin); } catch (_) {} };

  window.addEventListener('message', (e) => {
    if (e.source !== window || !e.data || e.data.__sgCfg !== 1 || typeof e.data.cfg !== 'object') return;
    for (const k of Object.keys(cfg)) if (typeof e.data.cfg[k] === 'boolean') cfg[k] = e.data.cfg[k];
  });

  // ---- GPC ----
  try {
    Object.defineProperty(Navigator.prototype, 'globalPrivacyControl', { configurable: true, enumerable: true, get() { return cfg.gpc ? true : undefined; } });
  } catch (_) { /* ignore */ }

  // ---- helpers ----
  function callerScriptUrl() {
    try {
      const lines = String(new Error().stack || '').split('\n');
      for (const l of lines) {
        const m = /(https?:\/\/[^\s)]+?)(?::\d+){1,2}\)?\s*$/.exec(l.trim());
        if (m) { const u = new URL(m[1]); if (u.hostname !== location.hostname) return u.href; }
      }
    } catch (_) { /* ignore */ }
    return '';
  }
  function reportSignalsSoon() {
    if (sigTimer) return;
    sigTimer = setTimeout(() => { sigTimer = 0; post({ kind: 'signals', signals: Object.assign({}, signals) }); }, 800);
  }

  // ---- fingerprint shield: tiny, deterministic noise on canvas / offline-audio read-backs ----
  // Fingerprinting scripts draw something, read the pixels back and hash them. Changing about 1 in 32 pixels by +-1 is invisible to a person but makes the hash
  // differ on every page load, so it cannot be used to recognise you across sites. The noise depends only on pixel position and a per-load random seed, so
  // reading the same canvas twice gives the same answer (it cannot be averaged away).
  try {
    const seed = (() => { try { const a = new Uint32Array(1); crypto.getRandomValues(a); return a[0] | 0; } catch (_) { return (Math.random() * 4294967296) | 0; } })();
    const MAX_PIXELS = 4000000;
    const mix = (i) => { let h = Math.imul(i ^ seed, 0x9e3779b1); h ^= h >>> 15; h = Math.imul(h, 0x85ebca6b); h ^= h >>> 13; return h >>> 0; };
    const noisePixels = (data) => {
      for (let p = 0, n = data.length >> 2; p < n; p++) {
        const h = mix(p);
        if ((h & 31) !== 0 || data[p * 4 + 3] === 0) continue;
        const ch = (h >>> 5) % 3, up = (h >>> 8) & 1;
        const i = p * 4 + ch, v = data[i];
        data[i] = up ? (v === 255 ? 254 : v + 1) : (v === 0 ? 1 : v - 1);
      }
    };
    const ctxTypes = new WeakMap();
    const origGetContext = HTMLCanvasElement.prototype.getContext;
    Object.defineProperty(HTMLCanvasElement.prototype, 'getContext', { configurable: true, writable: true, value: function (type) { const c = origGetContext.apply(this, arguments); if (c && !ctxTypes.has(this)) ctxTypes.set(this, String(type)); return c; } });
    const is2d = (cv) => ctxTypes.get(cv) === '2d' && cv.width * cv.height > 0 && cv.width * cv.height <= MAX_PIXELS;
    const origGet = CanvasRenderingContext2D.prototype.getImageData;
    const origPut = CanvasRenderingContext2D.prototype.putImageData;
    const origToData = HTMLCanvasElement.prototype.toDataURL;
    const origToBlob = HTMLCanvasElement.prototype.toBlob;
    const noisyCopy = (cv) => {
      if (!cfg.fpShield || window.__sgFpOff || !is2d(cv)) return null;
      try {
        const copy = document.createElement('canvas'); copy.width = cv.width; copy.height = cv.height;
        const c2 = origGetContext.call(copy, '2d'); c2.drawImage(cv, 0, 0);
        const img = origGet.call(c2, 0, 0, copy.width, copy.height); noisePixels(img.data); origPut.call(c2, img, 0, 0);
        return copy;
      } catch (_) { return null; }
    };
    Object.defineProperty(CanvasRenderingContext2D.prototype, 'getImageData', { configurable: true, writable: true, value: function () {
      const img = origGet.apply(this, arguments);
      try { if (cfg.fpShield && !window.__sgFpOff && is2d(this.canvas)) noisePixels(img.data); } catch (_) { /* ignore */ }
      return img; } });
    Object.defineProperty(HTMLCanvasElement.prototype, 'toDataURL', { configurable: true, writable: true, value: function () { const c = noisyCopy(this); return origToData.apply(c || this, arguments); } });
    Object.defineProperty(HTMLCanvasElement.prototype, 'toBlob', { configurable: true, writable: true, value: function () { const c = noisyCopy(this); return origToBlob.apply(c || this, arguments); } });
    if (window.OfflineAudioContext) {
      const origRender = OfflineAudioContext.prototype.startRendering;
      Object.defineProperty(OfflineAudioContext.prototype, 'startRendering', { configurable: true, writable: true, value: function () {
        const r = origRender.apply(this, arguments);
        if (!r || typeof r.then !== 'function') return r;
        return r.then((buf) => { try { if (cfg.fpShield && !window.__sgFpOff) for (let c = 0; c < buf.numberOfChannels; c++) { const d = buf.getChannelData(c); for (let i = 0; i < d.length; i += 97) d[i] += ((mix(i + c) & 0xffff) / 65535 - 0.5) * 2e-7; } } catch (_) { /* ignore */ } return buf; }); } });
    }
  } catch (_) { /* ignore */ }

  // ---- canvas fingerprinting ----
  try {
    const texted = new WeakSet();
    const ctxProto = CanvasRenderingContext2D.prototype;
    for (const name of ['fillText', 'strokeText']) {
      const orig = ctxProto[name];
      Object.defineProperty(ctxProto, name, { configurable: true, writable: true, value: function () { try { texted.add(this.canvas); } catch (_) {} return orig.apply(this, arguments); } });
    }
    const flag = (canvas) => {
      if (!cfg.canvasDetect) return;
      try {
        if (!texted.has(canvas) || canvas.width * canvas.height < 256) return;
        const url = callerScriptUrl();
        if (!url) return;
        const h = new URL(url).hostname;
        if (reportedFp.has(h)) return;
        reportedFp.add(h);
        post({ kind: 'fp', scriptUrl: url });
      } catch (_) { /* ignore */ }
    };
    const toData = HTMLCanvasElement.prototype.toDataURL;
    Object.defineProperty(HTMLCanvasElement.prototype, 'toDataURL', { configurable: true, writable: true, value: function () { flag(this); return toData.apply(this, arguments); } });
    const toBlob = HTMLCanvasElement.prototype.toBlob;
    Object.defineProperty(HTMLCanvasElement.prototype, 'toBlob', { configurable: true, writable: true, value: function () { flag(this); return toBlob.apply(this, arguments); } });
    const getImg = ctxProto.getImageData;
    Object.defineProperty(ctxProto, 'getImageData', { configurable: true, writable: true, value: function () { flag(this.canvas); return getImg.apply(this, arguments); } });
  } catch (_) { /* ignore */ }


  // ---- notification prompt guard ----
  try {
    if (window.Notification && typeof Notification.requestPermission === 'function') {
      const orig = Notification.requestPermission.bind(Notification);
      Object.defineProperty(Notification, 'requestPermission', { configurable: true, writable: true, value: function (cb) {
        const active = navigator.userActivation ? navigator.userActivation.isActive : true;
        if (cfg.notificationGuard && !active) {
          post({ kind: 'notif-blocked' });
          const result = Notification.permission === 'granted' ? 'granted' : 'default';
          if (typeof cb === 'function') { try { cb(result); } catch (_) {} }
          return Promise.resolve(result);
        }
        return orig(cb);
      } });
    }
  } catch (_) { /* ignore */ }

  // ---- behaviour signals ----
  try {
    const origAdd = window.addEventListener;
    window.addEventListener = function (type) { if (type === 'beforeunload') { signals.beforeunload = true; reportSignalsSoon(); } return origAdd.apply(this, arguments); };
    for (const fn of ['alert', 'confirm', 'prompt']) {
      const orig = window[fn];
      window[fn] = function () { signals.alerts++; reportSignalsSoon(); return orig.apply(this, arguments); };
    }
    for (const fn of ['pushState', 'replaceState']) {
      const orig = history[fn];
      history[fn] = function () { signals.pushState++; if (signals.pushState === 10) reportSignalsSoon(); return orig.apply(this, arguments); };
    }
    const rf = Element.prototype.requestFullscreen;
    if (rf) Element.prototype.requestFullscreen = function () {
      if (navigator.userActivation && !navigator.userActivation.isActive) { signals.fullscreen = true; reportSignalsSoon(); }
      return rf.apply(this, arguments);
    };
  } catch (_) { /* ignore */ }
})();
