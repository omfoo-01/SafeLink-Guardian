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

  const cfg = { gpc: true, canvasDetect: true, notificationGuard: true };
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
