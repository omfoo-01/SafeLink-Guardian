/* SafeLink Guardian QA diagnostics — MAIN world, in-memory only. */
(function () {
  'use strict';
  if (window.__safelinkQaProbeInstalled) return;
  window.__safelinkQaProbeInstalled = true;

  function safeText(value) {
    try {
      if (typeof value === 'string') return value.slice(0, 1000);
      if (value instanceof Error) return (value.name + ': ' + value.message).slice(0, 1000);
      return String(value).slice(0, 1000);
    } catch (_) {
      return '[unserializable]';
    }
  }

  const history = [];
  function emit(level, message, source, line) {
    try {
      const entry = {
        level: String(level || 'info').slice(0, 20),
        message: String(message || '').slice(0, 1000),
        source: String(source || '').slice(0, 1000),
        line: Number(line) || 0,
        timestamp: Date.now()
      };
      history.push(entry);
      if (history.length > 150) history.shift();
      window.postMessage({ __safelinkGuardianQaDiagnostic: true, entry }, location.origin);
    } catch (_) {}
  }

  window.addEventListener('message', function (event) {
    if (event.source !== window || !event.data || !event.data.__safelinkGuardianQaSnapshotRequest) return;
    window.postMessage({ __safelinkGuardianQaSnapshot: true, events: history.slice(-150) }, location.origin);
  });

  window.addEventListener('message', async function (event) {
    if (event.source !== window || !event.data || !event.data.__safelinkGuardianQaLinkCheckRequest) return;
    const requestId = String(event.data.requestId || '');
    const supplied = Array.isArray(event.data.urls) ? event.data.urls.slice(0, 100) : [];
    const urls = supplied.filter(value => {
      try {
        const url = new URL(value, location.href);
        return url.origin === location.origin && ['http:', 'https:'].includes(url.protocol);
      } catch (_) { return false; }
    });
    const results = await Promise.all(urls.map(async url => {
      try {
        const response = await fetch(url, {
          method: 'HEAD',
          mode: 'same-origin',
          credentials: 'omit',
          cache: 'no-store',
          redirect: 'follow',
          signal: AbortSignal.timeout(6000)
        });
        return {
          url,
          httpStatus: response.status,
          status: response.status >= 400 ? 'broken' :
            (response.status >= 200 && response.status < 400 ? 'reachable' : 'inconclusive'),
          note: response.status === 405 || response.status === 501
            ? 'Server does not support HEAD requests; check manually.'
            : 'Checked using a credential-free same-origin HEAD request.'
        };
      } catch (error) {
        return {
          url,
          status: 'inconclusive',
          note: 'Could not verify with a credential-free HEAD request: ' + safeText(error)
        };
      }
    }));
    window.postMessage({
      __safelinkGuardianQaLinkCheckResult: true,
      requestId,
      results
    }, location.origin);
  });

  ['error', 'warn'].forEach(function (level) {
    const original = console[level];
    console[level] = function () {
      const args = Array.prototype.slice.call(arguments, 0, 8).map(safeText);
      emit(level, args.join(' '), 'console.' + level, 0);
      return original.apply(this, arguments);
    };
  });

  window.addEventListener('error', function (event) {
    if (event.target && event.target !== window) {
      const target = event.target;
      emit('resource-error', (target.tagName || 'RESOURCE') + ' failed: ' + (target.src || target.href || ''), location.href, 0);
      return;
    }
    emit('error', event.message || 'Uncaught page error', event.filename || location.href, event.lineno || 0);
  }, true);

  window.addEventListener('unhandledrejection', function (event) {
    emit('unhandled-rejection', safeText(event.reason), location.href, 0);
  });
})();