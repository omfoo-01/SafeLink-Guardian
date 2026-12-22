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

  function emit(level, message, source, line) {
    try {
      window.postMessage({
        __safelinkGuardianQaDiagnostic: true,
        level: String(level || 'info').slice(0, 20),
        message: String(message || '').slice(0, 1000),
        source: String(source || '').slice(0, 1000),
        line: Number(line) || 0,
        timestamp: Date.now()
      }, location.origin);
    } catch (_) {}
  }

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