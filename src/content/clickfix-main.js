/* SafeLink Guardian v2 — Layer 2 Anti-ClickFix Clipboard Monitor (MAIN world)
 * Detects deceptive programmatic clipboard-hijacking attempts without breaking normal user copy/paste.
 */
(function () {
  'use strict';
  if (window.__safeLinkClickFixHooked) return;
  window.__safeLinkClickFixHooked = true;

  const HIGH_RISK_CMD_RE = /\b(powershell(\.exe)?|pwsh|mshta(\.exe)?|wscript(\.exe)?|cscript(\.exe)?|regsvr32|rundll32|certutil\s+-urlcache|bitsadmin)\b|\b(iex|invoke-expression|invoke-webrequest|downloadstring|\birm\b|\biwr\b)\b|\bcmd(\.exe)?\s*\/[ck]|(-enc|-encodedcommand|frombase64string|-w\s+hidden|-windowstyle\s+hidden|-ep\s+bypass)\b|\b(curl|wget)\b[^\n]{0,160}\|\s*(sh|bash|zsh|pwsh|powershell)/i;
  const DROPPER_HIGH_CONF_RE = /\b(mshta(\.exe)?|iex|invoke-expression|downloadstring|\birm\b|\biwr\b|certutil\s+-urlcache|bitsadmin|regsvr32)\b|(-enc|-encodedcommand|frombase64string|-w\s+hidden|-windowstyle\s+hidden|-ep\s+bypass)\b|\bcmd(\.exe)?\s*\/[ck]/i;
  const CLICKFIX_PAGE_CUE_RE = /(win\s*\+\s*r|windows(\s+key)?\s*\+\s*r|ctrl\s*\+\s*v|verify\s+(you\s+are|you're)\s+(a\s+)?human|i\s*am\s*not\s*a\s*robot|press\s+enter\s+to\s+(verify|fix|complete))/i;

  function emitAlert(kind, blocked, text) {
    try {
      window.postMessage(
        {
          __safelinkClickFix: true,
          kind,
          blocked,
          preview: String(text || '').slice(0, 220)
        },
        window.location.origin === 'null' ? '*' : window.location.origin
      );
    } catch (_) {
      // ignore cross-origin postMessage restrictions
    }
  }

  function isTextUserSelected(payload) {
    try {
      const sel = (window.getSelection() ? window.getSelection().toString() : '').trim();
      if (!sel) return false;
      const p = String(payload || '').trim();
      return sel.length > 8 && p.includes(sel.slice(0, Math.min(24, sel.length)));
    } catch (_) {
      return false;
    }
  }

  function shouldBlockPayload(text) {
    if (!HIGH_RISK_CMD_RE.test(text)) return { suspicious: false, block: false };
    const pageText = (document.body && document.body.innerText ? document.body.innerText : '').slice(0, 6000);
    const hasClickFixCue = CLICKFIX_PAGE_CUE_RE.test(pageText);
    const userSelected = isTextUserSelected(text);
    const highConfDropper = DROPPER_HIGH_CONF_RE.test(text);

    // Never interfere with a user explicitly copying their own selected command on a normal page
    if (userSelected && !hasClickFixCue) {
      return { suspicious: false, block: false };
    }
    const block = hasClickFixCue || (highConfDropper && !userSelected);
    return { suspicious: true, block };
  }

  // Hook modern Clipboard API writeText()
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    const originalWriteText = navigator.clipboard.writeText.bind(navigator.clipboard);
    try {
      Object.defineProperty(navigator.clipboard, 'writeText', {
        configurable: true,
        writable: true,
        value: function (text) {
          const check = shouldBlockPayload(String(text || ''));
          if (check.block) {
            emitAlert('clipboard-writeText', true, text);
            return Promise.reject(new DOMException('Blocked by SafeLink Guardian v2 Anti-ClickFix Guard', 'NotAllowedError'));
          }
          if (check.suspicious) {
            emitAlert('clipboard-writeText', false, text);
          }
          return originalWriteText(text);
        }
      });
    } catch (_) {
      // site froze clipboard prototype
    }
  }

  // Hook modern Clipboard API write([ClipboardItem]) used by newer ClickFix variants
  if (navigator.clipboard && typeof navigator.clipboard.write === 'function') {
    const originalWrite = navigator.clipboard.write.bind(navigator.clipboard);
    try {
      Object.defineProperty(navigator.clipboard, 'write', {
        configurable: true,
        writable: true,
        value: async function (items) {
          try {
            for (const item of Array.from(items || [])) {
              if (item && Array.isArray(item.types) && item.types.includes('text/plain') && typeof item.getType === 'function') {
                const blob = await item.getType('text/plain');
                const text = await blob.text();
                const check = shouldBlockPayload(text);
                if (check.block) {
                  emitAlert('clipboard-write-item', true, text);
                  throw new DOMException('Blocked by SafeLink Guardian v2 Anti-ClickFix Guard', 'NotAllowedError');
                }
                if (check.suspicious) {
                  emitAlert('clipboard-write-item', false, text);
                }
              }
            }
          } catch (err) {
            if (err && err.name === 'NotAllowedError') throw err;
          }
          return originalWrite(items);
        }
      });
    } catch (_) {
      // site froze clipboard prototype
    }
  }

  // Hook legacy execCommand('copy')
  if (typeof document.execCommand === 'function') {
    const originalExecCommand = document.execCommand.bind(document);
    try {
      document.execCommand = function (commandId, showUI, value) {
        if (String(commandId || '').toLowerCase() === 'copy') {
          const active = document.activeElement;
          const candidate =
            (active && typeof active.value === 'string' && active.value) ||
            (window.getSelection ? window.getSelection().toString() : '') ||
            '';
          const check = shouldBlockPayload(candidate);
          if (check.block) {
            emitAlert('execCommand-copy', true, candidate);
            return false;
          }
          if (check.suspicious) {
            emitAlert('execCommand-copy', false, candidate);
          }
        }
        return originalExecCommand(commandId, showUI, value);
      };
    } catch (_) {
      // ignore if non-writable
    }
  }

  // Watch copy events injecting sneaky clipboardData payloads.
  // Registered on window in the capture phase at document_start, so it runs before any page listener.
  window.addEventListener(
    'copy',
    (event) => {
      try {
        const dt = event.clipboardData;
        if (!dt) return;
        const origSetData = dt.setData.bind(dt);
        dt.setData = function (format, data) {
          const check = shouldBlockPayload(String(data || ''));
          if (check.block) {
            emitAlert('copy-event-setData', true, data);
            event.preventDefault();
            return;
          }
          if (check.suspicious) {
            emitAlert('copy-event-setData', false, data);
          }
          return origSetData(format, data);
        };
      } catch (_) {
        // ignore
      }
    },
    true
  );
})();
