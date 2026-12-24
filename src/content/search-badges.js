/* Search-result safety badges (like the "site advisor" icons in antivirus extensions).
 * Runs only on a few search engines' result pages. Each result's address is checked locally by the extension (offline lists + URL heuristics).
 * Nothing is sent to any server. Only risky (red/amber) and well-known trusted (green) results get a badge; everything else is left alone. */
(function () {
  'use strict';
  if (window.top !== window || window.__sgSearchBadges) return;
  window.__sgSearchBadges = true;
  const S = self.SafeLinkSuite;
  const host = location.hostname.replace(/^www\./, '');
  const engine = /(^|\.)google\./.test(host) ? 'google' : /(^|\.)bing\.com$/.test(host) ? 'bing' : /(^|\.)duckduckgo\.com$/.test(host) ? 'ddg' : /^site\.test$/.test(host) ? 'google' : '';
  if (!engine) return;

  const SELECTORS = {
    google: 'a[href^="http"]:has(h3), a[href^="/url?"]:has(h3)',
    bing: 'li.b_algo h2 a[href^="http"]',
    ddg: 'a[data-testid="result-title-a"][href^="http"], article h2 a[href^="http"]'
  };
  const seen = new WeakSet();
  let timer = 0;

  function target(a) {
    let href = a.getAttribute('href') || '';
    try { href = new URL(href, location.href).href; } catch (_) { return ''; }
    try { const d = S && S.unwrapRedirector ? S.unwrapRedirector(href) : ''; if (d) href = d; } catch (_) { /* ignore */ }
    try { const u = new URL(href); if (!/^https?:$/.test(u.protocol)) return ''; if (u.hostname.replace(/^www\./, '') === host) return ''; return u.href; } catch (_) { return ''; }
  }

  function badge(level, reasons) {
    const b = document.createElement('span');
    b.className = 'sg-badge';
    b.textContent = level === 'ok' ? '\u2713 Trusted' : level === 'warn' ? '\u26A0 Caution' : '\u2716 Risky';
    b.title = (reasons && reasons.length ? reasons.join('. ') + '. ' : '') + 'Checked on your device with programmed rules, so this is a guess and can be wrong.';
    b.setAttribute('role', 'note');
    const col = level === 'ok' ? ['#166534', '#dcfce7'] : level === 'warn' ? ['#92400e', '#fef3c7'] : ['#991b1b', '#fee2e2'];
    b.style.cssText = 'display:inline-block;margin:0 8px;padding:1px 7px;border-radius:99px;font:600 11px/1.5 system-ui,sans-serif;color:' + col[0] + ';background:' + col[1] + ';border:1px solid ' + col[0] + ';vertical-align:middle;cursor:help';
    return b;
  }

  async function run() {
    timer = 0;
    const anchors = Array.from(document.querySelectorAll(SELECTORS[engine])).filter((a) => !seen.has(a)).slice(0, 60);
    if (!anchors.length) return;
    const items = [];
    for (const a of anchors) { seen.add(a); const u = target(a); if (u) items.push({ a, u }); }
    if (!items.length) return;
    let res;
    try { res = await chrome.runtime.sendMessage({ type: 'GS_RATE_URLS', urls: items.map((i) => i.u) }); } catch (_) { return; }
    if (!res || !res.ok || !Array.isArray(res.ratings)) return;
    items.forEach((it, i) => {
      const r = res.ratings[i]; if (!r || !r.level) return;
      const holder = it.a.querySelector('h3, h2') || it.a;
      if (holder.querySelector && holder.querySelector('.sg-badge')) return;
      holder.appendChild(badge(r.level, r.reasons));
    });
  }
  function schedule() { if (!timer) timer = setTimeout(run, 500); }
  schedule();
  try { new MutationObserver(schedule).observe(document.body || document.documentElement, { childList: true, subtree: true }); } catch (_) { /* ignore */ }
})();
