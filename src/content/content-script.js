/* SafeLink Guardian v2 — Content Script (ISOLATED world)
 * Layer 1: DOM scanner (hidden overlays, fake download buttons, shorteners, double-extension links, typosquatting)
 * Layer 2: Anti-ClickFix prompt detector + Shadow DOM warning banner
 */
(function () {
  'use strict';
  if (window.__safeLinkContentLoaded) return;
  window.__safeLinkContentLoaded = true;

  let config = {
    settings: { urlDomShield: true, antiClickFixGuard: true, offlineListGuard: true },
    threatList: null,
    trustedData: null,
    allowlist: []
  };

  let domainIndex = new Map();
  let bannerDismissed = false;
  let clickFixTriggered = false;
  let clickFixBlockedCount = 0;
  let lastShownClickFixCount = 0;
  let lastAlertTs = 0;
  let lastClipboardPreview = '';
  let lastReport = null;
  let bannerHost = null;
  let mutationTimer = null;

  function isCurrentHostAllowlisted() {
    const host = SafeLinkAnalyzer.normalizeHost(window.location.hostname);
    return (config.allowlist || []).some((d) => SafeLinkAnalyzer.domainMatches(host, d));
  }

  function loadConfig() {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage({ type: 'GET_CONTENT_CONFIG' }, (res) => {
          if (!chrome.runtime.lastError && res && res.ok) {
            config = {
              settings: res.settings || config.settings,
              threatList: res.threatList || null,
              trustedData: res.trustedData || null,
              allowlist: Array.isArray(res.allowlist) ? res.allowlist : []
            };
            domainIndex = SafeLinkAnalyzer.buildDomainIndex(config.threatList && config.threatList.maliciousDomains);
          }
          resolve();
        });
      } catch (_) {
        resolve();
      }
    });
  }

  function hasDangerousExtInTextOrHref(href, label) {
    const extRes = SafeLinkAnalyzer.analyzeFilename(href || '');
    const claimsDoc = /\b(pdf|doc|docx|ppt|pptx|notes|book|textbook|assignment|lab manual|syllabus|slides|video|mp4|jpg|png)\b/i.test(label || '');
    const pointsToExec = extRes.doubleExtension || ['exe', 'scr', 'bat', 'cmd', 'msi', 'ps1', 'vbs', 'hta', 'lnk', 'js'].includes(extRes.extension);
    return {
      isDisguised: extRes.doubleExtension || (claimsDoc && pointsToExec),
      extRes
    };
  }

  function scanDomElements() {
    const findings = [];
    const stats = {
      fakeButtons: 0,
      hiddenOverlays: 0,
      shorteners: 0,
      disguisedLinks: 0
    };

    const currentHost = SafeLinkAnalyzer.normalizeHost(window.location.hostname);

    // 1. Scan anchor links for disguised double extensions, shorteners, URLhaus matches, and fake buttons
    const anchors = Array.from(document.querySelectorAll('a[href]')).slice(0, 400);
    const flaggedNodes = new Set();

    for (const a of anchors) {
      if (bannerHost && bannerHost.contains(a)) continue;
      const rawHref = a.getAttribute('href') || '';
      if (!rawHref || rawHref.startsWith('#') || rawHref.startsWith('mailto:') || rawHref.startsWith('tel:')) continue;

      let resolvedHref = rawHref;
      try {
        resolvedHref = new URL(rawHref, window.location.href).href;
      } catch (_) {
        // keep raw
      }

      const label = (a.innerText || a.getAttribute('aria-label') || a.getAttribute('title') || '').trim();
      const urlAnalysis = SafeLinkAnalyzer.analyzeUrl(resolvedHref, {
        threatList: config.threatList,
        trustedData: config.trustedData,
        domainIndex
      });
      const disguiseCheck = hasDangerousExtInTextOrHref(resolvedHref, label);

      // Native hover tooltip: explain local findings without claiming an unchecked link is safe.
      if (!a.dataset.safelinkOriginalTitle) {
        a.dataset.safelinkOriginalTitle = a.getAttribute('title') || '';
      }
      const hoverVerdict = disguiseCheck.isDisguised
        ? 'SUSPICIOUS DOWNLOAD'
        : urlAnalysis.score >= 65
        ? 'HIGH RISK'
        : urlAnalysis.score >= 45
        ? 'SUSPICIOUS'
        : urlAnalysis.score >= 20
        ? 'CAUTION'
        : (urlAnalysis.isTrusted ? 'Known trusted source' : 'No known local threat indicators');
      const hoverDetail = urlAnalysis.reasons[0] ? ' — ' + urlAnalysis.reasons[0].title : '';
      a.title = '[SafeLink Guardian] ' + hoverVerdict +
        ' · Local risk score ' + urlAnalysis.score + '/100' + hoverDetail +
        '. No local match does not guarantee safety.' +
        (a.dataset.safelinkOriginalTitle ? ' | ' + a.dataset.safelinkOriginalTitle : '');


      if (urlAnalysis.isShortener) {
        stats.shorteners += 1;
        markLinkBadge(a, `Shortened link (${urlAnalysis.host}) — verify real destination before opening`, 'caution');
      }

      if (disguiseCheck.isDisguised || urlAnalysis.score >= 45) {
        if (disguiseCheck.isDisguised) stats.disguisedLinks += 1;
        if (!flaggedNodes.has(a)) {
          flaggedNodes.add(a);
          const isFakeDownload = /download|get pdf|free pdf|mirror|fast server|click here/i.test(label);
          if (isFakeDownload) stats.fakeButtons += 1;
          const destHint = urlAnalysis.host ? ` -> ${urlAnalysis.host}` : '';
          markLinkBadge(a, (disguiseCheck.isDisguised ? `Disguised .${disguiseCheck.extRes.extension}` : `Risk ${urlAnalysis.score}/100`) + destHint, 'high');
        }
        findings.push({
          code: disguiseCheck.isDisguised ? 'DOM_DISGUISED_LINK' : 'DOM_RISKY_LINK',
          layer: 'Layer 1 — DOM Check',
          title: disguiseCheck.isDisguised
            ? `Deceptive download link (${disguiseCheck.extRes.filename || label})`
            : `Suspicious outbound link (${urlAnalysis.host || 'link'})`,
          detail: (urlAnalysis.reasons[0] && urlAnalysis.reasons[0].detail) ||
            `Link text "${label.slice(0, 48)}" points to an unsafe destination.`,
          points: disguiseCheck.isDisguised ? 35 : 20
        });
      }

      // Check explicitly declared HTML download attribute hiding executable extension
      const dlAttr = a.getAttribute('download');
      if (dlAttr) {
        const dlRes = SafeLinkAnalyzer.analyzeFilename(dlAttr);
        if (dlRes.score >= 25) {
          stats.disguisedLinks += 1;
          markLinkBadge(a, dlRes.doubleExtension ? 'Double extension' : `.${dlRes.extension} file`, 'high');
          findings.push({
            code: 'DOM_DOWNLOAD_ATTR',
            layer: 'Layer 1 — DOM Check',
            title: `Download attribute uses ${dlRes.doubleExtension ? 'disguised extension' : 'executable type'}`,
            detail: `Link forces download filename "${dlAttr}".`,
            points: dlRes.doubleExtension ? 45 : 20
          });
        }
      }
    }

    // 2. Detect competing "fake download button" patterns (3+ external high-emphasis Download buttons going to different hosts)
    const downloadButtons = anchors.filter((a) => {
      const txt = (a.innerText || '').trim();
      return /^(download(\s+now|\s+free|\s+pdf|\s+file)?|fast\s+download|direct\s+download)$/i.test(txt);
    });
    const externalHosts = new Set();
    for (const btn of downloadButtons) {
      try {
        const u = new URL(btn.href, window.location.href);
        const h = SafeLinkAnalyzer.normalizeHost(u.hostname);
        if (h && h !== currentHost) externalHosts.add(h);
      } catch (_) {}
    }
    if (downloadButtons.length >= 3 && externalHosts.size >= 2) {
      stats.fakeButtons += downloadButtons.length;
      findings.push({
        code: 'FAKE_DOWNLOAD_CLUSTER',
        layer: 'Layer 1 — DOM Check',
        title: `Multiple competing download buttons (${downloadButtons.length})`,
        detail: `Found ${downloadButtons.length} "Download" buttons pointing to ${externalHosts.size} different external domains — a common fake-ad redirect trick.`,
        points: 25
      });
    }

    // 3. Detect hidden/transparent clickjacking overlays
    const candidates = Array.from(document.querySelectorAll('div, span, a, iframe, section')).slice(0, 350);
    const vw = window.innerWidth || 1024;
    const vh = window.innerHeight || 768;

    for (const el of candidates) {
      if (bannerHost && bannerHost.contains(el)) continue;
      if (el.dataset && el.dataset.safelinkOverlay === '1') continue;
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden' || style.pointerEvents === 'none') continue;
      if (style.position !== 'fixed' && style.position !== 'absolute') continue;

      const z = parseInt(style.zIndex, 10);
      if (isNaN(z) || z < 50) continue;

      const opacity = parseFloat(style.opacity);
      const isTransparentBg = style.backgroundColor === 'rgba(0, 0, 0, 0)' || style.backgroundColor === 'transparent';
      const isNearInvisible = opacity <= 0.08 || (isTransparentBg && el.innerText.trim() === '' && el.tagName !== 'DIV' ? true : (el.tagName === 'A' && isTransparentBg && el.innerText.trim() === ''));

      if (!isNearInvisible) continue;

      const rect = el.getBoundingClientRect();
      const area = rect.width * rect.height;
      const largeCover = rect.width >= vw * 0.45 && rect.height >= vh * 0.35;
      const clickableOverlay = (el.tagName === 'A' || el.tagName === 'IFRAME' || el.getAttribute('onclick') || style.cursor === 'pointer') && area >= 2500;
      const explicitlySuspicious = el.hasAttribute('data-safelink-trap') || (el.className && /overlay|clickjack|invisible|hijack/i.test(String(el.className)));

      if ((largeCover && (clickableOverlay || opacity <= 0.05)) || (clickableOverlay && opacity <= 0.05) || (explicitlySuspicious && area >= 1500)) {
        stats.hiddenOverlays += 1;
        findings.push({
          code: 'HIDDEN_OVERLAY',
          layer: 'Layer 1 — DOM Check',
          title: 'Hidden transparent clickjacking overlay detected',
          detail: `An invisible ${Math.round(rect.width)}×${Math.round(rect.height)}px element (z-index ${z}) sits on top of page content to hijack clicks.`,
          points: 30
        });
        break; // Avoid spamming multiple entries for identical overlay layers
      }
    }

    // Deduplicate findings by code
    const uniqueFindings = [];
    const seen = new Set();
    for (const f of findings) {
      if (!seen.has(f.code)) {
        seen.add(f.code);
        uniqueFindings.push(f);
      }
    }
    return { findings: uniqueFindings, stats };
  }

  function markLinkBadge(anchor, text, level) {
    if (!anchor || anchor.dataset.safelinkMarked) return;
    anchor.dataset.safelinkMarked = '1';
    anchor.style.outline = level === 'high' ? '2px dashed #DC2626' : '1.5px dashed #D97706';
    anchor.style.outlineOffset = '2px';
    anchor.title = `[SafeLink Guardian v2] ${text}`;
  }

  function buildBannerHtml(report) {
    const sevClass = report.severity;
    const accent = sevClass === 'critical' ? '#B91C1C' : sevClass === 'high' ? '#DC2626' : '#D97706';
    const bgTint = sevClass === 'critical' ? '#FEF2F2' : sevClass === 'high' ? '#FEF2F2' : '#FFFBEB';
    const topReasons = (report.reasons || []).slice(0, 3);
    const reasonItems = topReasons
      .map((r) => `<li><strong>${escapeHtml(r.title)}</strong> <span>(+${r.points})</span></li>`)
      .join('');

    const clipBlock = lastClipboardPreview
      ? `<div class="clip-box"><strong>Blocked clipboard payload preview (not run):</strong><code>${escapeHtml(lastClipboardPreview)}</code></div>`
      : '';

    return `
      <style>
        :host { all: initial; }
        .wrap {
          position: fixed;
          top: 14px;
          right: 14px;
          z-index: 2147483647;
          width: min(400px, calc(100vw - 28px));
          font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
          background: #FFFFFF;
          border: 1.5px solid ${accent};
          border-top: 5px solid ${accent};
          border-radius: 14px;
          box-shadow: 0 18px 40px rgba(11, 45, 92, 0.22);
          color: #0F172A;
          overflow: hidden;
        }
        .head {
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 10px;
          padding: 12px 14px;
          background: ${bgTint};
          border-bottom: 1px solid rgba(15, 23, 42, 0.08);
        }
        .brand {
          display: flex;
          align-items: center;
          gap: 8px;
          font-size: 13px;
          font-weight: 700;
          color: #0B2D5C;
        }
        .score-pill {
          padding: 3px 9px;
          border-radius: 999px;
          background: ${accent};
          color: #FFFFFF;
          font-size: 11px;
          font-weight: 700;
          white-space: nowrap;
        }
        .body {
          padding: 12px 14px;
          font-size: 12.5px;
          line-height: 1.45;
        }
        .title {
          font-weight: 700;
          font-size: 13.5px;
          margin: 0 0 6px;
          color: #0F172A;
        }
        ul {
          margin: 6px 0 0;
          padding-left: 16px;
          color: #334155;
        }
        li { margin-bottom: 4px; }
        li span { color: ${accent}; font-weight: 600; font-size: 11px; }
        .clip-box {
          margin-top: 8px;
          padding: 8px;
          border-radius: 8px;
          background: #F1F5F9;
          border: 1px solid #CBD5E1;
          font-size: 11px;
        }
        .clip-box code {
          display: block;
          margin-top: 4px;
          font-family: Consolas, monospace;
          word-break: break-all;
          color: #991B1B;
        }
        .actions {
          display: flex;
          flex-wrap: wrap;
          gap: 8px;
          padding: 10px 14px 13px;
          border-top: 1px solid #E2E8F0;
          background: #F8FAFC;
        }
        button, a.btn {
          border: 0;
          border-radius: 8px;
          padding: 7px 11px;
          font-size: 12px;
          font-weight: 600;
          cursor: pointer;
          text-decoration: none;
          font-family: inherit;
        }
        .btn-back { background: #0B2D5C; color: #FFFFFF; }
        .btn-safe { background: #E0F2FE; color: #0E7490; }
        .btn-dismiss { background: #E2E8F0; color: #334155; margin-left: auto; }
      </style>
      <div class="wrap" role="alert" aria-live="assertive">
        <div class="head">
          <div class="brand">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <path d="M12 2L4 5.5V11.5C4 16.5 7.4 20.9 12 22C16.6 20.9 20 16.5 20 11.5V5.5L12 2Z" fill="#0B2D5C"/>
              <path d="M8.5 12L10.8 14.3L15.6 9.5" stroke="#10B981" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
            SafeLink Guardian v2
          </div>
          <span class="score-pill">${escapeHtml(report.severityLabel)} · ${report.score}/100</span>
        </div>
        <div class="body">
          <p class="title">${clickFixBlockedCount > 0 ? 'ClickFix clipboard hijack blocked' : (report.linkTarget ? 'Potentially risky link blocked before navigation' : 'Caution: deceptive elements spotted on this page')}</p>
          <ul>${reasonItems}</ul>
          ${clipBlock}
        </div>
        <div class="actions">
          <button class="btn-back" id="sl-back">Go Back Safely</button>
          <a class="btn btn-safe" href="https://nptel.ac.in/" target="_blank" rel="noopener noreferrer">Trusted Source</a>
          <button class="btn-dismiss" id="sl-dismiss">${report.linkTarget ? "Hide warning; click link again to continue" : "Proceed / Hide"}</button>
        </div>
      </div>
    `;
  }

  function escapeHtml(str) {
    return String(str || '').replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[ch]));
  }

  function showWarningBanner(report) {
    if (bannerDismissed && clickFixBlockedCount <= lastShownClickFixCount) return;
    if (!document.body) return;
    lastShownClickFixCount = clickFixBlockedCount;
    if (!bannerHost) {
      bannerHost = document.createElement('div');
      bannerHost.setAttribute('data-safelink-banner', 'true');
      document.documentElement.appendChild(bannerHost);
      bannerHost.attachShadow({ mode: 'open' });
    }
    const shadow = bannerHost.shadowRoot;
    shadow.innerHTML = buildBannerHtml(report);
    shadow.getElementById('sl-back').addEventListener('click', () => {
      if (window.history.length > 1) {
        window.history.back();
      } else {
        window.location.href = 'https://nptel.ac.in/';
      }
    });
    shadow.getElementById('sl-dismiss').addEventListener('click', () => {
      bannerDismissed = true;
      bannerHost.remove();
      bannerHost = null;
    });
  }

  function runFullScan(extraClickFixReason) {
    if (isCurrentHostAllowlisted()) {
      const host = SafeLinkAnalyzer.normalizeHost(window.location.hostname);
      lastReport = {
        url: window.location.href,
        host,
        isTrusted: true,
        isAllowlisted: true,
        score: 0,
        severity: 'safe',
        severityLabel: 'Trusted by You',
        reasons: [],
        domStats: { fakeButtons: 0, hiddenOverlays: 0, shorteners: 0, disguisedLinks: 0 },
        clickFixBlocked: 0
      };
      try {
        chrome.runtime.sendMessage({ type: 'SAVE_CONTENT_REPORT', report: lastReport });
      } catch (_) {}
      return;
    }

    const urlRes = SafeLinkAnalyzer.analyzeUrl(window.location.href, {
      threatList: config.threatList,
      trustedData: config.trustedData,
      domainIndex
    });
    const reasons = [...urlRes.reasons];
    let domStats = { fakeButtons: 0, hiddenOverlays: 0, shorteners: 0, disguisedLinks: 0 };

    if (config.settings.urlDomShield) {
      const domRes = scanDomElements();
      domStats = domRes.stats;
      for (const f of domRes.findings) {
        if (!reasons.some((r) => r.code === f.code)) reasons.push(f);
      }
    }

    if (config.settings.antiClickFixGuard) {
      const pageText = (document.body && document.body.innerText ? document.body.innerText : '').slice(0, 8000);
      const cfRes = SafeLinkAnalyzer.analyzeClickFixText(pageText, lastClipboardPreview);
      if (cfRes.detected) {
        clickFixTriggered = true;
        for (const r of cfRes.reasons) {
          if (!reasons.some((x) => x.code === r.code)) reasons.push(r);
        }
      }
    }

    if (extraClickFixReason && !reasons.some((r) => r.code === extraClickFixReason.code)) {
      reasons.push(extraClickFixReason);
    }

    const totalScore = Math.min(100, reasons.reduce((sum, r) => sum + (Number(r.points) || 0), 0));
    const severity = SafeLinkAnalyzer.getSeverity(totalScore);
    const report = {
      url: window.location.href,
      host: urlRes.host,
      isTrusted: urlRes.isTrusted,
      score: totalScore,
      severity,
      severityLabel: SafeLinkAnalyzer.getSeverityLabel(severity),
      reasons,
      domStats,
      clickFixBlocked: clickFixBlockedCount
    };

    lastReport = report;
    try {
      chrome.runtime.sendMessage({ type: 'SAVE_CONTENT_REPORT', report });
    } catch (_) {
      // extension reloaded
    }

    if (totalScore >= 45 || clickFixBlockedCount > lastShownClickFixCount) {
      showWarningBanner(report);
    }
  }

  // Listen for ClickFix detections from MAIN world hook (validated & rate-limited to prevent fake-message spam)
  window.addEventListener('message', (event) => {
    if (event.source !== window || !event.data || !event.data.__safelinkClickFix) return;
    if (!config.settings.antiClickFixGuard || isCurrentHostAllowlisted()) return;
    const now = Date.now();
    if (now - lastAlertTs < 900) return;
    lastAlertTs = now;

    const { kind, blocked, preview } = event.data;
    const previewStr = String(preview || '').slice(0, 220);
    // Re-validate payload locally so arbitrary page postMessages cannot spoof a ClickFix block
    const verified = SafeLinkAnalyzer.analyzeClickFixText(
      (document.body && document.body.innerText ? document.body.innerText : '').slice(0, 6000),
      previewStr
    );
    if (!verified.detected) return;

    lastClipboardPreview = previewStr;
    if (blocked) {
      clickFixBlockedCount += 1;
      bannerDismissed = false;
    }
    runFullScan({
      code: blocked ? 'CLICKFIX_CLIPBOARD_BLOCKED' : 'CLICKFIX_CLIPBOARD_WARN',
      layer: 'Layer 2 — Anti-ClickFix Guard',
      title: blocked ? `Blocked sneaky clipboard write (${String(kind || 'clipboard').slice(0, 24)})` : `Suspicious command copied (${String(kind || 'clipboard').slice(0, 24)})`,
      detail: blocked
        ? 'SafeLink Guardian prevented this page from silently placing an executable command onto your clipboard.'
        : 'A shell command was copied to your clipboard. Make sure you trust the source before pasting.',
      points: blocked ? 60 : 30
    });
  });

  // Intercept direct clicks on highly suspicious disguised downloads before leaving the page
  document.addEventListener(
    'click',
    (event) => {
      if (!config.settings.urlDomShield || isCurrentHostAllowlisted()) return;
      const anchor = event.target && event.target.closest ? event.target.closest('a[href]') : null;
      if (!anchor || (bannerHost && bannerHost.contains(anchor))) return;
      const href = anchor.href || '';
      const label = (anchor.innerText || '').trim();
      const check = hasDangerousExtInTextOrHref(href, label);
      const urlRes = SafeLinkAnalyzer.analyzeUrl(href, {
        threatList: config.threatList,
        trustedData: config.trustedData,
        domainIndex
      });
      const hasDisguisedArchive = urlRes.reasons.some((r) => r.code === 'DISGUISED_ARCHIVE');
      if ((check.isDisguised || hasDisguisedArchive || urlRes.score >= 45) && !anchor.dataset.safelinkConfirmed) {
        event.preventDefault();
        event.stopPropagation();
        const combinedScore = Math.min(100, Math.max(urlRes.score, check.extRes.score));
        const severity = SafeLinkAnalyzer.getSeverity(combinedScore);
        const reasons = [...urlRes.reasons];
        for (const r of check.extRes.reasons) {
          if (!reasons.some((x) => x.code === r.code)) reasons.push(r);
        }
        bannerDismissed = false;
        showWarningBanner({
          score: combinedScore,
          severity,
          severityLabel: SafeLinkAnalyzer.getSeverityLabel(severity),
          reasons,
          linkTarget: href
        });
        // Allow user to click again after seeing warning if they intentionally want informed control
        anchor.dataset.safelinkConfirmed = '1';
      }
    },
    true
  );

  // Respond to popup manual rescan / allowlist update request
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg && msg.type === 'RESCAN_PAGE') {
      bannerDismissed = false;
      loadConfig().then(() => {
        if (isCurrentHostAllowlisted() && bannerHost) {
          bannerHost.remove();
          bannerHost = null;
        }
        runFullScan();
        sendResponse({ ok: true, report: lastReport });
      });
      return true;
    }
  });

  function startDynamicObserver() {
    if (typeof MutationObserver === 'undefined' || !document.body) return;
    const observer = new MutationObserver((mutations) => {
      // Ignore our own banner mutations
      const meaningful = mutations.some((m) =>
        Array.from(m.addedNodes).some((n) => n.nodeType === 1 && n !== bannerHost)
      );
      if (!meaningful || mutationTimer) return;
      mutationTimer = setTimeout(() => {
        mutationTimer = null;
        runFullScan();
      }, 2500);
    });
    observer.observe(document.body, { childList: true, subtree: true });
  }

  loadConfig().then(() => {
    runFullScan();
    setTimeout(() => runFullScan(), 1800);
    startDynamicObserver();
  });
})();
