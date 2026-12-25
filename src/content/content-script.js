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
    allowlist: [],
    hiddenSelectors: []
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
  const confirmedLinks = new WeakMap(); // link -> address the user was already warned about
  let mutationTimer = null;
  const qaDiagnostics = [];
  let visualOverlayHost = null;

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
              allowlist: Array.isArray(res.allowlist) ? res.allowlist : [],
              hiddenSelectors: Array.isArray(res.hiddenSelectors) ? res.hiddenSelectors : []
            };
            applyHiddenSelectors();
            domainIndex = SafeLinkAnalyzer.buildDomainIndex(config.threatList && config.threatList.maliciousDomains);
          }
          resolve();
        });
      } catch (_) {
        resolve();
      }
    });
  }


  let hiddenStyleElement = null;
  let annoyanceStyleElement = null;
  let elementPickerActive = false;
  let pickerPreviousOutline = '';

  function applyHiddenSelectors() {
    if (!document.documentElement) return;
    if (hiddenStyleElement) hiddenStyleElement.remove();
    hiddenStyleElement = document.createElement('style');
    hiddenStyleElement.id = 'safelink-user-element-rules';
    const selectors = (config.hiddenSelectors || []).filter(s => typeof s === 'string' && s.length <= 500);
    hiddenStyleElement.textContent = selectors.map(s => s + ' { display:none !important; visibility:hidden !important; }').join('\n');
    (document.head || document.documentElement).appendChild(hiddenStyleElement);
    applyAnnoyanceFilter();
  }

  function applyAnnoyanceFilter() {
    if (annoyanceStyleElement) annoyanceStyleElement.remove();
    annoyanceStyleElement = null;
    if (!config.settings || !config.settings.annoyanceFilterEnabled) return;
    annoyanceStyleElement = document.createElement('style');
    annoyanceStyleElement.id = 'safelink-annoyance-filter';
    annoyanceStyleElement.textContent = [
      '#cookie-banner',
      '#cookie-consent',
      '#cookie-consent-banner',
      '.cookie-banner',
      '.cookie-consent-banner',
      '[id*="cookie-consent" i]',
      '[class*="cookie-consent" i]',
      '[id*="ad-banner" i]',
      '[class*="ad-banner" i]',
      '[aria-label="advertisement" i]'
    ].join(',') + ' { display:none !important; }';
    (document.head || document.documentElement).appendChild(annoyanceStyleElement);
  }

  function makeElementSelector(element) {
    if (!element || element === document.body || element === document.documentElement) return '';
    if (element.id && window.CSS && CSS.escape) return '#' + CSS.escape(element.id);
    const parts = [];
    let node = element;
    while (node && node.nodeType === 1 && node !== document.body && parts.length < 5) {
      let part = node.tagName.toLowerCase();
      const classes = Array.from(node.classList || []).filter(c => /^[a-zA-Z_-][\w-]{0,40}$/.test(c)).slice(0, 2);
      if (classes.length && window.CSS && CSS.escape) part += '.' + classes.map(CSS.escape).join('.');
      const parent = node.parentElement;
      if (parent) {
        const sameTag = Array.from(parent.children).filter(child => child.tagName === node.tagName);
        if (sameTag.length > 1) part += ':nth-of-type(' + (sameTag.indexOf(node) + 1) + ')';
      }
      parts.unshift(part);
      node = node.parentElement;
    }
    return parts.join(' > ').slice(0, 500);
  }

  function stopElementPicker() {
    if (!elementPickerActive) return;
    elementPickerActive = false;
    document.removeEventListener('mouseover', pickerMouseOver, true);
    document.removeEventListener('click', pickerClick, true);
    document.removeEventListener('keydown', pickerKeyDown, true);
    if (window.__safelinkPickerTarget) {
      window.__safelinkPickerTarget.style.outline = pickerPreviousOutline;
      delete window.__safelinkPickerTarget;
    }
    document.documentElement.style.cursor = '';
  }

  function pickerMouseOver(event) {
    if (!elementPickerActive) return;
    const target = event.target;
    if (!(target instanceof Element) || target.closest('[data-safelink-picker-ui]')) return;
    if (window.__safelinkPickerTarget) window.__safelinkPickerTarget.style.outline = pickerPreviousOutline;
    window.__safelinkPickerTarget = target;
    pickerPreviousOutline = target.style.outline;
    target.style.outline = '3px solid #0ea5e9';
  }

  function pickerClick(event) {
    if (!elementPickerActive) return;
    const target = event.target;
    if (!(target instanceof Element) || target.closest('[data-safelink-picker-ui]')) return;
    event.preventDefault();
    event.stopPropagation();
    if (typeof event.stopImmediatePropagation === 'function') event.stopImmediatePropagation();
    const selector = makeElementSelector(target);
    stopElementPicker();
    if (!selector) return;
    chrome.runtime.sendMessage({ type: 'SAVE_HIDDEN_ELEMENT', selector }, response => {
      if (chrome.runtime.lastError || !response || !response.ok) return;
      config.hiddenSelectors = Array.from(new Set([...(config.hiddenSelectors || []), selector])).slice(-50);
      applyHiddenSelectors();
    });
  }

  function pickerKeyDown(event) {
    if (event.key === 'Escape') stopElementPicker();
  }

  function startElementPicker() {
    if (elementPickerActive) return { ok: true };
    elementPickerActive = true;
    document.documentElement.style.cursor = 'crosshair';
    document.addEventListener('mouseover', pickerMouseOver, true);
    document.addEventListener('click', pickerClick, true);
    document.addEventListener('keydown', pickerKeyDown, true);
    return { ok: true };
  }

  function clearElementRulesOnPage() {
    config.hiddenSelectors = [];
    if (hiddenStyleElement) hiddenStyleElement.remove();
    hiddenStyleElement = null;
    return { ok: true };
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
        '. This is a guess from programmed rules and can be wrong; no match does not guarantee safety.' +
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

  // QA diagnostics are collected in memory only and exported only after a user action.
  window.addEventListener('message', (event) => {
    if (event.source !== window || !event.data) return;
    const incoming = event.data.__safelinkGuardianQaSnapshot
      ? event.data.events
      : (event.data.__safelinkGuardianQaDiagnostic ? [event.data.entry] : []);
    if (!Array.isArray(incoming)) return;
    incoming.forEach(item => {
      if (!item || typeof item !== 'object') return;
      qaDiagnostics.push({
        level: String(item.level || 'info').slice(0, 20),
        message: String(item.message || '').slice(0, 1000),
        source: String(item.source || '').slice(0, 1000),
        line: Number(item.line) || 0,
        timestamp: Number(item.timestamp) || Date.now()
      });
    });
    while (qaDiagnostics.length > 150) qaDiagnostics.shift();
  });
  window.postMessage({ __safelinkGuardianQaSnapshotRequest: true }, location.origin);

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
      if ((check.isDisguised || hasDisguisedArchive || urlRes.score >= 45) && confirmedLinks.get(anchor) !== href) {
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
        confirmedLinks.set(anchor, href);
      }
    },
    true
  );

  function getAccessibleName(el) {
    const aria = el.getAttribute('aria-label');
    if (aria && aria.trim()) return aria.trim();
    const labelledBy = el.getAttribute('aria-labelledby');
    if (labelledBy) {
      const text = labelledBy.split(/\\s+/).map(id => document.getElementById(id)?.textContent || '').join(' ').trim();
      if (text) return text;
    }
    if (el.labels && el.labels.length) {
      const labelText = Array.from(el.labels).map(label => label.textContent || '').join(' ').trim();
      if (labelText) return labelText;
    }
    const isInputButton = el.tagName === 'INPUT' && ['button', 'submit', 'reset'].includes(String(el.type || '').toLowerCase());
    const text = isInputButton ? el.value : (el.innerText || el.textContent || '');
    return String(text || el.getAttribute('title') || '').trim();
  }

  function runAccessibilityScan() {
    const issues = [];
    const add = (severity, code, title, detail, selector) => {
      issues.push({ severity, code, title, detail, selector: selector || '' });
    };
    const html = document.documentElement;
    if (!html.getAttribute('lang') || !html.getAttribute('lang').trim()) {
      add('error', 'PAGE_LANG', 'Document language is missing', 'Set a valid lang attribute on the html element.', 'html');
    }
    if (!document.title.trim()) {
      add('error', 'PAGE_TITLE', 'Page title is empty', 'Provide a concise, descriptive document title.', 'title');
    }
    const mainLandmarks = document.querySelectorAll('main, [role="main"]');
    if (!mainLandmarks.length) {
      add('warning', 'MAIN_LANDMARK', 'Main landmark not found', 'Add a main element or role="main" to identify the primary content.');
    }
    let previousHeading = 0;
    document.querySelectorAll('h1,h2,h3,h4,h5,h6').forEach(heading => {
      const level = Number(heading.tagName.slice(1));
      if (previousHeading && level > previousHeading + 1) {
        add('warning', 'HEADING_ORDER', 'Heading level skipped', 'Heading hierarchy jumps from h' + previousHeading + ' to h' + level + '.', heading.tagName.toLowerCase());
      }
      previousHeading = level;
    });
    document.querySelectorAll('img').forEach(img => {
      if (!img.hasAttribute('alt')) {
        add('error', 'IMG_ALT_MISSING', 'Image has no alt attribute', 'Provide descriptive alternative text, or alt="" when the image is decorative.', 'img');
      }
    });
    document.querySelectorAll('button,input,select,textarea,[role="button"]').forEach(el => {
      if (el.matches('input[type="hidden"]')) return;
      if (!getAccessibleName(el)) {
        add('error', 'CONTROL_NAME', 'Form control has no accessible name', 'Add a visible label, aria-label, aria-labelledby, or meaningful button text.', el.tagName.toLowerCase());
      }
    });
    document.querySelectorAll('a').forEach(anchor => {
      if (!anchor.getAttribute('href')) {
        add('warning', 'LINK_NO_HREF', 'Anchor has no href', 'Use a button for actions, or provide a valid destination.', 'a');
      }
      if (!getAccessibleName(anchor)) {
        add('error', 'LINK_NAME', 'Link has no accessible name', 'Add descriptive link text or an accessible label.', 'a');
      }
      if (anchor.target === '_blank') {
        const rel = (anchor.getAttribute('rel') || '').toLowerCase().split(/\\s+/);
        if (!rel.includes('noopener')) {
          add('warning', 'TARGET_BLANK_REL', 'New-tab link missing noopener', 'Add rel="noopener noreferrer" for safer new-tab behavior.', 'a[target="_blank"]');
        }
      }
    });
    document.querySelectorAll('iframe').forEach(frame => {
      if (!frame.title || !frame.title.trim()) {
        add('error', 'IFRAME_TITLE', 'Iframe has no title', 'Give each iframe a meaningful title.', 'iframe');
      }
    });
    const ids = new Map();
    document.querySelectorAll('[id]').forEach(el => {
      const id = el.id;
      ids.set(id, (ids.get(id) || 0) + 1);
    });
    for (const [id, count] of ids) {
      if (count > 1) add('error', 'DUPLICATE_ID', 'Duplicate element ID', 'The ID "' + id.slice(0, 80) + '" occurs ' + count + ' times.', '#' + id.slice(0, 80));
    }
    return { ok: true, elementsChecked: document.querySelectorAll('*').length, issues };
  }

  function isSensitiveFormField(el) {
    const type = String(el.type || '').toLowerCase();
    const metadata = String(el.autocomplete || '') + ' ' + String(el.name || '') + ' ' + String(el.id || '');
    return ['hidden', 'password', 'file', 'submit', 'button', 'reset', 'image'].includes(type) ||
      /password|one-time-code|cc[-_]|credit[-_]?card|card[-_]?number|cardnum|cvc|cvv|iban|account[-_]?number|routing[-_]?number/i.test(metadata);
  }

  function inspectForms() {
    const fields = Array.from(document.querySelectorAll('input,select,textarea'))
      .filter(el => {
        const style = getComputedStyle(el);
        return style.display !== 'none' && style.visibility !== 'hidden' &&
          !el.disabled && !el.readOnly && !isSensitiveFormField(el);
      });
    return {
      ok: true,
      forms: document.forms.length,
      fields: fields.length,
      types: fields.reduce((acc, field) => {
        const type = field.tagName.toLowerCase() === 'select' ? 'select' :
          (field.tagName.toLowerCase() === 'textarea' ? 'textarea' : (field.type || 'text'));
        acc[type] = (acc[type] || 0) + 1;
        return acc;
      }, {}),
      fieldLabels: fields.map(field => ({
        label: getAccessibleName(field) || field.name || field.id || field.type || field.tagName.toLowerCase(),
        type: field.tagName.toLowerCase() === 'select' ? 'select' :
          (field.tagName.toLowerCase() === 'textarea' ? 'textarea' : (field.type || 'text')),
        required: Boolean(field.required)
      })).slice(0, 100)
    };
  }

  function fillSyntheticFormData(profile) {
    const edge = profile === 'edge';
    const fields = Array.from(document.querySelectorAll('input,select,textarea')).filter(el => {
      const type = String(el.type || '').toLowerCase();
      const style = getComputedStyle(el);
      return style.display !== 'none' && style.visibility !== 'hidden' &&
        !el.disabled && !el.readOnly && !isSensitiveFormField(el);
    });
    const radioGroups = new Set();
    const changes = [];
    let skipped = 0;

    function setValue(el, value) {
      const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype :
        (el.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype);
      const descriptor = Object.getOwnPropertyDescriptor(proto, 'value');
      if (descriptor && descriptor.set) descriptor.set.call(el, value);
      else el.value = value;
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
    }

    fields.forEach(el => {
      const type = String(el.type || 'text').toLowerCase();
      const tag = el.tagName.toLowerCase();
      const name = String(el.name || el.id || getAccessibleName(el)).toLowerCase();
      let value = '';
      if (type === 'checkbox') {
        el.checked = edge ? false : Boolean(el.required);
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
        changes.push({ label: getAccessibleName(el) || name || 'checkbox', value: String(el.checked) });
        return;
      }
      if (type === 'radio') {
        const groupKey = el.name ? 'name:' + el.name : 'unnamed:' + fields.indexOf(el);
        if (radioGroups.has(groupKey)) return;
        radioGroups.add(groupKey);
        if (!edge) {
          el.checked = true;
          el.dispatchEvent(new Event('change', { bubbles: true }));
          changes.push({ label: getAccessibleName(el) || name || 'radio group', value: el.value || 'selected' });
        }
        return;
      }
      if (tag === 'select') {
        const options = Array.from(el.options).filter(option => !option.disabled && option.value !== '');
        if (options.length) value = edge ? '' : options[0].value;
      } else if (edge && el.required) {
        value = '';
      } else if (edge && type === 'email') {
        value = 'not-an-email';
      } else if (edge && type === 'url') {
        value = 'not-a-url';
      } else if (edge && type === 'number') {
        value = el.min !== '' ? String(Number(el.min) - 1) : '999999999';
      } else if (type === 'email') {
        value = 'qa.user@example.test';
      } else if (type === 'tel') {
        value = '2025550147';
      } else if (type === 'url') {
        value = 'https://example.test/sample';
      } else if (type === 'number' || type === 'range') {
        const min = el.min !== '' ? Number(el.min) : 1;
        const max = el.max !== '' ? Number(el.max) : Math.max(min, 10);
        value = String(Math.min(max, Math.max(min, 5)));
      } else if (type === 'date') {
        value = '2000-01-01';
      } else if (type === 'month') {
        value = '2000-01';
      } else if (type === 'time') {
        value = '12:00';
      } else if (type === 'color') {
        value = '#336699';
      } else if (type === 'search') {
        value = 'sample search';
      } else if (/first.?name/.test(name)) {
        value = 'Alex';
      } else if (/last.?name|surname/.test(name)) {
        value = 'Tester';
      } else if (/name/.test(name)) {
        value = 'Alex QA Tester';
      } else if (tag === 'textarea') {
        value = edge ? 'x'.repeat(Math.min(200, Math.max(30, el.maxLength > 0 ? el.maxLength + 1 : 200))) : 'Sample QA test message';
      } else {
        value = edge ? 'x'.repeat(Math.min(200, Math.max(30, el.maxLength > 0 ? el.maxLength + 1 : 200))) : 'Sample QA data';
      }
      if (!value && !edge && el.required) {
        skipped += 1;
        return;
      }
      setValue(el, value);
      changes.push({ label: getAccessibleName(el) || el.name || el.id || type, value: String(value).slice(0, 100) });
    });
    return { ok: true, updated: changes.length, skipped, changes, profile: edge ? 'edge' : 'valid' };
  }

  function generateSmokeChecklist() {
    const cases = [];
    const forms = Array.from(document.forms);
    forms.forEach((form, index) => {
      const name = form.getAttribute('aria-label') || form.getAttribute('name') || form.id || ('Form ' + (index + 1));
      cases.push('Submit ' + name + ' with all required fields empty; verify inline validation.');
      const fields = Array.from(form.querySelectorAll('input:not([type="hidden"]),select,textarea'));
      if (fields.length) cases.push('Enter valid data in ' + name + ' and verify successful submission.');
      if (fields.some(field => field.type === 'email')) cases.push('Enter an invalid email address in ' + name + ' and verify validation.');
    });
    const buttons = Array.from(document.querySelectorAll('button,[role="button"],input[type="submit"]')).slice(0, 30);
    buttons.forEach((button, index) => {
      const label = getAccessibleName(button) || ('Button ' + (index + 1));
      cases.push('Activate "' + label.slice(0, 90) + '" and verify the expected action.');
    });
    const links = Array.from(document.querySelectorAll('a[href]')).slice(0, 30);
    links.forEach((link, index) => {
      const label = getAccessibleName(link) || ('Link ' + (index + 1));
      cases.push('Open "' + label.slice(0, 90) + '" and verify it reaches the intended destination.');
    });
    cases.push('Navigate the page using only the keyboard; verify visible focus indicators.');
    cases.push('Check the page at narrow mobile, tablet and desktop viewport widths.');
    return { ok: true, cases: cases.slice(0, 80) };
  }

  async function runLinkAudit() {
    const anchors = Array.from(document.querySelectorAll('a[href]')).slice(0, 100);
    const seen = new Set();
    const entries = [];
    const localUrls = [];
    for (const anchor of anchors) {
      let url;
      try { url = new URL(anchor.href, location.href); } catch (_) { continue; }
      if (!['http:', 'https:'].includes(url.protocol) || seen.has(url.href)) continue;
      seen.add(url.href);
      const label = String(anchor.innerText || anchor.getAttribute('aria-label') || anchor.title || '').trim();
      const rel = (anchor.getAttribute('rel') || '').toLowerCase().split(/\s+/);
      const entry = {
        url: url.href,
        label: label.slice(0, 120),
        sameOrigin: url.origin === location.origin,
        structuralIssues: []
      };
      if (!label) entry.structuralIssues.push('Link has no visible or ARIA label.');
      if (anchor.target === '_blank' && !rel.includes('noopener')) {
        entry.structuralIssues.push('New-tab link does not declare rel=noopener.');
      }
      if (url.hash && url.pathname === location.pathname && url.search === location.search) {
        try {
          if (!document.getElementById(decodeURIComponent(url.hash.slice(1)))) {
            entry.structuralIssues.push('Fragment may not point to an existing element.');
          }
        } catch (_) {
          entry.structuralIssues.push('Fragment contains invalid encoding.');
        }
      }
      if (entry.sameOrigin) {
        entry.status = 'pending';
        localUrls.push(url.href);
      } else {
        entry.status = 'not-checked';
        entry.note = 'External link: status not checked because cross-origin access is not assumed.';
      }
      entries.push(entry);
    }

    if (localUrls.length) {
      const requestId = 'qa-' + Date.now() + '-' + Math.random().toString(36).slice(2, 9);
      const response = await new Promise((resolve, reject) => {
        const timeout = setTimeout(() => {
          window.removeEventListener('message', handler);
          reject(new Error('Link check timed out.'));
        }, 12000);
        function handler(event) {
          if (event.source !== window || !event.data ||
              !event.data.__safelinkGuardianQaLinkCheckResult ||
              event.data.requestId !== requestId) return;
          clearTimeout(timeout);
          window.removeEventListener('message', handler);
          resolve(event.data.results || []);
        }
        window.addEventListener('message', handler);
        window.postMessage({
          __safelinkGuardianQaLinkCheckRequest: true,
          requestId,
          urls: localUrls.slice(0, 100)
        }, location.origin);
      });
      const byUrl = new Map(response.map(item => [item.url, item]));
      entries.forEach(entry => {
        if (!entry.sameOrigin) return;
        const checked = byUrl.get(entry.url);
        if (!checked) {
          entry.status = 'inconclusive';
          entry.note = 'No status was returned by the page checker.';
        } else {
          entry.status = checked.status;
          entry.httpStatus = checked.httpStatus;
          entry.note = checked.note;
        }
      });
    }

    return {
      ok: true,
      total: entries.length,
      sameOriginChecked: entries.filter(e => e.sameOrigin).length,
      externalNotChecked: entries.filter(e => !e.sameOrigin).length,
      entries
    };
  }


  function setVisualOverlay(dataUrl, opacity) {
    if (typeof dataUrl !== 'string' || !/^data:image\/(png|jpeg|webp);base64,/i.test(dataUrl) || dataUrl.length > 7 * 1024 * 1024) {
      return { ok: false, error: 'Invalid image data or image exceeds the size limit.' };
    }
    const safeOpacity = Math.min(0.9, Math.max(0.1, Number(opacity) || 0.4));
    if (!visualOverlayHost) {
      visualOverlayHost = document.createElement('div');
      visualOverlayHost.setAttribute('data-safelink-visual-overlay', 'true');
      (document.documentElement || document.body).appendChild(visualOverlayHost);
      visualOverlayShadow = visualOverlayHost.attachShadow({ mode: 'closed' });
    }
    // A reference to the closed shadow root is retained separately.
    return applyOverlayImage(visualOverlayHost, dataUrl, safeOpacity);
  }

  let visualOverlayShadow = null;
  function applyOverlayImage(host, dataUrl, opacity) {
    if (!visualOverlayShadow) visualOverlayShadow = host.shadowRoot;
    const shadow = visualOverlayShadow;
    shadow.innerHTML = '<style>:host{all:initial}.overlay{position:fixed;inset:0;width:100vw;height:100vh;z-index:2147483646;pointer-events:none;opacity:VAR_OPACITY;object-fit:fill;display:block}</style>'.replace('VAR_OPACITY', String(opacity)) +
      '<img class="overlay" alt="Visual design comparison overlay">';
    shadow.querySelector('img').src = dataUrl;
    return { ok: true };
  }

  function clearVisualOverlay() {
    if (visualOverlayHost) visualOverlayHost.remove();
    visualOverlayHost = null;
    visualOverlayShadow = null;
    return { ok: true };
  }

  async function clearPageCacheStorage() {
    if (!window.caches || typeof window.caches.keys !== 'function') {
      return { ok: false, error: 'Cache Storage API is unavailable on this page.' };
    }
    const keys = await window.caches.keys();
    const results = await Promise.all(keys.map(key => window.caches.delete(key)));
    return { ok: true, deleted: results.filter(Boolean).length };
  }

  // Respond to popup manual rescan / allowlist update request
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || !msg.type) return false;
    if (msg.type === 'PICK_ELEMENT') {
      sendResponse(startElementPicker());
      return false;
    }
    if (msg.type === 'CLEAR_HIDDEN_ELEMENTS') {
      sendResponse(clearElementRulesOnPage());
      return false;
    }
    if (msg.type === 'RESCAN_PAGE') {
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
    if (msg.type === 'QA_LINK_AUDIT') {
      runLinkAudit().then(sendResponse).catch(error => sendResponse({ ok: false, error: error.message }));
      return true;
    }
    if (msg.type === 'QA_INSPECT_FORMS') {
      sendResponse(inspectForms());
      return false;
    }
    if (msg.type === 'QA_FILL_TEST_DATA') {
      sendResponse(fillSyntheticFormData(msg.profile));
      return false;
    }
    if (msg.type === 'QA_SCAN_ACCESSIBILITY') {
      sendResponse(runAccessibilityScan());
      return false;
    }
    if (msg.type === 'QA_GENERATE_CHECKLIST') {
      sendResponse(generateSmokeChecklist());
      return false;
    }
    if (msg.type === 'QA_GET_DIAGNOSTICS') {
      sendResponse({
        ok: true,
        diagnostics: {
          capturedSincePageLoad: false,
          events: qaDiagnostics.slice(-150),
          page: { url: location.href, title: document.title },
          viewport: { width: window.innerWidth, height: window.innerHeight, devicePixelRatio: window.devicePixelRatio },
          resourceCount: performance.getEntriesByType('resource').length
        }
      });
      return false;
    }
    if (msg.type === 'QA_VISUAL_OVERLAY_SET') {
      sendResponse(setVisualOverlay(msg.dataUrl, msg.opacity));
      return false;
    }
    if (msg.type === 'QA_VISUAL_OVERLAY_CLEAR') {
      sendResponse(clearVisualOverlay());
      return false;
    }
    if (msg.type === 'QA_CLEAR_CACHE_STORAGE') {
      clearPageCacheStorage().then(sendResponse).catch(error =>
        sendResponse({ ok: false, error: error.message })
      );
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
