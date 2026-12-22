/* SafeLink Guardian v2 — Popup Controller */
(function () {
  'use strict';

  const els = {
    modeBadge: document.getElementById('modeBadge'),
    tabs: Array.from(document.querySelectorAll('.tab')),
    panels: Array.from(document.querySelectorAll('.panel')),
    statusCard: document.getElementById('statusCard'),
    ringArc: document.getElementById('ringArc'),
    pageScore: document.getElementById('pageScore'),
    pageSeverityBadge: document.getElementById('pageSeverityBadge'),
    pageVerdict: document.getElementById('pageVerdict'),
    pageHost: document.getElementById('pageHost'),
    pageReasonsWrap: document.getElementById('pageReasonsWrap'),
    pageReasons: document.getElementById('pageReasons'),
    domPills: document.getElementById('domPills'),
    toggleUrlDom: document.getElementById('toggleUrlDom'),
    toggleClickFix: document.getElementById('toggleClickFix'),
    toggleDownload: document.getElementById('toggleDownload'),
    toggleOfflineList: document.getElementById('toggleOfflineList'),
    toggleDeepScan: document.getElementById('toggleDeepScan'),
    deepScanEndpoint: document.getElementById('deepScanEndpoint'),
    btnRescan: document.getElementById('btnRescan'),
    btnOpenLab: document.getElementById('btnOpenLab'),
    btnTrustSite: document.getElementById('btnTrustSite'),
    allowlistBox: document.getElementById('allowlistBox'),
    statInspected: document.getElementById('statInspected'),
    statBlocked: document.getElementById('statBlocked'),
    statRules: document.getElementById('statRules'),
    urlInput: document.getElementById('urlInput'),
    btnCheckUrl: document.getElementById('btnCheckUrl'),
    urlResult: document.getElementById('urlResult'),
    fileNameInput: document.getElementById('fileNameInput'),
    btnCheckName: document.getElementById('btnCheckName'),
    localFileInput: document.getElementById('localFileInput'),
    fileResult: document.getElementById('fileResult'),
    trustedList: document.getElementById('trustedList'),
    warningsList: document.getElementById('warningsList'),
    btnClearHistory: document.getElementById('btnClearHistory'),
    threatMeta: document.getElementById('threatMeta'),
    importListInput: document.getElementById('importListInput'),
    btnClearCustomList: document.getElementById('btnClearCustomList'),
    importFeedback: document.getElementById('importFeedback')
  };

  let activeTabId = null;
  let activeHost = '';
  let activeAllowlist = [];

  function escapeHtml(str) {
    return String(str || '').replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[ch]));
  }

  function sendMsg(payload) {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage(payload, (res) => {
        if (chrome.runtime.lastError) {
          resolve({ ok: false, error: chrome.runtime.lastError.message });
        } else {
          resolve(res || { ok: false });
        }
      });
    });
  }

  function setActiveTab(name) {
    els.tabs.forEach((t) => {
      const on = t.dataset.tab === name;
      t.classList.toggle('active', on);
      t.setAttribute('aria-selected', String(on));
    });
    els.panels.forEach((p) => p.classList.toggle('active', p.id === `tab-${name}`));
    if (name === 'more') loadWarnings();
  }

  els.tabs.forEach((t) => {
    t.addEventListener('click', () => setActiveTab(t.dataset.tab));
  });

  function renderAllowlist(list) {
    activeAllowlist = Array.isArray(list) ? list : [];
    if (!activeAllowlist.length) {
      els.allowlistBox.innerHTML = '<p class="empty-note">No custom trusted sites yet.</p>';
      return;
    }
    els.allowlistBox.innerHTML = activeAllowlist.map((host) => `
      <div class="allow-row">
        <span>${escapeHtml(host)}</span>
        <button class="link-btn" data-host="${escapeHtml(host)}">Remove</button>
      </div>
    `).join('');
    Array.from(els.allowlistBox.querySelectorAll('button[data-host]')).forEach((btn) => {
      btn.addEventListener('click', async () => {
        await sendMsg({ type: 'REMOVE_ALLOWLIST', host: btn.dataset.host });
        await loadState();
        if (typeof activeTabId === 'number') {
          chrome.tabs.sendMessage(activeTabId, { type: 'RESCAN_PAGE' }, () => {});
        }
      });
    });
  }

  function renderPageReport(report, tabUrl) {
    activeHost = (report && report.host && report.host !== 'browser-internal') ? report.host : '';
    if (!report) {
      els.statusCard.className = 'status-card sev-safe';
      els.pageSeverityBadge.className = 'badge badge-safe';
      els.pageSeverityBadge.textContent = 'Ready';
      els.pageVerdict.textContent = 'Browser Page Protected';
      els.pageHost.textContent = tabUrl && tabUrl.startsWith('chrome-extension://')
        ? 'SafeLink Guardian internal page'
        : 'Shields active on HTTP/HTTPS tabs';
      els.ringArc.style.strokeDashoffset = '182.21';
      els.pageScore.textContent = '0';
      els.pageReasonsWrap.classList.add('hidden');
      els.domPills.classList.add('hidden');
      els.btnTrustSite.classList.add('hidden');
      return;
    }

    const sev = report.severity || 'safe';
    const score = Math.max(0, Math.min(100, Number(report.score) || 0));
    els.statusCard.className = `status-card sev-${sev}`;
    els.pageSeverityBadge.className = `badge badge-${sev}`;
    els.pageSeverityBadge.textContent = report.isAllowlisted
      ? 'Trusted by You'
      : (report.isTrusted && score < 20 ? 'Verified Trusted' : (report.severityLabel || 'Safe'));
    els.pageVerdict.textContent = sev === 'critical'
      ? 'Critical Risk Detected'
      : sev === 'high'
      ? 'Warning: Risky Page'
      : sev === 'caution'
      ? 'Caution Advised'
      : 'Safe to Browse';
    els.pageHost.textContent = report.host || tabUrl || 'Active tab';

    if (activeHost && (score >= 20 || report.isAllowlisted)) {
      els.btnTrustSite.classList.remove('hidden');
      els.btnTrustSite.textContent = report.isAllowlisted
        ? `Remove ${activeHost} from trusted sites`
        : `Trust ${activeHost} (skip non-critical warnings)`;
    } else {
      els.btnTrustSite.classList.add('hidden');
    }

    const circ = 182.21;
    els.ringArc.style.strokeDashoffset = String(circ * (1 - score / 100));
    els.pageScore.textContent = String(score);

    const reasons = Array.isArray(report.reasons) ? report.reasons : [];
    if (reasons.length) {
      els.pageReasonsWrap.classList.remove('hidden');
      els.pageReasons.innerHTML = reasons.slice(0, 4).map((r) => `
        <li>
          <div>
            <strong>${escapeHtml(r.title)}</strong>
            <span>${escapeHtml(r.layer || 'Local check')}</span>
          </div>
          <span class="reason-pts">+${Number(r.points) || 0}</span>
        </li>
      `).join('');
    } else {
      els.pageReasonsWrap.classList.add('hidden');
    }

    const ds = report.domStats || {};
    const pills = [];
    if (ds.disguisedLinks) pills.push(`${ds.disguisedLinks} disguised link(s)`);
    if (ds.fakeButtons) pills.push(`${ds.fakeButtons} fake download btn(s)`);
    if (ds.hiddenOverlays) pills.push(`${ds.hiddenOverlays} hidden overlay(s)`);
    if (ds.shorteners) pills.push(`${ds.shorteners} shortened link(s)`);
    if (report.clickFixBlocked) pills.push(`${report.clickFixBlocked} ClickFix blocked`);

    if (pills.length) {
      els.domPills.classList.remove('hidden');
      els.domPills.innerHTML = pills.map((p) => `<span class="dom-pill">${escapeHtml(p)}</span>`).join('');
    } else {
      els.domPills.classList.add('hidden');
    }
  }

  function renderTrustedSources(list) {
    els.trustedList.innerHTML = (list || []).map((s) => `
      <a class="trusted-item" href="${escapeHtml(s.url)}" target="_blank" rel="noopener noreferrer">
        <span class="cat">${escapeHtml(s.category || 'Verified')}</span>
        <strong>${escapeHtml(s.name)}</strong>
        <p>${escapeHtml(s.description || '')}</p>
      </a>
    `).join('');
  }

  async function loadState() {
    const [stateRes, tabRes] = await Promise.all([
      sendMsg({ type: 'GET_STATE' }),
      sendMsg({ type: 'GET_TAB_REPORT' })
    ]);

    if (stateRes && stateRes.ok) {
      const s = stateRes.settings || {};
      els.toggleUrlDom.checked = Boolean(s.urlDomShield);
      els.toggleClickFix.checked = Boolean(s.antiClickFixGuard);
      els.toggleDownload.checked = Boolean(s.downloadGuard);
      els.toggleOfflineList.checked = Boolean(s.offlineListGuard);
      els.toggleDeepScan.checked = Boolean(s.deepScanOptIn);
      els.deepScanEndpoint.value = s.deepScanEndpoint || '';
      els.deepScanEndpoint.classList.toggle('hidden', !s.deepScanOptIn);
      els.modeBadge.textContent = s.deepScanOptIn ? 'Prefix Opt-In' : 'Offline Core';

      const st = stateRes.stats || {};
      els.statInspected.textContent = String(st.downloadsInspected || 0);
      els.statBlocked.textContent = String(st.threatsBlocked || 0);
      const meta = stateRes.threatListMeta || {};
      els.statRules.textContent = String((meta.totalDomains || 0) + (meta.patterns || 0));
      els.threatMeta.textContent = `${meta.totalDomains || 0} domains (${meta.customDomains || 0} imported), ${meta.patterns || 0} URL patterns, ${meta.hashPrefixes || 0} hash prefixes — ₹0 server cost.`;

      renderTrustedSources(stateRes.trustedSources);
      renderAllowlist(stateRes.allowlist);
    }

    if (tabRes && tabRes.ok) {
      activeTabId = tabRes.tabId;
      renderPageReport(tabRes.report, tabRes.url);
    }
  }

  async function saveSetting(patch) {
    const res = await sendMsg({ type: 'UPDATE_SETTINGS', settings: patch });
    if (res && res.ok) {
      els.modeBadge.textContent = res.settings.deepScanOptIn ? 'Prefix Opt-In' : 'Offline Core';
      loadState();
    }
  }

  els.toggleUrlDom.addEventListener('change', () => saveSetting({ urlDomShield: els.toggleUrlDom.checked }));
  els.toggleClickFix.addEventListener('change', () => saveSetting({ antiClickFixGuard: els.toggleClickFix.checked }));
  els.toggleDownload.addEventListener('change', () => saveSetting({ downloadGuard: els.toggleDownload.checked }));
  els.toggleOfflineList.addEventListener('change', () => saveSetting({ offlineListGuard: els.toggleOfflineList.checked }));
  els.toggleDeepScan.addEventListener('change', () => {
    const on = els.toggleDeepScan.checked;
    els.deepScanEndpoint.classList.toggle('hidden', !on);
    saveSetting({ deepScanOptIn: on });
  });
  els.deepScanEndpoint.addEventListener('change', () => saveSetting({ deepScanEndpoint: els.deepScanEndpoint.value.trim() }));

  els.btnRescan.addEventListener('click', async () => {
    if (typeof activeTabId !== 'number') return;
    chrome.tabs.sendMessage(activeTabId, { type: 'RESCAN_PAGE' }, (res) => {
      if (!chrome.runtime.lastError && res && res.report) {
        renderPageReport(res.report, res.report.url);
      } else {
        loadState();
      }
    });
  });

  els.btnOpenLab.addEventListener('click', () => {
    sendMsg({ type: 'OPEN_PAGE', path: 'demo/test-lab.html' });
  });

  els.btnTrustSite.addEventListener('click', async () => {
    if (!activeHost) return;
    const isAlready = activeAllowlist.includes(SafeLinkAnalyzer.normalizeHost(activeHost));
    await sendMsg({ type: isAlready ? 'REMOVE_ALLOWLIST' : 'ADD_ALLOWLIST', host: activeHost });
    await loadState();
    if (typeof activeTabId === 'number') {
      chrome.tabs.sendMessage(activeTabId, { type: 'RESCAN_PAGE' }, (res) => {
        if (!chrome.runtime.lastError && res && res.report) {
          renderPageReport(res.report, res.report.url);
        }
      });
    }
  });

  function renderAnalysisBox(targetEl, res, extraHtml) {
    const sev = res.severity || 'safe';
    targetEl.className = `result-box sev-${sev}`;
    const listHtml = res.reasons && res.reasons.length
      ? `<ul>${res.reasons.map((r) => `<li><strong>${escapeHtml(r.title)}</strong> (+${r.points}): ${escapeHtml(r.detail)}</li>`).join('')}</ul>`
      : '<p style="margin:4px 0 0;">No suspicious patterns detected locally.</p>';
    targetEl.innerHTML = `
      <div class="result-head">
        <span class="badge badge-${sev}">${escapeHtml(res.severityLabel || sev)}</span>
        <strong>Risk Score: ${res.score}/100</strong>
      </div>
      ${listHtml}
      ${extraHtml || ''}
    `;
  }

  async function checkUrlNow() {
    const val = els.urlInput.value.trim();
    if (!val) return;
    const looksLikeBareFilename = !val.includes('/') && !val.includes(':') && (/\.[a-z0-9]{2,5}\s*\.[a-z0-9]{2,6}$/i.test(val) || /\s/.test(val));
    const res = looksLikeBareFilename
      ? await sendMsg({ type: 'ANALYZE_FILENAME', filename: val })
      : await sendMsg({ type: 'ANALYZE_URL', url: val });
    if (res && res.ok) {
      renderAnalysisBox(els.urlResult, res.result);
    }
  }

  els.btnCheckUrl.addEventListener('click', checkUrlNow);
  els.urlInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') checkUrlNow();
  });

  async function checkFilenameNow() {
    const name = els.fileNameInput.value.trim();
    if (!name) return;
    const res = await sendMsg({ type: 'ANALYZE_FILENAME', filename: name });
    if (res && res.ok) {
      renderAnalysisBox(els.fileResult, res.result);
    }
  }

  els.btnCheckName.addEventListener('click', checkFilenameNow);
  els.fileNameInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') checkFilenameNow();
  });

  els.localFileInput.addEventListener('change', async () => {
    const file = els.localFileInput.files && els.localFileInput.files[0];
    if (!file) return;
    els.fileNameInput.value = file.name;
    const nameRes = await sendMsg({ type: 'ANALYZE_FILENAME', filename: file.name });
    let extra = '';
    try {
      const buf = await file.arrayBuffer();
      const magicRes = SafeLinkAnalyzer.inspectFileBytes(buf, file.name);
      if (nameRes && nameRes.ok && magicRes.reasons.length) {
        for (const r of magicRes.reasons) {
          if (!nameRes.result.reasons.some((x) => x.code === r.code)) {
            nameRes.result.reasons.push(r);
          }
        }
        nameRes.result.score = Math.min(100, nameRes.result.score + magicRes.score);
        nameRes.result.severity = SafeLinkAnalyzer.getSeverity(nameRes.result.score);
        nameRes.result.severityLabel = SafeLinkAnalyzer.getSeverityLabel(nameRes.result.severity);
      }

      const hashHex = await SafeLinkAnalyzer.sha256Hex(buf);
      const prefix = hashHex.slice(0, 5);
      const prefixRes = await sendMsg({ type: 'HASH_PREFIX_CHECK', prefix });
      const info = prefixRes && prefixRes.ok ? prefixRes.result : { matched: false, note: 'Checked offline.' };
      if (info.matched && nameRes && nameRes.ok) {
        nameRes.result.reasons.push({
          code: 'HASH_PREFIX_MATCH',
          layer: 'Layer 3 — Hash Prefix',
          title: 'Matched known-bad SHA-256 prefix',
          detail: (info.match && info.match.label) || 'Matched offline signature prefix.',
          points: 60
        });
        nameRes.result.score = Math.min(100, nameRes.result.score + 60);
        nameRes.result.severity = SafeLinkAnalyzer.getSeverity(nameRes.result.score);
        nameRes.result.severityLabel = SafeLinkAnalyzer.getSeverityLabel(nameRes.result.severity);
      }
      extra = `<code>Real File Header: ${escapeHtml(magicRes.detectedType)} (${escapeHtml(magicRes.headerHex || 'empty')})<br/>SHA-256 Prefix (shared only if opt-in): ${escapeHtml(prefix)}<br/>Full local hash: ${escapeHtml(hashHex)}</code><p style="margin:4px 0 0;font-size:10.5px;color:#475569;">${escapeHtml(info.note || '')}</p>`;
    } catch (err) {
      extra = `<p style="margin:4px 0 0;">Could not inspect file locally: ${escapeHtml(err.message)}</p>`;
    }
    if (nameRes && nameRes.ok) {
      renderAnalysisBox(els.fileResult, nameRes.result, extra);
    }
    els.localFileInput.value = '';
  });

  async function loadWarnings() {
    const res = await sendMsg({ type: 'GET_RECENT_WARNINGS' });
    const list = (res && res.warnings) || [];
    if (!list.length) {
      els.warningsList.innerHTML = '<p class="empty-note">No risky downloads flagged yet.</p>';
      return;
    }
    els.warningsList.innerHTML = list.map((w) => {
      const a = w.analysis || {};
      const sev = a.severity || 'caution';
      return `
        <button class="warning-row" data-id="${escapeHtml(w.id)}">
          <div>
            <strong>${escapeHtml(a.filename || 'download')}</strong>
            <span>${escapeHtml(a.host || 'local')} · ${escapeHtml(w.status)}</span>
          </div>
          <span class="badge badge-${sev}">${a.score}/100</span>
        </button>
      `;
    }).join('');
    Array.from(els.warningsList.querySelectorAll('.warning-row')).forEach((btn) => {
      btn.addEventListener('click', () => {
        sendMsg({ type: 'OPEN_PAGE', path: `src/warning/warning.html?id=${encodeURIComponent(btn.dataset.id)}` });
      });
    });
  }

  els.btnClearHistory.addEventListener('click', async () => {
    await sendMsg({ type: 'CLEAR_HISTORY' });
    loadWarnings();
    loadState();
  });

  els.importListInput.addEventListener('change', async () => {
    const file = els.importListInput.files && els.importListInput.files[0];
    if (!file) return;
    const rawText = await file.text();
    const res = await sendMsg({ type: 'IMPORT_THREAT_LIST', rawText });
    if (res && res.ok) {
      const capNote = res.capped ? ' (Reached 25,000 domain storage cap.)' : '';
      els.importFeedback.textContent = `Added ${res.addedDomains} new domain(s) and ${res.addedPatterns} pattern(s) offline.${capNote}`;
      loadState();
    } else {
      els.importFeedback.textContent = `Import error: ${(res && res.error) || 'Invalid file format.'}`;
    }
    els.importListInput.value = '';
  });

  els.btnClearCustomList.addEventListener('click', async () => {
    await sendMsg({ type: 'CLEAR_CUSTOM_LIST' });
    els.importFeedback.textContent = 'Custom imported entries cleared; bundled list remains active.';
    loadState();
  });

  loadState();
})();
