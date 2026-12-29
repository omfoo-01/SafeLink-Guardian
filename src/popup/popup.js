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
    toggleAdBlock: document.getElementById('toggleAdBlock'),
    toggleSiteShield: document.getElementById('toggleSiteShield'),
    siteShieldHost: document.getElementById('siteShieldHost'),
    adBlockStatus: document.getElementById('adBlockStatus'),
    toggleTrackingCleaner: document.getElementById('toggleTrackingCleaner'),
    toggleHttpsFirst: document.getElementById('toggleHttpsFirst'),
    toggleThirdPartyCookies: document.getElementById('toggleThirdPartyCookies'),
    toggleAnnoyanceFilter: document.getElementById('toggleAnnoyanceFilter'),
    privacyEnhancementsStatus: document.getElementById('privacyEnhancementsStatus'),
    btnPickElement: document.getElementById('btnPickElement'),
    btnClearHiddenElements: document.getElementById('btnClearHiddenElements'),
    elementBlockerStatus: document.getElementById('elementBlockerStatus'),
    customAdFiltersInput: document.getElementById('customAdFiltersInput'),
    btnImportAdFilters: document.getElementById('btnImportAdFilters'),
    btnClearAdFilters: document.getElementById('btnClearAdFilters'),
    customAdFiltersStatus: document.getElementById('customAdFiltersStatus'),
    toggleDeepScan: document.getElementById('toggleDeepScan'),
    deepScanEndpoint: document.getElementById('deepScanEndpoint'),
    btnRescan: document.getElementById('btnRescan'),
    btnOpenLab: document.getElementById('btnOpenLab'),
    btnOpenToolkit: document.getElementById('btnOpenToolkit'),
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
    importFeedback: document.getElementById('importFeedback'),
    toggleRemoteThreats: document.getElementById('toggleRemoteThreats'),
    securityApiEndpoint: document.getElementById('securityApiEndpoint'),
    btnSaveSecurityApi: document.getElementById('btnSaveSecurityApi'),
    securityApiFeedback: document.getElementById('securityApiFeedback'),
    btnRunIpScan: document.getElementById('btnRunIpScan'),
    publicIpResult: document.getElementById('publicIpResult'),
    btnTestWebRTC: document.getElementById('btnTestWebRTC'),
    webrtcResult: document.getElementById('webrtcResult'),
    btnEnableWebRTCProtection: document.getElementById('btnEnableWebRTCProtection'),
    btnRestoreWebRTC: document.getElementById('btnRestoreWebRTC'),
    webRtcPolicyStatus: document.getElementById('webRtcPolicyStatus'),
    btnCheckIpReputation: document.getElementById('btnCheckIpReputation'),
    ipReputationResult: document.getElementById('ipReputationResult')
  };

  let activeTabId = null;
  let activeHost = '';
  let activeAllowlist = [];
  let currentPublicIp = '';
  let remoteChecksEnabled = false;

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
      document.getElementById('btnWhy').classList.add('hidden');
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
      ? (window.SLI18n ? window.SLI18n.t : (k, f) => f)('v.critical', 'Dangerous page')
      : sev === 'high'
      ? (window.SLI18n ? window.SLI18n.t : (k, f) => f)('v.high', 'Risky page')
      : sev === 'caution'
      ? (window.SLI18n ? window.SLI18n.t : (k, f) => f)('v.caution', 'Be careful')
      : (window.SLI18n ? window.SLI18n.t : (k, f) => f)('v.safe', 'Looks safe');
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
      document.getElementById('btnWhy').classList.remove('hidden');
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
      document.getElementById('btnWhy').classList.add('hidden');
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
      els.toggleTrackingCleaner.checked = s.trackingCleanerEnabled !== false;
      els.toggleHttpsFirst.checked = Boolean(s.httpsFirstEnabled);
      els.toggleAnnoyanceFilter.checked = Boolean(s.annoyanceFilterEnabled);
      els.toggleDeepScan.checked = Boolean(s.deepScanOptIn);
      await loadThirdPartyCookieSetting();
      remoteChecksEnabled = Boolean(s.remoteThreatChecksOptIn);
      els.toggleRemoteThreats.checked = remoteChecksEnabled;
      els.securityApiEndpoint.value = s.securityApiEndpoint || '';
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
      await loadAdBlockState(tabRes.url);
    } else {
      await loadAdBlockState('');
    }
  }

  async function loadAdBlockState(tabUrl) {
    let host = '';
    try {
      const parsed = new URL(tabUrl || '');
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') host = parsed.hostname;
    } catch (_) {}
    const state = await sendMsg({ type: 'GET_ADBLOCK_STATE', host });
    if (!state || !state.ok) {
      els.adBlockStatus.textContent = (state && state.error) || 'Could not read Shields state.';
      return;
    }
    els.toggleAdBlock.checked = Boolean(state.enabled);
    els.toggleSiteShield.disabled = !host;
    els.toggleSiteShield.checked = Boolean(state.siteShieldEnabled);
    els.siteShieldHost.textContent = host || 'Open a website to manage its protection';
    els.adBlockStatus.textContent = state.enabled
      ? 'Protection is active. Known third-party ad and tracker requests are filtered locally.'
      : 'Ad and tracker blocking is paused globally.';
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


  async function loadThirdPartyCookieSetting() {
    const setting = chrome.privacy && chrome.privacy.websites && chrome.privacy.websites.thirdPartyCookiesAllowed;
    if (!setting) { els.toggleThirdPartyCookies.disabled = true; els.privacyEnhancementsStatus.textContent = 'Third-party cookie control is unavailable in this Chrome version.'; return; }
    setting.get({}, details => {
      if (chrome.runtime.lastError) { els.toggleThirdPartyCookies.disabled = true; els.privacyEnhancementsStatus.textContent = chrome.runtime.lastError.message; return; }
      els.toggleThirdPartyCookies.checked = details.value === false;
      els.toggleThirdPartyCookies.disabled = !['controllable_by_this_extension', 'controlled_by_this_extension'].includes(details.levelOfControl);
      els.privacyEnhancementsStatus.textContent = 'Third-party cookies: ' + (details.value === false ? 'blocked' : 'allowed') + ' · ' + details.levelOfControl;
    });
  }
  els.toggleTrackingCleaner.addEventListener('change', () => saveSetting({ trackingCleanerEnabled: els.toggleTrackingCleaner.checked }));
  els.toggleHttpsFirst.addEventListener('change', () => saveSetting({ httpsFirstEnabled: els.toggleHttpsFirst.checked }));
  els.toggleAnnoyanceFilter.addEventListener('change', async () => {
    await saveSetting({ annoyanceFilterEnabled: els.toggleAnnoyanceFilter.checked });
    if (typeof activeTabId === 'number') chrome.tabs.sendMessage(activeTabId, { type: 'RESCAN_PAGE' }, () => {});
  });
  els.toggleThirdPartyCookies.addEventListener('change', async () => {
    const setting = chrome.privacy && chrome.privacy.websites && chrome.privacy.websites.thirdPartyCookiesAllowed;
    if (!setting) return;
    const shouldBlock = els.toggleThirdPartyCookies.checked;
    setting.get({}, async details => {
      if (chrome.runtime.lastError || !['controllable_by_this_extension', 'controlled_by_this_extension'].includes(details.levelOfControl)) {
        els.toggleThirdPartyCookies.checked = !shouldBlock;
        els.privacyEnhancementsStatus.textContent = 'Cookie preference is controlled by browser policy or another extension.';
        return;
      }
      const saved = await chrome.storage.local.get('safelinkOriginalThirdPartyCookiesAllowed');
      if (shouldBlock && !Object.prototype.hasOwnProperty.call(saved, 'safelinkOriginalThirdPartyCookiesAllowed')) {
        await chrome.storage.local.set({ safelinkOriginalThirdPartyCookiesAllowed: details.value });
      }
      const targetValue = shouldBlock ? false :
        (Object.prototype.hasOwnProperty.call(saved, 'safelinkOriginalThirdPartyCookiesAllowed')
          ? saved.safelinkOriginalThirdPartyCookiesAllowed : true);
      setting.set({ value: targetValue }, async () => {
        if (chrome.runtime.lastError) {
          els.toggleThirdPartyCookies.checked = !shouldBlock;
          els.privacyEnhancementsStatus.textContent = 'Could not change cookie preference: ' + chrome.runtime.lastError.message;
        } else {
          if (!shouldBlock) await chrome.storage.local.remove('safelinkOriginalThirdPartyCookiesAllowed');
          els.privacyEnhancementsStatus.textContent = shouldBlock
            ? 'Third-party cookies blocked browser-wide. Some sign-in and embedded services may be affected.'
            : 'Previous third-party cookie preference restored.';
        }
      });
    });
  });
  els.btnPickElement.addEventListener('click', () => {
    if (typeof activeTabId !== 'number') { els.elementBlockerStatus.textContent = 'Open a normal website first.'; return; }
    chrome.tabs.sendMessage(activeTabId, { type: 'PICK_ELEMENT' }, () => {
      if (chrome.runtime.lastError) els.elementBlockerStatus.textContent = 'Reload the website and try again.';
      else els.elementBlockerStatus.textContent = 'Picker active: click an element on the page to hide it.';
    });
  });
  els.btnClearHiddenElements.addEventListener('click', async () => {
    if (typeof activeTabId !== 'number' || !activeHost) return;
    const result = await sendMsg({ type: 'CLEAR_HIDDEN_ELEMENTS', host: activeHost });
    if (!result || !result.ok) { els.elementBlockerStatus.textContent = (result && result.error) || 'Could not clear site rules.'; return; }
    chrome.tabs.sendMessage(activeTabId, { type: 'CLEAR_HIDDEN_ELEMENTS' }, () => {});
    els.elementBlockerStatus.textContent = 'Saved element rules cleared for ' + activeHost + '.';
  });
  els.btnImportAdFilters.addEventListener('click', async () => {
    els.btnImportAdFilters.disabled = true;
    const result = await sendMsg({ type: 'IMPORT_AD_FILTERS', text: els.customAdFiltersInput.value });
    els.btnImportAdFilters.disabled = false;
    els.customAdFiltersStatus.textContent = result && result.ok ? 'Imported ' + result.imported + ' domains. Reload pages to apply.' : ((result && result.error) || 'Could not import filters.');
    if (result && result.ok) els.customAdFiltersInput.value = '';
    await loadState();
  });
  els.btnClearAdFilters.addEventListener('click', async () => {
    const result = await sendMsg({ type: 'CLEAR_AD_FILTERS' });
    els.customAdFiltersStatus.textContent = result && result.ok ? 'Custom filters cleared.' : 'Could not clear custom filters.';
    await loadState();
  });

  els.toggleAdBlock.addEventListener('change', async () => {
    const enabled = els.toggleAdBlock.checked;
    els.toggleAdBlock.disabled = true;
    const result = await sendMsg({ type: 'SET_ADBLOCK_ENABLED', enabled });
    els.toggleAdBlock.disabled = false;
    if (!result || !result.ok) {
      els.toggleAdBlock.checked = !enabled;
      els.adBlockStatus.textContent = (result && result.error) || 'Could not update ad blocking.';
      return;
    }
    await loadAdBlockState((await sendMsg({ type: 'GET_TAB_REPORT' })).url || '');
  });

  els.toggleSiteShield.addEventListener('change', async () => {
    const enabled = els.toggleSiteShield.checked;
    const host = els.siteShieldHost.textContent;
    if (!host || host.startsWith('Open a website')) return;
    els.toggleSiteShield.disabled = true;
    const result = await sendMsg({ type: 'SET_SITE_SHIELD', host, enabled });
    els.toggleSiteShield.disabled = false;
    if (!result || !result.ok) {
      els.toggleSiteShield.checked = !enabled;
      els.adBlockStatus.textContent = (result && result.error) || 'Could not update this website setting.';
      return;
    }
    els.adBlockStatus.textContent = enabled
      ? 'Shields enabled for ' + host + '. Reload the page to apply consistently.'
      : 'Shields paused for ' + host + '. Reload the page to apply consistently.';
  });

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

  els.btnOpenToolkit.addEventListener('click', () => {
    const tabPart = typeof activeTabId === 'number' ? `?tabId=${encodeURIComponent(activeTabId)}` : '';
    sendMsg({ type: 'OPEN_PAGE', path: `src/toolkit/toolkit.html${tabPart}` });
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
      let extraHtml = '';
      if (remoteChecksEnabled) {
        const remote = await sendMsg({ type: 'REMOTE_URL_REPUTATION', url: val });
        if (remote && remote.ok && remote.result) {
          const data = remote.result;
          if (data.confirmedThreat) {
            res.result.score = 100;
            res.result.severity = 'critical';
            res.result.severityLabel = 'Confirmed database match';
            res.result.reasons = Array.isArray(res.result.reasons) ? res.result.reasons : [];
            res.result.reasons.unshift({
              code: 'REMOTE_CONFIRMED_THREAT',
              layer: 'Online Threat Intelligence',
              title: 'Known threat database match',
              detail: 'Google Safe Browsing reported: ' + ((data.threatTypes || []).join(', ') || 'unsafe URL category') + '.',
              points: 0
            });
          }
          extraHtml = '<p style="margin:5px 0 0;">Online check: <strong>' +
            escapeHtml(data.confirmedThreat ? 'Known threat match' : 'No known match returned') +
            '</strong> (Google Safe Browsing). This is not a guarantee that the site is safe.</p>';
        } else {
          extraHtml = '<p style="margin:5px 0 0;">Online check unavailable: ' +
            escapeHtml((remote && remote.error) || 'Security API did not respond') + '</p>';
        }
      }
      renderAnalysisBox(els.urlResult, res.result, extraHtml);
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


  function setResult(el, text, severity) {
    el.classList.remove('hidden');
    el.className = 'result-box sev-' + (severity || 'safe');
    el.textContent = text;
  }

  function askForOriginPermission(pattern, callback) {
    chrome.permissions.request({ origins: [pattern] }, callback);
  }

  els.btnSaveSecurityApi.addEventListener('click', () => {
    const raw = els.securityApiEndpoint.value.trim();
    const enabled = els.toggleRemoteThreats.checked;
    let endpoint = '';
    if (raw) {
      try {
        const parsed = new URL(raw);
        const localHttp = parsed.protocol === 'http:' &&
          (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');
        if ((parsed.protocol !== 'https:' && !localHttp) ||
            parsed.username || parsed.password ||
            (parsed.pathname !== '/' && parsed.pathname !== '') ||
            parsed.search || parsed.hash) {
          throw new Error('Use an HTTPS API origin (HTTP only for localhost development).');
        }
        endpoint = parsed.origin;
      } catch (err) {
        els.securityApiFeedback.textContent = err.message || 'Enter a valid API origin.';
        return;
      }
    }
    if (enabled && !endpoint) {
      els.securityApiFeedback.textContent = 'Enter your security API origin before enabling online checks.';
      return;
    }
    const save = () => {
      sendMsg({
        type: 'UPDATE_SETTINGS',
        settings: {
          securityApiEndpoint: endpoint,
          remoteThreatChecksOptIn: enabled
        }
      }).then(res => {
        if (res && res.ok) {
          remoteChecksEnabled = enabled;
          els.securityApiFeedback.textContent = enabled
            ? 'Online checks enabled. Only manual URL/IP checks use this service.'
            : 'Online checks disabled. Offline protection remains active.';
        } else {
          els.securityApiFeedback.textContent = (res && res.error) || 'Could not save settings.';
        }
      });
    };
    if (!endpoint) {
      save();
      return;
    }
    const parsed = new URL(endpoint);
    const originPattern = parsed.protocol + '//' + parsed.host + '/*';
    askForOriginPermission(originPattern, granted => {
      if (!granted) {
        els.securityApiFeedback.textContent = 'Host permission was not granted. Online checks remain unavailable.';
        return;
      }
      save();
    });
  });

  els.btnRunIpScan.addEventListener('click', () => {
    askForOriginPermission('https://api64.ipify.org/*', granted => {
      if (!granted) {
        setResult(els.publicIpResult, 'Permission denied. No public IP lookup was made.', 'caution');
        return;
      }
      setResult(els.publicIpResult, 'Checking…', 'safe');
      sendMsg({ type: 'GET_PUBLIC_IP' }).then(res => {
        if (!res || !res.ok) {
          setResult(els.publicIpResult, (res && res.error) || 'Public IP lookup failed.', 'high');
          return;
        }
        currentPublicIp = res.ip;
        els.btnCheckIpReputation.disabled = false;
        setResult(
          els.publicIpResult,
          'Public IP reported by ipify: ' + currentPublicIp +
            '\nThis is the address visible to that lookup service; it may be a VPN/proxy exit address.',
          'safe'
        );
      });
    });
  });

  els.btnTestWebRTC.addEventListener('click', async () => {
    if (typeof RTCPeerConnection === 'undefined') {
      setResult(els.webrtcResult, 'WebRTC diagnostics are unavailable in this browser.', 'caution');
      return;
    }
    setResult(els.webrtcResult, 'Gathering ICE candidates…', 'safe');
    const pc = new RTCPeerConnection({
      iceServers: [{ urls: 'stun:stun.l.google.com:19302' }]
    });
    const candidates = [];
    try {
      pc.createDataChannel('safelink-ip-test');
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      await new Promise(resolve => {
        const timeout = setTimeout(resolve, 8000);
        pc.onicecandidate = event => {
          if (event.candidate) {
            const c = event.candidate;
            const rawCandidate = String(c.candidate || '');
            const typeMatch = rawCandidate.match(/\btyp\s+([a-z]+)/i);
            const type = c.type || (typeMatch ? typeMatch[1].toLowerCase() : 'unknown');
            const address = c.address || rawCandidate.trim().split(/\s+/)[4] || '';
            if (address && type !== 'unknown') candidates.push({ address, type });
          } else {
            clearTimeout(timeout);
            resolve();
          }
        };
      });
      const publicCandidates = Array.from(new Set(
        candidates.filter(c => c.type === 'srflx').map(c => c.address)
      ));
      const hostCandidates = candidates.filter(c => c.type === 'host');
      let report;
      if (publicCandidates.length) {
        report = 'The STUN test observed public server-reflexive candidate(s): ' +
          publicCandidates.join(', ') +
          '\nThis is a network address disclosed to the STUN service. It is normal WebRTC behavior on many connections; compare it with your expected VPN exit IP if you use a VPN.';
      } else if (hostCandidates.some(c => c.address.endsWith('.local'))) {
        report = 'Only mDNS-obfuscated host candidates were visible; no public server-reflexive address was observed during this test.';
      } else {
        report = 'No public server-reflexive address was observed during this test. This does not prove that every IP leak path is closed.';
      }
      setResult(els.webrtcResult, report, publicCandidates.length ? 'caution' : 'safe');
    } catch (err) {
      setResult(els.webrtcResult, 'WebRTC test failed: ' + err.message, 'high');
    } finally {
      pc.close();
    }
  });

  async function readWebRTCPolicy() {
    try {
      const setting = chrome.privacy.network.webRTCIPHandlingPolicy;
      if (!setting) throw new Error('Chrome WebRTC privacy control is unavailable.');
      const value = await new Promise((resolve, reject) => {
        setting.get({}, details => {
          if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
          else resolve(details);
        });
      });
      els.webRtcPolicyStatus.textContent =
        'Current policy: ' + value.value + ' · Control: ' + value.levelOfControl;
    } catch (err) {
      els.webRtcPolicyStatus.textContent = err.message;
    }
  }

  els.btnEnableWebRTCProtection.addEventListener('click', async () => {
    try {
      const setting = chrome.privacy.network.webRTCIPHandlingPolicy;
      const details = await new Promise((resolve, reject) => {
        setting.get({}, value => {
          if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
          else resolve(value);
        });
      });
      if (details.levelOfControl === 'not_controllable') {
        throw new Error('This setting is controlled by browser policy or another extension.');
      }
      const saved = await chrome.storage.local.get('safelinkOriginalWebRTCPolicy');
      if (!Object.prototype.hasOwnProperty.call(saved, 'safelinkOriginalWebRTCPolicy')) {
        await chrome.storage.local.set({ safelinkOriginalWebRTCPolicy: details.value });
      }
      await new Promise((resolve, reject) => {
        setting.set({ value: 'disable_non_proxied_udp' }, () => {
          if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
          else resolve();
        });
      });
      els.webRtcPolicyStatus.textContent =
        'Protection enabled: non-proxied UDP is restricted. Some real-time apps may stop working.';
      readWebRTCPolicy();
    } catch (err) {
      els.webRtcPolicyStatus.textContent = 'Could not enable protection: ' + err.message;
    }
  });

  els.btnRestoreWebRTC.addEventListener('click', async () => {
    try {
      const saved = await chrome.storage.local.get('safelinkOriginalWebRTCPolicy');
      if (!Object.prototype.hasOwnProperty.call(saved, 'safelinkOriginalWebRTCPolicy')) {
        els.webRtcPolicyStatus.textContent = 'No saved previous WebRTC policy is available.';
        return;
      }
      const setting = chrome.privacy.network.webRTCIPHandlingPolicy;
      await new Promise((resolve, reject) => {
        setting.set({ value: saved.safelinkOriginalWebRTCPolicy }, () => {
          if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
          else resolve();
        });
      });
      await chrome.storage.local.remove('safelinkOriginalWebRTCPolicy');
      els.webRtcPolicyStatus.textContent = 'Previous WebRTC policy restored.';
      readWebRTCPolicy();
    } catch (err) {
      els.webRtcPolicyStatus.textContent = 'Could not restore policy: ' + err.message;
    }
  });

  els.btnCheckIpReputation.addEventListener('click', async () => {
    if (!currentPublicIp) {
      setResult(els.ipReputationResult, 'Run the public IP check first.', 'caution');
      return;
    }
    if (!remoteChecksEnabled) {
      setResult(els.ipReputationResult, 'Enable Online Checks and configure your security API in the More tab first.', 'caution');
      return;
    }
    setResult(els.ipReputationResult, 'Checking IP reputation…', 'safe');
    const res = await sendMsg({ type: 'REMOTE_IP_REPUTATION', ip: currentPublicIp });
    if (!res || !res.ok || !res.result) {
      setResult(els.ipReputationResult, (res && res.error) || 'IP reputation service unavailable.', 'high');
      return;
    }
    const d = res.result;
    const score = Number(d.abuseConfidenceScore);
    const level = score >= 75 ? 'High reported abuse' : score >= 25 ? 'Moderate reported abuse' : 'Low reported abuse';
    setResult(
      els.ipReputationResult,
      'Abuse confidence: ' + score + '% · ' + level +
        '\nReports: ' + (d.totalReports ?? 'Unknown') +
        '\nCountry: ' + (d.countryCode || 'Unknown') +
        '\nISP: ' + (d.isp || 'Unknown') +
        '\nLast reported: ' + (d.lastReportedAt || 'Not reported'),
      score >= 75 ? 'high' : score >= 25 ? 'caution' : 'safe'
    );
  });

  readWebRTCPolicy();

  loadState();
})();

(function () {
  const b = document.getElementById('btnWhy'), w = document.getElementById('pageReasonsWrap');
  if (b && w) b.addEventListener('click', () => { const open = w.classList.toggle('collapsed') === false; b.setAttribute('aria-expanded', String(open)); b.textContent = open ? (window.SLI18n ? window.SLI18n.t : (k, f) => f)('hide', 'Hide') : (window.SLI18n ? window.SLI18n.t : (k, f) => f)('why', 'Why?'); });
})();

(function () {
  // first-run welcome (a "seen" flag only), language reload, arrow-key navigation for the tabs
  const wc = document.getElementById('welcomeCard');
  chrome.storage.local.get('welcomeSeen').then((r) => { if (!r.welcomeSeen && wc) wc.classList.remove('hidden'); }).catch(() => {});
  const wb = document.getElementById('btnWelcome');
  if (wb) wb.addEventListener('click', () => { wc.classList.add('hidden'); chrome.storage.local.set({ welcomeSeen: true }).catch(() => {}); });
  document.addEventListener('sl-lang', () => location.reload());
  const tabs = Array.from(document.querySelectorAll('.tabs .tab'));
  tabs.forEach((tb, i) => tb.addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
    const n = tabs[(i + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length]; n.focus(); n.click(); e.preventDefault();
  }));
})();
