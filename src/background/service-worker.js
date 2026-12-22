/* SafeLink Guardian v2 — Manifest V3 Background Service Worker
 * Offline-first pre-launch download inspection, badge state, and local warning coordination.
 * Zero browsing history sent to external servers.
 */
'use strict';

importScripts('../core/analyzer.js');

const DEFAULT_SETTINGS = {
  urlDomShield: true,
  antiClickFixGuard: true,
  downloadGuard: true,
  offlineListGuard: true,
  autoPauseThreshold: 45,
  deepScanOptIn: false,
  deepScanEndpoint: '',
  securityApiEndpoint: '',
  remoteThreatChecksOptIn: false,
  adBlockEnabled: true,
  trackingCleanerEnabled: true,
  httpsFirstEnabled: false,
  annoyanceFilterEnabled: false,
  thirdPartyCookiesEnabled: false
};

const DEFAULT_STATS = {
  downloadsInspected: 0,
  threatsBlocked: 0,
  clickFixBlocked: 0,
  linksChecked: 0
};


const ADBLOCK_RULESET_ID = 'safelink_ads_trackers';
const SITE_SHIELD_RULE_ID_START = 100000;
const MAX_SITE_SHIELD_EXCEPTIONS = 1000;
const CUSTOM_FILTER_RULE_ID_START = 200000;
const MAX_CUSTOM_FILTER_DOMAINS = 1000;
const HTTPS_FIRST_RULE_ID = 300000;
let customAdDomains = [];

async function syncAdBlockerState() {
  const dnr = chrome.declarativeNetRequest;
  if (!dnr) return;
  const enabled = cachedSettings.adBlockEnabled !== false;
  try {
    const active = await dnr.getEnabledRulesets();
    const isActive = active.includes(ADBLOCK_RULESET_ID);
    if (enabled !== isActive) {
      await dnr.updateEnabledRulesets({
        enableRulesetIds: enabled ? [ADBLOCK_RULESET_ID] : [],
        disableRulesetIds: enabled ? [] : [ADBLOCK_RULESET_ID]
      });
    }

    const enabledRulesets = await dnr.getEnabledRulesets();
    const trackingEnabled = cachedSettings.trackingCleanerEnabled !== false;
    const trackingActive = enabledRulesets.includes('safelink_tracking_cleaner');
    if (trackingEnabled !== trackingActive) {
      await dnr.updateEnabledRulesets({
        enableRulesetIds: trackingEnabled ? ['safelink_tracking_cleaner'] : [],
        disableRulesetIds: trackingEnabled ? [] : ['safelink_tracking_cleaner']
      });
    }

    const existing = await dnr.getDynamicRules();
    const removeRuleIds = existing
      .filter(rule =>
        (rule.id >= SITE_SHIELD_RULE_ID_START && rule.id < SITE_SHIELD_RULE_ID_START + MAX_SITE_SHIELD_EXCEPTIONS) ||
        (rule.id >= CUSTOM_FILTER_RULE_ID_START && rule.id < CUSTOM_FILTER_RULE_ID_START + MAX_CUSTOM_FILTER_DOMAINS) ||
        rule.id === HTTPS_FIRST_RULE_ID
      )
      .map(rule => rule.id);
    const addRules = siteShieldExceptions.slice(0, MAX_SITE_SHIELD_EXCEPTIONS).map((host, index) => ({
      id: SITE_SHIELD_RULE_ID_START + index,
      priority: 100,
      action: { type: 'allow' },
      condition: { initiatorDomains: [host] }
    }));
    customAdDomains.slice(0, MAX_CUSTOM_FILTER_DOMAINS).forEach((host, index) => {
      addRules.push({
        id: CUSTOM_FILTER_RULE_ID_START + index,
        priority: 1,
        action: { type: 'block' },
        condition: {
          requestDomains: [host],
          domainType: 'thirdParty',
          resourceTypes: ['script','image','sub_frame','xmlhttprequest','ping','media','font','stylesheet']
        }
      });
    });
    if (cachedSettings.httpsFirstEnabled === true) {
      addRules.push({
        id: HTTPS_FIRST_RULE_ID,
        priority: 2,
        action: { type: 'redirect', redirect: { transform: { scheme: 'https' } } },
        condition: {
          urlFilter: '|http://',
          resourceTypes: ['main_frame'],
          excludedRequestDomains: ['localhost','127.0.0.1']
        }
      });
    }
    await dnr.updateDynamicRules({ removeRuleIds, addRules });
  } catch (error) {
    console.warn('[SafeLink] Could not synchronize ad/tracker rules:', error);
  }
}

function parseCustomAdFilters(text) {
  const lines = String(text || '').split(/\r?\n/);
  const domains = new Set();
  for (const rawLine of lines) {
    let line = rawLine.trim();
    if (!line || line.startsWith('!') || line.startsWith('#') || line.startsWith('[')) continue;
    line = line.replace(/^\|\|/, '').replace(/\^.*$/, '').trim();
    const hostMatch = line.match(/^(?:0\.0\.0\.0|127\.0\.0\.1)\s+([a-z0-9.-]+)/i);
    if (hostMatch) line = hostMatch[1];
    if (line.includes('/') || line.includes('*') || line.includes('
  const raw = String(value || '').trim().toLowerCase();
  if (!raw || raw.length > 253 || raw.includes('/') || raw.includes(':')) return '';
  const host = SafeLinkAnalyzer.normalizeHost(raw);
  if (!host || host === 'localhost' || !host.includes('.')) return '';
  return host;
}


const MAX_CUSTOM_DOMAINS = 25000;
const EXTENSION_ORIGIN = chrome.runtime.getURL('');

let cachedThreatList = null;
let cachedTrustedData = null;
let cachedDomainIndex = new Map();
let cachedSettings = { ...DEFAULT_SETTINGS };
let cachedStats = { ...DEFAULT_STATS };
let customThreatList = { domains: [], patterns: [] };
let userAllowlist = [];
let siteShieldExceptions = [];
let tabReports = {};
let downloadWarnings = {};
const allowedDownloadIds = new Set();
const inspectedDownloadIds = new Set();
let initPromise = null;
let isInitialized = false;

function rebuildDomainIndex() {
  const effective = getEffectiveThreatList();
  cachedDomainIndex = SafeLinkAnalyzer.buildDomainIndex(effective.maliciousDomains);
}

function isHostAllowlisted(host) {
  const clean = SafeLinkAnalyzer.normalizeHost(host);
  if (!clean) return false;
  return userAllowlist.some((d) => SafeLinkAnalyzer.domainMatches(clean, d));
}

function isTrustedExtensionSender(sender) {
  if (!sender || sender.id !== chrome.runtime.id) return false;
  if (!sender.tab) return true; // popup or worker
  return typeof sender.url === 'string' && sender.url.startsWith(EXTENSION_ORIGIN);
}

function getEffectiveThreatList() {
  const base = cachedThreatList || { maliciousDomains: [], maliciousUrlPatterns: [], suspiciousTlds: [], knownBadHashPrefixes: [] };
  if (!cachedSettings.offlineListGuard) {
    return { maliciousDomains: [], maliciousUrlPatterns: [], suspiciousTlds: base.suspiciousTlds || [], knownBadHashPrefixes: [] };
  }
  return {
    ...base,
    maliciousDomains: [...(base.maliciousDomains || []), ...(customThreatList.domains || [])],
    maliciousUrlPatterns: [...(base.maliciousUrlPatterns || []), ...(customThreatList.patterns || [])]
  };
}

async function loadBundledJson(path) {
  const res = await fetch(chrome.runtime.getURL(path));
  return res.json();
}

async function ensureInitialized() {
  if (!initPromise) {
    initPromise = (async () => {
      try {
        const [threatJson, trustedJson, stored] = await Promise.all([
          loadBundledJson('data/threat-lists.json'),
          loadBundledJson('data/trusted-sources.json'),
          chrome.storage.local.get(['settings', 'stats', 'customThreatList', 'downloadWarnings', 'userAllowlist', 'siteShieldExceptions'])
        ]);
        cachedThreatList = threatJson;
        cachedTrustedData = trustedJson;
        if (stored.settings) cachedSettings = { ...DEFAULT_SETTINGS, ...stored.settings };
        if (stored.stats) cachedStats = { ...DEFAULT_STATS, ...stored.stats };
        if (stored.customThreatList) customThreatList = stored.customThreatList;
        if (stored.downloadWarnings) downloadWarnings = stored.downloadWarnings;
        if (Array.isArray(stored.userAllowlist)) userAllowlist = stored.userAllowlist;
        if (Array.isArray(stored.siteShieldExceptions)) siteShieldExceptions = stored.siteShieldExceptions;
        if (Array.isArray(stored.customAdDomains)) customAdDomains = stored.customAdDomains;
        rebuildDomainIndex();
        await syncAdBlockerState();
        isInitialized = true;

        if (chrome.storage.session) {
          const sess = await chrome.storage.session.get(['tabReports']);
          if (sess && sess.tabReports) tabReports = sess.tabReports;
        }
      } catch (err) {
        console.warn('[SafeLink] Initialization fallback:', err);
      }
    })();
  }
  return initPromise;
}

ensureInitialized();

async function persistStats() {
  await chrome.storage.local.set({ stats: cachedStats });
}

async function persistWarnings() {
  const entries = Object.entries(downloadWarnings)
    .sort((a, b) => (b[1].timestamp || 0) - (a[1].timestamp || 0))
    .slice(0, 40);
  downloadWarnings = Object.fromEntries(entries);
  await chrome.storage.local.set({ downloadWarnings });
}

async function persistTabReports() {
  if (chrome.storage.session) {
    try {
      await chrome.storage.session.set({ tabReports });
    } catch (_) {
      // session storage optional
    }
  }
}

function badgeColorForSeverity(severity) {
  switch (severity) {
    case 'critical': return '#B91C1C';
    case 'high': return '#DC2626';
    case 'caution': return '#D97706';
    default: return '#0F766E';
  }
}

function badgeTextForReport(report) {
  if (!report) return '';
  if (report.severity === 'critical' || report.severity === 'high') return '!';
  if (report.severity === 'caution') return String(Math.max(1, (report.reasons || []).length));
  return '';
}

async function updateTabBadge(tabId, report) {
  if (typeof tabId !== 'number' || tabId < 0) return;
  try {
    const severity = report ? report.severity : 'safe';
    await chrome.action.setBadgeBackgroundColor({ tabId, color: badgeColorForSeverity(severity) });
    await chrome.action.setBadgeText({ tabId, text: badgeTextForReport(report) });
  } catch (_) {
    // tab may have closed
  }
}

function openWarningPage(warningId) {
  const url = chrome.runtime.getURL(`src/warning/warning.html?id=${encodeURIComponent(warningId)}`);
  chrome.tabs.create({ url, active: true }).catch(() => {});
}

function showRiskNotification(warning) {
  if (!chrome.notifications) return;
  const title = warning.analysis.severity === 'critical'
    ? 'SafeLink Guardian — Critical Download Paused'
    : 'SafeLink Guardian — Suspicious Download Flagged';
  const topReason = warning.analysis.reasons[0]
    ? warning.analysis.reasons[0].title
    : 'Potential threat detected';
  chrome.notifications.create(`safelink-${warning.id}`, {
    type: 'basic',
    iconUrl: chrome.runtime.getURL('icons/icon-128.png'),
    title,
    message: `${warning.analysis.filename} (Risk ${warning.analysis.score}/100): ${topReason}`,
    priority: 2
  }).catch(() => {});
}

function evaluateDownloadSync(item) {
  return SafeLinkAnalyzer.analyzeDownload(item, {
    threatList: getEffectiveThreatList(),
    trustedData: cachedTrustedData,
    domainIndex: cachedDomainIndex
  });
}

async function handleDownloadInspection(item, sourceEvent) {
  if (!isInitialized) {
    await ensureInitialized();
  }
  if (!cachedSettings.downloadGuard) return;
  if (!item || typeof item.id !== 'number') return;
  if (allowedDownloadIds.has(item.id)) return;

  const analysis = evaluateDownloadSync(item);

  // If the download source host is allowlisted by the user, skip soft URL/HTTP warnings
  // but STILL intercept disguised double extensions or Unicode RTLO spoofing!
  const criticalFileSpoof = analysis.doubleExtension || analysis.reasons.some((r) => r.code === 'UNICODE_RTLO' || r.code === 'MIME_MISMATCH');
  if (isHostAllowlisted(analysis.host) && !criticalFileSpoof) {
    return;
  }

  const threshold = Number(cachedSettings.autoPauseThreshold) || 45;
  // Pause synchronously before any async storage I/O so small malicious files cannot slip through
  let pausePromise = null;
  let status = 'flagged';
  if (analysis.score >= threshold) {
    status = 'paused';
    pausePromise = chrome.downloads.pause(item.id).catch(() => {
      status = item.state === 'complete' ? 'completed' : 'paused';
    });
  }

  if (!inspectedDownloadIds.has(item.id)) {
    inspectedDownloadIds.add(item.id);
    cachedStats.downloadsInspected += 1;
    persistStats();
  }

  if (analysis.score < 20) return;

  // Avoid warning twice for same download id unless filename appeared later with higher score
  const existing = Object.values(downloadWarnings).find((w) => w.downloadId === item.id);
  if (existing && existing.analysis.score >= analysis.score && sourceEvent !== 'onDeterminingFilename') {
    if (pausePromise) await pausePromise;
    return;
  }

  if (pausePromise) {
    await pausePromise;
  }

  const warningId = existing ? existing.id : `dl-${item.id}-${Date.now()}`;
  if (analysis.score >= threshold && !existing) {
    cachedStats.threatsBlocked += 1;
    persistStats();
  }

  const warning = {
    id: warningId,
    downloadId: item.id,
    isDemo: false,
    status,
    timestamp: Date.now(),
    analysis,
    sourceEvent
  };

  downloadWarnings[warningId] = warning;
  await persistWarnings();

  if (analysis.score >= threshold) {
    showRiskNotification(warning);
    if (!existing) {
      openWarningPage(warningId);
    }
  }
}

function registerContextMenu() {
  if (!chrome.contextMenus) return;
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: 'safelink-verify-link',
      title: 'Verify link with SafeLink Guardian',
      contexts: ['link']
    });
  });
}

if (chrome.contextMenus && chrome.contextMenus.onClicked) {
  chrome.contextMenus.onClicked.addListener(async (info) => {
    if (info.menuItemId !== 'safelink-verify-link' || !info.linkUrl) return;
    await ensureInitialized();
    cachedStats.linksChecked += 1;
    persistStats();
    const res = SafeLinkAnalyzer.analyzeUrl(info.linkUrl, {
      threatList: getEffectiveThreatList(),
      trustedData: cachedTrustedData,
      domainIndex: cachedDomainIndex
    });
    const topReason = res.reasons[0] ? res.reasons[0].title : 'No local threat indicators found.';
    if (chrome.notifications) {
      chrome.notifications.create(`safelink-ctx-${Date.now()}`, {
        type: 'basic',
        iconUrl: chrome.runtime.getURL('icons/icon-128.png'),
        title: `SafeLink Check: ${res.severityLabel} (${res.score}/100)`,
        message: `${res.host || info.linkUrl} — ${topReason}`,
        priority: res.score >= 45 ? 2 : 0
      }).catch(() => {});
    }
    if (res.score >= 45) {
      const id = `ctx-${Date.now()}`;
      downloadWarnings[id] = {
        id,
        downloadId: null,
        isDemo: true,
        isLinkCheck: true,
        status: 'flagged',
        timestamp: Date.now(),
        analysis: {
          url: res.url,
          host: res.host,
          filename: res.url.split('/').pop() || res.host || 'link-check',
          doubleExtension: res.reasons.some((r) => r.code === 'DOUBLE_EXTENSION'),
          mime: 'link/url-check',
          fileSize: -1,
          score: res.score,
          severity: res.severity,
          severityLabel: res.severityLabel,
          reasons: res.reasons
        },
        sourceEvent: 'context-menu'
      };
      await persistWarnings();
      openWarningPage(id);
    }
  });
}

chrome.runtime.onInstalled.addListener(async () => {
  await ensureInitialized();
  registerContextMenu();
  await chrome.storage.local.set({
    settings: cachedSettings,
    stats: cachedStats
  });
});

if (chrome.runtime.onStartup) {
  chrome.runtime.onStartup.addListener(() => {
    registerContextMenu();
  });
}

chrome.downloads.onCreated.addListener((downloadItem) => {
  // Ignore extension-internal blob downloads only if harmless test flag, otherwise inspect all
  if (downloadItem.url && downloadItem.url.startsWith('chrome-extension://')) return;
  handleDownloadInspection(downloadItem, 'onCreated');
});

chrome.downloads.onDeterminingFilename.addListener((downloadItem, suggest) => {
  // Call suggest immediately so Chrome never stalls downloads
  try {
    suggest();
  } catch (_) {
    // ignore
  }
  if (downloadItem.url && downloadItem.url.startsWith('chrome-extension://')) return;
  handleDownloadInspection(downloadItem, 'onDeterminingFilename');
});

chrome.tabs.onRemoved.addListener((tabId) => {
  if (tabReports[tabId]) {
    delete tabReports[tabId];
    persistTabReports();
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  await ensureInitialized();
  updateTabBadge(tabId, tabReports[tabId]);
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'complete' || !tab.url) return;
  await ensureInitialized();
  if (!tab.url.startsWith('http://') && !tab.url.startsWith('https://')) {
    if (!tabReports[tabId]) updateTabBadge(tabId, null);
    return;
  }
  if (!tabReports[tabId] || tabReports[tabId].url !== tab.url) {
    const urlAnalysis = SafeLinkAnalyzer.analyzeUrl(tab.url, {
      threatList: getEffectiveThreatList(),
      trustedData: cachedTrustedData
    });
    tabReports[tabId] = {
      url: tab.url,
      host: urlAnalysis.host,
      score: urlAnalysis.score,
      severity: urlAnalysis.severity,
      severityLabel: urlAnalysis.severityLabel,
      reasons: urlAnalysis.reasons,
      isTrusted: urlAnalysis.isTrusted,
      domStats: { fakeButtons: 0, hiddenOverlays: 0, shorteners: 0, disguisedLinks: 0 },
      clickFixBlocked: 0,
      updatedAt: Date.now()
    };
    await persistTabReports();
    updateTabBadge(tabId, tabReports[tabId]);
  }
});

async function performDeepPrefixScan(prefixHex) {
  const prefix = String(prefixHex || '').trim().toLowerCase().slice(0, 5);
  const offlineCheck = SafeLinkAnalyzer.checkHashPrefixOffline(prefix, getEffectiveThreatList());

  if (!cachedSettings.deepScanOptIn) {
    return {
      mode: 'offline-only',
      prefix,
      matched: offlineCheck.matched,
      match: offlineCheck.match,
      note: 'Core offline mode active. No data left your device.'
    };
  }

  const endpoint = (cachedSettings.deepScanEndpoint || '').trim();
  if (!endpoint) {
    return {
      mode: 'offline-prefix-simulation',
      prefix,
      matched: offlineCheck.matched,
      match: offlineCheck.match,
      note: 'Opt-in deep scan enabled with no remote endpoint configured. Matched locally using k-anonymity 5-character prefix only.'
    };
  }

  if (!endpoint.startsWith('https://')) {
    return {
      mode: 'error',
      prefix,
      matched: offlineCheck.matched,
      match: offlineCheck.match,
      note: 'Remote k-anonymity endpoint must use HTTPS.'
    };
  }

  // Strictly sends ONLY the 5-character hash prefix — never the file, full hash, or URL.
  try {
    const sep = endpoint.includes('?') ? '&' : '?';
    const resp = await fetch(`${endpoint}${sep}prefix=${encodeURIComponent(prefix)}`, {
      method: 'GET',
      credentials: 'omit',
      cache: 'no-store'
    });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const text = await resp.text();
    const matchedRemote = text.toLowerCase().includes(prefix);
    return {
      mode: 'remote-prefix',
      prefix,
      matched: offlineCheck.matched || matchedRemote,
      match: offlineCheck.match || (matchedRemote ? { label: 'Matched remote prefix list', source: endpoint } : null),
      note: `Shared ONLY prefix "${prefix}" via HTTPS (zero file bytes or URLs sent).`
    };
  } catch (err) {
    return {
      mode: 'offline-fallback',
      prefix,
      matched: offlineCheck.matched,
      match: offlineCheck.match,
      note: `Remote endpoint unreachable (${err.message}); fell back to offline prefix check.`
    };
  }
}


function normalizedSecurityApiBase() {
  if (!cachedSettings.remoteThreatChecksOptIn) return '';
  try {
    const url = new URL(String(cachedSettings.securityApiEndpoint || '').trim());
    const localHttp = url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1');
    if (url.protocol !== 'https:' && !localHttp) return '';
    if (url.username || url.password || url.search || url.hash || (url.pathname !== '/' && url.pathname !== '')) return '';
    return url.origin;
  } catch (_) {
    return '';
  }
}

async function callSecurityApi(path, payload) {
  const base = normalizedSecurityApiBase();
  if (!base) throw new Error('Online threat checks are disabled or no valid HTTPS API endpoint is configured.');
  const response = await fetch(base + path, {
    method: 'POST',
    credentials: 'omit',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(10000)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || ('Security API returned HTTP ' + response.status));
  return data;
}

async function fetchPublicIpAddress() {
  const response = await fetch('https://api64.ipify.org?format=json', {
    method: 'GET',
    credentials: 'omit',
    cache: 'no-store',
    signal: AbortSignal.timeout(8000)
  });
  if (!response.ok) throw new Error('Public IP lookup service is unavailable.');
  const data = await response.json();
  const ip = String(data.ip || '').trim();
  if (!ip || ip.length > 64 || !/^[0-9a-fA-F:.]+$/.test(ip)) {
    throw new Error('The public IP lookup returned an invalid address.');
  }
  return ip;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    await ensureInitialized();
    const type = message && message.type;
    const isPrivileged = isTrustedExtensionSender(sender);

    // Content scripts in untrusted tabs may only read config and save their own tab report
    if (!isPrivileged && type !== 'GET_CONTENT_CONFIG' && type !== 'SAVE_CONTENT_REPORT') {
      sendResponse({ ok: false, error: 'Unauthorized sender.' });
      return;
    }

    if (type === 'TOOLKIT_CAPTURE_SCREENSHOT') {
      try {
        const requestedTabId = Number(message.tabId);
        const target = Number.isInteger(requestedTabId) && requestedTabId >= 0
          ? await chrome.tabs.get(requestedTabId)
          : (await chrome.tabs.query({ active: true, lastFocusedWindow: true }))[0];
        if (!target || !/^https?:\/\//i.test(target.url || '')) {
          throw new Error('Choose an open HTTP/HTTPS website first.');
        }
        let screenshot = null;
        const toolkitTabId = sender.tab && sender.tab.id;
        if (message.includeScreenshot) {
          // captureVisibleTab captures the active tab in a window, not an arbitrary tab.
          // Temporarily activate the selected site, capture it, then restore the toolkit tab.
          await chrome.tabs.update(target.id, { active: true });
          await new Promise(resolve => setTimeout(resolve, 180));
          try {
            screenshot = await chrome.tabs.captureVisibleTab(target.windowId, { format: 'png' });
          } finally {
            if (typeof toolkitTabId === 'number') {
              try { await chrome.tabs.update(toolkitTabId, { active: true }); } catch (_) {}
            }
          }
        }
        sendResponse({
          ok: true,
          tabId: target.id,
          url: target.url,
          title: target.title || '',
          screenshot
        });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || 'Screenshot capture failed.' });
      }
      return;
    }

    if (type === 'TOOLKIT_GET_COOKIES') {
      try {
        const site = new URL(String(message.origin || ''));
        if (!['http:', 'https:'].includes(site.protocol) || site.origin !== message.origin) {
          throw new Error('Invalid site origin.');
        }
        const pattern = site.origin + '/*';
        const granted = await chrome.permissions.contains({
          permissions: ['cookies'],
          origins: [pattern]
        });
        if (!granted) throw new Error('Grant cookies permission for this site first.');
        const cookies = await chrome.cookies.getAll({ domain: site.hostname });
        sendResponse({
          ok: true,
          cookies: cookies.map(cookie => ({
            name: cookie.name,
            domain: cookie.domain,
            path: cookie.path,
            secure: cookie.secure,
            httpOnly: cookie.httpOnly,
            sameSite: cookie.sameSite,
            session: cookie.session,
            expirationDate: cookie.expirationDate,
            storeId: cookie.storeId
          }))
        });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || 'Could not read site cookies.' });
      }
      return;
    }

    if (type === 'TOOLKIT_REMOVE_COOKIE' || type === 'TOOLKIT_CLEAR_COOKIES') {
      try {
        const site = new URL(String(message.origin || (message.cookie && message.cookie.origin) || ''));
        if (!['http:', 'https:'].includes(site.protocol)) throw new Error('Invalid site origin.');
        const granted = await chrome.permissions.contains({
          permissions: ['cookies'],
          origins: [site.origin + '/*']
        });
        if (!granted) throw new Error('Grant cookies permission for this site first.');
        const allCookies = await chrome.cookies.getAll({ domain: site.hostname });
        const requested = type === 'TOOLKIT_CLEAR_COOKIES'
          ? allCookies
          : allCookies.filter(cookie =>
              cookie.name === message.cookie?.name &&
              cookie.domain === message.cookie?.domain &&
              cookie.path === message.cookie?.path &&
              cookie.storeId === message.cookie?.storeId
            );
        let deleted = 0;
        for (const cookie of requested) {
          const domain = String(cookie.domain || site.hostname).replace(/^\./, '');
          const cookieUrl = (cookie.secure ? 'https://' : 'http://') + domain + (cookie.path || '/');
          const removed = await chrome.cookies.remove({
            url: cookieUrl,
            name: cookie.name,
            storeId: cookie.storeId
          });
          if (removed) deleted += 1;
        }
        sendResponse({ ok: true, deleted });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || 'Could not delete site cookies.' });
      }
      return;
    }

    if (type === 'TOOLKIT_CLEAR_HTTP_CACHE') {
      try {
        const target = await chrome.tabs.get(Number(message.tabId));
        const site = new URL(target.url || '');
        if (!['http:', 'https:'].includes(site.protocol)) throw new Error('Open a normal website first.');
        const granted = await chrome.permissions.contains({ permissions: ['browsingData'] });
        if (!granted) throw new Error('Grant the optional browsing data permission first.');
        await chrome.browsingData.removeCache({ origins: [site.origin] });
        sendResponse({ ok: true, origin: site.origin });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || 'Could not clear HTTP cache.' });
      }
      return;
    }

    if (type === 'GET_ADBLOCK_STATE') {
      const host = normalizeShieldHost(message.host || '');
      sendResponse({
        ok: true,
        enabled: cachedSettings.adBlockEnabled !== false,
        host,
        siteShieldEnabled: host ? !siteShieldExceptions.includes(host) : false,
        exceptionCount: siteShieldExceptions.length,
        rulesetId: ADBLOCK_RULESET_ID
      });
      return;
    }

    if (type === 'SET_ADBLOCK_ENABLED') {
      cachedSettings.adBlockEnabled = Boolean(message.enabled);
      await chrome.storage.local.set({ settings: cachedSettings });
      await syncAdBlockerState();
      sendResponse({ ok: true, enabled: cachedSettings.adBlockEnabled });
      return;
    }

    if (type === 'SET_SITE_SHIELD') {
      const host = normalizeShieldHost(message.host || '');
      if (!host) {
        sendResponse({ ok: false, error: 'Open a normal website before changing its Shields setting.' });
        return;
      }
      const enabled = Boolean(message.enabled);
      siteShieldExceptions = siteShieldExceptions.filter(item => item !== host);
      if (!enabled) {
        if (siteShieldExceptions.length >= MAX_SITE_SHIELD_EXCEPTIONS) {
          sendResponse({ ok: false, error: 'The per-site exception limit has been reached.' });
          return;
        }
        siteShieldExceptions.push(host);
      }
      await chrome.storage.local.set({ siteShieldExceptions });
      await syncAdBlockerState();
      sendResponse({ ok: true, host, siteShieldEnabled: enabled });
      return;
    }

    if (type === 'IMPORT_AD_FILTERS') {
      const parsed = parseCustomAdFilters(message.text);
      if (!parsed.ok) { sendResponse(parsed); return; }
      customAdDomains = parsed.domains;
      await chrome.storage.local.set({ customAdDomains });
      await syncAdBlockerState();
      sendResponse({ ok: true, imported: customAdDomains.length, domains: customAdDomains });
      return;
    }

    if (type === 'CLEAR_AD_FILTERS') {
      customAdDomains = [];
      await chrome.storage.local.remove('customAdDomains');
      await syncAdBlockerState();
      sendResponse({ ok: true, imported: 0 });
      return;
    }

    if (type === 'SAVE_HIDDEN_ELEMENT') {
      const host = normalizeShieldHost(message.host || '');
      const selector = String(message.selector || '').trim();
      if (!host || !selector || selector.length > 500 || /[<>]/.test(selector)) {
        sendResponse({ ok: false, error: 'Invalid website or CSS selector.' });
        return;
      }
      const stored = await chrome.storage.local.get('hiddenElementsByHost');
      const map = stored.hiddenElementsByHost || {};
      const list = Array.isArray(map[host]) ? map[host] : [];
      if (!list.includes(selector)) list.push(selector);
      map[host] = list.slice(-50);
      await chrome.storage.local.set({ hiddenElementsByHost: map });
      sendResponse({ ok: true, count: map[host].length });
      return;
    }

    if (type === 'CLEAR_HIDDEN_ELEMENTS') {
      const host = normalizeShieldHost(message.host || '');
      if (!host) { sendResponse({ ok: false, error: 'Open a normal website first.' }); return; }
      const stored = await chrome.storage.local.get('hiddenElementsByHost');
      const map = stored.hiddenElementsByHost || {};
      delete map[host];
      await chrome.storage.local.set({ hiddenElementsByHost: map });
      sendResponse({ ok: true });
      return;
    }

    if (type === 'GET_STATE') {
      const threat = getEffectiveThreatList();
      sendResponse({
        ok: true,
        settings: cachedSettings,
        stats: cachedStats,
        allowlist: userAllowlist,
        trustedSources: (cachedTrustedData && cachedTrustedData.trustedSources) || [],
        threatListMeta: {
          name: (cachedThreatList && cachedThreatList.listName) || 'Offline Threat List',
          updatedAt: (cachedThreatList && cachedThreatList.updatedAt) || '',
          bundledDomains: ((cachedThreatList && cachedThreatList.maliciousDomains) || []).length,
          customDomains: (customThreatList.domains || []).length,
          totalDomains: (threat.maliciousDomains || []).length,
          patterns: (threat.maliciousUrlPatterns || []).length,
          hashPrefixes: (threat.knownBadHashPrefixes || []).length
        }
      });
      return;
    }

    if (type === 'GET_CONTENT_CONFIG') {
      sendResponse({
        ok: true,
        settings: cachedSettings,
        threatList: getEffectiveThreatList(),
        trustedData: cachedTrustedData,
        allowlist: userAllowlist
      });
      return;
    }

    if (type === 'SAVE_CONTENT_REPORT') {
      const tabId = sender.tab ? sender.tab.id : message.tabId;
      const report = message.report;
      if (typeof tabId === 'number' && report) {
        const prevCount = (tabReports[tabId] && tabReports[tabId].clickFixBlocked) || 0;
        const nextCount = Number(report.clickFixBlocked) || 0;
        if (nextCount > prevCount) {
          const delta = nextCount - prevCount;
          cachedStats.clickFixBlocked += delta;
          cachedStats.threatsBlocked += delta;
          persistStats();
        }
        tabReports[tabId] = { ...report, updatedAt: Date.now() };
        await persistTabReports();
        updateTabBadge(tabId, tabReports[tabId]);
      }
      sendResponse({ ok: true });
      return;
    }

    if (type === 'GET_TAB_REPORT') {
      let targetTabId = message.tabId;
      let targetUrl = '';
      if (typeof targetTabId !== 'number') {
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        if (tabs[0]) {
          targetTabId = tabs[0].id;
          targetUrl = tabs[0].url || '';
        }
      }
      let report = tabReports[targetTabId] || null;
      if (!report && targetUrl && (targetUrl.startsWith('http://') || targetUrl.startsWith('https://'))) {
        const urlAnalysis = SafeLinkAnalyzer.analyzeUrl(targetUrl, {
          threatList: getEffectiveThreatList(),
          trustedData: cachedTrustedData
        });
        report = {
          url: targetUrl,
          host: urlAnalysis.host,
          score: urlAnalysis.score,
          severity: urlAnalysis.severity,
          severityLabel: urlAnalysis.severityLabel,
          reasons: urlAnalysis.reasons,
          isTrusted: urlAnalysis.isTrusted,
          domStats: { fakeButtons: 0, hiddenOverlays: 0, shorteners: 0, disguisedLinks: 0 },
          clickFixBlocked: 0,
          updatedAt: Date.now()
        };
      }
      sendResponse({ ok: true, tabId: targetTabId, url: targetUrl, report });
      return;
    }


    if (type === 'GET_PUBLIC_IP') {
      try {
        const ip = await fetchPublicIpAddress();
        sendResponse({ ok: true, ip });
      } catch (err) {
        sendResponse({ ok: false, error: err.message || 'Public IP lookup failed.' });
      }
      return;
    }

    if (type === 'REMOTE_URL_REPUTATION') {
      try {
        const rawUrl = String(message.url || '').trim();
        const parsed = new URL(rawUrl);
        if (!['http:', 'https:'].includes(parsed.protocol) || rawUrl.length > 4096) {
          throw new Error('Only valid HTTP and HTTPS URLs can be checked.');
        }
        const result = await callSecurityApi('/api/url-check', { url: parsed.href });
        sendResponse({ ok: true, result });
      } catch (err) {
        sendResponse({ ok: false, error: err.message || 'Online URL check failed.' });
      }
      return;
    }

    if (type === 'REMOTE_IP_REPUTATION') {
      try {
        const ip = String(message.ip || '').trim();
        if (!ip || ip.length > 64 || !/^[0-9a-fA-F:.]+$/.test(ip)) {
          throw new Error('Enter a valid IP address.');
        }
        const result = await callSecurityApi('/api/ip-check', { ip });
        sendResponse({ ok: true, result });
      } catch (err) {
        sendResponse({ ok: false, error: err.message || 'IP reputation check failed.' });
      }
      return;
    }

    if (type === 'ANALYZE_URL') {
      cachedStats.linksChecked += 1;
      persistStats();
      const result = SafeLinkAnalyzer.analyzeUrl(message.url || '', {
        threatList: getEffectiveThreatList(),
        trustedData: cachedTrustedData,
        domainIndex: cachedDomainIndex
      });
      sendResponse({ ok: true, result });
      return;
    }

    if (type === 'ANALYZE_FILENAME') {
      const result = SafeLinkAnalyzer.analyzeFilename(message.filename || '');
      sendResponse({ ok: true, result });
      return;
    }

    if (type === 'HASH_PREFIX_CHECK') {
      const result = await performDeepPrefixScan(message.prefix || '');
      sendResponse({ ok: true, result });
      return;
    }

    if (type === 'UPDATE_SETTINGS') {
      const patch = { ...(message.settings || {}) };
      if (Object.prototype.hasOwnProperty.call(patch, 'securityApiEndpoint')) {
        const rawEndpoint = String(patch.securityApiEndpoint || '').trim();
        if (rawEndpoint) {
          let parsedEndpoint;
          try { parsedEndpoint = new URL(rawEndpoint); } catch (_) {
            sendResponse({ ok: false, error: 'Enter a valid security API origin.' });
            return;
          }
          const localHttp = parsedEndpoint.protocol === 'http:' &&
            (parsedEndpoint.hostname === 'localhost' || parsedEndpoint.hostname === '127.0.0.1');
          if ((parsedEndpoint.protocol !== 'https:' && !localHttp) ||
              parsedEndpoint.username || parsedEndpoint.password ||
              (parsedEndpoint.pathname !== '/' && parsedEndpoint.pathname !== '') ||
              parsedEndpoint.search || parsedEndpoint.hash) {
            sendResponse({ ok: false, error: 'Use an HTTPS API origin (HTTP is allowed only for localhost development).' });
            return;
          }
          patch.securityApiEndpoint = parsedEndpoint.origin;
        } else {
          patch.securityApiEndpoint = '';
          patch.remoteThreatChecksOptIn = false;
        }
      }
      if (patch.remoteThreatChecksOptIn === true &&
          !(patch.securityApiEndpoint || cachedSettings.securityApiEndpoint)) {
        sendResponse({ ok: false, error: 'Configure a security API endpoint before enabling online checks.' });
        return;
      }
      cachedSettings = { ...cachedSettings, ...patch };
      rebuildDomainIndex();
      await chrome.storage.local.set({ settings: cachedSettings });
      await syncAdBlockerState();
      sendResponse({ ok: true, settings: cachedSettings });
      return;
    }

    if (type === 'ADD_ALLOWLIST') {
      const host = SafeLinkAnalyzer.normalizeHost(message.host || '');
      if (host && !userAllowlist.includes(host)) {
        userAllowlist.push(host);
        await chrome.storage.local.set({ userAllowlist });
      }
      sendResponse({ ok: true, allowlist: userAllowlist });
      return;
    }

    if (type === 'REMOVE_ALLOWLIST') {
      const host = SafeLinkAnalyzer.normalizeHost(message.host || '');
      userAllowlist = userAllowlist.filter((d) => d !== host);
      await chrome.storage.local.set({ userAllowlist });
      sendResponse({ ok: true, allowlist: userAllowlist });
      return;
    }

    if (type === 'IMPORT_THREAT_LIST') {
      try {
        const parsed = SafeLinkAnalyzer.parseUrlhausImport(message.rawText || '');
        const existingDoms = new Set((customThreatList.domains || []).map((d) => (typeof d === 'string' ? d : (d.domain || '')).toLowerCase()));
        let addedDomains = 0;
        let capped = false;
        for (const d of parsed.domains) {
          if (customThreatList.domains.length >= MAX_CUSTOM_DOMAINS) {
            capped = true;
            break;
          }
          const domKey = SafeLinkAnalyzer.normalizeHost(typeof d === 'string' ? d : d.domain);
          if (domKey && !existingDoms.has(domKey)) {
            // Store compact string entries for large imports to stay well inside chrome.storage.local quota
            customThreatList.domains.push(domKey);
            existingDoms.add(domKey);
            addedDomains += 1;
          }
        }
        const existingPats = new Set((customThreatList.patterns || []).map((p) => (typeof p === 'string' ? p : (p.pattern || '')).toLowerCase()));
        let addedPatterns = 0;
        for (const p of parsed.patterns) {
          const patKey = String(typeof p === 'string' ? p : (p.pattern || '')).toLowerCase();
          if (patKey && !existingPats.has(patKey)) {
            customThreatList.patterns.push(p);
            existingPats.add(patKey);
            addedPatterns += 1;
          }
        }
        rebuildDomainIndex();
        await chrome.storage.local.set({ customThreatList });
        sendResponse({ ok: true, addedDomains, addedPatterns, capped, totalCustom: customThreatList.domains.length });
      } catch (err) {
        sendResponse({ ok: false, error: err.message });
      }
      return;
    }

    if (type === 'CLEAR_CUSTOM_LIST') {
      customThreatList = { domains: [], patterns: [] };
      rebuildDomainIndex();
      await chrome.storage.local.set({ customThreatList });
      sendResponse({ ok: true });
      return;
    }

    if (type === 'GET_RECENT_WARNINGS') {
      const list = Object.values(downloadWarnings)
        .sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0))
        .slice(0, 20);
      sendResponse({ ok: true, warnings: list });
      return;
    }

    if (type === 'GET_WARNING') {
      const warning = downloadWarnings[message.id] || null;
      sendResponse({
        ok: true,
        warning,
        trustedSources: (cachedTrustedData && cachedTrustedData.trustedSources) || []
      });
      return;
    }

    if (type === 'SIMULATE_DOWNLOAD_WARNING') {
      const payload = message.item || {};
      const analysis = evaluateDownloadSync(payload);
      const id = `demo-${Date.now()}`;
      const warning = {
        id,
        downloadId: null,
        isDemo: true,
        status: 'paused',
        timestamp: Date.now(),
        analysis,
        sourceEvent: 'test-lab-simulation'
      };
      downloadWarnings[id] = warning;
      cachedStats.downloadsInspected += 1;
      if (analysis.score >= 45) cachedStats.threatsBlocked += 1;
      await Promise.all([persistWarnings(), persistStats()]);
      if (message.openPage !== false) {
        openWarningPage(id);
      }
      sendResponse({ ok: true, id, warning });
      return;
    }

    if (type === 'WARNING_ACTION') {
      const warning = downloadWarnings[message.id];
      if (!warning) {
        sendResponse({ ok: false, error: 'Warning record not found.' });
        return;
      }
      const action = message.action;
      if (action === 'cancel') {
        if (!warning.isDemo && typeof warning.downloadId === 'number') {
          try { await chrome.downloads.cancel(warning.downloadId); } catch (_) {}
          try { await chrome.downloads.removeFile(warning.downloadId); } catch (_) {}
          try { await chrome.downloads.erase({ id: warning.downloadId }); } catch (_) {}
        }
        warning.status = 'cancelled';
        await persistWarnings();
        sendResponse({ ok: true, status: 'cancelled' });
        return;
      }
      if (action === 'resume') {
        if (!warning.isDemo && typeof warning.downloadId === 'number') {
          allowedDownloadIds.add(warning.downloadId);
          try { await chrome.downloads.resume(warning.downloadId); } catch (_) {}
        }
        warning.status = 'resumed';
        await persistWarnings();
        sendResponse({ ok: true, status: 'resumed' });
        return;
      }
      sendResponse({ ok: false, error: 'Unknown action.' });
      return;
    }

    if (type === 'CLEAR_HISTORY') {
      downloadWarnings = {};
      cachedStats = { ...DEFAULT_STATS };
      await Promise.all([persistWarnings(), persistStats()]);
      sendResponse({ ok: true });
      return;
    }

    if (type === 'OPEN_PAGE') {
      const pagePath = message.path;
      const allowedPaths = ['demo/test-lab.html', 'src/warning/warning.html', 'src/toolkit/toolkit.html'];
      if (allowedPaths.some((p) => (pagePath || '').startsWith(p))) {
        chrome.tabs.create({ url: chrome.runtime.getURL(pagePath), active: true });
        sendResponse({ ok: true });
      } else {
        sendResponse({ ok: false, error: 'Disallowed page path.' });
      }
      return;
    }

    sendResponse({ ok: false, error: 'Unsupported message type.' });
  })();
  return true;
});
) || line.includes(' ')) continue;
    try {
      const host = new URL('https://' + line).hostname.toLowerCase().replace(/^www\./, '');
      if (host && host.includes('.') && host.length <= 253 && !host.startsWith('.') && !host.endsWith('.')) domains.add(host);
    } catch (_) {}
    if (domains.size > MAX_CUSTOM_FILTER_DOMAINS) {
      return { ok: false, error: 'Custom list exceeds the 1,000-domain limit.' };
    }
  }
  if (!domains.size) return { ok: false, error: 'No valid domains found. Use one domain per line or ||domain^ filter syntax.' };
  return { ok: true, domains: Array.from(domains) };
}

function normalizeShieldHost(value) {
  const raw = String(value || '').trim().toLowerCase();
  if (!raw || raw.length > 253 || raw.includes('/') || raw.includes(':')) return '';
  const host = SafeLinkAnalyzer.normalizeHost(raw);
  if (!host || host === 'localhost' || !host.includes('.')) return '';
  return host;
}


const MAX_CUSTOM_DOMAINS = 25000;
const EXTENSION_ORIGIN = chrome.runtime.getURL('');

let cachedThreatList = null;
let cachedTrustedData = null;
let cachedDomainIndex = new Map();
let cachedSettings = { ...DEFAULT_SETTINGS };
let cachedStats = { ...DEFAULT_STATS };
let customThreatList = { domains: [], patterns: [] };
let userAllowlist = [];
let siteShieldExceptions = [];
let tabReports = {};
let downloadWarnings = {};
const allowedDownloadIds = new Set();
const inspectedDownloadIds = new Set();
let initPromise = null;
let isInitialized = false;

function rebuildDomainIndex() {
  const effective = getEffectiveThreatList();
  cachedDomainIndex = SafeLinkAnalyzer.buildDomainIndex(effective.maliciousDomains);
}

function isHostAllowlisted(host) {
  const clean = SafeLinkAnalyzer.normalizeHost(host);
  if (!clean) return false;
  return userAllowlist.some((d) => SafeLinkAnalyzer.domainMatches(clean, d));
}

function isTrustedExtensionSender(sender) {
  if (!sender || sender.id !== chrome.runtime.id) return false;
  if (!sender.tab) return true; // popup or worker
  return typeof sender.url === 'string' && sender.url.startsWith(EXTENSION_ORIGIN);
}

function getEffectiveThreatList() {
  const base = cachedThreatList || { maliciousDomains: [], maliciousUrlPatterns: [], suspiciousTlds: [], knownBadHashPrefixes: [] };
  if (!cachedSettings.offlineListGuard) {
    return { maliciousDomains: [], maliciousUrlPatterns: [], suspiciousTlds: base.suspiciousTlds || [], knownBadHashPrefixes: [] };
  }
  return {
    ...base,
    maliciousDomains: [...(base.maliciousDomains || []), ...(customThreatList.domains || [])],
    maliciousUrlPatterns: [...(base.maliciousUrlPatterns || []), ...(customThreatList.patterns || [])]
  };
}

async function loadBundledJson(path) {
  const res = await fetch(chrome.runtime.getURL(path));
  return res.json();
}

async function ensureInitialized() {
  if (!initPromise) {
    initPromise = (async () => {
      try {
        const [threatJson, trustedJson, stored] = await Promise.all([
          loadBundledJson('data/threat-lists.json'),
          loadBundledJson('data/trusted-sources.json'),
          chrome.storage.local.get(['settings', 'stats', 'customThreatList', 'downloadWarnings', 'userAllowlist', 'siteShieldExceptions'])
        ]);
        cachedThreatList = threatJson;
        cachedTrustedData = trustedJson;
        if (stored.settings) cachedSettings = { ...DEFAULT_SETTINGS, ...stored.settings };
        if (stored.stats) cachedStats = { ...DEFAULT_STATS, ...stored.stats };
        if (stored.customThreatList) customThreatList = stored.customThreatList;
        if (stored.downloadWarnings) downloadWarnings = stored.downloadWarnings;
        if (Array.isArray(stored.userAllowlist)) userAllowlist = stored.userAllowlist;
        if (Array.isArray(stored.siteShieldExceptions)) siteShieldExceptions = stored.siteShieldExceptions;
        if (Array.isArray(stored.customAdDomains)) customAdDomains = stored.customAdDomains;
        rebuildDomainIndex();
        await syncAdBlockerState();
        isInitialized = true;

        if (chrome.storage.session) {
          const sess = await chrome.storage.session.get(['tabReports']);
          if (sess && sess.tabReports) tabReports = sess.tabReports;
        }
      } catch (err) {
        console.warn('[SafeLink] Initialization fallback:', err);
      }
    })();
  }
  return initPromise;
}

ensureInitialized();

async function persistStats() {
  await chrome.storage.local.set({ stats: cachedStats });
}

async function persistWarnings() {
  const entries = Object.entries(downloadWarnings)
    .sort((a, b) => (b[1].timestamp || 0) - (a[1].timestamp || 0))
    .slice(0, 40);
  downloadWarnings = Object.fromEntries(entries);
  await chrome.storage.local.set({ downloadWarnings });
}

async function persistTabReports() {
  if (chrome.storage.session) {
    try {
      await chrome.storage.session.set({ tabReports });
    } catch (_) {
      // session storage optional
    }
  }
}

function badgeColorForSeverity(severity) {
  switch (severity) {
    case 'critical': return '#B91C1C';
    case 'high': return '#DC2626';
    case 'caution': return '#D97706';
    default: return '#0F766E';
  }
}

function badgeTextForReport(report) {
  if (!report) return '';
  if (report.severity === 'critical' || report.severity === 'high') return '!';
  if (report.severity === 'caution') return String(Math.max(1, (report.reasons || []).length));
  return '';
}

async function updateTabBadge(tabId, report) {
  if (typeof tabId !== 'number' || tabId < 0) return;
  try {
    const severity = report ? report.severity : 'safe';
    await chrome.action.setBadgeBackgroundColor({ tabId, color: badgeColorForSeverity(severity) });
    await chrome.action.setBadgeText({ tabId, text: badgeTextForReport(report) });
  } catch (_) {
    // tab may have closed
  }
}

function openWarningPage(warningId) {
  const url = chrome.runtime.getURL(`src/warning/warning.html?id=${encodeURIComponent(warningId)}`);
  chrome.tabs.create({ url, active: true }).catch(() => {});
}

function showRiskNotification(warning) {
  if (!chrome.notifications) return;
  const title = warning.analysis.severity === 'critical'
    ? 'SafeLink Guardian — Critical Download Paused'
    : 'SafeLink Guardian — Suspicious Download Flagged';
  const topReason = warning.analysis.reasons[0]
    ? warning.analysis.reasons[0].title
    : 'Potential threat detected';
  chrome.notifications.create(`safelink-${warning.id}`, {
    type: 'basic',
    iconUrl: chrome.runtime.getURL('icons/icon-128.png'),
    title,
    message: `${warning.analysis.filename} (Risk ${warning.analysis.score}/100): ${topReason}`,
    priority: 2
  }).catch(() => {});
}

function evaluateDownloadSync(item) {
  return SafeLinkAnalyzer.analyzeDownload(item, {
    threatList: getEffectiveThreatList(),
    trustedData: cachedTrustedData,
    domainIndex: cachedDomainIndex
  });
}

async function handleDownloadInspection(item, sourceEvent) {
  if (!isInitialized) {
    await ensureInitialized();
  }
  if (!cachedSettings.downloadGuard) return;
  if (!item || typeof item.id !== 'number') return;
  if (allowedDownloadIds.has(item.id)) return;

  const analysis = evaluateDownloadSync(item);

  // If the download source host is allowlisted by the user, skip soft URL/HTTP warnings
  // but STILL intercept disguised double extensions or Unicode RTLO spoofing!
  const criticalFileSpoof = analysis.doubleExtension || analysis.reasons.some((r) => r.code === 'UNICODE_RTLO' || r.code === 'MIME_MISMATCH');
  if (isHostAllowlisted(analysis.host) && !criticalFileSpoof) {
    return;
  }

  const threshold = Number(cachedSettings.autoPauseThreshold) || 45;
  // Pause synchronously before any async storage I/O so small malicious files cannot slip through
  let pausePromise = null;
  let status = 'flagged';
  if (analysis.score >= threshold) {
    status = 'paused';
    pausePromise = chrome.downloads.pause(item.id).catch(() => {
      status = item.state === 'complete' ? 'completed' : 'paused';
    });
  }

  if (!inspectedDownloadIds.has(item.id)) {
    inspectedDownloadIds.add(item.id);
    cachedStats.downloadsInspected += 1;
    persistStats();
  }

  if (analysis.score < 20) return;

  // Avoid warning twice for same download id unless filename appeared later with higher score
  const existing = Object.values(downloadWarnings).find((w) => w.downloadId === item.id);
  if (existing && existing.analysis.score >= analysis.score && sourceEvent !== 'onDeterminingFilename') {
    if (pausePromise) await pausePromise;
    return;
  }

  if (pausePromise) {
    await pausePromise;
  }

  const warningId = existing ? existing.id : `dl-${item.id}-${Date.now()}`;
  if (analysis.score >= threshold && !existing) {
    cachedStats.threatsBlocked += 1;
    persistStats();
  }

  const warning = {
    id: warningId,
    downloadId: item.id,
    isDemo: false,
    status,
    timestamp: Date.now(),
    analysis,
    sourceEvent
  };

  downloadWarnings[warningId] = warning;
  await persistWarnings();

  if (analysis.score >= threshold) {
    showRiskNotification(warning);
    if (!existing) {
      openWarningPage(warningId);
    }
  }
}

function registerContextMenu() {
  if (!chrome.contextMenus) return;
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: 'safelink-verify-link',
      title: 'Verify link with SafeLink Guardian',
      contexts: ['link']
    });
  });
}

if (chrome.contextMenus && chrome.contextMenus.onClicked) {
  chrome.contextMenus.onClicked.addListener(async (info) => {
    if (info.menuItemId !== 'safelink-verify-link' || !info.linkUrl) return;
    await ensureInitialized();
    cachedStats.linksChecked += 1;
    persistStats();
    const res = SafeLinkAnalyzer.analyzeUrl(info.linkUrl, {
      threatList: getEffectiveThreatList(),
      trustedData: cachedTrustedData,
      domainIndex: cachedDomainIndex
    });
    const topReason = res.reasons[0] ? res.reasons[0].title : 'No local threat indicators found.';
    if (chrome.notifications) {
      chrome.notifications.create(`safelink-ctx-${Date.now()}`, {
        type: 'basic',
        iconUrl: chrome.runtime.getURL('icons/icon-128.png'),
        title: `SafeLink Check: ${res.severityLabel} (${res.score}/100)`,
        message: `${res.host || info.linkUrl} — ${topReason}`,
        priority: res.score >= 45 ? 2 : 0
      }).catch(() => {});
    }
    if (res.score >= 45) {
      const id = `ctx-${Date.now()}`;
      downloadWarnings[id] = {
        id,
        downloadId: null,
        isDemo: true,
        isLinkCheck: true,
        status: 'flagged',
        timestamp: Date.now(),
        analysis: {
          url: res.url,
          host: res.host,
          filename: res.url.split('/').pop() || res.host || 'link-check',
          doubleExtension: res.reasons.some((r) => r.code === 'DOUBLE_EXTENSION'),
          mime: 'link/url-check',
          fileSize: -1,
          score: res.score,
          severity: res.severity,
          severityLabel: res.severityLabel,
          reasons: res.reasons
        },
        sourceEvent: 'context-menu'
      };
      await persistWarnings();
      openWarningPage(id);
    }
  });
}

chrome.runtime.onInstalled.addListener(async () => {
  await ensureInitialized();
  registerContextMenu();
  await chrome.storage.local.set({
    settings: cachedSettings,
    stats: cachedStats
  });
});

if (chrome.runtime.onStartup) {
  chrome.runtime.onStartup.addListener(() => {
    registerContextMenu();
  });
}

chrome.downloads.onCreated.addListener((downloadItem) => {
  // Ignore extension-internal blob downloads only if harmless test flag, otherwise inspect all
  if (downloadItem.url && downloadItem.url.startsWith('chrome-extension://')) return;
  handleDownloadInspection(downloadItem, 'onCreated');
});

chrome.downloads.onDeterminingFilename.addListener((downloadItem, suggest) => {
  // Call suggest immediately so Chrome never stalls downloads
  try {
    suggest();
  } catch (_) {
    // ignore
  }
  if (downloadItem.url && downloadItem.url.startsWith('chrome-extension://')) return;
  handleDownloadInspection(downloadItem, 'onDeterminingFilename');
});

chrome.tabs.onRemoved.addListener((tabId) => {
  if (tabReports[tabId]) {
    delete tabReports[tabId];
    persistTabReports();
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  await ensureInitialized();
  updateTabBadge(tabId, tabReports[tabId]);
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'complete' || !tab.url) return;
  await ensureInitialized();
  if (!tab.url.startsWith('http://') && !tab.url.startsWith('https://')) {
    if (!tabReports[tabId]) updateTabBadge(tabId, null);
    return;
  }
  if (!tabReports[tabId] || tabReports[tabId].url !== tab.url) {
    const urlAnalysis = SafeLinkAnalyzer.analyzeUrl(tab.url, {
      threatList: getEffectiveThreatList(),
      trustedData: cachedTrustedData
    });
    tabReports[tabId] = {
      url: tab.url,
      host: urlAnalysis.host,
      score: urlAnalysis.score,
      severity: urlAnalysis.severity,
      severityLabel: urlAnalysis.severityLabel,
      reasons: urlAnalysis.reasons,
      isTrusted: urlAnalysis.isTrusted,
      domStats: { fakeButtons: 0, hiddenOverlays: 0, shorteners: 0, disguisedLinks: 0 },
      clickFixBlocked: 0,
      updatedAt: Date.now()
    };
    await persistTabReports();
    updateTabBadge(tabId, tabReports[tabId]);
  }
});

async function performDeepPrefixScan(prefixHex) {
  const prefix = String(prefixHex || '').trim().toLowerCase().slice(0, 5);
  const offlineCheck = SafeLinkAnalyzer.checkHashPrefixOffline(prefix, getEffectiveThreatList());

  if (!cachedSettings.deepScanOptIn) {
    return {
      mode: 'offline-only',
      prefix,
      matched: offlineCheck.matched,
      match: offlineCheck.match,
      note: 'Core offline mode active. No data left your device.'
    };
  }

  const endpoint = (cachedSettings.deepScanEndpoint || '').trim();
  if (!endpoint) {
    return {
      mode: 'offline-prefix-simulation',
      prefix,
      matched: offlineCheck.matched,
      match: offlineCheck.match,
      note: 'Opt-in deep scan enabled with no remote endpoint configured. Matched locally using k-anonymity 5-character prefix only.'
    };
  }

  if (!endpoint.startsWith('https://')) {
    return {
      mode: 'error',
      prefix,
      matched: offlineCheck.matched,
      match: offlineCheck.match,
      note: 'Remote k-anonymity endpoint must use HTTPS.'
    };
  }

  // Strictly sends ONLY the 5-character hash prefix — never the file, full hash, or URL.
  try {
    const sep = endpoint.includes('?') ? '&' : '?';
    const resp = await fetch(`${endpoint}${sep}prefix=${encodeURIComponent(prefix)}`, {
      method: 'GET',
      credentials: 'omit',
      cache: 'no-store'
    });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const text = await resp.text();
    const matchedRemote = text.toLowerCase().includes(prefix);
    return {
      mode: 'remote-prefix',
      prefix,
      matched: offlineCheck.matched || matchedRemote,
      match: offlineCheck.match || (matchedRemote ? { label: 'Matched remote prefix list', source: endpoint } : null),
      note: `Shared ONLY prefix "${prefix}" via HTTPS (zero file bytes or URLs sent).`
    };
  } catch (err) {
    return {
      mode: 'offline-fallback',
      prefix,
      matched: offlineCheck.matched,
      match: offlineCheck.match,
      note: `Remote endpoint unreachable (${err.message}); fell back to offline prefix check.`
    };
  }
}


function normalizedSecurityApiBase() {
  if (!cachedSettings.remoteThreatChecksOptIn) return '';
  try {
    const url = new URL(String(cachedSettings.securityApiEndpoint || '').trim());
    const localHttp = url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1');
    if (url.protocol !== 'https:' && !localHttp) return '';
    if (url.username || url.password || url.search || url.hash || (url.pathname !== '/' && url.pathname !== '')) return '';
    return url.origin;
  } catch (_) {
    return '';
  }
}

async function callSecurityApi(path, payload) {
  const base = normalizedSecurityApiBase();
  if (!base) throw new Error('Online threat checks are disabled or no valid HTTPS API endpoint is configured.');
  const response = await fetch(base + path, {
    method: 'POST',
    credentials: 'omit',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(10000)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || ('Security API returned HTTP ' + response.status));
  return data;
}

async function fetchPublicIpAddress() {
  const response = await fetch('https://api64.ipify.org?format=json', {
    method: 'GET',
    credentials: 'omit',
    cache: 'no-store',
    signal: AbortSignal.timeout(8000)
  });
  if (!response.ok) throw new Error('Public IP lookup service is unavailable.');
  const data = await response.json();
  const ip = String(data.ip || '').trim();
  if (!ip || ip.length > 64 || !/^[0-9a-fA-F:.]+$/.test(ip)) {
    throw new Error('The public IP lookup returned an invalid address.');
  }
  return ip;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    await ensureInitialized();
    const type = message && message.type;
    const isPrivileged = isTrustedExtensionSender(sender);

    // Content scripts in untrusted tabs may only read config and save their own tab report
    if (!isPrivileged && type !== 'GET_CONTENT_CONFIG' && type !== 'SAVE_CONTENT_REPORT') {
      sendResponse({ ok: false, error: 'Unauthorized sender.' });
      return;
    }

    if (type === 'TOOLKIT_CAPTURE_SCREENSHOT') {
      try {
        const requestedTabId = Number(message.tabId);
        const target = Number.isInteger(requestedTabId) && requestedTabId >= 0
          ? await chrome.tabs.get(requestedTabId)
          : (await chrome.tabs.query({ active: true, lastFocusedWindow: true }))[0];
        if (!target || !/^https?:\/\//i.test(target.url || '')) {
          throw new Error('Choose an open HTTP/HTTPS website first.');
        }
        let screenshot = null;
        const toolkitTabId = sender.tab && sender.tab.id;
        if (message.includeScreenshot) {
          // captureVisibleTab captures the active tab in a window, not an arbitrary tab.
          // Temporarily activate the selected site, capture it, then restore the toolkit tab.
          await chrome.tabs.update(target.id, { active: true });
          await new Promise(resolve => setTimeout(resolve, 180));
          try {
            screenshot = await chrome.tabs.captureVisibleTab(target.windowId, { format: 'png' });
          } finally {
            if (typeof toolkitTabId === 'number') {
              try { await chrome.tabs.update(toolkitTabId, { active: true }); } catch (_) {}
            }
          }
        }
        sendResponse({
          ok: true,
          tabId: target.id,
          url: target.url,
          title: target.title || '',
          screenshot
        });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || 'Screenshot capture failed.' });
      }
      return;
    }

    if (type === 'TOOLKIT_GET_COOKIES') {
      try {
        const site = new URL(String(message.origin || ''));
        if (!['http:', 'https:'].includes(site.protocol) || site.origin !== message.origin) {
          throw new Error('Invalid site origin.');
        }
        const pattern = site.origin + '/*';
        const granted = await chrome.permissions.contains({
          permissions: ['cookies'],
          origins: [pattern]
        });
        if (!granted) throw new Error('Grant cookies permission for this site first.');
        const cookies = await chrome.cookies.getAll({ domain: site.hostname });
        sendResponse({
          ok: true,
          cookies: cookies.map(cookie => ({
            name: cookie.name,
            domain: cookie.domain,
            path: cookie.path,
            secure: cookie.secure,
            httpOnly: cookie.httpOnly,
            sameSite: cookie.sameSite,
            session: cookie.session,
            expirationDate: cookie.expirationDate,
            storeId: cookie.storeId
          }))
        });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || 'Could not read site cookies.' });
      }
      return;
    }

    if (type === 'TOOLKIT_REMOVE_COOKIE' || type === 'TOOLKIT_CLEAR_COOKIES') {
      try {
        const site = new URL(String(message.origin || (message.cookie && message.cookie.origin) || ''));
        if (!['http:', 'https:'].includes(site.protocol)) throw new Error('Invalid site origin.');
        const granted = await chrome.permissions.contains({
          permissions: ['cookies'],
          origins: [site.origin + '/*']
        });
        if (!granted) throw new Error('Grant cookies permission for this site first.');
        const allCookies = await chrome.cookies.getAll({ domain: site.hostname });
        const requested = type === 'TOOLKIT_CLEAR_COOKIES'
          ? allCookies
          : allCookies.filter(cookie =>
              cookie.name === message.cookie?.name &&
              cookie.domain === message.cookie?.domain &&
              cookie.path === message.cookie?.path &&
              cookie.storeId === message.cookie?.storeId
            );
        let deleted = 0;
        for (const cookie of requested) {
          const domain = String(cookie.domain || site.hostname).replace(/^\./, '');
          const cookieUrl = (cookie.secure ? 'https://' : 'http://') + domain + (cookie.path || '/');
          const removed = await chrome.cookies.remove({
            url: cookieUrl,
            name: cookie.name,
            storeId: cookie.storeId
          });
          if (removed) deleted += 1;
        }
        sendResponse({ ok: true, deleted });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || 'Could not delete site cookies.' });
      }
      return;
    }

    if (type === 'TOOLKIT_CLEAR_HTTP_CACHE') {
      try {
        const target = await chrome.tabs.get(Number(message.tabId));
        const site = new URL(target.url || '');
        if (!['http:', 'https:'].includes(site.protocol)) throw new Error('Open a normal website first.');
        const granted = await chrome.permissions.contains({ permissions: ['browsingData'] });
        if (!granted) throw new Error('Grant the optional browsing data permission first.');
        await chrome.browsingData.removeCache({ origins: [site.origin] });
        sendResponse({ ok: true, origin: site.origin });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || 'Could not clear HTTP cache.' });
      }
      return;
    }

    if (type === 'GET_ADBLOCK_STATE') {
      const host = normalizeShieldHost(message.host || '');
      sendResponse({
        ok: true,
        enabled: cachedSettings.adBlockEnabled !== false,
        host,
        siteShieldEnabled: host ? !siteShieldExceptions.includes(host) : false,
        exceptionCount: siteShieldExceptions.length,
        rulesetId: ADBLOCK_RULESET_ID
      });
      return;
    }

    if (type === 'SET_ADBLOCK_ENABLED') {
      cachedSettings.adBlockEnabled = Boolean(message.enabled);
      await chrome.storage.local.set({ settings: cachedSettings });
      await syncAdBlockerState();
      sendResponse({ ok: true, enabled: cachedSettings.adBlockEnabled });
      return;
    }

    if (type === 'SET_SITE_SHIELD') {
      const host = normalizeShieldHost(message.host || '');
      if (!host) {
        sendResponse({ ok: false, error: 'Open a normal website before changing its Shields setting.' });
        return;
      }
      const enabled = Boolean(message.enabled);
      siteShieldExceptions = siteShieldExceptions.filter(item => item !== host);
      if (!enabled) {
        if (siteShieldExceptions.length >= MAX_SITE_SHIELD_EXCEPTIONS) {
          sendResponse({ ok: false, error: 'The per-site exception limit has been reached.' });
          return;
        }
        siteShieldExceptions.push(host);
      }
      await chrome.storage.local.set({ siteShieldExceptions });
      await syncAdBlockerState();
      sendResponse({ ok: true, host, siteShieldEnabled: enabled });
      return;
    }

    if (type === 'IMPORT_AD_FILTERS') {
      const parsed = parseCustomAdFilters(message.text);
      if (!parsed.ok) { sendResponse(parsed); return; }
      customAdDomains = parsed.domains;
      await chrome.storage.local.set({ customAdDomains });
      await syncAdBlockerState();
      sendResponse({ ok: true, imported: customAdDomains.length, domains: customAdDomains });
      return;
    }

    if (type === 'CLEAR_AD_FILTERS') {
      customAdDomains = [];
      await chrome.storage.local.remove('customAdDomains');
      await syncAdBlockerState();
      sendResponse({ ok: true, imported: 0 });
      return;
    }

    if (type === 'SAVE_HIDDEN_ELEMENT') {
      const host = normalizeShieldHost(message.host || '');
      const selector = String(message.selector || '').trim();
      if (!host || !selector || selector.length > 500 || /[<>]/.test(selector)) {
        sendResponse({ ok: false, error: 'Invalid website or CSS selector.' });
        return;
      }
      const stored = await chrome.storage.local.get('hiddenElementsByHost');
      const map = stored.hiddenElementsByHost || {};
      const list = Array.isArray(map[host]) ? map[host] : [];
      if (!list.includes(selector)) list.push(selector);
      map[host] = list.slice(-50);
      await chrome.storage.local.set({ hiddenElementsByHost: map });
      sendResponse({ ok: true, count: map[host].length });
      return;
    }

    if (type === 'CLEAR_HIDDEN_ELEMENTS') {
      const host = normalizeShieldHost(message.host || '');
      if (!host) { sendResponse({ ok: false, error: 'Open a normal website first.' }); return; }
      const stored = await chrome.storage.local.get('hiddenElementsByHost');
      const map = stored.hiddenElementsByHost || {};
      delete map[host];
      await chrome.storage.local.set({ hiddenElementsByHost: map });
      sendResponse({ ok: true });
      return;
    }

    if (type === 'GET_STATE') {
      const threat = getEffectiveThreatList();
      sendResponse({
        ok: true,
        settings: cachedSettings,
        stats: cachedStats,
        allowlist: userAllowlist,
        trustedSources: (cachedTrustedData && cachedTrustedData.trustedSources) || [],
        threatListMeta: {
          name: (cachedThreatList && cachedThreatList.listName) || 'Offline Threat List',
          updatedAt: (cachedThreatList && cachedThreatList.updatedAt) || '',
          bundledDomains: ((cachedThreatList && cachedThreatList.maliciousDomains) || []).length,
          customDomains: (customThreatList.domains || []).length,
          totalDomains: (threat.maliciousDomains || []).length,
          patterns: (threat.maliciousUrlPatterns || []).length,
          hashPrefixes: (threat.knownBadHashPrefixes || []).length
        }
      });
      return;
    }

    if (type === 'GET_CONTENT_CONFIG') {
      sendResponse({
        ok: true,
        settings: cachedSettings,
        threatList: getEffectiveThreatList(),
        trustedData: cachedTrustedData,
        allowlist: userAllowlist
      });
      return;
    }

    if (type === 'SAVE_CONTENT_REPORT') {
      const tabId = sender.tab ? sender.tab.id : message.tabId;
      const report = message.report;
      if (typeof tabId === 'number' && report) {
        const prevCount = (tabReports[tabId] && tabReports[tabId].clickFixBlocked) || 0;
        const nextCount = Number(report.clickFixBlocked) || 0;
        if (nextCount > prevCount) {
          const delta = nextCount - prevCount;
          cachedStats.clickFixBlocked += delta;
          cachedStats.threatsBlocked += delta;
          persistStats();
        }
        tabReports[tabId] = { ...report, updatedAt: Date.now() };
        await persistTabReports();
        updateTabBadge(tabId, tabReports[tabId]);
      }
      sendResponse({ ok: true });
      return;
    }

    if (type === 'GET_TAB_REPORT') {
      let targetTabId = message.tabId;
      let targetUrl = '';
      if (typeof targetTabId !== 'number') {
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        if (tabs[0]) {
          targetTabId = tabs[0].id;
          targetUrl = tabs[0].url || '';
        }
      }
      let report = tabReports[targetTabId] || null;
      if (!report && targetUrl && (targetUrl.startsWith('http://') || targetUrl.startsWith('https://'))) {
        const urlAnalysis = SafeLinkAnalyzer.analyzeUrl(targetUrl, {
          threatList: getEffectiveThreatList(),
          trustedData: cachedTrustedData
        });
        report = {
          url: targetUrl,
          host: urlAnalysis.host,
          score: urlAnalysis.score,
          severity: urlAnalysis.severity,
          severityLabel: urlAnalysis.severityLabel,
          reasons: urlAnalysis.reasons,
          isTrusted: urlAnalysis.isTrusted,
          domStats: { fakeButtons: 0, hiddenOverlays: 0, shorteners: 0, disguisedLinks: 0 },
          clickFixBlocked: 0,
          updatedAt: Date.now()
        };
      }
      sendResponse({ ok: true, tabId: targetTabId, url: targetUrl, report });
      return;
    }


    if (type === 'GET_PUBLIC_IP') {
      try {
        const ip = await fetchPublicIpAddress();
        sendResponse({ ok: true, ip });
      } catch (err) {
        sendResponse({ ok: false, error: err.message || 'Public IP lookup failed.' });
      }
      return;
    }

    if (type === 'REMOTE_URL_REPUTATION') {
      try {
        const rawUrl = String(message.url || '').trim();
        const parsed = new URL(rawUrl);
        if (!['http:', 'https:'].includes(parsed.protocol) || rawUrl.length > 4096) {
          throw new Error('Only valid HTTP and HTTPS URLs can be checked.');
        }
        const result = await callSecurityApi('/api/url-check', { url: parsed.href });
        sendResponse({ ok: true, result });
      } catch (err) {
        sendResponse({ ok: false, error: err.message || 'Online URL check failed.' });
      }
      return;
    }

    if (type === 'REMOTE_IP_REPUTATION') {
      try {
        const ip = String(message.ip || '').trim();
        if (!ip || ip.length > 64 || !/^[0-9a-fA-F:.]+$/.test(ip)) {
          throw new Error('Enter a valid IP address.');
        }
        const result = await callSecurityApi('/api/ip-check', { ip });
        sendResponse({ ok: true, result });
      } catch (err) {
        sendResponse({ ok: false, error: err.message || 'IP reputation check failed.' });
      }
      return;
    }

    if (type === 'ANALYZE_URL') {
      cachedStats.linksChecked += 1;
      persistStats();
      const result = SafeLinkAnalyzer.analyzeUrl(message.url || '', {
        threatList: getEffectiveThreatList(),
        trustedData: cachedTrustedData,
        domainIndex: cachedDomainIndex
      });
      sendResponse({ ok: true, result });
      return;
    }

    if (type === 'ANALYZE_FILENAME') {
      const result = SafeLinkAnalyzer.analyzeFilename(message.filename || '');
      sendResponse({ ok: true, result });
      return;
    }

    if (type === 'HASH_PREFIX_CHECK') {
      const result = await performDeepPrefixScan(message.prefix || '');
      sendResponse({ ok: true, result });
      return;
    }

    if (type === 'UPDATE_SETTINGS') {
      const patch = { ...(message.settings || {}) };
      if (Object.prototype.hasOwnProperty.call(patch, 'securityApiEndpoint')) {
        const rawEndpoint = String(patch.securityApiEndpoint || '').trim();
        if (rawEndpoint) {
          let parsedEndpoint;
          try { parsedEndpoint = new URL(rawEndpoint); } catch (_) {
            sendResponse({ ok: false, error: 'Enter a valid security API origin.' });
            return;
          }
          const localHttp = parsedEndpoint.protocol === 'http:' &&
            (parsedEndpoint.hostname === 'localhost' || parsedEndpoint.hostname === '127.0.0.1');
          if ((parsedEndpoint.protocol !== 'https:' && !localHttp) ||
              parsedEndpoint.username || parsedEndpoint.password ||
              (parsedEndpoint.pathname !== '/' && parsedEndpoint.pathname !== '') ||
              parsedEndpoint.search || parsedEndpoint.hash) {
            sendResponse({ ok: false, error: 'Use an HTTPS API origin (HTTP is allowed only for localhost development).' });
            return;
          }
          patch.securityApiEndpoint = parsedEndpoint.origin;
        } else {
          patch.securityApiEndpoint = '';
          patch.remoteThreatChecksOptIn = false;
        }
      }
      if (patch.remoteThreatChecksOptIn === true &&
          !(patch.securityApiEndpoint || cachedSettings.securityApiEndpoint)) {
        sendResponse({ ok: false, error: 'Configure a security API endpoint before enabling online checks.' });
        return;
      }
      cachedSettings = { ...cachedSettings, ...patch };
      rebuildDomainIndex();
      await chrome.storage.local.set({ settings: cachedSettings });
      await syncAdBlockerState();
      sendResponse({ ok: true, settings: cachedSettings });
      return;
    }

    if (type === 'ADD_ALLOWLIST') {
      const host = SafeLinkAnalyzer.normalizeHost(message.host || '');
      if (host && !userAllowlist.includes(host)) {
        userAllowlist.push(host);
        await chrome.storage.local.set({ userAllowlist });
      }
      sendResponse({ ok: true, allowlist: userAllowlist });
      return;
    }

    if (type === 'REMOVE_ALLOWLIST') {
      const host = SafeLinkAnalyzer.normalizeHost(message.host || '');
      userAllowlist = userAllowlist.filter((d) => d !== host);
      await chrome.storage.local.set({ userAllowlist });
      sendResponse({ ok: true, allowlist: userAllowlist });
      return;
    }

    if (type === 'IMPORT_THREAT_LIST') {
      try {
        const parsed = SafeLinkAnalyzer.parseUrlhausImport(message.rawText || '');
        const existingDoms = new Set((customThreatList.domains || []).map((d) => (typeof d === 'string' ? d : (d.domain || '')).toLowerCase()));
        let addedDomains = 0;
        let capped = false;
        for (const d of parsed.domains) {
          if (customThreatList.domains.length >= MAX_CUSTOM_DOMAINS) {
            capped = true;
            break;
          }
          const domKey = SafeLinkAnalyzer.normalizeHost(typeof d === 'string' ? d : d.domain);
          if (domKey && !existingDoms.has(domKey)) {
            // Store compact string entries for large imports to stay well inside chrome.storage.local quota
            customThreatList.domains.push(domKey);
            existingDoms.add(domKey);
            addedDomains += 1;
          }
        }
        const existingPats = new Set((customThreatList.patterns || []).map((p) => (typeof p === 'string' ? p : (p.pattern || '')).toLowerCase()));
        let addedPatterns = 0;
        for (const p of parsed.patterns) {
          const patKey = String(typeof p === 'string' ? p : (p.pattern || '')).toLowerCase();
          if (patKey && !existingPats.has(patKey)) {
            customThreatList.patterns.push(p);
            existingPats.add(patKey);
            addedPatterns += 1;
          }
        }
        rebuildDomainIndex();
        await chrome.storage.local.set({ customThreatList });
        sendResponse({ ok: true, addedDomains, addedPatterns, capped, totalCustom: customThreatList.domains.length });
      } catch (err) {
        sendResponse({ ok: false, error: err.message });
      }
      return;
    }

    if (type === 'CLEAR_CUSTOM_LIST') {
      customThreatList = { domains: [], patterns: [] };
      rebuildDomainIndex();
      await chrome.storage.local.set({ customThreatList });
      sendResponse({ ok: true });
      return;
    }

    if (type === 'GET_RECENT_WARNINGS') {
      const list = Object.values(downloadWarnings)
        .sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0))
        .slice(0, 20);
      sendResponse({ ok: true, warnings: list });
      return;
    }

    if (type === 'GET_WARNING') {
      const warning = downloadWarnings[message.id] || null;
      sendResponse({
        ok: true,
        warning,
        trustedSources: (cachedTrustedData && cachedTrustedData.trustedSources) || []
      });
      return;
    }

    if (type === 'SIMULATE_DOWNLOAD_WARNING') {
      const payload = message.item || {};
      const analysis = evaluateDownloadSync(payload);
      const id = `demo-${Date.now()}`;
      const warning = {
        id,
        downloadId: null,
        isDemo: true,
        status: 'paused',
        timestamp: Date.now(),
        analysis,
        sourceEvent: 'test-lab-simulation'
      };
      downloadWarnings[id] = warning;
      cachedStats.downloadsInspected += 1;
      if (analysis.score >= 45) cachedStats.threatsBlocked += 1;
      await Promise.all([persistWarnings(), persistStats()]);
      if (message.openPage !== false) {
        openWarningPage(id);
      }
      sendResponse({ ok: true, id, warning });
      return;
    }

    if (type === 'WARNING_ACTION') {
      const warning = downloadWarnings[message.id];
      if (!warning) {
        sendResponse({ ok: false, error: 'Warning record not found.' });
        return;
      }
      const action = message.action;
      if (action === 'cancel') {
        if (!warning.isDemo && typeof warning.downloadId === 'number') {
          try { await chrome.downloads.cancel(warning.downloadId); } catch (_) {}
          try { await chrome.downloads.removeFile(warning.downloadId); } catch (_) {}
          try { await chrome.downloads.erase({ id: warning.downloadId }); } catch (_) {}
        }
        warning.status = 'cancelled';
        await persistWarnings();
        sendResponse({ ok: true, status: 'cancelled' });
        return;
      }
      if (action === 'resume') {
        if (!warning.isDemo && typeof warning.downloadId === 'number') {
          allowedDownloadIds.add(warning.downloadId);
          try { await chrome.downloads.resume(warning.downloadId); } catch (_) {}
        }
        warning.status = 'resumed';
        await persistWarnings();
        sendResponse({ ok: true, status: 'resumed' });
        return;
      }
      sendResponse({ ok: false, error: 'Unknown action.' });
      return;
    }

    if (type === 'CLEAR_HISTORY') {
      downloadWarnings = {};
      cachedStats = { ...DEFAULT_STATS };
      await Promise.all([persistWarnings(), persistStats()]);
      sendResponse({ ok: true });
      return;
    }

    if (type === 'OPEN_PAGE') {
      const pagePath = message.path;
      const allowedPaths = ['demo/test-lab.html', 'src/warning/warning.html', 'src/toolkit/toolkit.html'];
      if (allowedPaths.some((p) => (pagePath || '').startsWith(p))) {
        chrome.tabs.create({ url: chrome.runtime.getURL(pagePath), active: true });
        sendResponse({ ok: true });
      } else {
        sendResponse({ ok: false, error: 'Disallowed page path.' });
      }
      return;
    }

    sendResponse({ ok: false, error: 'Unsupported message type.' });
  })();
  return true;
});
