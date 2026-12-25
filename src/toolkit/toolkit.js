(() => {
  'use strict';

  const $ = id => document.getElementById(id);
  let activeTab = null;
  let overlayDataUrl = '';
  let activeCookies = [];

  function message(target, payload) {
    return new Promise((resolve, reject) => {
      target(payload, response => {
        const err = chrome.runtime.lastError;
        if (err) reject(new Error(err.message));
        else resolve(response || {});
      });
    });
  }

  async function sendWorker(payload) {
    return message(chrome.runtime.sendMessage.bind(chrome.runtime), payload);
  }

  async function sendPage(payload) {
    if (!activeTab || typeof activeTab.id !== 'number') throw new Error('No active page tab is selected.');
    return message((msg, cb) => chrome.tabs.sendMessage(activeTab.id, msg, cb), payload);
  }

  async function refreshContext() {
    const requestedId = Number(new URLSearchParams(location.search).get('tabId'));
    if (Number.isInteger(requestedId) && requestedId >= 0) {
      try { activeTab = await chrome.tabs.get(requestedId); }
      catch (_) { activeTab = null; }
    }
    if (!activeTab || !/^https?:\/\//i.test(activeTab.url || '')) {
      const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      activeTab = tabs.find(tab => /^https?:\/\//i.test(tab.url || '')) || null;
    }
    const chip = $('activeSite');
    if (!activeTab || !/^https?:\/\//i.test(activeTab.url || '')) {
      chip.textContent = 'Open an HTTP/HTTPS website to use page tools';
      return false;
    }
    chip.textContent = activeTab.title || new URL(activeTab.url).hostname;
    chip.title = activeTab.url;
    // Console diagnostics are collected only on the tab the toolkit is testing, from this point on.
    try { await chrome.scripting.executeScript({ target: { tabId: activeTab.id }, world: 'MAIN', files: ['src/content/diagnostics-main.js'] }); }
    catch (_) { /* restricted page: the other tools still work */ }
    return true;
  }

  function setStatus(id, text, kind) {
    const el = $(id);
    if (!el) return;
    el.textContent = text || '';
    el.dataset.kind = kind || 'info';
  }

  document.querySelectorAll('.nav-item').forEach(button => {
    button.addEventListener('click', () => {
      document.querySelectorAll('.nav-item').forEach(x => x.classList.toggle('active', x === button));
      document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active', panel.id === 'panel-' + button.dataset.panel));
    });
  });

  $('refreshContext').addEventListener('click', () => refreshContext());

  function redactSensitiveUrl(value) {
    try {
      const url = new URL(value);
      const sensitive = /(token|secret|password|passwd|auth|session|signature|api[_-]?key|access[_-]?key|client[_-]?secret|jwt|code)/i;
      for (const key of Array.from(url.searchParams.keys())) {
        if (sensitive.test(key)) url.searchParams.set(key, '[REDACTED]');
      }
      return url.href;
    } catch (_) {
      return String(value || '').slice(0, 2000);
    }
  }

  function downloadText(filename, text, mime) {
    const blob = new Blob([text], { type: mime || 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  }

  function downloadDataUrl(filename, dataUrl) {
    const a = document.createElement('a');
    a.href = dataUrl;
    a.download = filename;
    a.click();
  }

  $('captureBug').addEventListener('click', async () => {
    try {
      await refreshContext();
      if (!activeTab) throw new Error('Open a website first.');
      setStatus('bugStatus', 'Capturing report…');
      const includeScreenshot = $('includeScreenshot').checked;
      const includeDiagnostics = $('includeDiagnostics').checked;
      const capture = await sendWorker({
        type: 'TOOLKIT_CAPTURE_SCREENSHOT',
        tabId: activeTab.id,
        includeScreenshot
      });
      if (!capture.ok) throw new Error(capture.error || 'Could not capture the active tab.');
      let pageSnapshot = {};
      try {
        const response = await sendPage({ type: 'QA_GET_DIAGNOSTICS' });
        pageSnapshot = response.diagnostics || {};
      } catch (error) {
        pageSnapshot = { unavailable: error.message };
      }
      if (pageSnapshot.page && pageSnapshot.page.url) pageSnapshot.page.url = redactSensitiveUrl(pageSnapshot.page.url);
      const diagnostics = includeDiagnostics ? pageSnapshot : {};
      const report = {
        product: 'SafeLink Guardian Testing Toolkit',
        reportVersion: 1,
        capturedAt: new Date().toISOString(),
        description: $('bugDescription').value.trim(),
        page: {
          url: redactSensitiveUrl(capture.url),
          title: capture.title,
          browserUserAgent: navigator.userAgent,
          language: navigator.language,
          timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
          screen: { width: screen.width, height: screen.height, pixelRatio: devicePixelRatio },
          viewport: { width: capture.viewport?.width || null, height: capture.viewport?.height || null }
        },
        diagnostics
      };
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      downloadText('safelink-bug-report-' + stamp + '.json', JSON.stringify(report, null, 2), 'application/json');
      if (includeScreenshot && capture.screenshot) {
        downloadDataUrl('safelink-bug-screenshot-' + stamp + '.png', capture.screenshot);
      }
      setStatus('bugStatus', 'Report exported. Review the JSON and screenshot before sharing them.', 'success');
    } catch (error) {
      setStatus('bugStatus', 'Capture failed: ' + error.message, 'error');
    }
  });

  async function openResponsiveWindow(width, height) {
    await refreshContext();
    if (!activeTab) throw new Error('Open a website first.');
    const win = await chrome.windows.create({
      url: activeTab.url,
      type: 'popup',
      width: Math.min(3840, Math.max(320, Math.round(width))),
      height: Math.min(2160, Math.max(320, Math.round(height))),
      focused: true
    });
    setStatus('responsiveStatus', 'Opened test window. Requested outer size: ' + width + ' × ' + height + '. Check window.innerWidth and window.innerHeight for the actual CSS viewport.', 'success');
    return win;
  }

  document.querySelectorAll('.device').forEach(button => {
    button.addEventListener('click', () => openResponsiveWindow(Number(button.dataset.width), Number(button.dataset.height)).catch(error => setStatus('responsiveStatus', error.message, 'error')));
  });

  $('openCustomSize').addEventListener('click', () => {
    const width = Number($('customWidth').value);
    const height = Number($('customHeight').value);
    if (!Number.isInteger(width) || !Number.isInteger(height) || width < 320 || width > 3840 || height < 320 || height > 2160) {
      setStatus('responsiveStatus', 'Enter a width of 320–3840 and height of 320–2160.', 'error');
      return;
    }
    openResponsiveWindow(width, height).catch(error => setStatus('responsiveStatus', error.message, 'error'));
  });

  function renderSummary(container, values) {
    container.replaceChildren();
    values.forEach(([value, label]) => {
      const card = document.createElement('div');
      card.className = 'summary';
      const strong = document.createElement('strong');
      strong.textContent = String(value);
      const span = document.createElement('span');
      span.textContent = label;
      card.append(strong, span);
      container.append(card);
    });
  }

  function renderIssues(issues) {
    const root = $('a11yResults');
    root.replaceChildren();
    if (!issues.length) {
      const p = document.createElement('p');
      p.className = 'hint';
      p.textContent = 'No issues were found by these quick checks. This is not proof of WCAG conformance.';
      root.append(p);
      return;
    }
    issues.forEach(issue => {
      const item = document.createElement('article');
      item.className = 'issue ' + (issue.severity === 'error' ? 'error' : '');
      const heading = document.createElement('strong');
      heading.textContent = '[' + issue.severity.toUpperCase() + '] ' + issue.title;
      const detail = document.createElement('p');
      detail.textContent = issue.detail + (issue.selector ? ' · ' + issue.selector : '');
      item.append(heading, detail);
      root.append(item);
    });
  }

  $('runA11y').addEventListener('click', async () => {
    try {
      await refreshContext();
      const result = await sendPage({ type: 'QA_SCAN_ACCESSIBILITY' });
      if (!result.ok) throw new Error(result.error || 'Scan failed.');
      const issues = result.issues || [];
      renderSummary($('a11ySummary'), [
        [issues.filter(x => x.severity === 'error').length, 'Potential barriers'],
        [issues.filter(x => x.severity !== 'error').length, 'Advisories'],
        [result.elementsChecked || 0, 'Elements inspected']
      ]);
      renderIssues(issues);
    } catch (error) {
      setStatus('a11ySummary', error.message, 'error');
    }
  });

  $('auditLinks').addEventListener('click', async () => {
    const root = $('linkAuditResults');
    root.textContent = 'Checking up to 100 unique links…';
    try {
      await refreshContext();
      const result = await sendPage({ type: 'QA_LINK_AUDIT' });
      if (!result.ok) throw new Error(result.error || 'Link audit failed.');
      root.replaceChildren();
      const summary = document.createElement('p');
      const broken = (result.entries || []).filter(x => x.status === 'broken').length;
      const advisory = (result.entries || []).filter(x => x.structuralIssues?.length).length;
      summary.className = 'hint';
      summary.textContent = result.total + ' links · ' + result.sameOriginChecked +
        ' same-origin checked · ' + result.externalNotChecked + ' external not checked · ' +
        broken + ' HTTP failures · ' + advisory + ' structural advisories.';
      root.append(summary);
      (result.entries || []).forEach(entry => {
        const card = document.createElement('article');
        card.className = 'issue ' + (entry.status === 'broken' || entry.structuralIssues?.length ? 'error' : '');
        const heading = document.createElement('strong');
        heading.textContent = (entry.status || 'unknown').toUpperCase() +
          (entry.httpStatus ? ' · HTTP ' + entry.httpStatus : '') +
          ' · ' + (entry.label || '(unlabelled link)');
        const detail = document.createElement('p');
        detail.textContent = entry.url + ' — ' + entry.note +
          (entry.structuralIssues?.length ? ' · ' + entry.structuralIssues.join(' ') : '');
        card.append(heading, detail);
        root.append(card);
      });
    } catch (error) {
      root.textContent = 'Link audit failed: ' + error.message;
    }
  });

  $('generateChecklist').addEventListener('click', async () => {
    try {
      await refreshContext();
      const result = await sendPage({ type: 'QA_GENERATE_CHECKLIST' });
      const root = $('checklistResults');
      root.replaceChildren();
      const title = document.createElement('h2');
      title.textContent = 'Generated smoke-test checklist (' + (result.cases || []).length + ')';
      root.append(title);
      (result.cases || []).forEach((entry, index) => {
        const label = document.createElement('label');
        label.className = 'data-row';
        const check = document.createElement('input');
        check.type = 'checkbox';
        const text = document.createElement('span');
        text.textContent = (index + 1) + '. ' + entry;
        label.append(check, text);
        root.append(label);
      });
      if (!(result.cases || []).length) root.textContent = 'No visible forms or interactive controls were found.';
    } catch (error) {
      setStatus('checklistResults', error.message, 'error');
    }
  });

  async function showFormSummary() {
    await refreshContext();
    const result = await sendPage({ type: 'QA_INSPECT_FORMS' });
    renderSummary($('formSummary'), [
      [result.forms || 0, 'Forms'],
      [result.fields || 0, 'Eligible fields'],
      [Object.keys(result.types || {}).length, 'Field types']
    ]);
    $('formFieldResults').replaceChildren();
    (result.fieldLabels || []).forEach(field => {
      const row = document.createElement('div');
      row.className = 'data-row';
      row.textContent = field.label + ' · ' + field.type + (field.required ? ' · required' : '');
      $('formFieldResults').append(row);
    });
  }
  $('inspectForms').addEventListener('click', () => {
    showFormSummary().catch(error => setStatus('formStatus', error.message, 'error'));
  });
  $('fillTestData').addEventListener('click', async () => {
    if (!confirm('Fill visible, non-sensitive form fields with synthetic test data? The form will NOT be submitted.')) return;
    try {
      await refreshContext();
      const result = await sendPage({
        type: 'QA_FILL_TEST_DATA',
        profile: $('formProfile').value
      });
      setStatus('formStatus', result.updated + ' fields filled with synthetic ' + result.profile +
        ' data. No form was submitted. Review values before using the page.', 'success');
      await showFormSummary();
    } catch (error) {
      setStatus('formStatus', error.message, 'error');
    }
  });

  $('overlayFile').addEventListener('change', async event => {
    const file = event.target.files?.[0];
    if (!file) return;
    if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
      setStatus('overlayStatus', 'Choose a PNG, JPEG or WebP image.', 'error');
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      setStatus('overlayStatus', 'Image exceeds the 5 MB limit.', 'error');
      return;
    }
    overlayDataUrl = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.onerror = () => reject(new Error('Could not read image.'));
      reader.readAsDataURL(file);
    });
    $('applyOverlay').disabled = false;
    setStatus('overlayStatus', 'Reference image loaded locally: ' + file.name, 'success');
  });

  $('overlayOpacity').addEventListener('input', () => {
    $('opacityValue').textContent = $('overlayOpacity').value + '%';
  });

  $('applyOverlay').addEventListener('click', async () => {
    try {
      await refreshContext();
      if (!overlayDataUrl) throw new Error('Choose an image first.');
      const result = await sendPage({
        type: 'QA_VISUAL_OVERLAY_SET',
        dataUrl: overlayDataUrl,
        opacity: Number($('overlayOpacity').value) / 100
      });
      if (!result.ok) throw new Error(result.error || 'Could not show overlay.');
      setStatus('overlayStatus', 'Overlay is visible on the active page. Scroll and compare the design.', 'success');
    } catch (error) {
      setStatus('overlayStatus', error.message, 'error');
    }
  });

  $('removeOverlay').addEventListener('click', async () => {
    try {
      await refreshContext();
      await sendPage({ type: 'QA_VISUAL_OVERLAY_CLEAR' });
      setStatus('overlayStatus', 'Overlay removed.', 'success');
    } catch (error) {
      setStatus('overlayStatus', error.message, 'error');
    }
  });

  function requestSitePermissions() {
    if (!activeTab?.url) return Promise.reject(new Error('Open a website first.'));
    const site = new URL(activeTab.url);
    if (!['http:', 'https:'].includes(site.protocol)) return Promise.reject(new Error('This tool works only on HTTP/HTTPS sites.'));
    const pattern = site.origin + '/*';
    // Request directly in the user click handler so Chrome can attribute the prompt to a gesture.
    return new Promise((resolve, reject) => {
      chrome.permissions.request({ permissions: ['cookies'], origins: [pattern] }, granted => {
        if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message));
        if (!granted) return reject(new Error('Cookie permission was not granted.'));
        resolve(site);
      });
    });
  }

  function renderCookies(cookies) {
    const root = $('cookieResults');
    root.replaceChildren();
    activeCookies = cookies;
    if (!cookies.length) {
      root.textContent = 'No cookies were returned for this site.';
      return;
    }
    cookies.forEach((cookie, index) => {
      const row = document.createElement('div');
      row.className = 'data-row';
      const info = document.createElement('div');
      const name = document.createElement('strong');
      name.textContent = cookie.name;
      const meta = document.createElement('p');
      meta.textContent = cookie.domain + cookie.path + ' · ' +
        (cookie.secure ? 'Secure' : 'Not Secure') + ' · ' +
        (cookie.httpOnly ? 'HttpOnly' : 'JavaScript-readable') + ' · ' +
        (cookie.session ? 'Session' : 'Persistent');
      info.append(name, meta);
      const remove = document.createElement('button');
      remove.className = 'btn btn-outline';
      remove.textContent = 'Delete';
      remove.addEventListener('click', async () => {
        const result = await sendWorker({ type: 'TOOLKIT_REMOVE_COOKIE', origin: new URL(activeTab.url).origin, cookie });
        if (result.ok) {
          setStatus('cacheStatus', 'Cookie deleted: ' + cookie.name, 'success');
          $('loadCookies').click();
        } else setStatus('cacheStatus', result.error || 'Could not delete cookie.', 'error');
      });
      row.append(info, remove);
      root.append(row);
    });
  }

  $('loadCookies').addEventListener('click', async () => {
    try {
      const site = await requestSitePermissions();
      const result = await sendWorker({ type: 'TOOLKIT_GET_COOKIES', origin: site.origin });
      if (!result.ok) throw new Error(result.error || 'Could not load cookies.');
      renderCookies(result.cookies || []);
    } catch (error) {
      $('cookieResults').textContent = error.message;
    }
  });

  $('clearCookies').addEventListener('click', async () => {
    if (!confirm('Delete all cookies for the current site? This may sign you out.')) return;
    try {
      const site = await requestSitePermissions();
      const result = await sendWorker({ type: 'TOOLKIT_CLEAR_COOKIES', origin: site.origin });
      if (!result.ok) throw new Error(result.error || 'Could not clear cookies.');
      renderCookies([]);
      setStatus('cacheStatus', 'Deleted ' + result.deleted + ' cookie(s) for ' + site.host, 'success');
    } catch (error) {
      setStatus('cacheStatus', error.message, 'error');
    }
  });

  $('clearCacheStorage').addEventListener('click', async () => {
    if (!confirm('Clear Cache Storage for the current website? Offline app data may be removed.')) return;
    try {
      await refreshContext();
      const result = await sendPage({ type: 'QA_CLEAR_CACHE_STORAGE' });
      setStatus('cacheStatus', 'Deleted ' + (result.deleted || 0) + ' Cache Storage bucket(s).', 'success');
    } catch (error) {
      setStatus('cacheStatus', error.message, 'error');
    }
  });

  $('clearHttpCache').addEventListener('click', async () => {
    if (!activeTab?.id) { setStatus('cacheStatus', 'Open a website first.', 'error'); return; }
    if (!confirm('Clear the browser HTTP cache for the current site?')) return;
    try {
      const permissionPromise = new Promise((resolve, reject) => {
        chrome.permissions.request({ permissions: ['browsingData'] }, granted => {
          if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
          else resolve(granted);
        });
      });
      const granted = await permissionPromise;
      if (!granted) throw new Error('Browsing data permission was not granted.');
      const result = await sendWorker({ type: 'TOOLKIT_CLEAR_HTTP_CACHE', tabId: activeTab.id });
      if (!result.ok) throw new Error(result.error || 'Could not clear HTTP cache.');
      setStatus('cacheStatus', 'HTTP cache cleared for ' + result.origin + '.', 'success');
    } catch (error) {
      setStatus('cacheStatus', error.message, 'error');
    }
  });

  function parseJsonInput() {
    return JSON.parse($('jsonInput').value);
  }

  $('formatJson').addEventListener('click', () => {
    try {
      $('jsonOutput').value = JSON.stringify(parseJsonInput(), null, 2);
      setStatus('jsonStatus', 'Valid JSON. Formatted successfully.', 'success');
    } catch (error) {
      setStatus('jsonStatus', 'Invalid JSON: ' + error.message, 'error');
    }
  });
  $('minifyJson').addEventListener('click', () => {
    try {
      $('jsonOutput').value = JSON.stringify(parseJsonInput());
      setStatus('jsonStatus', 'Valid JSON. Minified successfully.', 'success');
    } catch (error) {
      setStatus('jsonStatus', 'Invalid JSON: ' + error.message, 'error');
    }
  });
  $('validateJson').addEventListener('click', () => {
    try {
      parseJsonInput();
      $('jsonOutput').value = 'Valid JSON';
      setStatus('jsonStatus', 'JSON validation passed.', 'success');
    } catch (error) {
      setStatus('jsonStatus', 'Invalid JSON: ' + error.message, 'error');
    }
  });
  $('copyJson').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('jsonOutput').value);
      setStatus('jsonStatus', 'Output copied to clipboard.', 'success');
    } catch (error) {
      setStatus('jsonStatus', 'Copy failed: ' + error.message, 'error');
    }
  });

  $('sendApiRequest').addEventListener('click', async () => {
    const method = $('apiMethod').value;
    let url;
    let headers;
    try {
      url = new URL($('apiUrl').value.trim());
      if (!['http:', 'https:'].includes(url.protocol)) throw new Error('Only HTTP and HTTPS URLs are allowed.');
      headers = JSON.parse($('apiHeaders').value || '{}');
      if (!headers || Array.isArray(headers) || typeof headers !== 'object') throw new Error('Headers must be a JSON object.');
      for (const [key, value] of Object.entries(headers)) {
        if (typeof value !== 'string') throw new Error('Header values must be strings.');
      }
    } catch (error) {
      setStatus('apiStatus', error.message, 'error');
      return;
    }
    const body = $('apiBody').value;
    if (['GET', 'HEAD'].includes(method) && body.trim()) {
      setStatus('apiStatus', method + ' requests cannot include this request body.', 'error');
      return;
    }
    setStatus('apiStatus', 'Requesting host access…');
    $('apiResponse').textContent = '';
    const started = performance.now();
    try {
      const granted = await new Promise((resolve, reject) => {
        chrome.permissions.request({ origins: [url.origin + '/*'] }, value => {
          if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
          else resolve(value);
        });
      });
      if (!granted) throw new Error('Host permission was not granted.');
      setStatus('apiStatus', 'Sending request…');
      const response = await fetch(url.href, {
        method,
        headers,
        body: ['GET', 'HEAD'].includes(method) ? undefined : body || undefined,
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'follow',
        signal: AbortSignal.timeout(20000)
      });
      const text = await response.text();
      const elapsed = Math.round(performance.now() - started);
      const responseHeaders = {};
      response.headers.forEach((value, key) => responseHeaders[key] = value);
      $('apiResponse').textContent = JSON.stringify({
        status: response.status,
        statusText: response.statusText,
        finalUrl: response.url,
        redirected: response.redirected,
        elapsedMs: elapsed,
        headers: responseHeaders,
        body: text.slice(0, 200000)
      }, null, 2);
      setStatus('apiStatus', response.status + ' ' + response.statusText + ' · ' + elapsed + ' ms', response.ok ? 'success' : 'error');
    } catch (error) {
      setStatus('apiStatus', 'Request failed. The API may block extension-origin CORS, the network may be unavailable, or the request may have timed out. ' + error.message, 'error');
    }
  });

  $('openSecurityDashboard').addEventListener('click', () => {
    chrome.tabs.create({ url: chrome.runtime.getURL('src/popup/popup.html') });
  });

  refreshContext().catch(() => {});
})();