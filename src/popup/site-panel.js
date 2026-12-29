/* Popup "Site" tab: quick per-site controls. Page-derived text is set with textContent only. */
(function () {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const send = (m) => chrome.runtime.sendMessage(m).catch(() => ({ ok: false }));
  let host = '';
  async function refresh() {
    const r = await send({ type: 'GS_GET_SITE' });
    if (!r || !r.ok || !r.supported) { $('siteHost').textContent = 'This site'; $('siteStats').textContent = 'Open a normal web page to see its controls.'; $('siteControls').hidden = true; return; }
    host = r.host;
    $('siteHost').textContent = r.host;
    $('siteStats').textContent = r.blocked + ' blocked · ' + r.thirdParties + ' third-party hosts · ' + r.hidden + ' hidden elements';
    $('siteControls').hidden = false;
    $('sitePause').checked = r.paused;
    $('siteMode').value = r.noscript.mode === 'custom' ? 'default' : r.noscript.mode;
    const ul = $('siteList'); while (ul.firstChild) ul.removeChild(ul.firstChild);
    for (const d of r.domains.filter((x) => x.third).slice(0, 12)) {
      const li = document.createElement('li');
      li.textContent = d.host + (d.blocked ? ' — ' + d.blocked + ' blocked' : '') + (d.badger && d.badger !== 'allow' ? ' (' + d.badger + ')' : '');
      ul.appendChild(li);
    }
  }
  document.querySelector('[data-tab="shield"]').addEventListener('click', refresh);
  refresh();
  $('sitePause').addEventListener('change', async () => { await send({ type: 'GS_SET_PAUSED', host, paused: $('sitePause').checked }); $('siteMsg').textContent = 'Reload the page to see the change.'; });
  $('siteMode').addEventListener('change', async () => { await send({ type: 'GS_SET_NOSCRIPT', host, mode: $('siteMode').value }); $('siteMsg').textContent = 'Reload the page to apply.'; });
  $('openSuite').addEventListener('click', () => { chrome.tabs.create({ url: chrome.runtime.getURL('src/suite/suite.html') }); window.close(); });
})();
