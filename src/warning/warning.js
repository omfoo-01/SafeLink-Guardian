/* SafeLink Guardian v2 — Warning Page Controller */
(function () {
  'use strict';

  const params = new URLSearchParams(window.location.search);
  const warningId = params.get('id') || '';

  const els = {
    card: document.getElementById('warningCard'),
    demoBanner: document.getElementById('demoBanner'),
    ringArc: document.getElementById('ringArc'),
    scoreValue: document.getElementById('scoreValue'),
    severityBadge: document.getElementById('severityBadge'),
    headline: document.getElementById('headline'),
    subhead: document.getElementById('subhead'),
    statusPill: document.getElementById('statusPill'),
    targetFilename: document.getElementById('targetFilename'),
    sourceHost: document.getElementById('sourceHost'),
    sourceUrl: document.getElementById('sourceUrl'),
    mimeSize: document.getElementById('mimeSize'),
    reasonsList: document.getElementById('reasonsList'),
    btnCancel: document.getElementById('btnCancel'),
    btnFindLegal: document.getElementById('btnFindLegal'),
    btnProceedToggle: document.getElementById('btnProceedToggle'),
    confirmBox: document.getElementById('confirmBox'),
    btnConfirmProceed: document.getElementById('btnConfirmProceed'),
    btnAbortProceed: document.getElementById('btnAbortProceed'),
    actionFeedback: document.getElementById('actionFeedback'),
    sourcesSection: document.getElementById('sourcesSection'),
    sourcesGrid: document.getElementById('sourcesGrid')
  };

  let activeWarning = null;

  function escapeHtml(str) {
    return String(str || '').replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[ch]));
  }

  function formatBytes(bytes) {
    if (typeof bytes !== 'number' || bytes <= 0) return 'Unknown size';
    const units = ['B', 'KB', 'MB', 'GB'];
    let val = bytes;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
  }

  function formatFilenameHtml(name, isDouble) {
    const clean = String(name || 'unknown-file');
    if (isDouble) {
      const m = clean.match(/^(.*?)(\.[a-z0-9]{2,5})(\.[a-z0-9]{2,6})$/i);
      if (m) {
        return `${escapeHtml(m[1])}<span class="ext-benign">${escapeHtml(m[2])}</span><span class="ext-danger">${escapeHtml(m[3])}</span>`;
      }
    }
    const dotIdx = clean.lastIndexOf('.');
    if (dotIdx > 0) {
      return `${escapeHtml(clean.slice(0, dotIdx))}<span class="ext-danger">${escapeHtml(clean.slice(dotIdx))}</span>`;
    }
    return escapeHtml(clean);
  }

  function setScoreRing(score) {
    const circumference = 251.33;
    const clamped = Math.max(0, Math.min(100, Number(score) || 0));
    const offset = circumference * (1 - clamped / 100);
    els.ringArc.style.strokeDashoffset = String(offset);
    els.scoreValue.textContent = String(clamped);
  }

  function renderTrustedSources(sources) {
    const featured = Array.isArray(sources) ? sources.filter((x) => x && x.featured) : [];
    const shown = featured.length ? featured : sources;
    const list = Array.isArray(shown) && shown.length ? shown : [
      { name: 'NPTEL', url: 'https://nptel.ac.in/', category: 'Engineering Courses', description: 'Free IIT/IISc courses & official notes.' },
      { name: 'SWAYAM', url: 'https://swayam.gov.in/', category: 'Open Learning', description: 'Government of India verified learning platform.' },
      { name: 'OpenStax', url: 'https://openstax.org/', category: 'Free Textbooks', description: 'Peer-reviewed college textbooks.' }
    ];
    els.sourcesGrid.innerHTML = list.map((s) => `
      <a class="source-card" href="${escapeHtml(s.url)}" target="_blank" rel="noopener noreferrer">
        <strong>${escapeHtml(s.name)}</strong>
        <span>${escapeHtml(s.category || 'Trusted Source')}</span>
        <p>${escapeHtml(s.description || '')}</p>
      </a>
    `).join('');
  }

  function renderWarning(warning) {
    activeWarning = warning;
    const a = warning.analysis;
    const sev = a.severity || 'high';
    els.card.className = `card sev-${sev}`;
    els.severityBadge.className = `badge badge-${sev}`;
    els.severityBadge.textContent = `${a.severityLabel || 'Warning'} · Score ${a.score}/100`;
    setScoreRing(a.score);

    if (warning.isDemo) {
      els.demoBanner.classList.remove('hidden');
    }

    if (warning.isLinkCheck) {
      els.headline.textContent = 'Suspicious link flagged from right-click check';
      els.subhead.textContent = 'SafeLink inspected this link locally before you opened it.';
      els.btnCancel.textContent = 'Close Safely';
      els.btnProceedToggle.classList.add('hidden');
    } else if (warning.status === 'completed') {
      els.headline.textContent = 'File finished downloading — DO NOT OPEN yet';
      els.subhead.textContent = 'This small file finished before Chrome could pause it. Click "Delete File from Disk" below to remove it safely before launch.';
      els.btnCancel.textContent = 'Delete File from Disk';
      els.btnCancel.className = 'btn btn-danger btn-lg';
    } else if (a.doubleExtension) {
      els.headline.textContent = 'Disguised file extension blocked before launch';
    } else if (sev === 'critical') {
      els.headline.textContent = 'Critical threat detected — download paused';
    } else {
      els.headline.textContent = 'Suspicious download paused for your safety';
    }

    els.statusPill.textContent = warning.status === 'cancelled'
      ? 'Status: Cancelled & removed safely'
      : warning.status === 'resumed'
      ? 'Status: Resumed by user'
      : warning.status === 'completed'
      ? 'Status: Saved before pause — do not open!'
      : warning.isLinkCheck
      ? 'Status: Link not opened'
      : 'Status: Paused safely before launch';

    els.targetFilename.innerHTML = formatFilenameHtml(a.filename, a.doubleExtension);
    els.sourceHost.textContent = a.host || 'Unknown host';
    els.sourceUrl.textContent = a.url || '—';
    els.mimeSize.textContent = `${a.mime || 'unknown'} · ${formatBytes(a.fileSize)}`;

    const reasons = Array.isArray(a.reasons) ? a.reasons : [];
    if (!reasons.length) {
      els.reasonsList.innerHTML = '<div class="reason-card"><div><strong>Manual inspection requested</strong><p>No high-risk signals recorded.</p></div><span class="reason-points">+0</span></div>';
    } else {
      els.reasonsList.innerHTML = reasons.map((r) => `
        <div class="reason-card">
          <div>
            <span class="badge-layer">${escapeHtml(r.layer || 'Local Check')}</span>
            <strong>${escapeHtml(r.title)}</strong>
            <p>${escapeHtml(r.detail)}</p>
          </div>
          <span class="reason-points">+${Number(r.points) || 0}</span>
        </div>
      `).join('');
    }
  }

  function showFeedback(text, kind) {
    els.actionFeedback.textContent = text;
    els.actionFeedback.className = `action-feedback ${kind === 'safe' ? 'feedback-safe' : 'feedback-warn'}`;
  }

  els.btnCancel.addEventListener('click', () => {
    if (!activeWarning) {
      window.close();
      return;
    }
    chrome.runtime.sendMessage({ type: 'WARNING_ACTION', id: activeWarning.id, action: 'cancel' }, () => {
      els.confirmBox.classList.add('hidden');
      els.statusPill.textContent = 'Status: Cancelled & removed safely';
      showFeedback('Safe choice! This download has been cancelled and removed. You can close this tab or pick a trusted learning source below.', 'safe');
    });
  });

  els.btnFindLegal.addEventListener('click', () => {
    els.sourcesSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
  });

  els.btnProceedToggle.addEventListener('click', () => {
    els.confirmBox.classList.toggle('hidden');
  });

  els.btnAbortProceed.addEventListener('click', () => {
    els.confirmBox.classList.add('hidden');
  });

  els.btnConfirmProceed.addEventListener('click', () => {
    if (!activeWarning) return;
    chrome.runtime.sendMessage({ type: 'WARNING_ACTION', id: activeWarning.id, action: 'resume' }, () => {
      els.confirmBox.classList.add('hidden');
      els.statusPill.textContent = activeWarning.isDemo
        ? 'Status: Demo resumed (no file written)'
        : 'Status: Resumed by user';
      showFeedback(
        activeWarning.isDemo
          ? 'Demo note: In a real download, Chrome would now resume the paused file under your informed control.'
          : 'Download resumed under your informed control. Scan the file before running it.',
        'warn'
      );
    });
  });

  chrome.runtime.sendMessage({ type: 'GET_WARNING', id: warningId }, (res) => {
    renderTrustedSources(res && res.trustedSources);
    if (res && res.ok && res.warning) {
      renderWarning(res.warning);
    } else {
      els.card.className = 'card sev-safe';
      els.severityBadge.className = 'badge badge-safe';
      els.severityBadge.textContent = 'No Active Warning';
      els.headline.textContent = 'No paused download found for this link';
      els.subhead.textContent = 'Open the SafeLink Guardian popup to inspect a URL/file or run the safe Test Lab.';
      setScoreRing(0);
      els.btnCancel.textContent = 'Close Page';
      els.btnProceedToggle.classList.add('hidden');
    }
  });
})();
