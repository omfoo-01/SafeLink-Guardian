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


  // Plain-language summary in English / Hindi / Marathi, optional read-aloud (browser's own speech engine, on-device).
  // Language choice lives only in memory. These are simple programmed texts, not a translation of the technical reasons.
  const PLAIN = {
    en: {
      critical: 'This file is very likely dangerous. Do not open it. Remove it, and if it came from a message or a stranger, do not trust the sender.',
      high: 'This file looks risky. Do not open it unless you are completely sure who sent it and why. If unsure, remove it.',
      caution: 'This file has a few warning signs. Be careful, and open it only if you trust where it came from.',
      safe: 'No strong warning signs were found, but this check is only a guess from programmed rules. It is not an antivirus.',
      note: 'If you already opened it or paid someone, open the "After a scam" guide in the SafeLink Control Center. In India, call 1930.'
    },
    hi: {
      critical: 'यह फ़ाइल बहुत ख़तरनाक हो सकती है। इसे न खोलें। इसे हटा दें। अगर यह किसी संदेश या अजनबी से आई है तो भेजने वाले पर भरोसा न करें।',
      high: 'यह फ़ाइल जोखिम भरी लगती है। जब तक आप पक्का न जानते हों कि किसने और क्यों भेजी, इसे न खोलें। शक हो तो हटा दें।',
      caution: 'इस फ़ाइल में कुछ चेतावनी के संकेत हैं। सावधान रहें और तभी खोलें जब आपको इसके स्रोत पर भरोसा हो।',
      safe: 'कोई बड़ा चेतावनी संकेत नहीं मिला, लेकिन यह जाँच केवल प्रोग्राम किए गए नियमों का अंदाज़ा है। यह एंटीवायरस नहीं है।',
      note: 'अगर आप इसे खोल चुके हैं या किसी को पैसे भेज दिए हैं, तो SafeLink कंट्रोल सेंटर में "After a scam" गाइड खोलें। भारत में 1930 पर कॉल करें।'
    },
    mr: {
      critical: 'ही फाइल खूप धोकादायक असू शकते. ती उघडू नका. ती काढून टाका. ही फाइल मेसेजमधून किंवा अनोळखी व्यक्तीकडून आली असेल तर पाठवणाऱ्यावर विश्वास ठेवू नका.',
      high: 'ही फाइल धोकादायक वाटते. कोणी आणि का पाठवली हे नक्की माहीत नसेल तर उघडू नका. शंका असेल तर काढून टाका.',
      caution: 'या फाइलमध्ये काही धोक्याच्या खुणा आहेत. काळजी घ्या आणि स्रोतावर विश्वास असेल तरच उघडा.',
      safe: 'मोठी धोक्याची खूण आढळली नाही, पण ही तपासणी फक्त प्रोग्राम केलेल्या नियमांचा अंदाज आहे. हे अँटीव्हायरस नाही.',
      note: 'तुम्ही ती उघडली असेल किंवा कोणाला पैसे पाठवले असतील, तर SafeLink कंट्रोल सेंटरमधील "After a scam" मार्गदर्शक उघडा. भारतात 1930 वर कॉल करा.'
    }
  };
  const SPEECH = { en: 'en-IN', hi: 'hi-IN', mr: 'mr-IN' };
  let plainLang = 'en';
  let plainSev = 'high';
  function showPlain() {
    const t = PLAIN[plainLang] || PLAIN.en;
    const key = ['critical', 'high', 'caution', 'safe'].includes(plainSev) ? plainSev : 'high';
    const box = document.getElementById('plainText');
    if (box) box.textContent = t[key] + ' ' + t.note;
    document.querySelectorAll('#plainLang button[data-l]').forEach((b) => b.classList.toggle('btn-primary', b.dataset.l === plainLang));
  }
  document.querySelectorAll('#plainLang button[data-l]').forEach((b) => b.addEventListener('click', () => { plainLang = b.dataset.l; showPlain(); }));
  const speakBtn = document.getElementById('plainSpeak');
  if (speakBtn) {
    if (!('speechSynthesis' in window)) speakBtn.classList.add('hidden');
    else speakBtn.addEventListener('click', () => {
      try {
        speechSynthesis.cancel();
        const u = new SpeechSynthesisUtterance(document.getElementById('plainText').textContent);
        u.lang = SPEECH[plainLang] || 'en-IN';
        speechSynthesis.speak(u);
      } catch (_) { /* speech is optional */ }
    });
  }
  showPlain();

  function renderWarning(warning) {
    activeWarning = warning;
    const a = warning.analysis;
    const sev = a.severity || 'high';
    plainSev = sev; showPlain();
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
