/* Interface language (English / Hindi / Marathi). The choice is a display preference kept in local storage.
   Wording is simple and should be reviewed by a native speaker. */
(function () {
  const D = {
    hi: {
      'tab.protect': 'सुरक्षा', 'tab.check': 'जाँच', 'tab.settings': 'सेटिंग', 'tab.privacy': 'गोपनीयता',
      'v.safe': 'सुरक्षित लगता है', 'v.caution': 'सावधान रहें', 'v.high': 'जोखिम भरा पेज', 'v.critical': 'ख़तरनाक पेज',
      'why': 'क्यों?', 'hide': 'छिपाएँ', 'site': 'यह साइट', 'core': 'मुख्य सुरक्षा', 'flagged': 'चिह्नित डाउनलोड',
      'bad': 'ज्ञात ख़राब साइटों की सूची', 'sees': 'यह एक्सटेंशन क्या देखता है', 'open': 'कंट्रोल सेंटर खोलें',
      'pause': 'यहाँ सुरक्षा रोकें', 'pausehint': 'सिर्फ़ इस साइट पर ब्लॉकिंग बंद होगी', 'scripts': 'इस साइट पर स्क्रिप्ट',
      'lang': 'भाषा', 'search': 'सेटिंग खोजें', 'welcome': 'SafeLink में आपका स्वागत है', 'gotit': 'समझ गया',
      'w1': 'हर पेज की जाँच आपके डिवाइस पर होती है।', 'w2': 'ख़तरे पर चेतावनी मिलती है, और "क्यों?" से कारण दिखते हैं।', 'w3': 'आपका इतिहास या निजी डेटा कहीं नहीं भेजा जाता।',
      'n.overview': 'अवलोकन', 'n.check': 'कुछ जाँचें', 'n.protect': 'सुरक्षा', 'n.priv': 'गोपनीयता और सुरक्षा', 'n.adv': 'उन्नत',
      'n.site': 'यह साइट', 'n.scam': 'स्कैम जाँच', 'n.insp': 'लिंक, QR और फ़ाइल', 'n.after': 'स्कैम के बाद', 'n.guard': 'पेज चेतावनियाँ',
      'n.lists': 'विज्ञापन और ट्रैकर सूचियाँ', 'n.noscript': 'स्क्रिप्ट नियंत्रण', 'n.firewall': 'ब्लॉक नियम', 'n.badger': 'मिले ट्रैकर',
      'n.online': 'ऑनलाइन मोड', 'n.privacy': 'गोपनीयता', 'n.pw': 'पासवर्ड', 'n.lab': 'साझा कंप्यूटर', 'n.scan': 'ब्राउज़र स्कैन', 'n.logger': 'नेटवर्क लॉग',
      'n.hackbar': 'टूलकिट', 'n.about': 'जानकारी और सीमाएँ'
    },
    mr: {
      'tab.protect': 'सुरक्षा', 'tab.check': 'तपासा', 'tab.settings': 'सेटिंग', 'tab.privacy': 'गोपनीयता',
      'v.safe': 'सुरक्षित वाटते', 'v.caution': 'काळजी घ्या', 'v.high': 'धोकादायक पान', 'v.critical': 'अतिशय धोकादायक पान',
      'why': 'का?', 'hide': 'लपवा', 'site': 'ही साइट', 'core': 'मुख्य सुरक्षा', 'flagged': 'चिन्हांकित डाउनलोड',
      'bad': 'ज्ञात वाईट साइटची यादी', 'sees': 'हे एक्सटेंशन काय पाहते', 'open': 'कंट्रोल सेंटर उघडा',
      'pause': 'येथे सुरक्षा थांबवा', 'pausehint': 'फक्त या साइटवर ब्लॉकिंग बंद होईल', 'scripts': 'या साइटवरील स्क्रिप्ट',
      'lang': 'भाषा', 'search': 'सेटिंग शोधा', 'welcome': 'SafeLink मध्ये स्वागत', 'gotit': 'समजले',
      'w1': 'प्रत्येक पानाची तपासणी तुमच्या डिव्हाइसवरच होते.', 'w2': 'धोका असल्यास इशारा मिळतो, आणि "का?" दाबल्यास कारण दिसते.', 'w3': 'तुमचा इतिहास किंवा वैयक्तिक माहिती कुठेही पाठवली जात नाही.',
      'n.overview': 'आढावा', 'n.check': 'काहीतरी तपासा', 'n.protect': 'सुरक्षा', 'n.priv': 'गोपनीयता आणि सुरक्षितता', 'n.adv': 'प्रगत',
      'n.site': 'ही साइट', 'n.scam': 'स्कॅम तपासणी', 'n.insp': 'लिंक, QR आणि फाइल', 'n.after': 'स्कॅमनंतर', 'n.guard': 'पान इशारे',
      'n.lists': 'जाहिरात आणि ट्रॅकर याद्या', 'n.noscript': 'स्क्रिप्ट नियंत्रण', 'n.firewall': 'ब्लॉक नियम', 'n.badger': 'सापडलेले ट्रॅकर',
      'n.online': 'ऑनलाइन मोड', 'n.online': 'ऑनलाइन मोड', 'n.privacy': 'गोपनीयता', 'n.pw': 'पासवर्ड', 'n.lab': 'शेअर्ड कॉम्प्युटर', 'n.scan': 'ब्राउझर स्कॅन', 'n.logger': 'नेटवर्क लॉग',
      'n.hackbar': 'टूलकिट', 'n.about': 'माहिती आणि मर्यादा'
    }
  };
  let lang = 'en';
  function t(key, fallback) { return (D[lang] && D[lang][key]) || fallback; }
  function apply(root) {
    (root || document).querySelectorAll('[data-i18n]').forEach((el) => {
      if (!el.dataset.en) el.dataset.en = el.textContent;
      el.textContent = t(el.dataset.i18n, el.dataset.en);
    });
    (root || document).querySelectorAll('[data-i18n-ph]').forEach((el) => { el.placeholder = t(el.dataset.i18nPh, 'Search settings'); });
    document.documentElement.lang = lang;
  }
  async function setLang(l) {
    lang = D[l] ? l : 'en';
    try { await chrome.storage.local.set({ uiLang: lang }); } catch (_) { /* preference only */ }
    apply(); document.dispatchEvent(new CustomEvent('sl-lang'));
  }
  async function init() {
    try { const s = await chrome.storage.local.get('uiLang'); if (D[s.uiLang]) lang = s.uiLang; } catch (_) { /* default English */ }
    apply();
    document.querySelectorAll('select[data-lang-select]').forEach((sel) => { sel.value = lang; sel.addEventListener('change', () => setLang(sel.value)); });
  }
  window.SLI18n = { t, apply, setLang, init, get lang() { return lang; } };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
