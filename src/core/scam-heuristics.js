/* SafeLink Guardian — page scam heuristics (tech-support scams, phishing forms, fake updates, cryptominers, browser-in-the-browser).
 * Pure function over a snapshot collected by the content script; unit-tested in Node. Heuristics can be wrong:
 * results are warnings with explanations, never proof.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SafeLinkScam = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const ALARM = [
    { re: /(your|this)\s+(computer|pc|device|system|browser|mac|windows|android|iphone)\s+(has\s+been|is|was|may\s+be)\s+(infected|compromised|hacked|blocked|locked|at\s+risk|damaged)/i, w: 25, label: 'Claims your device is infected or locked' },
    { re: /(virus|malware|trojan|spyware|ransomware)s?\s+(detected|found|alert|warning|infection)/i, w: 20, label: 'Fake virus detection message' },
    { re: /\b\d*\s*(viruses|threats|infections)\s+(were\s+)?found/i, w: 20, label: 'Fake "threats found" counter' },
    { re: /do\s+not\s+(close|restart|shut\s*down|turn\s+off|ignore)/i, w: 15, label: 'Tells you not to close or restart' },
    { re: /call\s+(us|now|toll[- ]?free|immediately|microsoft|apple|windows|support|tech)/i, w: 20, label: 'Urges you to call a support number' },
    { re: /(microsoft|windows|apple|google|defender|norton|mcafee)\s+(security|support|technician|warning|alert|helpline)/i, w: 15, label: 'Pretends to be a big-brand support team' },
    { re: /error\s+code\s*:?\s*(0x[0-9a-f]+|[a-z]{2,}-?\d{3,})/i, w: 15, label: 'Fake error code' },
    { re: /(personal|banking|password|credit\s+card)\s+(information|data|details)\s+(is|are|may\s+be|could\s+be)\s+(at\s+risk|stolen|exposed)/i, w: 20, label: 'Claims your data is being stolen' },
    { re: /(ip\s+address|windows\s+licen[sc]e|windows\s+key)\s+(has\s+been\s+)?(blocked|suspended|expired|compromised)/i, w: 20, label: 'Claims your IP or licence is blocked' }
  ];
  const PHONE = [
    /\b1800[-\s]?\d{3}[-\s]?\d{3,4}\b/, /\b000[-\s]?800[-\s]?\d{3}[-\s]?\d{4}\b/,
    /\b(?:\+?1[-.\s]?)?\(?8(?:00|33|44|55|66|77|88)\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/, /\b0800[-\s]?\d{3}[-\s]?\d{4}\b/
  ];
  const BRANDS = [
    { name: 'Google', re: /\bgoogle\b|\bgmail\b/i, domains: ['google.com', 'gmail.com', 'youtube.com', 'google.co.in'] },
    { name: 'Microsoft', re: /\bmicrosoft\b|\boutlook\b|\boffice\s?365\b|\bonedrive\b/i, domains: ['microsoft.com', 'live.com', 'office.com', 'microsoftonline.com', 'outlook.com', 'office365.com', 'sharepoint.com'] },
    { name: 'Apple', re: /\bapple\s?id\b|\bicloud\b/i, domains: ['apple.com', 'icloud.com'] },
    { name: 'Facebook / Instagram', re: /\bfacebook\b|\binstagram\b/i, domains: ['facebook.com', 'instagram.com', 'meta.com', 'fb.com'] },
    { name: 'PayPal', re: /\bpaypal\b/i, domains: ['paypal.com', 'paypal.me'] },
    { name: 'Amazon', re: /\bamazon\b/i, domains: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'amazon.de', 'amazonaws.com'] },
    { name: 'Netflix', re: /\bnetflix\b/i, domains: ['netflix.com'] },
    { name: 'WhatsApp', re: /\bwhatsapp\b/i, domains: ['whatsapp.com', 'whatsapp.net', 'wa.me'] },
    { name: 'LinkedIn', re: /\blinkedin\b/i, domains: ['linkedin.com'] },
    { name: 'GitHub', re: /\bgithub\b/i, domains: ['github.com'] },
    { name: 'Dropbox', re: /\bdropbox\b/i, domains: ['dropbox.com'] },
    { name: 'Adobe', re: /\badobe\b/i, domains: ['adobe.com'] },
    { name: 'SBI', re: /\bstate\s+bank\s+of\s+india\b|\bonlinesbi\b|\bsbi\s+(net\s?banking|yono|online)\b/i, domains: ['sbi.co.in', 'onlinesbi.sbi', 'sbi.bank.in', 'onlinesbi.com'] },
    { name: 'HDFC Bank', re: /\bhdfc\s?bank\b/i, domains: ['hdfcbank.com'] },
    { name: 'ICICI Bank', re: /\bicici\s?bank\b/i, domains: ['icicibank.com'] },
    { name: 'Axis Bank', re: /\baxis\s?bank\b/i, domains: ['axisbank.com'] },
    { name: 'Paytm', re: /\bpaytm\b/i, domains: ['paytm.com'] },
    { name: 'PhonePe', re: /\bphonepe\b/i, domains: ['phonepe.com'] },
    { name: 'Flipkart', re: /\bflipkart\b/i, domains: ['flipkart.com'] },
    { name: 'IRCTC', re: /\birctc\b/i, domains: ['irctc.co.in'] },
    { name: 'DigiLocker', re: /\bdigilocker\b/i, domains: ['digilocker.gov.in'] },
    { name: 'Income Tax India', re: /income\s+tax\s+(india|department|e-?filing)/i, domains: ['incometax.gov.in'] },
    { name: 'Aadhaar / UIDAI', re: /\buidai\b|\baadhaar\b/i, domains: ['uidai.gov.in'] }
  ];
  const MINER_SRC = /coinhive|coin-hive|cryptonight|webminer|deepminer|coinimp|jsecoin|authedmine|cryptoloot|crypto-loot|webminepool|minero\.cc/i;
  const MINER_CODE = /CoinHive\.(Anonymous|User|Token)|new\s+CryptoLoot|CRLT\.Anonymous|startMining\s*\(|cryptonight|deepMiner|webminerpool|new\s+Client\.(Anonymous|User)\(/i;
  const FAKE_UPDATE = /(your|the)\s+(web\s+)?(browser|chrome|firefox|edge|flash\s+player|java|windows|adobe\s+reader)\s+(is|are|may\s+be|appears\s+to\s+be)\s+(out\s+of\s+date|outdated|missing\s+(a\s+)?critical\s+update|needs?\s+(an?\s+)?update)|install\s+the\s+(missing\s+)?(font|codec|flash|plugin)\s+(pack|update|to\s+view)|update\s+(chrome|firefox|flash\s+player)\s+to\s+continue/i;

  function normHost(h) { return String(h || '').toLowerCase().replace(/^www\./, ''); }
  function hostIn(host, domains) { const h = normHost(host); return domains.some((d) => h === d || h.endsWith('.' + d)); }
  function regDomain(host) {
    const h = normHost(host);
    const p = h.split('.');
    if (p.length <= 2 || /^[\d.]+$/.test(h)) return h;
    const two = p.slice(-2).join('.');
    return /^(co|com|org|net|ac|gov|edu|nic|res)\.[a-z]{2}$/.test(two) ? p.slice(-3).join('.') : two;
  }
  function isPrivateHost(h) {
    return h === 'localhost' || /^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h) || /\.(local|test|localhost|internal|lan)$/.test(h);
  }
  function severity(score) { return score >= 70 ? 'critical' : score >= 45 ? 'high' : score >= 20 ? 'caution' : 'safe'; }

  /**
   * input: { url, host, isHttps, trusted, title, headings:[], text, hasPassword, hasOtp, hasCard, formActions:[urls], scripts:[src],
   *          inlineSamples:[str], downloadExts:[ext], bitbCandidates:number, signals:{beforeunload,alerts,fullscreen,pushState}, urlRisk:number }
   */
  function analyzePage(input) {
    const i = Object.assign({ headings: [], formActions: [], scripts: [], inlineSamples: [], downloadExts: [], signals: {}, text: '', title: '' }, input || {});
    const host = normHost(i.host);
    const reasons = [];
    const add = (code, title, detail, points) => reasons.push({ code, title, detail, points });
    const sig = i.signals || {};

    // --- cryptominer ---
    const minerScript = (i.scripts || []).find((s) => MINER_SRC.test(s));
    const minerInline = (i.inlineSamples || []).find((s) => MINER_CODE.test(s));
    if (minerScript || minerInline) add('CRYPTOMINER', 'Possible in-browser cryptocurrency miner', minerScript ? `Script "${String(minerScript).slice(0, 80)}" matches known mining code.` : 'Inline code matches known mining libraries.', 70);

    if (!i.trusted) {
      // --- tech-support / fake virus scams ---
      const text = String(i.text || '').slice(0, 20000);
      const hits = ALARM.filter((a) => a.re.test(text));
      let phone = PHONE.some((re) => re.test(text));
      if (!phone) phone = /(call|helpline|support|toll[- ]?free)[^.\n]{0,40}\+?\d[\d\s().-]{8,}\d/i.test(text);
      let behaviour = 0;
      if (sig.beforeunload) behaviour += 10;
      if ((sig.alerts || 0) >= 3) behaviour += 20;
      if (sig.fullscreen) behaviour += 25;
      if ((sig.pushState || 0) >= 10) behaviour += 15;
      const alarmScore = hits.reduce((a, h) => a + h.w, 0);
      if (hits.length >= 2 && (phone || behaviour >= 20)) {
        add('TECH_SUPPORT_SCAM', 'Looks like a fake virus / tech-support scam', hits.slice(0, 3).map((h) => h.label).join('; ') + (phone ? '; shows a support phone number' : '') + '.', Math.min(90, alarmScore + (phone ? 25 : 0) + behaviour));
      } else if (hits.length >= 3) {
        add('SCARE_PAGE', 'Page uses several scare tactics', hits.slice(0, 3).map((h) => h.label).join('; ') + '.', Math.min(35, alarmScore));
      }
      if (behaviour >= 25 && hits.length < 2) add('PAGE_TRAPS', 'Page tries to trap or take over your browser', 'Unusual behaviour: ' + [sig.beforeunload ? 'blocks leaving the page' : '', (sig.alerts || 0) >= 3 ? 'repeated pop-up alerts' : '', sig.fullscreen ? 'full-screen without a click' : '', (sig.pushState || 0) >= 10 ? 'back-button trap' : ''].filter(Boolean).join(', ') + '.', 25);

      // --- fake update lures ---
      if (FAKE_UPDATE.test(text) && (i.downloadExts || []).some((e) => ['exe', 'msi', 'dmg', 'apk', 'pkg', 'scr', 'bat', 'js', 'jar'].includes(e))) {
        add('FAKE_UPDATE', 'Fake "update your browser/plugin" download', 'The page says something is out of date and offers an installer. Updates come from the browser or the vendor’s own site.', 45);
      }

      // --- credential forms / phishing ---
      const hasSecret = i.hasPassword || i.hasOtp || i.hasCard;
      if (hasSecret) {
        const label = i.hasCard ? 'payment card' : i.hasOtp ? 'one-time-code' : 'password';
        const head = [i.title].concat(i.headings || []).join(' \n ');
        const brand = BRANDS.find((b) => b.re.test(head));
        if (brand && !hostIn(host, brand.domains)) {
          add('BRAND_MISMATCH', `Page asks for a ${label} and mentions ${brand.name}, but the site is ${host}`, `${brand.name}'s real sites are ${brand.domains.slice(0, 3).join(', ')}.`, 50);
        }
        if (!i.isHttps && !isPrivateHost(host)) add('INSECURE_CREDENTIAL_FORM', `${label[0].toUpperCase() + label.slice(1)} field on an unencrypted (HTTP) page`, 'Anything typed here can be read by others on the network.', 40);
        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) && !isPrivateHost(host)) add('IP_CREDENTIAL_FORM', `${label[0].toUpperCase() + label.slice(1)} requested on a raw IP address`, 'Legitimate services use a named domain.', 40);
        const foreign = (i.formActions || []).map((a) => { try { return new URL(a, i.url).hostname; } catch (_) { return ''; } })
          .filter((h) => h && regDomain(h) !== regDomain(host));
        if (foreign.length) add('CROSS_SITE_FORM', `Form sends your ${label} to a different site (${foreign[0]})`, 'Login forms normally submit to the same site.', 30);
        if ((i.urlRisk || 0) >= 20) add('RISKY_SITE_LOGIN', 'Credential form on a site flagged as risky', 'The address itself already looked suspicious.', 25);
      }

      // --- browser-in-the-browser ---
      if ((i.bitbCandidates || 0) > 0) add('BITB', 'Fake browser window drawn inside the page', 'An element imitates an address bar with a login-site URL. The real address bar is above the page, not inside it.', 45);
    }

    const score = Math.min(100, reasons.reduce((a, r) => a + r.points, 0));
    return { score, severity: severity(score), reasons };
  }

  return { analyzePage, ALARM, BRANDS, severity };
});
