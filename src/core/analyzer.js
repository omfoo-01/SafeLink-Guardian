/* SafeLink Guardian v2 — Local-First Threat Analyzer
 * Works in Chrome/Edge MV3 service worker, content scripts, extension pages, and Node.js tests.
 * Zero external API calls. Everything runs locally on-device.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.SafeLinkAnalyzer = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const DANGEROUS_EXTENSIONS = new Set([
    'exe', 'scr', 'bat', 'cmd', 'com', 'pif', 'msi', 'msp', 'mst',
    'ps1', 'psm1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh', 'hta',
    'lnk', 'reg', 'cpl', 'dll', 'sys', 'drv', 'jar', 'apk', 'dmg',
    'pkg', 'deb', 'rpm', 'sh', 'appimage', 'iso', 'img', 'vhd', 'vhdx',
    'chm', 'scf', 'url', 'xlsm', 'docm', 'pptm', 'ade', 'adp', 'inf',
    'msix', 'msixbundle', 'appx', 'appxbundle', 'application', 'gadget', 'jnlp',
    'xll', 'wll', 'ocx', 'vb', 'wsc', 'sct', 'command',
    'iqy', 'slk', 'xlam', 'dotm', 'potm', 'ppam', 'sldm', 'mde', 'ps2', 'psc1'
  ]);

  const BENIGN_DISGUISE_EXTENSIONS = new Set([
    'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'rtf',
    'csv', 'jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'mp3', 'mp4',
    'avi', 'mkv', 'mov', 'wav', 'zip', 'rar', '7z', 'epub', 'odt',
    'bmp', 'tif', 'tiff', 'heic', 'm4a', 'flac', 'ogg', 'webm', 'odp', 'ods', 'md', 'tar', 'gz'
  ]);

  const DEFAULT_PROTECTED_DOMAINS = [
    'nptel.ac.in', 'swayam.gov.in', 'openstax.org', 'ndl.iitkgp.ac.in',
    'ocw.mit.edu', 'arxiv.org', 'github.com', 'gitlab.com', 'google.com',
    'drive.google.com', 'docs.google.com', 'microsoft.com', 'office.com',
    'adobe.com', 'coursera.org', 'edx.org', 'udemy.com', 'khanacademy.org',
    'stackoverflow.com', 'wikipedia.org', 'youtube.com', 'dropbox.com',
    'python.org', 'cython.org', 'jython.org', 'pypy.org', 'nodejs.org',
    'oracle.com', 'zoom.us', 'canva.com', 'overleaf.com', 'kaggle.com',
    'leetcode.com', 'geeksforgeeks.org', 'whatsapp.com', 'telegram.org', 'instagram.com',
    'facebook.com', 'linkedin.com', 'amazon.in', 'flipkart.com', 'paytm.com', 'phonepe.com',
    'paypal.com', 'apple.com', 'netflix.com', 'npmjs.com', 'pypi.org', 'mozilla.org', 'docker.com'
  ];

  const DEFAULT_SHORTENERS = [
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'rb.gy', 'cutt.ly',
    'is.gd', 'shorturl.at', 'ow.ly', 'buff.ly', 'tiny.cc', 'v.gd',
    'rebrand.ly', 'short.io', 'adf.ly', 'bit.do', 's.id', 'bl.ink', 'lnkd.in',
    't.ly', 'tiny.one', 'shorte.st', 'ouo.io', 'exe.io', 'bc.vc', 'linkvertise.com', 'sh.st'
  ];

  const DEFAULT_SUSPICIOUS_TLDS = [
    '.zip', '.mov', '.tk', '.ml', '.ga', '.cf', '.gq', '.top',
    '.xyz', '.click', '.rest', '.cam', '.loan', '.work', '.icu', '.sbs', '.cyou',
    '.monster', '.buzz', '.cfd', '.gdn', '.men', '.bid', '.stream', '.download', '.win'
  ];

  const HOMOGLYPH_MAP = {
    '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b',
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
    'і': 'i', 'ј': 'j', 'ѕ': 's', 'ɡ': 'g', 'ⅼ': 'l', 'ı': 'i', 'ν': 'v',
    'α': 'a', 'ε': 'e', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'ӏ': 'l', 'ԁ': 'd', 'ԛ': 'q', 'ɑ': 'a', 'һ': 'h', 'к': 'k', 'м': 'm', 'н': 'h', 'т': 't', 'в': 'b'
  };

  const CLICKFIX_COMMAND_PATTERNS = [
    { re: /\bpowershell(\.exe)?\b/i, label: 'PowerShell command execution', weight: 30 },
    { re: /\b(iex|invoke-expression|invoke-webrequest|\biwr\b|\birm\b|downloadstring|downloadfile)\b/i, label: 'Remote script download/execution', weight: 35 },
    { re: /\b(mshta(\.exe)?|wscript(\.exe)?|cscript(\.exe)?|regsvr32|rundll32)\b/i, label: 'Windows living-off-the-land binary', weight: 35 },
    { re: /\b(cmd(\.exe)?\s*\/[ck]|bitsadmin|certutil\s+-urlcache)\b/i, label: 'Suspicious CMD/dropper command', weight: 30 },
    { re: /\b(curl|wget)\b[^\n]{0,160}\|\s*(sh|bash|zsh|pwsh|powershell)/i, label: 'Piped remote shell execution', weight: 35 },
    { re: /(-enc|-encodedcommand|frombase64string)\b/i, label: 'Obfuscated Base64 payload', weight: 25 },
    { re: /(-w\s+hidden|-windowstyle\s+hidden|-ep\s+bypass|-executionpolicy\s+bypass)\b/i, label: 'Hidden/bypass execution flags', weight: 30 },
    { re: /\bmsiexec(\.exe)?\b[^\n]{0,80}(\/i|-i)\s+https?:/i, label: 'Remote MSI installer execution', weight: 35 },
    { re: /\b(start-process|invoke-item|start-bitstransfer)\b/i, label: 'PowerShell process/download helper', weight: 25 },
    { re: /\bwmic\b[^\n]{0,40}process\s+call\s+create/i, label: 'WMIC remote process creation', weight: 35 },
    { re: /\bschtasks(\.exe)?\s+\/create\b/i, label: 'Scheduled-task persistence', weight: 30 },
    { re: /\bosascript\b[^\n]{0,120}(do\s+shell\s+script|curl|-e)/i, label: 'macOS osascript shell execution', weight: 30 },
    { re: /\bbase64\s+(-d|--decode)\b[^\n]{0,80}\|\s*(sh|bash|zsh)/i, label: 'Base64-decoded shell pipeline', weight: 35 },
    { re: /\b(nop|noni|noprofile|noninteractive)\b/i, label: 'PowerShell stealth flags', weight: 15 },
    { re: /\bmshta\b[^\n]{0,40}https?:|\bjavascript:\s*(eval|window)/i, label: 'Remote HTA / script URL execution', weight: 30 }
  ];

  const CLICKFIX_PROMPT_PATTERNS = [
    { re: /win\s*\+\s*r|windows(\s+key)?\s*\+\s*r/i, label: 'Instructs opening Windows Run dialog (Win+R)', weight: 35 },
    { re: /(ctrl|cmd|⌘)\s*\+\s*v/i, label: 'Instructs pasting hidden clipboard text (Ctrl+V)', weight: 25 },
    { re: /press\s+(enter|return)\s+to\s+(verify|fix|complete|prove|continue)/i, label: 'Press-Enter verification lure', weight: 25 },
    { re: /verify\s+(you\s+are|you're)\s+(a\s+)?human/i, label: 'Fake CAPTCHA verification phrasing', weight: 15 },
    { re: /i\s*am\s*not\s*a\s*robot/i, label: 'CAPTCHA lure combined with shell steps', weight: 10 },
    { re: /open\s+(terminal|command\s+prompt|powershell|run\s+dialog)/i, label: 'Asks user to open system terminal/Run dialog', weight: 30 },
    { re: /copy\s+(and\s+)?paste\s+(the\s+)?(command|verification|code|fix)/i, label: 'Asks user to paste a verification command', weight: 25 },
    { re: /win(dows)?(\s+key)?\s*\+\s*x\b/i, label: 'Instructs opening the Windows power menu (Win+X)', weight: 30 },
    { re: /paste\s+(it\s+)?(in|into)\s+(the\s+)?(run|terminal|command\s+prompt|powershell|search)/i, label: 'Tells user to paste into Run/Terminal', weight: 30 },
    { re: /to\s+(prove|verify|confirm)\s+(that\s+)?you('re|\s+are)\s+(not\s+a\s+robot|human)/i, label: 'Human-verification lure', weight: 15 },
    { re: /(fix|resolve)\s+(this|the)\s+(issue|error|problem)\s+(by|using)\s+(running|pasting|executing)/i, label: 'Fake-error "fix" lure', weight: 25 },
    { re: /ctrl\s*\+\s*shift\s*\+\s*(enter|esc)/i, label: 'Instructs elevated shell shortcut', weight: 20 }
  ];

  const SEVERITY_LEVELS = {
    SAFE: 'safe',
    CAUTION: 'caution',
    HIGH: 'high',
    CRITICAL: 'critical'
  };

  function getSeverity(score) {
    if (score >= 70) return SEVERITY_LEVELS.CRITICAL;
    if (score >= 45) return SEVERITY_LEVELS.HIGH;
    if (score >= 20) return SEVERITY_LEVELS.CAUTION;
    return SEVERITY_LEVELS.SAFE;
  }

  function getSeverityLabel(severity) {
    switch (severity) {
      case SEVERITY_LEVELS.CRITICAL: return 'Critical Risk';
      case SEVERITY_LEVELS.HIGH: return 'High Risk';
      case SEVERITY_LEVELS.CAUTION: return 'Caution';
      default: return 'Safe';
    }
  }

  function safeParseUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== 'string') return null;
    let trimmed = rawUrl.trim();
    if (!trimmed) return null;
    // Unwrap blob:https://evil.example/uuid so downloads served via Blob URLs still expose their true origin
    if (/^blob:/i.test(trimmed)) {
      const inner = trimmed.slice(5).trim();
      if (/^https?:\/\//i.test(inner)) {
        trimmed = inner;
      }
    }
    try {
      return new URL(trimmed);
    } catch (_) {
      try {
        return new URL('https://' + trimmed);
      } catch (__) {
        return null;
      }
    }
  }

  function escapeRegExp(str) {
    return String(str || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function isPrivateLanIp(host) {
    const clean = normalizeHost(host);
    const m = clean.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m) return false;
    const a = Number(m[1]);
    const b = Number(m[2]);
    if (a === 10) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    return false;
  }

  /**
   * Builds an O(1) Set/Map domain index for large offline URLhaus threat lists.
   */
  function buildDomainIndex(maliciousDomains) {
    const map = new Map();
    if (!Array.isArray(maliciousDomains)) return map;
    for (const entry of maliciousDomains) {
      const dom = normalizeHost(typeof entry === 'string' ? entry : (entry && entry.domain));
      if (dom && !map.has(dom)) {
        map.set(dom, typeof entry === 'object' ? entry : { domain: dom, source: 'Offline URLhaus-format list' });
      }
    }
    return map;
  }

  function lookupDomainInIndex(host, domainIndex) {
    const clean = normalizeHost(host);
    if (!clean || !domainIndex || domainIndex.size === 0) return null;
    const parts = clean.split('.');
    for (let i = 0; i <= parts.length - 2; i++) {
      const candidate = parts.slice(i).join('.');
      if (domainIndex.has(candidate)) {
        return domainIndex.get(candidate);
      }
    }
    return null;
  }

  function normalizeHost(host) {
    return (host || '').toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
  }

  function stripToCoreLabel(host) {
    const clean = normalizeHost(host);
    const parts = clean.split('.');
    if (parts.length <= 1) return clean;
    // Handle multi-part academic/country TLDs like .ac.in, .gov.in, .co.uk
    if (parts.length >= 3 && ['ac', 'gov', 'co', 'edu', 'org', 'net'].includes(parts[parts.length - 2])) {
      return parts[parts.length - 3];
    }
    return parts[parts.length - 2];
  }

  function foldHomoglyphs(str) {
    let out = '';
    for (const ch of (str || '').toLowerCase()) {
      out += HOMOGLYPH_MAP[ch] || ch;
    }
    // Common multi-character lookalikes
    return out
      .replace(/rn/g, 'm')
      .replace(/vv/g, 'w')
      .replace(/cl/g, 'd');
  }

  function levenshtein(a, b) {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;
    const matrix = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
    for (let i = 0; i <= a.length; i++) matrix[i][0] = i;
    for (let j = 0; j <= b.length; j++) matrix[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
      for (let j = 1; j <= b.length; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        matrix[i][j] = Math.min(
          matrix[i - 1][j] + 1,
          matrix[i][j - 1] + 1,
          matrix[i - 1][j - 1] + cost
        );
      }
    }
    return matrix[a.length][b.length];
  }

  function isIpAddress(host) {
    const clean = normalizeHost(host);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) return true;
    if (clean.startsWith('[') && clean.endsWith(']')) return true;
    return false;
  }

  function isLocalHost(host) {
    const clean = normalizeHost(host);
    return clean === 'localhost' || clean === '127.0.0.1' || clean === '::1';
  }

  function domainMatches(host, candidate) {
    const h = normalizeHost(host);
    const c = normalizeHost(candidate);
    if (!h || !c) return false;
    return h === c || h.endsWith('.' + c);
  }

  function addReason(reasons, reason) {
    const exists = reasons.some((r) => r.code === reason.code && r.detail === reason.detail);
    if (!exists) {
      reasons.push(reason);
    }
  }

  function computeScore(reasons) {
    const total = reasons.reduce((sum, r) => sum + (Number(r.points) || 0), 0);
    return Math.max(0, Math.min(100, total));
  }

  /**
   * Inspects a filename (or URL basename) for disguised / double extensions,
   * Unicode RTL override spoofing, whitespace padding, and executable types.
   */
  function analyzeFilename(filename) {
    const reasons = [];
    if (!filename || typeof filename !== 'string') {
      return { filename: '', extension: '', doubleExtension: false, score: 0, severity: 'safe', reasons };
    }

    // Extract basename cleanly for Windows or POSIX paths
    let base = filename.split(/[\\/]/).pop() || filename;
    try {
      base = decodeURIComponent(base);
    } catch (_) {
      // keep raw
    }
    base = base.split('?')[0].split('#')[0];

    // Check Unicode Right-to-Left / bidirectional spoofing characters
    if (/[\u202E\u202D\u202A\u202B\u202C\u2066\u2067\u2068\u2069\u200F]/.test(base)) {
      addReason(reasons, {
        code: 'UNICODE_RTLO',
        layer: 'Layer 1 — File Check',
        title: 'Hidden bidirectional character spoofing',
        detail: 'Filename contains invisible RTL/bidi override characters that visually reverse its true extension (e.g., making .exe look like .pdf).',
        points: 55
      });
    }

    // Check excessive spaces hiding real extension
    if (/\.[a-z0-9]{2,5}\s{4,}\.[a-z0-9]{2,5}$/i.test(base) || /\s{6,}\.[a-z0-9]{2,5}$/i.test(base)) {
      addReason(reasons, {
        code: 'WHITESPACE_SPOOF',
        layer: 'Layer 1 — File Check',
        title: 'Space-padded disguised extension',
        detail: `Filename "${base.trim()}" uses extra spaces to push the real extension out of view.`,
        points: 45
      });
    }

    // Check spaces right before the final extension dot (e.g., "notes.pdf .exe")
    if (/\.[a-z0-9]{2,5}\s+\.[a-z0-9]{2,6}$/i.test(base)) {
      addReason(reasons, {
        code: 'SPACE_BEFORE_EXT',
        layer: 'Layer 1 — File Check',
        title: 'Space inserted before real extension',
        detail: `Filename "${base.trim()}" inserts spaces before the final extension to disguise its true type.`,
        points: 35
      });
    }

    const cleaned = base.replace(/[\u202E\u202D\u202A\u202B\u202C\u2066\u2067\u2068\u2069\u200F\s.]+$/, '').trim();
    const segments = cleaned.toLowerCase().split('.').map((s) => s.trim()).filter(Boolean);
    const finalExt = segments.length >= 2 ? segments[segments.length - 1] : '';
    const prevExt = segments.length >= 3 ? segments[segments.length - 2] : '';

    let doubleExtension = false;

    if (finalExt && DANGEROUS_EXTENSIONS.has(finalExt)) {
      if (prevExt && BENIGN_DISGUISE_EXTENSIONS.has(prevExt)) {
        doubleExtension = true;
        addReason(reasons, {
          code: 'DOUBLE_EXTENSION',
          layer: 'Layer 1 — File Check',
          title: `Disguised double extension (.${prevExt}.${finalExt})`,
          detail: `This file poses as a harmless .${prevExt} document/media file, but actually ends in .${finalExt}, which can run code on your device.`,
          points: 55
        });
      } else {
        addReason(reasons, {
          code: 'EXECUTABLE_EXT',
          layer: 'Layer 1 — File Check',
          title: `Executable or script file (.${finalExt})`,
          detail: `Files ending in .${finalExt} can execute commands or install software. Only launch if you completely trust the official source.`,
          points: 25
        });
      }
    }

    // Check archive containing misleading doc words, or weird double-doc tricks (.pdf.zip)
    if (finalExt && ['zip', 'rar', '7z', 'iso', 'img'].includes(finalExt) && prevExt === 'pdf') {
      addReason(reasons, {
        code: 'DISGUISED_ARCHIVE',
        layer: 'Layer 1 — File Check',
        title: `PDF disguised inside .${finalExt} wrapper`,
        detail: `Expected a direct .pdf file, but received .${prevExt}.${finalExt}. Extractors or disk images may hide scripts inside.`,
        points: 20
      });
    }

    // Check trailing dots/spaces trick on original raw basename
    if (/\.[a-z0-9]{1,5}\s+$/.test(base)) {
      addReason(reasons, {
        code: 'TRAILING_SPACE_EXT',
        layer: 'Layer 1 — File Check',
        title: 'Trailing whitespace after file extension',
        detail: 'Trailing spaces can confuse users or older viewers about the true file type.',
        points: 15
      });
    }

    const score = computeScore(reasons);
    return {
      filename: base,
      extension: finalExt,
      previousExtension: prevExt,
      doubleExtension,
      score,
      severity: getSeverity(score),
      severityLabel: getSeverityLabel(getSeverity(score)),
      reasons
    };
  }

  // Real, well-known sites that look similar to a protected domain (e.g. cython.org vs python.org).
  const KNOWN_LEGIT_LOOKALIKES = ['cython.org', 'jython.org', 'pypy.org', 'gitlab.com', 'mygoogle.com', 'gitea.com', 'bitbucket.org', 'codeberg.org', 'kaggle.io', 'notion.so'];

  // RFC 3492 Punycode decoder (labels only) and a coarse script classifier.
  function decodeLabel(label) {
    if (!label.startsWith('xn--')) return label;
    try {
      const input = label.slice(4);
      const b = input.lastIndexOf('-');
      const out = b > 0 ? Array.from(input.slice(0, b), (c) => c.codePointAt(0)) : [];
      let n = 128, i = 0, bias = 72;
      const adapt = (delta, num, first) => {
        delta = first ? Math.floor(delta / 700) : delta >> 1; delta += Math.floor(delta / num);
        let k = 0; while (delta > 455) { delta = Math.floor(delta / 35); k += 36; }
        return k + Math.floor(36 * delta / (delta + 38));
      };
      for (let idx = b > 0 ? b + 1 : 0; idx < input.length;) {
        const oldi = i; let w = 1;
        for (let k = 36; ; k += 36) {
          const c = input.charCodeAt(idx++); if (Number.isNaN(c)) return label;
          const d = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : 36;
          if (d >= 36) return label;
          i += d * w; const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
          if (d < t) break; w *= 36 - t;
        }
        bias = adapt(i - oldi, out.length + 1, oldi === 0); n += Math.floor(i / (out.length + 1)); i %= out.length + 1;
        out.splice(i++, 0, n);
      }
      return String.fromCodePoint(...out);
    } catch (_) { return label; }
  }
  function scriptsOf(text) {
    const set = new Set();
    for (const ch of text) {
      if (/[0-9-]/.test(ch)) continue;
      if (/\p{Script=Latin}/u.test(ch)) set.add('Latin');
      else if (/\p{Script=Cyrillic}/u.test(ch)) set.add('Cyrillic');
      else if (/\p{Script=Greek}/u.test(ch)) set.add('Greek');
      else if (/\p{Script=Devanagari}/u.test(ch)) set.add('Devanagari');
      else set.add('Other');
    }
    return set;
  }

  /**
   * Checks a hostname against protected domains for typosquatting and homoglyph attacks.
   */
  function checkTyposquatting(host, protectedDomains) {
    const clean = normalizeHost(host);
    if (!clean || isIpAddress(clean) || isLocalHost(clean)) return null;

    const list = protectedDomains && protectedDomains.length ? protectedDomains : DEFAULT_PROTECTED_DOMAINS;
    for (const legit of list) {
      if (domainMatches(clean, legit)) {
        return null; // It IS the legitimate domain (or an authentic subdomain)
      }
    }
    // Well-known real sites whose names happen to resemble a protected domain (avoids false positives)
    for (const known of KNOWN_LEGIT_LOOKALIKES) {
      if (domainMatches(clean, known)) return null;
    }

    const uni = clean.includes('xn--') ? clean.split('.').map(decodeLabel).join('.') : clean;
    const hostCore = stripToCoreLabel(uni);
    const hostFolded = foldHomoglyphs(hostCore);
    const foldedFull = foldHomoglyphs(uni);
    let idn = null; // verdict for an internationalized name; only used if no brand lookalike is found below

    // Punycode internationalized domain check: decode, then judge by script. A label that mixes scripts
    // (e.g. Latin + Cyrillic) is a classic lookalike; a single-script name (e.g. Devanagari) is usually legitimate.
    if (clean.includes('xn--')) {
      const shown = clean.split('.').map(decodeLabel).join('.');
      const kinds = clean.split('.').filter((l) => l.startsWith('xn--')).map((l) => scriptsOf(decodeLabel(l)));
      if (kinds.some((k) => k.size > 1)) {
        return { type: 'homoglyph', target: 'a mixed-script lookalike',
          detail: `Domain "${shown}" mixes alphabets (for example Latin and Cyrillic), a common way to imitate a real site.` };
      }
      if (kinds.length && kinds.every((k) => k.size === 1 && !k.has('Latin'))) {
        idn = { type: 'idn', target: 'internationalized name',
          detail: `Domain "${shown}" uses a non-English alphabet. This is often legitimate; check the spelling yourself.` };
      }
      else idn = { type: 'punycode', target: 'internationalized lookalike',
        detail: `Domain "${clean}" uses Punycode (xn--), which is often abused to display lookalike letters.` };
    }
    // Brand name embedded inside an unrelated domain/subdomain (e.g., nptel-ac-in.free-notes.xyz or github.com.verify.xyz)
    for (const legit of list) {
      const legitNorm = normalizeHost(legit);
      const legitCore = stripToCoreLabel(legitNorm);
      if (legitCore.length < 4) continue;

      const legitFolded = foldHomoglyphs(legitCore);
      const legitHyphen = legitNorm.replace(/\./g, '-');
      const boundaryNormRe = new RegExp('(^|[.-])' + escapeRegExp(legitNorm) + '([.-]|$)');
      const boundaryFoldedNormRe = new RegExp('(^|[.-])' + escapeRegExp(foldHomoglyphs(legitNorm)) + '([.-]|$)');
      const boundaryHyphenRe = new RegExp('(^|[.-])' + escapeRegExp(legitHyphen) + '([.-]|$)');

      if ((boundaryNormRe.test(clean) || boundaryHyphenRe.test(foldedFull) || boundaryFoldedNormRe.test(foldedFull)) && !domainMatches(clean, legitNorm)) {
        return {
          type: 'brand-subdomain',
          target: legitNorm,
          detail: `Domain "${clean}" imitates or embeds "${legitNorm}" inside a different domain to appear official.`
        };
      }

      if (hostCore !== legitCore) {
        // Exact match after homoglyph folding (e.g., g00gle vs google, npte1 vs nptel, rnicrosoft vs microsoft)
        if (hostFolded === legitFolded) {
          return {
            type: 'homoglyph',
            target: legitNorm,
            detail: `Domain "${clean}" imitates "${legitNorm}" using visually similar characters (homoglyph swap).`
          };
        }

        // Small edit distance typosquatting
        // Only compare edit distance for names long enough to avoid false positives (e.g. "zoom" vs "room")
        const maxDist = legitCore.length >= 8 ? 2 : 1;
        const dist = legitCore.length >= 6 ? levenshtein(hostFolded, legitFolded) : Infinity;
        if (dist > 0 && dist <= maxDist && Math.abs(hostFolded.length - legitFolded.length) <= 1) {
          return {
            type: 'typosquat',
            target: legitNorm,
            detail: `Domain "${clean}" looks very similar to "${legitNorm}" (possible typosquatting impersonation).`
          };
        }
      }
    }

    return idn;
  }

  /**
   * Analyzes a URL using Layer 1 (URL heuristics/typosquatting/shortener/file extension)
   * and Layer 3 (bundled offline URLhaus-compatible threat list).
   */
  let defaultPhishFilter = null;
  function setPhishFilter(f) { defaultPhishFilter = f && typeof f.has === 'function' ? f : null; }

  function analyzeUrl(rawUrl, options) {
    const opts = options || {};
    const threatList = opts.threatList || {};
    const trustedData = opts.trustedData || {};
    const reasons = [];

    if (!rawUrl || typeof rawUrl !== 'string') {
      return { url: '', host: '', score: 0, severity: 'safe', severityLabel: 'Safe', reasons: [], isTrusted: false };
    }

    const trimmed = rawUrl.trim();
    if (trimmed.startsWith('chrome://') || trimmed.startsWith('edge://') || trimmed.startsWith('about:') || trimmed.startsWith('chrome-extension://')) {
      return { url: trimmed, host: 'browser-internal', score: 0, severity: 'safe', severityLabel: 'Safe', reasons: [], isTrusted: true };
    }

    if (/^\s*javascript:/i.test(trimmed)) {
      addReason(reasons, {
        code: 'JAVASCRIPT_URI',
        layer: 'Layer 1 — URL Check',
        title: 'Executable javascript: link',
        detail: 'Clicking this link runs script code directly inside the page instead of opening a safe web address.',
        points: 45
      });
      const score = computeScore(reasons);
      return { url: trimmed, host: '', score, severity: getSeverity(score), severityLabel: getSeverityLabel(getSeverity(score)), reasons, isTrusted: false };
    }

    if (/^\s*data:/i.test(trimmed) && !/^\s*data:image\//i.test(trimmed)) {
      addReason(reasons, {
        code: 'DATA_URI',
        layer: 'Layer 1 — URL Check',
        title: 'Inline data: URI payload',
        detail: 'Links using data: URIs can embed disguised HTML phishing pages or file payloads with no verifiable website host.',
        points: 40
      });
      const score = computeScore(reasons);
      return { url: trimmed, host: 'inline-data', score, severity: getSeverity(score), severityLabel: getSeverityLabel(getSeverity(score)), reasons, isTrusted: false };
    }

    const parsed = safeParseUrl(trimmed);
    if (!parsed) {
      return { url: trimmed, host: '', score: 0, severity: 'safe', severityLabel: 'Safe', reasons: [], isTrusted: false };
    }

    const host = normalizeHost(parsed.hostname);
    const fullLower = (parsed.href || '').toLowerCase();
    const pathAndQuery = (parsed.pathname + parsed.search).toLowerCase();

    const protectedDomains = trustedData.protectedDomains || DEFAULT_PROTECTED_DOMAINS;
    const shorteners = trustedData.shortenerDomains || DEFAULT_SHORTENERS;
    const isTrusted = protectedDomains.some((d) => domainMatches(host, d));

    // Layer 3 — Offline URLhaus-compatible threat list (O(1) Set/Map lookup)
    const domainIndex = opts.domainIndex || buildDomainIndex(threatList.maliciousDomains);
    const matchedDomainEntry = lookupDomainInIndex(host, domainIndex);
    if (matchedDomainEntry) {
      const dom = matchedDomainEntry.domain || host;
      const note = matchedDomainEntry.note ? ` ${matchedDomainEntry.note}` : '';
      const src = matchedDomainEntry.source || 'Offline Threat List';
      addReason(reasons, {
        code: 'OFFLINE_BLOCKLIST_DOMAIN',
        layer: 'Layer 3 — Offline Threat List',
        title: `Matched offline threat list (${src})`,
        detail: `"${host}" matches known malicious domain "${dom}".${note}`,
        points: 65
      });
    }

    // Layer 3b - bundled Phishing.Database snapshot (Bloom filter, exact hostname)
    const phishFilter = opts.phishFilter || defaultPhishFilter;
    if (!matchedDomainEntry && !isTrusted && phishFilter && host && phishFilter.has(host)) {
      addReason(reasons, {
        code: 'PHISHING_DB_HOST',
        layer: 'Layer 3 — Offline Threat List',
        title: 'Listed in the Phishing.Database snapshot',
        detail: `"${host}" appears in the bundled list of reported phishing hosts. Lists age quickly, so treat this as a strong warning rather than proof.`,
        points: 60
      });
    }

    const badPatterns = Array.isArray(threatList.maliciousUrlPatterns) ? threatList.maliciousUrlPatterns : [];
    for (const entry of badPatterns) {
      const pat = (typeof entry === 'string' ? entry : entry.pattern || '').toLowerCase();
      if (pat && fullLower.includes(pat)) {
        addReason(reasons, {
          code: 'OFFLINE_BLOCKLIST_PATTERN',
          layer: 'Layer 3 — Offline Threat List',
          title: 'Matched known malicious URL pattern',
          detail: `URL contains flagged signature "${pat}" from the bundled offline URLhaus-compatible list.`,
          points: 55
        });
        break;
      }
    }

    // Layer 1 — Shortened link check
    const isShortener = shorteners.some((s) => domainMatches(host, s));
    if (isShortener) {
      addReason(reasons, {
        code: 'URL_SHORTENER',
        layer: 'Layer 1 — URL Check',
        title: `Shortened link hides destination (${host})`,
        detail: 'Shortened links shared in student groups can conceal unsafe downloads or redirects. Verify the real destination before opening.',
        points: 25
      });
    }

    // Layer 1 — Typosquatting / homoglyph / punycode check
    const typo = checkTyposquatting(host, protectedDomains);
    if (typo) {
      addReason(reasons, {
        code: typo.type === 'punycode' || typo.type === 'idn' ? 'PUNYCODE_DOMAIN' : 'TYPOSQUATTING',
        layer: 'Layer 1 — URL Check',
        title: typo.type === 'idn' ? 'Non-English domain name' : typo.type === 'punycode' ? 'Punycode lookalike domain' : `Possible impersonation of ${typo.target}`,
        detail: typo.detail,
        points: typo.type === 'idn' ? 10 : typo.type === 'homoglyph' || typo.type === 'brand-subdomain' ? 40 : 30
      });
    }

    // Layer 1 — Unencrypted HTTP (softer on private college lab/router LANs)
    const isLan = isPrivateLanIp(host);
    if (parsed.protocol === 'http:' && !isLocalHost(host)) {
      addReason(reasons, {
        code: 'INSECURE_HTTP',
        layer: 'Layer 1 — URL Check',
        title: isLan ? 'Local network HTTP portal' : 'Unencrypted HTTP connection',
        detail: isLan
          ? 'This is a private local-network address over HTTP (common for college lab portals). Trust only on your campus/home network.'
          : 'This address does not use HTTPS, meaning downloads or links could be tampered with on public or college Wi-Fi.',
        points: isLan ? 5 : 15
      });
    }

    // Layer 1 — Raw IP address host (skip private LAN IPs to reduce college lab false positives)
    if (isIpAddress(host) && !isLocalHost(host) && !isLan) {
      addReason(reasons, {
        code: 'RAW_IP_HOST',
        layer: 'Layer 1 — URL Check',
        title: 'Direct IP address instead of domain name',
        detail: `Hosting downloads directly at "${host}" bypasses standard domain reputation checks.`,
        points: 25
      });
    }

    // Layer 1 — Embedded '@' credential lure
    if (parsed.username || parsed.password) {
      addReason(reasons, {
        code: 'AT_SYMBOL_LURE',
        layer: 'Layer 1 — URL Check',
        title: 'Deceptive @ redirect syntax in URL',
        detail: 'Everything before "@" is ignored by the browser as a username to disguise the real destination host.',
        points: 40
      });
    }

    // Layer 1 — High-risk TLDs (ignore if explicitly trusted)
    const suspiciousTlds = Array.isArray(threatList.suspiciousTlds) && threatList.suspiciousTlds.length
      ? threatList.suspiciousTlds
      : DEFAULT_SUSPICIOUS_TLDS;
    if (!isTrusted) {
      for (const tld of suspiciousTlds) {
        if (host.endsWith(tld.toLowerCase())) {
          addReason(reasons, {
            code: 'SUSPICIOUS_TLD',
            layer: 'Layer 1 — URL Check',
            title: `High-risk domain extension (${tld})`,
            detail: `The "${tld}" TLD is frequently used by throwaway malware or fake PDF download sites.`,
            points: 15
          });
          break;
        }
      }
    }

    // Layer 1 — Open redirect parameter check
    if (/[?&](redirect|url|next|dest|destination|goto|target)=https?%3a%2f%2f/i.test(pathAndQuery) ||
        /[?&](redirect|url|next|dest|destination|goto|target)=https?:\/\//i.test(pathAndQuery)) {
      addReason(reasons, {
        code: 'OPEN_REDIRECT',
        layer: 'Layer 1 — URL Check',
        title: 'Chained redirect parameter detected',
        detail: 'This link passes another URL inside its query string, which can bounce you away from the expected site.',
        points: 15
      });
    }

    // Layer 1 — Suspicious excessive subdomains
    if (host.split('.').length >= 5 && !isIpAddress(host) && !isTrusted) {
      addReason(reasons, {
        code: 'EXCESSIVE_SUBDOMAINS',
        layer: 'Layer 1 — URL Check',
        title: 'Unusually long subdomain chain',
        detail: `Address "${host}" chains many subdomains, a common technique to push the real domain out of sight.`,
        points: 15
      });
    }

    // Layer 1 — Inspect filename embedded in URL path
    const pathBase = parsed.pathname.split('/').pop() || '';
    if (pathBase && pathBase.includes('.')) {
      const fileResult = analyzeFilename(pathBase);
      for (const fr of fileResult.reasons) {
        addReason(reasons, fr);
      }
    }

    // Also inspect download filename hint in query params (e.g., ?file=notes.pdf.exe)
    for (const [k, v] of parsed.searchParams.entries()) {
      if (/^(file|filename|name|dl|download|attachment)$/i.test(k) && v.includes('.')) {
        const qFile = analyzeFilename(v);
        for (const fr of qFile.reasons) {
          addReason(reasons, fr);
        }
      }
    }

    const score = computeScore(reasons);
    const severity = getSeverity(score);
    return {
      url: parsed.href,
      host,
      isTrusted,
      isShortener,
      score,
      severity,
      severityLabel: getSeverityLabel(severity),
      reasons
    };
  }

  /**
   * Pre-launch download inspection combining filename analysis, URL check, referrer check,
   * and optional MIME-type vs extension mismatch detection.
   */
  function analyzeDownload(item, options) {
    const targetUrl = item.finalUrl || item.url || '';
    const filename = item.filename || '';
    const mime = (item.mime || '').toLowerCase();
    const urlResult = analyzeUrl(targetUrl, options);
    const fileResult = analyzeFilename(filename || targetUrl);

    const reasons = [...urlResult.reasons];
    for (const fr of fileResult.reasons) {
      addReason(reasons, fr);
    }

    // Check MIME mismatch (e.g., file says .pdf but MIME is executable)
    const isExecMime = /application\/(x-msdownload|x-dosexec|x-msdos-program|x-executable|x-sh|x-bat|vnd\.microsoft\.portable-executable|x-msi)/i.test(mime);
    if (isExecMime && fileResult.extension && BENIGN_DISGUISE_EXTENSIONS.has(fileResult.extension)) {
      addReason(reasons, {
        code: 'MIME_MISMATCH',
        layer: 'Layer 1 — Download Check',
        title: 'File type mismatch (executable disguised as document)',
        detail: `The server labeled this file as "${mime}", but the filename ends in .${fileResult.extension}.`,
        points: 50
      });
    }

    // Check if referrer page is flagged separately
    if (item.referrer) {
      const refResult = analyzeUrl(item.referrer, options);
      if (refResult.score >= 45) {
        addReason(reasons, {
          code: 'RISKY_REFERRER',
          layer: 'Layer 3 — Referrer Check',
          title: 'Download came from a risky page',
          detail: `Referring host "${refResult.host}" scored ${refResult.score}/100 for suspicious indicators.`,
          points: 20
        });
      }
    }

    const score = computeScore(reasons);
    const severity = getSeverity(score);
    return {
      url: targetUrl,
      host: urlResult.host,
      filename: fileResult.filename || filename || targetUrl.split('/').pop() || 'unknown-file',
      extension: fileResult.extension,
      doubleExtension: fileResult.doubleExtension,
      mime: mime || 'unknown',
      fileSize: item.fileSize || -1,
      score,
      severity,
      severityLabel: getSeverityLabel(severity),
      reasons
    };
  }

  /**
   * Layer 2 — Detects ClickFix / clipboard-hijack commands and fake CAPTCHA text.
   */
  function analyzeClickFixText(pageText, clipboardText) {
    const reasons = [];
    const text = String(pageText || '');
    const clip = String(clipboardText || '');

    let promptMatches = 0;
    let promptWeight = 0;
    for (const pat of CLICKFIX_PROMPT_PATTERNS) {
      if (pat.re.test(text)) {
        promptMatches += 1;
        promptWeight += pat.weight;
        addReason(reasons, {
          code: 'CLICKFIX_PROMPT_' + promptMatches,
          layer: 'Layer 2 — Anti-ClickFix Guard',
          title: pat.label,
          detail: 'Deceptive ClickFix / fake CAPTCHA pages trick users into running hidden malware commands manually.',
          points: pat.weight
        });
      }
    }

    // Check clipboard payload if captured
    let cmdMatches = 0;
    if (clip) {
      for (const pat of CLICKFIX_COMMAND_PATTERNS) {
        if (pat.re.test(clip)) {
          cmdMatches += 1;
          addReason(reasons, {
            code: 'CLICKFIX_CMD_' + cmdMatches,
            layer: 'Layer 2 — Anti-ClickFix Guard',
            title: `Dangerous clipboard payload: ${pat.label}`,
            detail: 'This site attempted to copy an executable system command to your clipboard.',
            points: pat.weight
          });
        }
      }
    }

    // Only flag pure fake-CAPTCHA phrasing if paired with Run/Paste/Command instructions or clipboard command
    const hasHighSignalPrompt = reasons.some((r) => /win\+|ctrl\+v|terminal|paste|press/i.test(r.title));
    if (!hasHighSignalPrompt && cmdMatches === 0 && promptWeight < 35) {
      return {
        detected: false,
        score: 0,
        severity: 'safe',
        severityLabel: 'Safe',
        reasons: [],
        clipboardPreview: ''
      };
    }

    const score = computeScore(reasons);
    const severity = getSeverity(score);
    return {
      detected: score >= 30 || cmdMatches > 0,
      score,
      severity,
      severityLabel: getSeverityLabel(severity),
      reasons,
      clipboardPreview: clip ? clip.slice(0, 180) : ''
    };
  }

  /**
   * Computes SHA-256 hash using Web Crypto API (returns lowercase hex).
   * Zero upload — entire file/text stays strictly on-device.
   */
  async function sha256Hex(input) {
    const cryptoApi = (typeof globalThis !== 'undefined' && globalThis.crypto) || null;
    if (!cryptoApi || !cryptoApi.subtle) {
      throw new Error('Web Crypto API unavailable');
    }
    let buffer;
    if (typeof input === 'string') {
      buffer = new TextEncoder().encode(input);
    } else if (input instanceof ArrayBuffer) {
      buffer = input;
    } else if (ArrayBuffer.isView(input)) {
      buffer = input.buffer.slice(input.byteOffset, input.byteOffset + input.byteLength);
    } else {
      throw new Error('Unsupported input type for SHA-256');
    }
    const digest = await cryptoApi.subtle.digest('SHA-256', buffer);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  /**
   * Inspects the leading magic bytes of a local file completely offline
   * to catch single-extension disguises (e.g. a Windows .exe silently renamed to notes.pdf).
   */
  function inspectFileBytes(bytesOrBuffer, filename) {
    const u8 = bytesOrBuffer instanceof Uint8Array
      ? bytesOrBuffer
      : (bytesOrBuffer instanceof ArrayBuffer ? new Uint8Array(bytesOrBuffer) : new Uint8Array(0));
    const head = u8.slice(0, 16);
    const hex = Array.from(head.slice(0, 8))
      .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
      .join(' ');

    const fileInfo = analyzeFilename(filename || '');
    const ext = fileInfo.extension;
    const isClaimedDocOrMedia = BENIGN_DISGUISE_EXTENSIONS.has(ext);

    let detectedType = 'Unknown binary/text';
    let isExecutableHeader = false;
    let isArchiveHeader = false;

    if (head.length >= 2 && head[0] === 0x4D && head[1] === 0x5A) {
      detectedType = 'Windows Executable (PE/MZ)';
      isExecutableHeader = true;
    } else if (head.length >= 4 && head[0] === 0x7F && head[1] === 0x45 && head[2] === 0x4C && head[3] === 0x46) {
      detectedType = 'Linux Executable (ELF)';
      isExecutableHeader = true;
    } else if (
      head.length >= 4 &&
      ((head[0] === 0xCF && head[1] === 0xFA && head[2] === 0xED && head[3] === 0xFE) ||
       (head[0] === 0xFE && head[1] === 0xED && head[2] === 0xFA && head[3] === 0xCF) ||
       (head[0] === 0xCA && head[1] === 0xFE && head[2] === 0xBA && head[3] === 0xBE))
    ) {
      detectedType = 'macOS Executable / Java Class';
      isExecutableHeader = true;
    } else if (head.length >= 2 && head[0] === 0x23 && head[1] === 0x21) {
      detectedType = 'Shell / Script File (#!)';
      isExecutableHeader = true;
    } else if (head.length >= 8 && head[0] === 0x4C && head[1] === 0x00 && head[2] === 0x00 && head[3] === 0x00 && head[4] === 0x01 && head[5] === 0x14 && head[6] === 0x02 && head[7] === 0x00) {
      detectedType = 'Windows Shortcut (LNK)';
      isExecutableHeader = true;
    } else if (head.length >= 5 && head[0] === 0x25 && head[1] === 0x50 && head[2] === 0x44 && head[3] === 0x46 && head[4] === 0x2D) {
      detectedType = 'Authentic PDF Document (%PDF-)';
    } else if (head.length >= 4 && head[0] === 0x50 && head[1] === 0x4B && head[2] === 0x03 && head[3] === 0x04) {
      detectedType = 'ZIP / Office OpenXML Container (PK)';
      isArchiveHeader = true;
    } else if (head.length >= 4 && ((head[0] === 0x52 && head[1] === 0x61 && head[2] === 0x72 && head[3] === 0x21) || (head[0] === 0x37 && head[1] === 0x7A && head[2] === 0xBC && head[3] === 0xAF))) {
      detectedType = 'RAR / 7-Zip Archive';
      isArchiveHeader = true;
    } else if (head.length >= 4 && head[0] === 0x89 && head[1] === 0x50 && head[2] === 0x4E && head[3] === 0x47) {
      detectedType = 'PNG Image';
    } else if (head.length >= 3 && head[0] === 0xFF && head[1] === 0xD8 && head[2] === 0xFF) {
      detectedType = 'JPEG Image';
    }

    const reasons = [];
    if (isExecutableHeader && isClaimedDocOrMedia) {
      addReason(reasons, {
        code: 'MAGIC_BYTE_EXEC_MISMATCH',
        layer: 'Layer 1 — Magic-Byte Check',
        title: `Disguised executable inside .${ext} file`,
        detail: `The filename claims to be .${ext}, but its real binary header (${hex}) identifies it as ${detectedType}.`,
        points: 75
      });
    } else if (isArchiveHeader && ext === 'pdf') {
      addReason(reasons, {
        code: 'MAGIC_BYTE_ARCHIVE_IN_PDF',
        layer: 'Layer 1 — Magic-Byte Check',
        title: 'Archive hidden behind .pdf extension',
        detail: `This file is named .pdf, but its binary header (${hex}) is a ZIP/Office container instead of %PDF-.`,
        points: 45
      });
    } else if (isExecutableHeader) {
      addReason(reasons, {
        code: 'MAGIC_BYTE_EXECUTABLE',
        layer: 'Layer 1 — Magic-Byte Check',
        title: `Confirmed executable header (${detectedType})`,
        detail: `Leading bytes ${hex} match an executable format. Run only if verified from an official source.`,
        points: 20
      });
    }

    const score = computeScore(reasons);
    const severity = getSeverity(score);
    return {
      filename: fileInfo.filename,
      extension: ext,
      headerHex: hex,
      detectedType,
      isExecutableHeader,
      mismatch: (isExecutableHeader && isClaimedDocOrMedia) || (isArchiveHeader && ext === 'pdf'),
      score,
      severity,
      severityLabel: getSeverityLabel(severity),
      reasons
    };
  }

  /**
   * Checks a 5-character SHA-256 hash prefix against the local k-anonymity list.
   * Only the 5-char prefix is ever needed for opt-in deep scan lookups.
   */
  function checkHashPrefixOffline(fullOrPrefixHex, threatList) {
    const clean = String(fullOrPrefixHex || '').trim().toLowerCase();
    const prefix = clean.slice(0, 5);
    const list = (threatList && Array.isArray(threatList.knownBadHashPrefixes))
      ? threatList.knownBadHashPrefixes
      : [];
    const match = list.find((entry) => {
      const p = (typeof entry === 'string' ? entry : entry.prefix || '').toLowerCase();
      return p && p === prefix;
    });
    return {
      prefix,
      matched: Boolean(match),
      match: match || null
    };
  }

  /**
   * Parses an imported URLhaus-style CSV or JSON export offline into SafeLink's threatList shape.
   */
  function parseUrlhausImport(rawText) {
    const trimmed = String(rawText || '').trim();
    if (!trimmed) return { domains: [], patterns: [] };

    const domains = [];
    const patterns = [];

    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      const data = JSON.parse(trimmed);
      if (Array.isArray(data.maliciousDomains)) {
        for (const d of data.maliciousDomains) {
          domains.push(typeof d === 'string' ? { domain: d, source: 'Imported Threat List' } : d);
        }
      }
      if (Array.isArray(data.maliciousUrlPatterns)) {
        for (const p of data.maliciousUrlPatterns) {
          patterns.push(typeof p === 'string' ? { pattern: p, source: 'Imported Threat List' } : p);
        }
      }
      // Also support URLhaus JSON object keyed by id or { urls: [...] }
      const rows = Array.isArray(data.urls) ? data.urls : (Array.isArray(data) ? data : Object.values(data).flat());
      for (const row of rows) {
        if (row && typeof row === 'object' && typeof row.url === 'string') {
          const parsed = safeParseUrl(row.url);
          if (parsed && parsed.hostname) {
            domains.push({ domain: normalizeHost(parsed.hostname), source: 'Imported URLhaus JSON', category: row.threat || 'malware' });
          }
        }
      }
      return { domains, patterns };
    }

    // CSV or plain-text domain list
    const lines = trimmed.split(/\r?\n/);
    for (const line of lines) {
      const clean = line.trim();
      if (!clean || clean.startsWith('#')) continue;
      // URLhaus CSV columns often contain quoted URL in column 3
      const urlMatch = clean.match(/https?:\/\/[^"\s,]+/i);
      if (urlMatch) {
        const parsed = safeParseUrl(urlMatch[0]);
        if (parsed && parsed.hostname) {
          domains.push({ domain: normalizeHost(parsed.hostname), source: 'Imported URLhaus CSV' });
        }
      } else if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(clean)) {
        domains.push({ domain: normalizeHost(clean), source: 'Imported Domain List' });
      }
    }
    return { domains, patterns };
  }

  return {
    setPhishFilter,
    DANGEROUS_EXTENSIONS,
    BENIGN_DISGUISE_EXTENSIONS,
    SEVERITY_LEVELS,
    getSeverity,
    getSeverityLabel,
    safeParseUrl,
    normalizeHost,
    domainMatches,
    isPrivateLanIp,
    buildDomainIndex,
    lookupDomainInIndex,
    levenshtein,
    foldHomoglyphs,
    analyzeFilename,
    checkTyposquatting,
    analyzeUrl,
    analyzeDownload,
    analyzeClickFixText,
    inspectFileBytes,
    sha256Hex,
    checkHashPrefixOffline,
    parseUrlhausImport
  };
});
