/* SafeLink offline inspectors (UMD, no network, unit-tested): links, UPI payment strings and downloaded files.
 * Everything here is a heuristic guess from programmed rules. It can miss threats and can flag harmless things. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SafeLinkInspect = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'rb.gy', 'shorturl.at', 'ow.ly', 'buff.ly', 't.ly', 'rebrand.ly', 'lnkd.in', 'tiny.cc', 's.id', 'bit.do', 'v.gd', 'qr.ae', 'l.wl.co'];
  const REDIRECT_PARAMS = ['url', 'redirect', 'redirect_uri', 'redirect_url', 'next', 'return', 'returnurl', 'return_to', 'goto', 'dest', 'destination', 'continue', 'target', 'link', 'u', 'r'];
  const RISKY_EXT = ['exe', 'scr', 'msi', 'bat', 'cmd', 'com', 'pif', 'ps1', 'psm1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh', 'hta', 'jar', 'lnk', 'iso', 'img', 'dll', 'apk', 'reg', 'docm', 'xlsm', 'pptm', 'xlam', 'dotm', 'cpl', 'chm'];
  const DOC_EXT = ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'jpg', 'jpeg', 'png', 'txt', 'mp4', 'mp3'];

  const find = (sev, title, detail) => ({ sev, title, detail: detail || '' });
  function verdict(findings) {
    const bad = findings.filter((f) => f.sev === 'bad').length, warn = findings.filter((f) => f.sev === 'warn').length;
    if (bad) return 'risky';
    if (warn) return 'cant_tell';
    return 'no_signs';
  }
  const LABEL = { risky: 'Warning signs found', cant_tell: 'Some things to check', no_signs: 'No warning signs found (this is not a guarantee)' };
  function result(findings, extra) {
    const v = verdict(findings);
    return Object.assign({ verdict: v, label: LABEL[v], findings }, extra || {});
  }

  // ---------- link ----------
  function inspectLink(raw) {
    const text = String(raw || '').trim();
    if (!text) return { empty: true };
    if (/^upi:\/\//i.test(text)) return inspectUpi(text);
    let u;
    try { u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(text) ? text : 'https://' + text); } catch (_) { return result([find('bad', 'This is not a valid web address')]); }
    const f = [];
    const host = u.hostname.toLowerCase();
    if (!/^https?:$/.test(u.protocol)) f.push(find('bad', 'Unusual link type: ' + u.protocol, 'Only http and https links open normal web pages.'));
    if (u.protocol === 'http:') f.push(find('warn', 'Not encrypted (http)', 'Do not type passwords or card details on this page.'));
    if (u.username || u.password) f.push(find('bad', 'Contains a hidden login part before the real address', 'Text before the "@" is ignored by the browser, and scammers use it to make a link look like a familiar site. The real site is ' + host + '.'));
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || /^\[/.test(u.host)) f.push(find('bad', 'Uses a number address instead of a name', 'Real banks and shops use names.'));
    if (host.split('.').some((l) => l.startsWith('xn--'))) f.push(find('warn', 'Contains look-alike (punycode) characters', 'Letters from other alphabets can imitate familiar names.'));
    if (SHORTENERS.some((s) => host === s || host.endsWith('.' + s))) f.push(find('warn', 'Shortened link: the real destination is hidden', 'This tool works offline so it cannot expand it. For bit.ly you can add a "+" at the end of the link to see the destination page; for tinyurl use preview.tinyurl.com before the code. Do not open it if you do not know the sender.'));
    if (u.port && !['80', '443'].includes(u.port)) f.push(find('warn', 'Unusual port ' + u.port));
    if (host.split('.').length >= 5) f.push(find('warn', 'Very many sub-domain parts', 'Only the last two or three parts name the real site.'));
    for (const [k, v] of u.searchParams) {
      if (REDIRECT_PARAMS.includes(k.toLowerCase()) && /^(https?:)?\/\//i.test(v)) { f.push(find('warn', 'Link forwards you to another site (' + k + '=)', 'Destination: ' + v.slice(0, 120))); break; }
    }
    if (/%2f%2f|%3a%2f%2f/i.test(u.search) && !f.some((x) => x.title.startsWith('Link forwards'))) f.push(find('warn', 'Contains an encoded web address in the query', 'It may forward you elsewhere.'));
    const m = u.pathname.toLowerCase().match(/\.([a-z0-9]{2,5})$/);
    if (m && RISKY_EXT.includes(m[1])) f.push(find('bad', 'Link points straight to a ".' + m[1] + '" file', 'Downloading and opening it can run a program.'));
    if (u.href.length > 300) f.push(find('warn', 'Extremely long link'));
    let analyzer = null;
    try {
      const A = (typeof SafeLinkAnalyzer !== 'undefined') ? SafeLinkAnalyzer : (typeof require === 'function' ? require('./analyzer.js') : null);
      if (A && A.analyzeUrl) {
        const a = A.analyzeUrl(u.href);
        analyzer = { score: a.score, isTrusted: a.isTrusted };
        for (const r of (a.reasons || [])) f.push(find(r.points >= 35 || (r.weight || 0) >= 35 ? 'bad' : 'warn', r.title || r.label || r.message || 'Rule matched', r.detail || r.description || ''));
      }
    } catch (_) { /* analyzer optional */ }
    return result(f, { host, analyzer, kind: 'link' });
  }

  // ---------- UPI ----------
  function inspectUpi(raw) {
    const text = String(raw || '').trim();
    let u;
    try { u = new URL(text); } catch (_) { return result([find('bad', 'Not a valid UPI payment string')], { kind: 'upi' }); }
    if (u.protocol.toLowerCase() !== 'upi:') return result([find('bad', 'Not a UPI payment string')], { kind: 'upi' });
    const p = {};
    for (const [k, v] of u.searchParams) p[k.toLowerCase()] = v;
    const f = [];
    const action = (u.hostname || '').toLowerCase();
    const pa = (p.pa || '').trim(), pn = (p.pn || '').trim(), am = (p.am || '').trim();
    if (action !== 'pay') f.push(find('warn', 'Action is "' + action + '"', 'Normal payment codes use "pay".'));
    if (!/^[a-z0-9._-]{2,256}@[a-z][a-z0-9.-]{1,64}$/i.test(pa)) f.push(find('bad', 'Payee UPI ID is missing or malformed', pa || '(none)'));
    if (!pn) f.push(find('warn', 'No payee name in the code', 'Check the name your UPI app shows before you pay.'));
    if (am) {
      const n = Number(am);
      if (!isFinite(n) || n <= 0) f.push(find('bad', 'Amount is not a valid number', am));
      else if (n >= 10000) f.push(find('warn', 'Large pre-filled amount: INR ' + n, 'Confirm the amount is what you expect.'));
      else f.push(find('warn', 'Amount is pre-filled: INR ' + n, 'Check it before you enter your PIN.'));
    }
    if (p.cu && p.cu.toUpperCase() !== 'INR') f.push(find('warn', 'Currency is ' + p.cu));
    f.push(find('warn', 'Remember: scanning a UPI code or entering your UPI PIN always SENDS money', 'You never need a PIN or a scan to receive money. If someone says you will "get" money by scanning, it is a scam.'));
    return result(f, { kind: 'upi', payee: { vpa: pa, name: pn, amount: am || null, note: p.tn || '' } });
  }

  // ---------- files ----------
  function ascii(bytes, start, end) { let s = ''; for (let i = start; i < end && i < bytes.length; i++) { const c = bytes[i]; s += c >= 32 && c < 127 || c === 10 || c === 13 || c === 9 ? String.fromCharCode(c) : ' '; } return s; }
  const u16 = (b, o) => b[o] | (b[o + 1] << 8);
  const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;

  function zipEntries(b) {
    let eocd = -1;
    for (let i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 5 && b[i + 3] === 6) { eocd = i; break; }
    if (eocd < 0) return null;
    const count = u16(b, eocd + 10); let off = u32(b, eocd + 16); const out = [];
    for (let n = 0; n < count && n < 5000 && off + 46 <= b.length; n++) {
      if (u32(b, off) !== 0x02014b50) break;
      const flags = u16(b, off + 8), usize = u32(b, off + 24), csize = u32(b, off + 20), nlen = u16(b, off + 28), xlen = u16(b, off + 30), clen = u16(b, off + 32);
      out.push({ name: ascii(b, off + 46, off + 46 + nlen), encrypted: !!(flags & 1), usize, csize });
      off += 46 + nlen + xlen + clen;
    }
    return out;
  }

  const SCRIPT_PATTERNS = [
    [/powershell[^\n]{0,80}\s-(e|enc|encodedcommand)\b/i, 'bad', 'Runs an encoded (hidden) PowerShell command'],
    [/FromBase64String|\batob\s*\(/i, 'warn', 'Decodes hidden (base64) data'],
    [/\b(IEX|Invoke-Expression)\b/i, 'bad', 'Runs text as code (Invoke-Expression)'],
    [/DownloadString|DownloadFile|Net\.WebClient|Invoke-WebRequest|\bwget\b|\bcurl\b[^\n]{0,60}http/i, 'warn', 'Downloads something from the internet'],
    [/certutil[^\n]{0,40}-urlcache|bitsadmin[^\n]{0,40}\/transfer/i, 'bad', 'Uses a Windows tool to fetch files in a hiding way'],
    [/mshta(\.exe)?\s|regsvr32[^\n]{0,40}\/i:http|rundll32[^\n]{0,40}javascript:/i, 'bad', 'Launches a program through a trusted Windows tool (a common trick)'],
    [/WScript\.Shell|ActiveXObject|Scripting\.FileSystemObject/i, 'warn', 'Controls Windows from a script'],
    [/\beval\s*\(|new\s+Function\s*\(/i, 'warn', 'Runs text as code (eval)'],
    [/schtasks[^\n]{0,40}\/create|CurrentVersion\\Run\b|reg\s+add[^\n]{0,60}\\Run/i, 'bad', 'Sets itself to start automatically'],
    [/Set-MpPreference[^\n]{0,60}Disable|netsh\s+advfirewall[^\n]{0,40}off|vssadmin[^\n]{0,20}delete\s+shadows/i, 'bad', 'Turns off protection or deletes backups'],
    [/[A-Za-z0-9+\/=]{400,}/, 'warn', 'Contains a very long block of unreadable data'],
    [/String\.fromCharCode\s*\((\s*\d+\s*,){20,}/i, 'warn', 'Builds code from number lists to hide it']
  ];

  function inspectFile(name, bytes) {
    const f = [];
    const fname = String(name || '').replace(/[\u202a-\u202e]/g, function () { f.push(find('bad', 'File name contains a hidden text-direction character', 'It can flip the displayed extension to disguise a program.')); return ''; });
    const parts = fname.toLowerCase().split('.');
    const ext = parts.length > 1 ? parts.pop() : '';
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
    if (!b.length) return result([find('warn', 'File is empty')], { kind: 'file' });
    if (RISKY_EXT.includes(ext)) f.push(find(['docm', 'xlsm', 'pptm', 'xlam', 'dotm'].includes(ext) ? 'warn' : 'bad', 'File type ".' + ext + '" can run code', 'Only open it if you asked for it and trust the sender.'));
    if (parts.length > 1 && DOC_EXT.includes(parts[parts.length - 1]) && RISKY_EXT.includes(ext)) f.push(find('bad', 'Double extension: looks like a document but is ".' + ext + '"', fname));
    let kind = 'unknown';
    const head = b;
    if (head[0] === 0x4d && head[1] === 0x5a) kind = 'exe';
    else if (head[0] === 0x50 && head[1] === 0x4b && (head[2] === 3 || head[2] === 5)) kind = 'zip';
    else if (head[0] === 0xd0 && head[1] === 0xcf && head[2] === 0x11 && head[3] === 0xe0) kind = 'ole';
    else if (ascii(head, 0, 5) === '%PDF-') kind = 'pdf';
    else if (head[0] === 0x7f && ascii(head, 1, 4) === 'ELF') kind = 'elf';
    else if (head[0] === 0x4c && head[1] === 0 && head[2] === 0 && head[3] === 0 && head[4] === 1 && head[5] === 0x14) kind = 'lnk';
    else if (ascii(head, 0, 2) === '#!') kind = 'script';
    if (kind === 'exe' && !['exe', 'dll', 'scr', 'com', 'sys', 'cpl', 'msi'].includes(ext)) f.push(find('bad', 'Windows program disguised as ".' + (ext || 'no extension') + '"', 'The file starts like a program (MZ header).'));
    if (kind === 'exe' && ['exe', 'dll', 'scr', 'com'].includes(ext)) f.push(find('warn', 'This is a Windows program', 'Offline checks cannot tell whether it is harmful. Scan it with a trusted antivirus or an online scanner before running.'));
    if (kind === 'elf') f.push(find('warn', 'This is a Linux program'));
    if (kind === 'lnk') f.push(find('bad', 'Windows shortcut file', 'Shortcut files can silently run commands; they are a common way to deliver malware.'));
    if (kind === 'zip') {
      const ents = zipEntries(b);
      if (!ents) f.push(find('warn', 'Archive structure could not be read'));
      else {
        const names = ents.map((e) => e.name.toLowerCase());
        const isOffice = ['docx', 'xlsx', 'pptx', 'docm', 'xlsm', 'pptm', 'dotm', 'xlam'].includes(ext);
        if (names.some((n) => /vbaproject\.bin$/.test(n))) f.push(find(isOffice && !/m$|am$/.test(ext) ? 'bad' : 'warn', 'Contains Office macros (VBA)', 'Macros can run code when you click "Enable content". Do not enable them unless you fully trust the sender.'));
        if (ents.some((e) => e.encrypted)) f.push(find('warn', 'Password-protected archive', 'Scammers use passwords so antivirus cannot look inside.'));
        const exe = ents.filter((e) => { const m = e.name.toLowerCase().match(/\.([a-z0-9]{2,5})$/); return m && RISKY_EXT.includes(m[1]) && !['docm', 'xlsm', 'pptm', 'xlam', 'dotm'].includes(m[1]); });
        if (exe.length && !isOffice) f.push(find('bad', 'Archive contains program or script files', exe.slice(0, 5).map((e) => e.name).join(', ')));
        if (isOffice && names.some((n) => /^word\/embeddings\/|\/oleobject\d*\.bin$|activex/.test(n))) f.push(find('warn', 'Document embeds objects', 'Embedded objects can launch other files.'));
        if (names.some((n) => /externalrelationships|\.rels$/.test(n)) && isOffice) { const txt = ascii(b, 0, Math.min(b.length, 2e6)); if (/TargetMode="External"[^>]{0,200}(\.exe|\.hta|\.js|\.vbs|http)/i.test(txt) && /oleobject|attachedTemplate/i.test(txt)) f.push(find('warn', 'Document links to something outside itself')); }
        const tu = ents.reduce((s, e) => s + e.usize, 0), tc = ents.reduce((s, e) => s + e.csize, 0) || 1;
        if (tu / tc > 200 && tu > 1e8) f.push(find('warn', 'Archive expands enormously (possible zip bomb)'));
        if (ents.length >= 5000) f.push(find('warn', 'Archive holds a huge number of files'));
      }
    }
    if (kind === 'ole') {
      const txt = ascii(b, 0, Math.min(b.length, 4e6));
      if (/VBA|_VBA_PROJECT|Macros/.test(txt)) f.push(find('warn', 'Old-format Office file with macros', 'Macros can run code when you click "Enable content".'));
      if (/AutoOpen|Auto_Open|Document_Open|Workbook_Open|Shell\(|CreateObject|WScript/i.test(txt)) f.push(find('bad', 'Macro runs by itself and uses system commands'));
    }
    if (kind === 'pdf') {
      const txt = ascii(b, 0, Math.min(b.length, 4e6));
      if (/\/Launch\b/.test(txt)) f.push(find('bad', 'PDF can launch other programs (/Launch)'));
      if (/\/JavaScript|\/JS\b/.test(txt)) f.push(find('warn', 'PDF contains JavaScript'));
      if (/\/OpenAction|\/AA\b/.test(txt)) f.push(find('warn', 'PDF does something automatically when opened'));
      if (/\/EmbeddedFile/.test(txt)) f.push(find('warn', 'PDF has files attached inside it'));
    }
    const textLike = kind === 'script' || kind === 'unknown' || ['ps1', 'bat', 'cmd', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'hta', 'psm1', 'reg', 'sh'].includes(ext);
    if (textLike) {
      const txt = ascii(b, 0, Math.min(b.length, 1e6));
      const seen = new Set();
      for (const [re, sev, title] of SCRIPT_PATTERNS) if (re.test(txt) && !seen.has(title)) { seen.add(title); f.push(find(sev, title)); }
    }
    return result(f, { kind: 'file', detected: kind, size: b.length });
  }

  return { inspectLink, inspectUpi, inspectFile, SHORTENERS, LABEL };
});
