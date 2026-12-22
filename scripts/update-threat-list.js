#!/usr/bin/env node
/* SafeLink Guardian v2 — refresh the bundled offline threat list.
 *
 * Run (Node 18+):  node scripts/update-threat-list.js [--out data/threat-lists.json] [--feed <url-or-file>]
 *
 * Downloads a public URLhaus-derived domain list (URLhaus data is CC0; this default mirror
 * republishes it as plain text), cleans it, and merges it into data/threat-lists.json.
 * The extension itself never downloads anything: refresh = run this script, then reload the extension.
 * Hand-written demo entries (objects) in the existing file are kept; only plain-string entries are replaced.
 */
'use strict';
const fs = require('fs');
const path = require('path');

const DEFAULT_FEED = 'https://raw.githubusercontent.com/curbengh/urlhaus-filter/gh-pages/urlhaus-filter-domains.txt';
const root = path.join(__dirname, '..');
const argv = process.argv.slice(2);
const arg = (name, dflt) => { const i = argv.indexOf(name); return i >= 0 && argv[i + 1] ? argv[i + 1] : dflt; };
const outPath = path.resolve(arg('--out', path.join(root, 'data', 'threat-lists.json')));
const feed = arg('--feed', DEFAULT_FEED);

// Big shared platforms: never block the whole platform because one customer subdomain is bad.
const SHARED_PARENTS = new Set([
  'pages.dev', 'r2.dev', 'workers.dev', 'github.io', 'githubusercontent.com', 'vercel.app', 'netlify.app',
  'amazonaws.com', 'cloudfront.net', 'trycloudflare.com', 'duckdns.org', 'herokuapp.com', 'firebaseapp.com',
  'web.app', 'appspot.com', 'blogspot.com', 'wordpress.com', 'weebly.com', 'wixsite.com', 'onrender.com',
  'surge.sh', 'supabase.co', 'ngrok.io', 'ngrok-free.app', 'azurewebsites.net', 'googleusercontent.com',
  'storage.googleapis.com', 'drive.google.com', 'docs.google.com', 'dropbox.com', '1drv.com', 'onedrive.live.com',
  'discordapp.com', 'discord.com', 'telegram.org', 't.me', 'mediafire.com', 'mega.nz', 'sourceforge.net',
  'bit.ly', 'tinyurl.com', 'linktr.ee', 'notion.site', 'canva.com', 'medium.com', 'sites.google.com',
  'aliyuncs.com', 'myqcloud.com', 'volces.com', 'screenconnect.com'
]);

function isPrivateOrReservedIp(h) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 10 || a === 127 || a === 0 || a >= 224 || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
}
const HOST_RE = /^(?=.{3,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$/;
const IP_RE = /^(\d{1,3}\.){3}\d{1,3}$/;

function cleanFeed(text, protectedDomains) {
  const prot = protectedDomains.map((d) => d.toLowerCase());
  const seen = new Set();
  const stats = { read: 0, kept: 0, droppedInvalid: 0, droppedPrivateIp: 0, droppedProtected: 0, droppedSharedParent: 0 };
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim().toLowerCase();
    if (!line || line.startsWith('#')) continue;
    stats.read++;
    const h = line.replace(/^www\./, '').replace(/\.$/, '');
    const isIp = IP_RE.test(h);
    if (isIp ? h.split('.').some((o) => Number(o) > 255) : !HOST_RE.test(h)) { stats.droppedInvalid++; continue; }
    if (isIp && isPrivateOrReservedIp(h)) { stats.droppedPrivateIp++; continue; }
    if (!isIp && prot.some((p) => h === p || h.endsWith('.' + p))) { stats.droppedProtected++; continue; }
    if (!isIp && SHARED_PARENTS.has(h)) { stats.droppedSharedParent++; continue; }
    if (!seen.has(h)) { seen.add(h); stats.kept++; }
  }
  return { domains: Array.from(seen).sort(), stats };
}

async function readFeed(src) {
  if (/^https?:\/\//i.test(src)) {
    const res = await fetch(src);
    if (!res.ok) throw new Error(`Feed download failed: HTTP ${res.status}`);
    return res.text();
  }
  return fs.readFileSync(src, 'utf8');
}

(async () => {
  const existing = JSON.parse(fs.readFileSync(outPath, 'utf8'));
  const trusted = JSON.parse(fs.readFileSync(path.join(root, 'data', 'trusted-sources.json'), 'utf8'));
  const protectedDomains = [...(trusted.protectedDomains || []), ...(trusted.trustedSources || []).map((s) => new URL(s.url).hostname.replace(/^www\./, ''))];
  const text = await readFeed(feed);
  const headerUpdated = (/^#\s*Updated:\s*(.+)$/im.exec(text) || [])[1] || 'unknown';
  const { domains, stats } = cleanFeed(text, protectedDomains);
  if (domains.length < 100) throw new Error(`Refusing to write: only ${domains.length} domains parsed (feed may be broken).`);
  const demo = (existing.maliciousDomains || []).filter((e) => e && typeof e === 'object');
  existing.maliciousDomains = [...demo, ...domains];
  existing.updatedAt = new Date().toISOString();
  existing.feedSnapshot = { source: 'URLhaus (abuse.ch, CC0) via public mirror', feedUpdated: headerUpdated, domainsFromFeed: domains.length, ...stats };
  fs.writeFileSync(outPath, JSON.stringify(existing, null, 1) + '\n');
  console.log(`Wrote ${existing.maliciousDomains.length} domains (${demo.length} demo + ${domains.length} feed) to ${outPath}`);
  console.log(stats);
})().catch((e) => { console.error(e.message); process.exit(1); });
