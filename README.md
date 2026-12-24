# SafeLink Guardian v2 — Browser Extension (Manifest V3)

> **Browse Smart. Verify First.**  
> A local-first, offline-first pre-download threat analyzer built for students, home users, and college computer labs.

## Install in 3 Easy Steps (Zero Build Tools, Zero Setup)

1. Open **Chrome**, **Edge**, or **Brave** and go to `chrome://extensions` (or `edge://extensions`).
2. Turn ON **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the repository folder, the one that directly contains `manifest.json`  
   (after unzipping from GitHub, make sure you pick the inner folder, not a folder that only contains another folder).

Pin **SafeLink Guardian v2** to your toolbar. Core offline protection and the QA toolkit need no account, API key, or backend. Optional online reputation checks require a separately configured server and provider API keys.

## Quick 30-Second Demo

1. Click the **SafeLink Guardian v2** toolbar icon.
2. Click **Open Test Lab**.
3. Try any of the 7 safe offline scenarios (no real malware, using RFC 2606 `.example` / `.invalid` domains):
   - **Disguised `.pdf.exe` Download** — triggers the real pre-launch Warning Page with risk breakdown, *Go Back & Remove Safely*, *Find a Trusted Copy*, and *Proceed Anyway*.
   - **Fake CAPTCHA / Anti-ClickFix Guard** — catches `Win+R` / `Ctrl+V` PowerShell clipboard hijack prompts.
   - **Offline URLhaus Match** — blocks known malicious hosts locally from `data/threat-lists.json`.
   - **Academic Typosquatting & Homoglyphs** — flags `npte1-ac-in.free-notes.xyz` and `g00gle.com`.
   - **Shortened WhatsApp/Telegram Links** — warns on `bit.ly` / `tinyurl.com` / etc. before clicking.
   - **Unicode RTLO Spoofing** — detects invisible `\u202E` characters disguising extensions.
   - **Renamed `.exe` Magic-Byte Check** — inspects leading binary header bytes (`4D 5A` / `MZ`) to catch executables renamed to `.pdf`.

You can also **right-click any link** on any webpage (WhatsApp Web, Gmail, Discord, etc.) and choose **Verify link with SafeLink Guardian** for an instant offline check before opening.

## What's Inside (3-Layer Architecture)

| Layer | Feature | Files |
|---|---|---|
| **Layer 1 — URL & DOM Check** | Typosquatting, homoglyphs, punycode, shorteners, `blob:` unwrapping, hidden clickjacking overlays, fake competing download buttons, double extensions (`.pdf.exe`), space-before-dot tricks, RTLO spoofing, MIME mismatches, and on-device **magic-byte header inspection** | `src/core/analyzer.js`, `src/content/content-script.js` |
| **Layer 2 — Anti-ClickFix Guard** | Intercepts sneaky programmatic clipboard writes (`writeText`, `write([ClipboardItem])`, `execCommand('copy')`, `copy` events) paired with ClickFix / fake CAPTCHA instructions without breaking normal copy/paste, plus debounced SPA scanning | `src/content/clickfix-main.js`, `src/content/content-script.js` |
| **Layer 3 — Offline Threat Lists** | Bundled threat list (`data/threat-lists.json`): ~21,000 malware domains/IPs from a cleaned snapshot of the public URLhaus feed, plus safe demo entries, with $O(1)$ `Set`/`Map` domain indexing + local JSON/CSV import (up to 25,000 more) — zero external API calls | `data/threat-lists.json`, `src/background/service-worker.js` |
| **Pre-Launch Download Guard** | Inspects downloads on-device via `chrome.downloads.onCreated` & `onDeterminingFilename`, pauses high-risk downloads, and shows explainable warnings with safe choices | `src/background/service-worker.js`, `src/warning/*` |
| **Trusted Learning Sources** | One-click access to **NPTEL**, **SWAYAM**, **OpenStax**, **NDLI**, **MIT OpenCourseWare**, and **arXiv** | `data/trusted-sources.json`, `src/popup/*`, `src/warning/*` |
| **Opt-In Deep Scan (Default OFF)** | Computes SHA-256 strictly on-device via Web Crypto API and checks only the **5-character k-anonymity hash prefix** | `src/core/analyzer.js`, `src/popup/*`, `src/background/service-worker.js` |

## Privacy & Permissions

- **Zero browsing history uploaded** — core protection runs 100% offline.
- **Host access**: content scripts run on http/https pages to check links and block clipboard hijacking, and Chrome requires the same host access for the tracking-parameter cleaner and HTTPS-First redirect rules. Page content is analysed on the device and is never uploaded.
- **Permission-scoped access**: required browser permissions support downloads, storage, active tabs, notifications, context menus and WebRTC privacy settings. Optional cookie, browsing-data and per-site host permissions are requested only when you invoke those tools.
- **Guard Suite permissions (v2.4.0)**: `webRequest` (read-only: counts blocked requests and spots tracking cookies, kept in memory/local storage) and `scripting` (injects hide-ad-box CSS). Request logs stay on the device.
- **Trusted Sites Allowlist**: 1-click campus/intranet allowlist for college lab portals while still blocking critical disguised files (`.pdf.exe`, RTLO, MIME mismatch).
- **Sender privilege separation**: content scripts can only read config and save their own tab report; settings, imports, and download actions require extension pages.
- **No `web_accessible_resources`** — reduces website fingerprinting exposure; warning banners render inside isolated Shadow DOM.
- **Opt-in deep scan** is **OFF by default** and shares only a 5-character SHA-256 prefix if explicitly enabled with your own HTTPS prefix endpoint.

## Updating the Offline Threat List (Optional)

**Developer refresh (recommended):** run `node scripts/update-threat-list.js` (Node 20+). It downloads the current public URLhaus-derived domain list, removes private/LAN IPs, protected sites and big shared platforms, and rewrites `data/threat-lists.json`. Then reload the extension. The extension itself never downloads anything.

**No-code import:**

You can also expand offline coverage anytime with zero coding:
1. Download an official offline URLhaus CSV/JSON feed or plain-text domain list.
2. Open the SafeLink popup → **More** tab → **Import JSON / CSV**.
3. The list is parsed and stored locally inside `chrome.storage.local`.

## Project Structure

```
safelink-guardian/
├── manifest.json                 # Manifest V3 config
├── package.json                  # npm run check / npm test
├── icons/                        # Shield PNG icons (16, 48, 128)
├── data/
│   ├── threat-lists.json         # Bundled offline URLhaus-format feed (demo entries + cleaned public snapshot)
│   └── trusted-sources.json      # 50+ trusted learning/official-download sources, protected & shortener lists
├── rules/
│   ├── adblock-rules.json        # Ad & tracker declarativeNetRequest ruleset
│   └── tracking-cleaner.json     # Tracking-parameter cleaner ruleset
├── src/
│   ├── core/analyzer.js          # Shared offline threat engine
│   ├── background/service-worker.js
│   ├── content/
│   │   ├── clickfix-main.js      # MAIN-world Anti-ClickFix clipboard guard
│   │   ├── diagnostics-main.js   # In-memory QA diagnostics (MAIN world)
│   │   └── content-script.js     # Layer 1 DOM scanner, Shadow DOM banner, shields
│   ├── popup/                    # Popup (Shield / Check / Learn / More / Privacy)
│   ├── toolkit/                  # Free Testing Toolkit page
│   ├── warning/                  # Pre-launch download warning page
│   └── shared/theme.css          # Shared visual design tokens
├── demo/test-lab.html            # Safe interactive demo sandbox
├── server/                       # Optional online-reputation API (not needed for core protection)
├── scripts/
│   ├── generate-icons.ps1        # Reproducible icon generator
│   ├── check-syntax.js           # npm run check
│   └── update-threat-list.js     # Refreshes the bundled threat list from the public URLhaus feed
├── tests/                        # npm test (analyzer, manifest, API validation)
└── .github/workflows/ci.yml      # Syntax check + tests on push / pull request
```

## Data sources & limits

- Malware domains: [URLhaus](https://urlhaus.abuse.ch/) by abuse.ch (CC0), via the public `urlhaus-filter` mirror. Not endorsed by abuse.ch.
- The bundled snapshot is a point in time. Malware domains change daily and some entries get reused, so refresh before demos and treat matches as strong warnings, not proof.
- Offline lists only know *known* bad hosts; typosquat/ClickFix/disguised-file checks cover unknown ones. False positives and misses are possible, so always keep browser and OS protection on.

## License

MIT — see `LICENSE`.

## Optional Online Reputation & IP Privacy (v2.1)

The default protection remains local-first and offline-capable. SafeLink also includes an optional Privacy tab and a separately deployable API service:

- **Hover link guidance:** local URL analysis is shown in the link tooltip; suspicious links are warned before navigation at the existing caution threshold.
- **Online URL reputation:** manually checks a submitted URL with Google Safe Browsing when the user enables online checks and configures an API origin.
- **Public IP lookup:** user-triggered lookup via ipify. The returned address is the public egress address seen by that service (which may be a VPN/proxy exit).
- **WebRTC diagnostics:** user-triggered ICE candidate test. A public server-reflexive candidate is a disclosure to the STUN service, not automatic proof of a leak.
- **WebRTC privacy control:** Chrome's `disable_non_proxied_udp` policy can restrict non-proxied UDP. This can break or degrade real-time calls and is not a VPN or IP masking.
- **IP reputation:** manually checks the retrieved IP with AbuseIPDB through the optional backend.
- **Backend:** `server/` keeps provider API keys off-device, validates requests, uses fixed upstream providers, rate-limits requests, and does not persist submitted URLs/IPs.

### Configure optional online checks

See [server/README.md](server/README.md). Online checks are OFF by default. Configure a server with HTTPS (localhost HTTP is permitted for development), then set its origin in **More → Optional Online Threat Intelligence**. The extension requests host access for the configured origin. Google Safe Browsing and AbuseIPDB API keys belong only in the server's untracked `.env` file.

### Run project checks

```bash
npm run check
npm test
```

### Privacy and accuracy notes

A clean local or reputation lookup means **no known match was returned**, not that a site is guaranteed safe. Online URL checks share the submitted URL with Google Safe Browsing through your server. IP reputation checks share the selected IP with your server and AbuseIPDB. Public IP lookup contacts ipify. WebRTC diagnostics contact the configured public STUN server. These checks are initiated by the user; local URL and download analysis continues to work without them.

SafeLink Guardian does not provide a VPN, encrypt all browser traffic, or guarantee prevention of every IP disclosure. A VPN/proxy is required to change the public egress IP seen by websites.

## Free Testing Toolkit

SafeLink Guardian also includes a local-first manual QA workspace. Open it from the extension popup using **Open Testing Toolkit**.

### Included tools

| Tool | Capability | Important limitation |
|---|---|---|
| Bug Capture | Exports a JSON report and optional page screenshot; includes in-memory console/runtime diagnostics | Review screenshots and report data before sharing |
| Responsive Testing | Opens the current page in preset or custom-sized popup windows | Requested window size is not an exact CSS viewport; verify `window.innerWidth` |
| Accessibility & Page QA | Checks document language/title, landmarks, headings, accessible names, image alt text, iframe titles, duplicate IDs and safer new-tab links | Heuristic checks only; not a WCAG conformance certification |
| Visual Overlay | Displays a local PNG/JPEG/WebP reference image over the active page with adjustable opacity | Manual comparison; not pixel-diff automation |
| Cookie Manager | Lists cookie metadata and deletes individual/all cookies for the current origin | Never displays cookie values; requires a per-site optional permission |
| Cache Manager | Clears current-origin Cache Storage and optionally the browser HTTP cache | Clearing data can sign users out or remove offline app data |
| JSON Formatter | Formats, minifies and validates JSON locally | No server upload |
| API Workbench | Sends HTTP requests and displays status, response headers and body | Browser CORS policy still applies; host access is requested when sending |
| Test Checklist | Generates a basic smoke-test checklist from current page forms, buttons and links | Generated checks must be reviewed and executed by a tester |
| Link Audit | Checks same-origin links with credential-free HEAD requests and flags structural link issues | External links are not queried; some sites do not support HEAD |
| Form Test Data | Fills eligible fields with synthetic valid or edge-case values | Skips password, file, payment and submit fields; never submits the form |

### Privacy-first behavior

- No account or cloud service is required for these QA tools.
- Screenshots, JSON formatting and visual reference images stay in the browser until the user explicitly exports or shares them.
- Console/runtime diagnostics are kept in page memory and included only when the user chooses to capture a report.
- Cookie access and HTTP cache clearing are permission-gated and initiated by explicit user actions.
- API Workbench requests are user-triggered and may send the entered URL, headers and body to the selected API. Do not enter credentials or secrets into reports you plan to share.
- Form Test Data uses synthetic examples, skips password/file/payment fields, and never submits forms. Link Audit checks only same-origin destinations with credential-free HEAD requests; external links are labelled as unchecked.
- The responsive tester opens local browser windows; it does not provide BrowserStack's remote real-device cloud or genuine cross-browser matrix.

### Installation

Download the repository ZIP, extract it, open `chrome://extensions`, enable Developer mode, choose **Load unpacked**, and select the extracted repository folder. The extension remains usable without deploying the optional reputation backend.



## Ad & Tracker Shields

SafeLink Guardian includes a local Manifest V3 declarative network ruleset for known third-party advertising and analytics domains. It is enabled by default and can be paused globally or for the current website from the popup. Per-site exceptions are stored locally and applied as higher-priority dynamic allow rules.

The bundled list is intentionally conservative and finite; it is not a full Brave Shields or EasyList replacement. Some ads, first-party promotions, new domains, YouTube/video ads, and server-side ads may remain. The extension does not claim Brave's browser-native fingerprint randomization, CNAME uncloaking, bounce-tracking protections, or full cookie partitioning. Reload the current page after changing its per-site Shields setting.


## Privacy Shields Plus (v2.3.0)

- **Tracking parameter cleaner:** strips a curated set of common campaign and click IDs from top-level navigation URLs. Some sites may use these parameters for legitimate attribution or navigation.
- **HTTPS-First Mode:** optional top-level HTTP-to-HTTPS upgrade. It is off by default because HTTP-only sites and local development environments may fail.
- **Third-party cookie control:** uses Chrome's browser-wide privacy preference when supported. It saves and restores the previous value when toggled off; sign-in and embedded services can be affected.
- **Annoyance filter:** optional cosmetic hiding for a small set of common ad/consent selectors. It does not click consent buttons or guarantee removal of all overlays.
- **Element blocker:** click an element to save a per-site CSS hiding rule. Up to 50 selectors are stored per host; use Clear Site Rules to undo.
- **Custom ad filters:** import up to 1,000 domain entries in plain-domain, hosts-file, or basic `||domain^` form. They block third-party requests only. Full EasyList syntax, cosmetic filters, and remote auto-updating subscriptions are not supported.

These controls are local-first. HTTPS-first, cookie blocking, and annoyance filtering are opt-in because they can affect compatibility. Tracking cleanup and the curated third-party ruleset are enabled by default and can be disabled in the popup.

## Guard Suite (v2.4.0)

Adds the useful parts of uBlock Origin, NoScript, Privacy Badger, Malwarebytes Browser Guard and HackBar, plus a few gap-fillers. Open **Control Center** from the popup's *Site* tab.

| Area | What it does |
|---|---|
| Filter lists | EasyList/EasyPrivacy-derived rules compiled to the browser's declarativeNetRequest engine (~10k network rules, ~13k generic + per-site hide rules), cryptominer rules, and your own filters (`\|\|host^`, `@@`, `$third-party`, resource types, `##selector`). |
| Site firewall | uBlock-style per-site rules for a destination and resource type. Allow beats block. Per-site "turn blocking off". |
| Script control | NoScript-style Trusted / Untrusted / Custom per site, or strict default-deny, enforced through a Content-Security-Policy header. |
| Learned trackers | Privacy Badger-style: a third party that carries an identifying cookie on 3+ sites is blocked; domains many sites depend on only lose their cookies. Manual overrides. |
| Scam guard | Page warnings for tech-support scams, look-alike login forms, fake update lures, fake pop-up windows (browser-in-the-browser), cryptominer scripts; blocks notification prompts the page raises without a click. |
| Fingerprint shield | Adds invisible, per-page-load noise to canvas and offline-audio read-backs so trackers cannot recognise you across sites (can be turned off, and is off on sites you pause). Partial: it does not hide WebGL, fonts or screen details. |
| Privacy | Global Privacy Control, optional Do Not Track and Referer trimming, tracking-redirect unwrapping on links, canvas-fingerprint counting. |
| Toolkit | Request builder with canary reflection check, encoders/decoders, MD5/SHA/HMAC, JWT decoder, security-header audit, harmless test strings. For sites you own or may test. |

### Phishing snapshot
A Bloom-filter snapshot of ~387k reported phishing hostnames from the open Phishing.Database project (MIT) is bundled (1.4 MB) and checked offline on every navigation. About 1 in a million unlisted names may match by chance, and phishing hosts change daily, so the snapshot ages: rebuild it with `node scripts/build-phishing-filter.js <clone>` before each release. It only raises a warning; trusted sites are never flagged by it.

### Honest limits
- Chrome's Manifest V3 engine cannot run uBlock's scriptlets, procedural cosmetic filters or regex filters. Those lines are skipped, so this is **not** a full uBlock Origin replacement.
- Script control is a CSP approximation of NoScript, and tracker learning uses only cookies this browser has seen. Neither matches the originals' depth.
- Scam checks are heuristics and can be wrong either way. Hints sent from the page world can be spoofed by a hostile page, so they only drive warnings and counters.
- The toolkit is a small subset of HackBar-style helpers. It runs no scans or exploits.
- Everything stays on your device.

Filter data is derived from EasyList and EasyPrivacy; see `THIRD_PARTY_NOTICES.md`. Rebuild with `node scripts/build-filter-rulesets.js --dir <folder with downloaded lists>`.

## Browsers and phones

Run `npm run build` to create `dist/chromium` and `dist/firefox` from the same source (only the manifest differs).

| Browser | How | Status |
|---|---|---|
| Chrome, Edge, Brave, Opera, Vivaldi, Arc (desktop) | Load `dist/chromium` (or the repo root) as an unpacked extension | Tested in Chromium |
| Firefox desktop 128+ | `dist/firefox` via `about:debugging` or a signed build | Manifest passes `web-ext lint` with 0 errors. **Not run in Firefox yet.** Firefox asks you to grant site access after install. |
| Firefox for Android 128+ | Same Firefox package | Not run on a phone yet. The popup fits narrow screens. |
| Kiwi / Lemur (Chromium on Android) | Load the Chromium build | Not run on a phone yet |
| Chrome for Android, iOS Safari/Chrome | Not possible: these browsers do not run extensions | n/a |

Known differences: Firefox has no `downloads.onDeterminingFilename`, so pausing a download while it is being named does not work there (the download is still inspected afterwards). Mozilla's linter also flags the miner names inside the block lists; that is a false positive for a blocklist.

## Data handling

- Settings you choose (allow-list, per-site script rules, firewall rules, custom filters, hidden elements) and four counters are kept in local extension storage, and can be cleared from the popup.
- Download warnings, per-tab block logs and the "tracker seen on these sites" lists are kept in **session storage only** and disappear when the browser closes. They are never written to disk and never sent anywhere.
- Learned tracker domains are stored (public infrastructure, not your history).
- No analytics, no accounts, no remote code. Optional online checks are off by default.
