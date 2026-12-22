# SafeLink Guardian v2 — Browser Extension (Manifest V3)

> **Browse Smart. Verify First.**  
> A local-first, offline-first pre-download threat analyzer built for students, home users, and college computer labs.

## Install in 3 Easy Steps (Zero Build Tools, Zero Setup)

1. Open **Chrome**, **Edge**, or **Brave** and go to `chrome://extensions` (or `edge://extensions`).
2. Turn ON **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select this folder:  
   `safelink-guardian-v2`

Pin **SafeLink Guardian v2** to your toolbar and you are protected immediately — no sign-up, no API keys, no server cost (₹0).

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
| **Layer 3 — Offline Threat Lists** | Bundled URLhaus-compatible threat list (`data/threat-lists.json`) with $O(1)$ `Set`/`Map` domain indexing + local JSON/CSV import (up to 25,000 domains) — zero external API calls | `data/threat-lists.json`, `src/background/service-worker.js` |
| **Pre-Launch Download Guard** | Inspects downloads on-device via `chrome.downloads.onCreated` & `onDeterminingFilename`, pauses high-risk downloads, and shows explainable warnings with safe choices | `src/background/service-worker.js`, `src/warning/*` |
| **Trusted Learning Sources** | One-click access to **NPTEL**, **SWAYAM**, **OpenStax**, **NDLI**, **MIT OpenCourseWare**, and **arXiv** | `data/trusted-sources.json`, `src/popup/*`, `src/warning/*` |
| **Opt-In Deep Scan (Default OFF)** | Computes SHA-256 strictly on-device via Web Crypto API and checks only the **5-character k-anonymity hash prefix** | `src/core/analyzer.js`, `src/popup/*`, `src/background/service-worker.js` |

## Privacy & Permissions

- **Zero browsing history uploaded** — core protection runs 100% offline.
- **Minimal permissions**: `downloads`, `storage`, `activeTab`, `tabs`, `notifications`, `contextMenus`.
- **Trusted Sites Allowlist**: 1-click campus/intranet allowlist for college lab portals while still blocking critical disguised files (`.pdf.exe`, RTLO, MIME mismatch).
- **Sender privilege separation**: content scripts can only read config and save their own tab report; settings, imports, and download actions require extension pages.
- **No `web_accessible_resources`** — reduces website fingerprinting exposure; warning banners render inside isolated Shadow DOM.
- **Opt-in deep scan** is **OFF by default** and shares only a 5-character SHA-256 prefix if explicitly enabled with your own HTTPS prefix endpoint.

## Updating the Offline Threat List (Optional)

You can expand offline coverage anytime with zero coding:
1. Download an official offline URLhaus CSV/JSON feed or plain-text domain list.
2. Open the SafeLink popup → **More** tab → **Import JSON / CSV**.
3. The list is parsed and stored locally inside `chrome.storage.local`.

## Project Structure

```
safelink-guardian-v2/
├── manifest.json                 # Manifest V3 config
├── icons/                        # Shield PNG icons (16, 48, 128)
├── data/
│   ├── threat-lists.json         # Bundled offline URLhaus-format feed (safe demo entries)
│   └── trusted-sources.json      # NPTEL, SWAYAM, OpenStax, NDLI, protected & shortener lists
├── src/
│   ├── core/analyzer.js          # Shared offline threat engine
│   ├── background/service-worker.js
│   ├── content/
│   │   ├── clickfix-main.js      # MAIN-world Anti-ClickFix clipboard guard
│   │   └── content-script.js     # Layer 1 DOM scanner & Shadow DOM banner
│   ├── popup/                    # One-click extension popup (Shield / Check / Learn / More)
│   ├── warning/                  # Pre-launch download warning page
│   └── shared/theme.css          # Shared visual design tokens
├── demo/test-lab.html            # Safe interactive demo sandbox
├── scripts/generate-icons.ps1    # Reproducible icon generator
└── tests/analyzer.test.js        # Unit tests (optional: node --test tests/analyzer.test.js)
```

## License

MIT — see `LICENSE`.
