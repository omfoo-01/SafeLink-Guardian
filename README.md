# SafeLink Guardian v2

All-in-one safe-browsing extension: scam and phishing guard, ad/tracker/miner blocking, per-site script control, learning tracker blocker, fingerprint shield, download guard, privacy controls and a security toolkit. Free, no accounts, nothing uploaded.

## What is inside
- **Web protection:** search-result safety badges (Google, Bing, DuckDuckGo), phishing and malware blocking (offline lists), ad/tracker/miner blocking, per-site script control, learning tracker blocker, fingerprint shield, scam-page warnings, download guard, anti-ClickFix.
- **Safety Center** (open Control Center from the popup's Site tab): scam check (panic quick-check, message checker, job/internship offer checker, India-aware, English plus Hindi/Hinglish cues), first-hour "after a scam" guide in English/Hindi/Marathi with an evidence-pack draft, shared-computer safe mode with one-click wipe, browser/extension scan, password strength, breach check and generator.
- **Link, QR & file check** (offline): link red-flag check, QR image decoder (shown, never auto-opened), UPI payment-string inspector, and a file inspector for disguised programs, macros, risky scripts, PDFs and archives.
- **Toolkit:** request builder, encoders, hashes, JWT decoder, header audit for sites you own.

## Install (unpacked)
1. Download or clone this repository.
2. Chrome / Edge / Brave / Opera / Vivaldi: open `chrome://extensions`, turn on Developer mode, choose **Load unpacked**, select this folder (the one containing `manifest.json`).
3. Firefox 128+ and Android browsers: use the Firefox manifest variant (background scripts instead of a service worker); see the project notes.

## Privacy
- Settings you choose are stored locally. Download warnings, per-tab logs and "tracker seen on" lists are session-only and vanish when the browser closes.
- No analytics, no remote code, no account. Online mode is off by default and asks for consent first, with a table of exactly which service can see what. When on, it refreshes public malware and phishing lists from GitHub, offers an on-demand check (short-link follow-up, Cloudflare malware DNS, domain age via RDAP, a public urlscan.io search) and a VPN/proxy connector for a server you supply (SafeLink runs no servers; proxy login is handled by the browser, never stored). Also in Online mode: a network/ISP check with a public-Wi-Fi hint, a connection speed test, a rolling sample of the newest entries the last list refresh picked up, one-click deep links to VirusTotal/Google Safe Browsing/urlscan.io's own public report pages (no key needed), and optional checks against VirusTotal and Have I Been Pwned using a free API key you paste in yourself — each key is stored only in your browser, never synced or sent to SafeLink, and used only for requests to that one vendor. Offline mode is unchanged and switching Online mode off deletes downloaded data. The consent notice is versioned, so this update asks existing Online-mode users to re-accept it once before the new checks are available.
- The Privacy panel also links out to Google's and Microsoft's own official account Security Checkup pages; SafeLink does not connect to those accounts or see anything there.

## Notes
- Chrome's Manifest V3 cannot run uBlock-style scriptlets or procedural filters, so this is not a full uBlock Origin replacement.
- Warnings are heuristics and can be wrong either way.
- Data credits: see `THIRD_PARTY_NOTICES.md`.
