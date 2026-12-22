# SafeLink Guardian optional reputation API

This service is optional. The browser extension's existing offline analyzer and bundled threat lists continue to work without it.

## Setup

1. Install Node.js 20 or newer.
2. Run `npm install` inside this directory.
3. Copy `.env.example` to `.env`.
4. Add your Google Safe Browsing and AbuseIPDB API keys to `.env`.
5. Set `EXTENSION_ORIGIN` to the exact `chrome-extension://<id>` origin shown by Chrome at `chrome://extensions`.
6. Run `npm start`.

Never put provider API keys in the extension, commit `.env`, or expose this API without HTTPS in production. The extension permits plain HTTP only for localhost development.

## Endpoints

- `GET /api/health` — service and provider configuration status.
- `POST /api/url-check` with `{"url":"https://example.com"}` — Google Safe Browsing lookup.
- `POST /api/ip-check` with `{"ip":"8.8.8.8"}` — AbuseIPDB reputation lookup.

The API validates input, uses fixed provider hosts (no arbitrary server-side URL fetching), limits request size and rate, and does not persist submitted URLs or IPs. Provider services will receive the values required to perform the checks.

## Privacy

Online reputation checks are off by default and are initiated manually from the extension. Users should be informed that submitted URLs go to Google Safe Browsing and submitted IP addresses go to AbuseIPDB through this server. Do not describe an IP reputation lookup as IP masking: only a VPN or proxy can change the public egress IP seen by remote websites.
