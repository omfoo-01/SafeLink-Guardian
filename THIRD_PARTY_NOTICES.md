# Third-party notices

## EasyList and EasyPrivacy
`rules/lists/ads.json`, `rules/lists/privacy.json` and `rules/cosmetic.json` are generated from filter lists published by the EasyList authors (https://easylist.to), dual-licensed under **CC BY-SA 3.0** and **GPLv3+**. The generated files are derived works and are shared under the same terms. Source lists and their full licence text: https://easylist.to/pages/licence.html

## URLhaus
`data/threat-lists.json` includes domains from abuse.ch URLhaus (https://urlhaus.abuse.ch), released under **CC0**, via the `curbengh/urlhaus-filter` mirror.

## Cryptominer rules
`rules/miners.json` is a short hand-written list of well-known mining hosts and URL patterns.

## Phishing.Database
`data/phishing-filter.bin` is a Bloom-filter snapshot of hostnames from the `phishing-domains-ACTIVE` lists of Phishing.Database (https://github.com/mitchellkrogza/Phishing.Database), **MIT License**, Copyright (c) 2018-2026 Mitchell Krog, Nissar Chababy and Phishing.Database Contributors. Snapshot details are in `data/phishing-filter.meta.json`. Rebuild with `node scripts/build-phishing-filter.js <clone>`.

## jsQR
`src/vendor/jsQR.js` is jsQR 1.4.0 by Cosmo Wolfe, licensed under the Apache License 2.0 (https://github.com/cozmo/jsQR). It decodes QR code images on the user's device.
