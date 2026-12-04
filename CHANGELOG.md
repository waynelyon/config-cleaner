# Changelog

## 27.0.4 (build 11)

- Improve Cisco credential and serial-number redaction.
- Check addresses on import even when they already have an annotation.
- Bound work during batch import, address mapping, and preview.
- Bind file exports to the selected directory and verify the exact archive before publication.

## 27.0.3 (build 10)

- Rename the application to Config Cleaner; retain the existing bundle identifier.
- Add the Limited Use License and third-party notices, including Unslop attribution.
- Include the licensing documents in signed application bundles and verify them in CI and release ZIPs.
- Add application menu access to licensing documents. No sanitizer behavior changes.

## 27.0.2 (build 9)

- Persist additional privacy options and independent address selections.
- Add selective label replacement, metadata counts and known SNMPv3/PPP/diagnostic user fields.
- Detect residual credentials field by field and show cleaned line numbers.
- Extend regression tests and prepare versioned release packaging.

## 27.0.1 (build 8)

- Randomize logical IP mapping, add AI-safe preset, filename and identity redaction, and preserve MACsec key-chain references.
- Add export confirmation, privacy documentation, and automated native/universal checks.

## 27.0.0 (build 7)

- Fix keyword collisions, numeric key parsing and metadata totals. See README and AUDIT.md for historical details.
