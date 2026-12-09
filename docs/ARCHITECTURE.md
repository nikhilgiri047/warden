# Architecture

## Modules

- `src/scanner/detectors.js` — detector registry; each detector has pattern, keywords,
  minEntropy, verify (offline), severity, remediation. Exports `DETECTORS`, helpers.
- `src/scanner/engine.js` — `scanText(text, opts)` runs detectors with keyword routing,
  computes findings (line/col, snippet, mask, hash, confidence, reasons, verified).
- `src/scanner/exposure.js` — `buildExposureGraph(findings)` groups by secret hash,
  computes blast radius and risk; `exposureMarkdown`.
- `src/scanner/baseline.js` — `applyBaseline`, `makeBaseline`, `fingerprint`.
- `src/scanner/formats.js` — `toJSON`, `toSARIF`, `toMarkdown`, `attachGraph`.
- `src/server.js` — node:http router, static serving, /health, /api/scan, security headers.
- `src/cli.js` — serve/scan/benchmark/version commands.
- `static/` — index.html, styles.css, app.js.

## Data flow

Input (text/file/path/git) → scanText per source → aggregate findings → dedup by
hash+file+line → baseline filter → attachGraph → render JSON/SARIF/MD → response.

## Security

- Strict CSP: default-src 'self'; no external resources; no CDNs.
- Security headers: X-Content-Type-Options, X-Frame-Options, Referrer-Policy.
- Path scan: skips binary files and known heavy dirs; size caps.
- No secrets transmitted; offline verification only.
- Baselines contain hashes only, never raw secrets.
