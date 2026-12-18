# Warden

![tests](https://img.shields.io/badge/tests-?%20passing-brightgreen)
![runtime deps](https://img.shields.io/badge/runtime%20deps-0-blue)
![network](https://img.shields.io/badge/network-offline-lightgrey)
![license](https://img.shields.io/badge/license-MIT-green)

Offline-first secret scanner with format-invariant verification and a secret exposure
graph (blast radius) for triage.

**World-first capability:** no prior open-source secret scanner combines (1) offline
format-invariant verification (checksums, prefixes, lengths, JWT/PEM structure — never
a network call), (2) a content-addressed secret exposure graph showing where each
leaked secret is reused and its blast radius, and (3) explainable per-finding
confidence scoring. See `docs/DESIGN.md`.

## Quick start

```bash
node src/cli.js serve --port 8040
# open http://127.0.0.1:8040
```

Or scan from CLI:

```bash
node src/cli.js scan --path ./src --format sarif --out report.sarif
```

## Tests

```bash
npm test
```

## Docker

```bash
docker compose up
```

## Research

Prior art and gaps: `docs/PRIOR_ART.md`. Design and honest scope: `docs/DESIGN.md`.


## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security
See [SECURITY.md](SECURITY.md).