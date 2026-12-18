# Warden

Offline-first secret scanner with format-invariant verification and a secret exposure graph (blast radius) for triage. Built for security engineers who need to find, verify, and triage leaked secrets.

![tests](https://img.shields.io/badge/tests-16%20passing-brightgreen)
![runtime deps](https://img.shields.io/badge/runtime%20deps-0-blue)
![network](https://img.shields.io/badge/network-offline-lightgrey)
![license](https://img.shields.io/badge/license-MIT-green)

Offline-first secret scanner with format-invariant verification and a secret exposure graph (blast radius) for triage.

**World-first capability:** no prior open-source secret scanner combines (1) offline format-invariant verification (checksums, prefixes, lengths, JWT/PEM structure — never a network call), (2) a content-addressed secret exposure graph showing where each leaked secret is reused and its blast radius, and (3) explainable per-finding confidence scoring. See `docs/DESIGN.md`.

## Quick start

```bash
node src/cli.js serve --port 8040
# open http://127.0.0.1:8040
```

Or scan from CLI:

```bash
node src/cli.js scan --path ./src --format sarif --out report.sarif
```

Expected: a local server starts on port 8040 with a dashboard showing detected secrets and blast radius.

## Why it exists

Gitleaks and TruffleHog find secrets. Warden verifies them offline (checksums, prefixes, lengths, JWT/PEM structure — never a network call) and builds a content-addressed exposure graph showing where each leaked secret is reused and its blast radius. This means you can triage findings by impact, not just by count.

## Who it's for

- Security engineers triaging secret leaks
- Teams who need offline secret scanning without cloud credentials
- DevOps engineers auditing configuration files
- Anyone who needs explainable confidence scoring per finding

## Key features

- Offline format-invariant verification (checksums, prefixes, lengths, JWT/PEM structure)
- Content-addressed secret exposure graph showing reuse and blast radius
- Explainable per-finding confidence scoring
- SARIF, Markdown, and JSON output formats
- Baseline filtering for known findings
- Detector registry with unique IDs
- Placeholder value detection (lowers confidence for test keys)
- Shannon entropy analysis
- Test path reduction (lower confidence for test files)
- Private-key block detection
- DB connection URI with password detection

## Badges

![tests](https://img.shields.io/badge/tests-16%20passing-brightgreen)
![runtime deps](https://img.shields.io/badge/runtime%20deps-0-blue)
![network](https://img.shields.io/badge/network-offline-lightgrey)
![license](https://img.shields.io/badge/license-MIT-green)

## Documentation

- `docs/DESIGN.md` — problem, research, state of the art, and trade-offs
- `docs/PRIOR_ART.md` — prior art and gap analysis
- `docs/ARCHITECTURE.md` — modules and data flow

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

See [SECURITY.md](SECURITY.md).


## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=nikhilgiri047/warden&type=Date)](https://star-history.com/#nikhilgiri047/warden&Date)

## License

MIT