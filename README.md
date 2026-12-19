<div align="center">
  <img src="docs/banner.svg" alt="Warden banner" width="100%" />
</div>

<p align="center">
  <a href="https://github.com/nikhilgiri047/warden/actions/workflows/ci.yml"><img src="https://github.com/nikhilgiri047/warden/actions/workflows/ci.yml/badge.svg" alt="CI status" /></a>
  <a href="https://github.com/nikhilgiri047/warden/releases"><img src="https://img.shields.io/github/v/release/nikhilgiri047/warden?color=7c3aed&label=release" alt="Latest release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22c55e.svg" alt="MIT license" /></a>
  <img src="https://img.shields.io/badge/runtime-Node.js%2018%2B-339933?logo=node.js&logoColor=white" alt="Node.js 18+" />
  <a href="https://github.com/nikhilgiri047/warden/stargazers"><img src="https://img.shields.io/github/stars/nikhilgiri047/warden?style=social" alt="GitHub stars" /></a>
</p>

<h3 align="center">Verify secrets offline, map their reuse, and rank the blast radius of each leak.</h3>

<p align="center">Offline-first secret scanner with format-invariant verification, explainable confidence, SARIF output, and a secret exposure graph for triage.</p>

<p align="center">
  <a href="#quick-start"><strong>Quick start</strong></a> &middot;
  <a href="#key-features"><strong>Features</strong></a> &middot;
  <a href="#how-it-works"><strong>How it works</strong></a> &middot;
  <a href="https://github.com/nikhilgiri047/warden/discussions"><strong>Discussions</strong></a>
</p>

<p align="center">
  <img src="docs/screenshots/overview.png" alt="Warden dashboard" width="100%" />
</p>

## Why Warden?

Gitleaks and TruffleHog find secrets. Warden verifies them offline — checksums, prefixes, lengths, JWT and PEM structure, never a network call — and builds a content-addressed exposure graph showing where each leaked secret is reused and its blast radius. You triage by impact, not raw alert count.

| | Warden | Typical alternative |
| --- | :---: | :---: |
| Verifies secrets offline structurally | Yes | Network verification or none |
| Exposure graph and blast radius | Yes | Finding list only |
| Explainable confidence per finding | Yes | Fixed severity |

## Who it's for

- Security engineers triaging secret leaks
- Teams who need offline secret scanning without cloud credentials
- DevOps engineers auditing configuration files

## Key features

- Offline format-invariant verification: checksums, prefixes, lengths, JWT and PEM structure
- Content-addressed secret exposure graph showing reuse and blast radius
- Explainable per-finding confidence scoring
- Placeholder value detection that lowers confidence for test keys
- SARIF, Markdown, and JSON output
- Baseline filtering for known findings
- Detector registry with unique IDs
- CLI and local dashboard; zero runtime dependencies

## Quick start

**Requirements:** Node.js 18+. Zero runtime dependencies.

```bash
npm install
node src/cli.js scan --path ./src --format sarif --out report.sarif
node src/cli.js serve --port 8040
```

A SARIF report with verified findings, then a local dashboard with the exposure graph at port 8040.

## Usage

```bash
node src/cli.js scan --text "AKIA..." --format md
node src/cli.js benchmark
```

## How it works

The analysis is deterministic and explainable. Core building blocks:

- Format-invariant secret verification
- Content-addressed exposure graph
- Confidence scoring with placeholder detection

Every result is computed locally. No cloud calls, no telemetry, no hidden heuristics.

## Documentation

- [`docs/`](docs/) — architecture, API, and benchmarks (API.md, ARCHITECTURE.md, BENCHMARKS.md, DESIGN.md)
- [PRIOR_ART.md](PRIOR_ART.md) — prior art and where this project adds value
- [SECURITY.md](SECURITY.md) — how to report a vulnerability
- [CONTRIBUTING.md](CONTRIBUTING.md) — development setup and pull request rules
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — community standards

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first, run the test suite, and keep changes focused.

## License

MIT &copy; [nikhilgiri047](https://github.com/nikhilgiri047/warden). See [LICENSE](LICENSE).
