# warden

> **Most secret scanners find secrets. Warden verifies them offline and maps the blast radius.**

Offline-first secret scanner with format-invariant verification, explainable confidence, SARIF output, and a secret exposure graph for triage. Zero dependencies. Runs entirely offline.

**Who it's for:** security engineers triaging secret leaks, teams who need offline secret scanning without cloud credentials, and DevOps engineers auditing configuration files.

<p align="center">
  <a href="https://github.com/nikhilgiri047/warden/actions/workflows/ci.yml"><img src="https://github.com/nikhilgiri047/warden/actions/workflows/ci.yml/badge.svg" alt="CI status" /></a>
  <a href="https://github.com/nikhilgiri047/warden/releases"><img src="https://img.shields.io/github/v/release/nikhilgiri047/warden?color=7c3aed&label=release" alt="Latest release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22c55e.svg" alt="MIT license" /></a>
  <img src="https://img.shields.io/badge/runtime-Node.js%2018%2B-339933?logo=node.js&logoColor=white" alt="Node.js 18+" />
  <img src="https://img.shields.io/badge/dependencies-zero-0ea5e9" alt="Zero dependencies" />
</p>

<p align="center">
  <img src="docs/screenshots/overview.png" alt="Warden dashboard: secret exposure graph, confidence scores, and SARIF findings" width="100%" />
</p>

### The 3 scan features

Scan your code and receive:

- **Offline verification** — checksums, prefixes, lengths, JWT and PEM structure; never a network call
- **Exposure graph** — content-addressed graph showing where each leaked secret is reused
- **Confidence scoring** — explainable per-finding confidence with placeholder detection

### What you'll get

Scan your repository and receive:

- **Offline format-invariant verification** — checksums, prefixes, lengths, JWT and PEM structure
- **Content-addressed secret exposure graph** — showing reuse and blast radius
- **Explainable per-finding confidence** — scoring with placeholder detection
- **Placeholder value detection** — lowers confidence for test keys and dummy values
- **SARIF, Markdown, and JSON output**
- **Baseline filtering** — for known findings to reduce noise
- **Detector registry** — with unique IDs for each secret type
- **CLI** for terminals and scripts
- **Local dashboard** with exposure graph
- **Zero runtime dependencies**

## Contents

- [Why warden?](#why-warden)
- [Key features](#key-features)
- [Quick start](#quick-start)
- [Example output](#example-output)
- [The 3 scan features](#the-3-scan-features)
- [How it works](#how-it-works)
- [API](#api)
- [Dashboard](#dashboard)
- [Limitations](#limitations)
- [Documentation](#documentation)
- [FAQ](#faq)
- [Getting help](#getting-help)
- [Contributing](#contributing)
- [License](#license)
- [Roadmap](#roadmap)

## Why warden?

Gitleaks and TruffleHog find secrets. Warden verifies them offline — checksums, prefixes, lengths, JWT and PEM structure, never a network call — and builds a content-addressed exposure graph showing where each leaked secret is reused and its blast radius. You triage by impact, not raw alert count.

| | Warden | Typical alternative |
| --- | :---: | :---: |
| Verifies secrets offline structurally | Yes | Network verification or none |
| Exposure graph and blast radius | Yes | Finding list only |
| Explainable confidence per finding | Yes | Fixed severity |
| SARIF, Markdown, and JSON output | Yes | Text only |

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

1. Scan a directory:

   ```bash
   node src/cli.js scan --path ./src --format sarif --out report.sarif
   ```

2. Start the dashboard:

   ```bash
   node src/cli.js serve --port 8040
   ```

   A SARIF report with verified findings, then a local dashboard with the exposure graph at port 8040.

3. Scan text:

   ```bash
   node src/cli.js scan --text "AKIA..." --format md
   ```

4. Run benchmark:

   ```bash
   node src/cli.js benchmark
   ```

## Example output

```
Warden v1.0.0
Scan path: ./src
Files scanned: 247
Findings: 5 verified, 2 placeholder (low confidence)

Verified findings:
  1. AWS Access Key (AKIA...) — confidence: 95%
     File: src/config.js:12
     Exposure: reused in 3 files (blast radius: 3)
  2. JWT Token — confidence: 88%
     File: tests/fixtures.js:45
     Exposure: reused in 1 file (blast radius: 1)
  3. PEM Private Key — confidence: 92%
     File: src/keys/server.pem
     Exposure: reused in 0 files (blast radius: 0)

Placeholder findings:
  4. Test API Key — confidence: 15% (placeholder detected)
  5. Dummy Secret — confidence: 10% (placeholder detected)

Blast radius summary:
  Total exposure: 4 files affected
  Most reused secret: AWS Access Key (3 files)
  Recommended triage: start with finding #1
```

## The 3 scan features

**Offline verification** — checksums, prefixes, lengths, JWT and PEM structure; never a network call. Every finding is structurally verified before it is reported.

**Exposure graph** — content-addressed graph showing where each leaked secret is reused. See the blast radius of each leak at a glance.

**Confidence scoring** — explainable per-finding confidence with placeholder detection. Know why each finding matters.

## How it works

The analysis is deterministic and explainable. Core building blocks:

- Format-invariant secret verification
- Content-addressed exposure graph
- Confidence scoring with placeholder detection
- SARIF, Markdown, and JSON output generation

Every result is computed locally. No cloud calls, no telemetry, no hidden heuristics.

## API

```js
import { scan, verify, buildExposureGraph, getConfidence } from 'warden';

const result = scan('./src');
console.log(result.findings.length, 'findings,', result.verified.length, 'verified');

const verified = verify('AKIA...');
console.log(verified.valid, verified.type, verified.confidence);

const graph = buildExposureGraph(result.findings);
console.log(graph.nodes, graph.edges, graph.blastRadius);

const conf = getConfidence(finding);
console.log(conf.score, conf.reason, conf.placeholder);
```

Advanced helpers are available on the same instance: `getFindings, getSarifReport, getMarkdownReport, getBaseline, getDetectors`.

## Dashboard

The local dashboard (`ui/dashboard.html`) shows the secret exposure graph, confidence scores, and SARIF findings. It supports light and dark themes and severity filters. It runs fully offline: no CDNs, no network calls.

## Limitations

- Input must be source code or configuration files.
- Offline verification uses structural checks; actual secret validity is not verified.
- Exposure graph uses content-addressed hashing; renamed files may not match.
- The dashboard shows sample data; scan your own code to see real findings.

## Documentation

- [`docs/`](docs/) — architecture, API, and benchmarks (API.md, ARCHITECTURE.md, BENCHMARKS.md, DESIGN.md)
- [PRIOR_ART.md](PRIOR_ART.md) — prior art and where this project adds value
- [SECURITY.md](SECURITY.md) — how to report a vulnerability
- [CONTRIBUTING.md](CONTRIBUTING.md) — development setup and pull request rules
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — community standards

## FAQ

**Does it run in a browser?** The dashboard is plain HTML/CSS/JS and works offline. The warden engine runs on Node.js.

**Can I use it in CI?** Yes. Call the API functions in a Node script and fail the build on verified findings above threshold.

**Does it send data anywhere?** No. All computation runs on your machine.

**Why not just use gitleaks?** Gitleaks finds secrets. Warden verifies them offline and maps the blast radius so you triage by impact.

## Getting help

- Open an [issue](https://github.com/nikhilgiri047/warden/issues) for bugs or feature requests.
- Start a [discussion](https://github.com/nikhilgiri047/warden/discussions) for questions.
- See [SECURITY.md](SECURITY.md) to report a vulnerability privately.

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first, run the test suite, and keep changes focused.

```bash
npm install
npm test
```

## License

MIT &copy; [nikhilgiri047](https://github.com/nikhilgiri047/warden). See [LICENSE](LICENSE). This project is free to use, modify, and distribute.

## Roadmap

- [ ] GitHub Action for CI secret scanning
- [ ] More secret types and detectors
- [ ] VS Code extension with inline findings
- [ ] Integration with pre-commit hooks

## Star this repo

If warden helps you triage secret leaks, please star the repo. It helps others discover the project.

## Star history

<p align="center">
  <a href="https://star-history.com/#nikhilgiri047/warden&Date"><img src="https://api.star-history.com/svg?repos=nikhilgiri047/warden&type=Date" alt="Star history chart" width="600" /></a>
</p>
