# Design — Warden

## World-first capability

**Offline-verified secret triage with a secret exposure graph (blast radius).**

No prior open-source secret scanner (Gitleaks, TruffleHog, detect-secrets, Betterleaks,
Kingfisher) combines, in a single offline tool:

1. **Format-invariant offline verification** — each finding is verified locally via
   checksums (Luhn), prefixes, lengths, and structure (JWT decode, PEM blocks,
   Azure key length) without any network call. TruffleHog verifies via provider APIs
   (transmits secrets); Warden never transmits anything.
2. **Secret exposure graph** — findings are deduplicated by a SHA-256 of the raw secret
   and grouped into a content-addressed graph of secret → file edges, with per-secret
   blast-radius classification (localized / moderate / wide) and a 0–100 risk score
   combining severity, confidence, and spread.
3. **Explainable confidence scoring** — every finding carries a reason list (entropy,
   keyword context, verification status, placeholder heuristic, path heuristic).

Honest scope: offline verification covers *format invariants*, not liveness. A secret
that passes format verification may still be revoked or never have been valid; Warden
does not claim liveness. The exposure graph is scoped to the inputs scanned (text,
files, directories, or git-added lines) — it is not a cross-repo or org-wide graph.

## UI metaphor

"Security console" — distinct from Relay (mission control), Sentinel (oscilloscope
ward), Stash (vault). Deep slate + amber scan beam + red secret accents + teal
verified. Force-directed exposure graph on a canvas ("threat map"). Animated scan beam,
staggered finding reveals, confidence meters.

## Architecture

- Node 22 ESM, zero npm dependencies (node:http, node:fs, node:crypto).
- Detector registry (~30 detectors) with keyword routing to avoid running all regexes.
- Scan engine returns findings with confidence, reasons, verification, hash.
- Exposure module builds the graph.
- Baseline module filters known findings.
- Formats: JSON, SARIF 2.1.0, Markdown.
- Server: node:http, strict CSP, security headers, static files.
- Storage: none required (stateless). Baselines are user-supplied JSON.

## Non-goals

- Live provider verification, git-history rewriting, 800-detector coverage.
