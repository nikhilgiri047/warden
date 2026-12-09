# Prior Art — Secret Scanning

Researched 2026-12-09 before implementation. Sources are the basis for Warden's design
and for the honestly-scoped world-first claim in DESIGN.md.

## Leading tools studied

1. **Gitleaks** (MIT, v8.30.1) — fast Go binary, TOML rules, git history + dir + stdin,
   baselines, SARIF/JSON/CSV/JUnit. As of May 2026 the maintainer declared it
   "feature complete" (security patches only) and is moving focus to Betterleaks.
   No provider verification; detection-first.
   Source: https://github.com/gitleaks/gitleaks

2. **TruffleHog** (AGPL-3.0, v3.99.x) — ~800 detectors, keyword-routed Aho-Corasick
   over 512-byte windows, optional live provider verification (sends candidate
   credentials to providers), scans git/fs/S3/CI. Maintainers' verdict: "Shannon
   entropy did not work well." Verification is structurally unavailable offline and
   transmits secrets to third parties.
   Source: https://github.com/trufflesecurity/trufflehog

3. **detect-secrets** (Apache-2.0) — baseline-oriented, keyword detection for weak
   passwords, last release May 2024. High false-positive rate in benchmarks
   (~36 FP/MB).
   Source: https://github.com/Yelp/detect-secrets

4. **Betterleaks** (MIT) — Gitleaks successor, validation opt-in, v2 RC removed
   SARIF/CSV/JUnit/template reporters.
   Source: https://github.com/betterleaks/betterleaks (per Haxset 2026-10-19)

5. **Kingfisher** (2026) — 10/11 of seeded credentials; fast.
   Source: cybedefend.com 2026-10-29 comparison.

6. **ARK / patronus-security** — offline DLP with CRC32/Luhn checksum confidence,
   reported precision 91.3 / recall 85.5 vs gitleaks 49.1/53.4.
   Source: https://github.com/patronus-protect/patronus-security

## Benchmarks consulted

- cybedefend.com "Open Source Secret Scanning Tools 2026: 6 Tested" (2026-10-29):
  Betterleaks 12/12, Gitleaks 10/12, TruffleHog 9/12, detect-secrets 9/15 findings.
- devsecopsatlas.com reproducible CLI comparison (2026-07-04).
- revisit.tech "Secret scanning in 2026" (2026-10-25).

## Identified gaps Warden targets

1. **No offline verification.** TruffleHog's verification sends secrets to providers;
   no open-source tool verifies via format invariants (checksums, Luhn, prefixes,
   lengths, JWT structure) locally. ARK does CRC32/Luhn but is DLP-focused, not a
   scanner with exposure analysis.
2. **No exposure / blast-radius view.** Tools emit flat finding lists. No tool groups
   findings by secret identity and shows where a leaked secret is reused (reuse =
   blast radius). This is the gap Warden's world-first feature closes.
3. **No explainable confidence scoring.** Findings are binary; no per-finding reason
   list combining entropy, context, placeholder detection, path heuristics, and
   verification status.
4. **Gitleaks is frozen** (security patches only); Betterleaks v2 dropped SARIF.
   An MIT, actively-maintainable, offline, SARIF-emitting scanner with baseline
   diff is still wanted.

## What Warden deliberately does NOT do

- Live provider verification (network calls). This is a privacy/integrity choice,
  documented as a limitation; format-invariant offline checks are provided instead.
- Full git-history rewrite (git filter-repo territory).
- 800-detector coverage; Warden ships ~30 high-value detectors with strong precision.

## Licence

MIT. Detector regexes are original implementations informed by public documentation
and the cited comparisons; no code was copied from AGPL sources (TruffleHog).
