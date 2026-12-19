# Prior Art and Gap Analysis: Warden

Warden sits next to established tools in this space. This page describes what common
alternatives cover and where Warden adds value.

## Capability comparison

| Capability | Warden | Typical alternative |
| --- | :---: | :---: |
| Verifies secrets offline structurally | Yes | Network verification or none |
| Exposure graph and blast radius | Yes | Finding list only |
| Explainable confidence per finding | Yes | Fixed severity |

## The gap this project closes

Gitleaks and TruffleHog find secrets. Warden verifies them offline — checksums, prefixes, lengths, JWT and PEM structure, never a network call — and builds a content-addressed exposure graph showing where each leaked secret is reused and its blast radius. You triage by impact, not raw alert count.

## What is intentionally out of scope

- No hosted service, user accounts, or cloud sync.
- No telemetry: all analysis runs locally on your machine.
- Input formats and languages are limited to those listed in the README.

## Status

This gap analysis is reviewed with each release. Comments and corrections are welcome in
[Discussions](https://github.com/nikhilgiri047/warden/discussions).
