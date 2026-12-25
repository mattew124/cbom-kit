# Changelog

Versions are `vMAJOR.MINOR.PATCH`; `VERSION` and the top entry here must agree (a test checks).

## Unreleased

- README: the adopting Makefile snippet fetches and checks out the pinned commit instead of deleting and re-cloning.

## 0.1.0

First release, extracted from the GarageBooks project's `tools/cbom`.

- CBOM (CycloneDX 1.7) from CodeQL's cryptography inventory plus reviewed declarations, with a tripwire for unreviewed cryptographic modules and unreviewed direct dependencies.
- Gate on new weak or disallowed cryptography against a committed baseline with mandatory justifications.
- Image mode: CA store summary, TLS library probe.
- `run.sh` reports the tripwire and the gate in one run. The tripwire's module list has built-in defaults that a project extends.
- Reusable workflow `cbom.yml`; `make check`, `make ship`; gitleaks pre-commit hook and CI job.
- Serial numbers are SHA-256-derived (UUID version 8) rather than SHA-1 (UUIDv5).
