# Changelog

Versions are `vMAJOR.MINOR.PATCH`; `VERSION` and the top entry here must agree (a test checks).

## Unreleased

## 0.2.0

**Upgrading: write the CBOM again once** (README, "Upgrading to 0.2.0"). Until then `--check` fails and says so.

- A use of cryptography is identified by its file, scope and statement instead of its line. The committed CBOM and its serial number no longer change when code moves, is re-indented, re-wrapped or commented. It holds no line numbers.
- `--check` names the file, scope and statement of each use that was added, removed, changed or moved, instead of printing a JSON diff.
- `.dev/cbom/cbom-lines.cdx.json` is the same CBOM with line numbers. The reusable workflow uploads that one as `cbom-source.cdx.json`; the image CBOM has line numbers too.
- A declaration whose text is in several statements fails the check, which lists them; before, the first one was used silently. Settle it with a longer text, `"scope"` or `"every": true`. Text is matched without regard to white space, and never in a comment.
- An annotation applies to the statement it names, not to every use of that algorithm in the file.
- A cipher and its mode or padding are matched within one statement, not one line, so a wrapped call keeps its mode, and two ciphers in one statement keep their own.
- The kit's own pre-commit secret scan works in a git worktree; it scanned nothing there and passed.

- README: the adopting Makefile snippet fetches and checks out the pinned commit instead of deleting and re-cloning.

## 0.1.0

First release, extracted from the GarageBooks project's `tools/cbom`.

- CBOM (CycloneDX 1.7) from CodeQL's cryptography inventory plus reviewed declarations, with a tripwire for unreviewed cryptographic modules and unreviewed direct dependencies.
- Gate on new weak or disallowed cryptography against a committed baseline with mandatory justifications.
- Image mode: CA store summary, TLS library probe.
- `run.sh` reports the tripwire and the gate in one run. The tripwire's module list has built-in defaults that a project extends.
- Reusable workflow `cbom.yml`; `make check`, `make ship`; gitleaks pre-commit hook and CI job.
- Serial numbers are SHA-256-derived (UUID version 8) rather than SHA-1 (UUIDv5).
