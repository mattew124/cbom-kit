# cbom-kit

Writes a [CycloneDX 1.7](https://cyclonedx.org/capabilities/cbom/) **cryptographic bill of materials (CBOM)** of the cryptography a Python project's code and dependencies can use, and **gates** it: the build fails on *new* weak or disallowed cryptography, measured against a committed baseline of accepted findings.

It is glue around mainstream tools, not a scanner of its own: [CodeQL](https://codeql.github.com/)'s cryptography inventory queries find what a scanner can see, a small reviewed file of *declarations* covers what none can, and, for a container image, [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) and a probe add the CA store and TLS library versions. The kit is standard-library Python plus a shell script. It needs no paid service, and runs the same on a workstation and on GitHub's free runners.

**Supported:** Python **3.13** (Debian 13) and **3.15** (current), both tested on every change; nothing older is promised. Linux with CodeQL, and Docker for image mode. Source language: Python.

## What it tells you, and what it does not

The CBOM says what the code **can** do (`cbom:kind = capability`): which algorithms, for what, where. It is not a record of what a running service negotiates. Scan the live endpoint for that (for example `sslyze` or `ssh-audit`), and keep the two apart.

Every asset says where it came from (`cbom:basis`):

| Basis | Meaning |
|---|---|
| `detected` | CodeQL found it at a file and line |
| `declared` | A reviewed entry in `declared.json`. For what scanners miss: JWT signing, random numbers, TLS clients and their settings, database transport, what a proxy or platform provides. Each entry names the file and text that shows it |
| `declared+detected` | Both agree |
| `image` | From a container image scan: the CA store (summarised in one asset), TLS library versions and defaults |

In our own trials CodeQL's inventory found the most of any open tool, but not everything: it does not see JWT signing, random sources, TLS settings, database transport, cookies or bundled JavaScript. The **tripwire** is what keeps the declarations honest: every first-party file that imports or calls a cryptographic module must be covered by a declaration, a detection, or a reviewed reason, so new cryptography cannot arrive unseen, and a declaration whose source text has gone fails the check.

## Use

```text
./run.sh                        scan, write the CBOM, check, gate, validate
./run.sh --check                write nothing; fail if the committed CBOM is out of date (what CI runs)
./run.sh --image REF            also scan a container image (needs docker); writes a second CBOM including it
./run.sh --update-baseline      add new findings to the baseline, each with a TODO to replace by a real reason
./run.sh --version
```

Run from the project's root. Needs `python3`, CodeQL (`CODEQL=/path/to/codeql`, or `codeql` on `PATH`, or `~/.local/share/codeql/codeql/codeql`), and optionally `cyclonedx` ([cyclonedx-cli](https://github.com/CycloneDX/cyclonedx-cli), or `CYCLONEDX_CLI`) to validate against the schema. `CBOM_WORK` (default `.dev/cbom`) holds scratch files; `CBOM_RAM` (MB) and `CBOM_THREADS` cap CodeQL. The check and the gate both run, and both are reported, so one run shows everything to fix.

The output has no timestamp and a content-derived serial number, and is sorted, so a diff shows only real change.

## What a project supplies

Three small files, usually under `cbom/` (see `cbom/` in this repository, which the kit runs on itself):

* `config.json`: which files are the project's own (`source.include` / `exclude`), its requirements files, the CodeQL bundle and queries, extra modules for the tripwire (`tripwire.modules`, added to the kit's list) and `tripwire.reviewed` entries (`file`, `module`, `reason`) for a file that imports a module without needing an entry (say, only an exception class). For image mode: `image.theia` (a digest-pinned CBOMkit-theia reference) and `image.probe` (a script run inside the image that prints JSON).
* `declared.json`: reviewed assets (`id`, `name`, `primitive`, `bits`, `mode`, `purpose`, `use`, `sources`, `refines`, ...), per-occurrence `annotations`, and a review of every direct `dependencies` entry (does it do cryptography, and which assets does it provide?).
* `baseline.json`: accepted findings, each with a justification. A `TODO` justification fails.

## The gate

Rules: weak hash, weak cipher, weak mode, small key, weak curve, old protocol version, plaintext transport, unverified TLS, insecure random source; unknown key size and block-cipher modes that need review are warnings. Any alert from CodeQL's cryptography queries also counts. A finding not in the baseline fails the build. A baseline entry whose finding has gone is only noted. The rules are in `policy.json`.

## Adopting it in a project

Pin one version in one file, `cbom/kit.ref`: a commit SHA, then a comment with the release.

```text
<40-character commit sha>  # v0.1.0
```

**Locally** (a Makefile target that fetches that exact commit into `.dev/`):

```make
cbom: ## Write cbom/cbom.cdx.json, check it and gate (cbom-kit, pinned in cbom/kit.ref)
	@sha=$$(sed -n 's/^\([0-9a-f]\{40\}\).*/\1/p' cbom/kit.ref); \
	[ -d .dev/cbom-kit/.git ] || git clone -q https://github.com/mattew124/cbom-kit .dev/cbom-kit; \
	[ "$$(git -C .dev/cbom-kit rev-parse HEAD)" = "$$sha" ] || { git -C .dev/cbom-kit fetch -q origin && git -C .dev/cbom-kit checkout -q --detach "$$sha"; }
	.dev/cbom-kit/run.sh
```

**In GitHub Actions** (free runners; public repositories, or private ones if you accept their minutes), call the reusable workflow, pinned to the same commit:

```yaml
jobs:
  cbom:
    uses: mattew124/cbom-kit/.github/workflows/cbom.yml@<sha>   # v0.1.0
    permissions: {contents: read, packages: read}
    with: {image: "", check: true}      # image: scan this too (build-image: true builds ./Dockerfile)
```

It reads `cbom/kit.ref`, installs CodeQL and cyclonedx-cli with their checksums verified, runs `run.sh --check`, and uploads the CBOM as the artifact `cbom`. Attesting the file and attaching it to a release stay in the caller, which knows its own image. A test in the project should assert that the workflow's `@<sha>` and `cbom/kit.ref` agree. A private repository with no Actions minutes can run `make cbom` from a pre-push hook instead; nothing in the kit needs GitHub.

## Versions

Releases are tags `vMAJOR.MINOR.PATCH`; the `VERSION` file says which, and the tool records it in each CBOM (`metadata.tools`). A change to the output of an unchanged project is at least a minor bump. A new release is picked up in a project by changing `cbom/kit.ref`, so Dependabot-style bumps are one line. See [CHANGELOG.md](CHANGELOG.md).

## Development

```text
make check     everything CI runs: ruff, tests on this Python and on 3.15 (container), gitleaks over history and tree
make hooks     turn on the pre-commit secret scan for this clone
make ship PR=7 squash-merge when every check passed
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Licence: Apache-2.0.
