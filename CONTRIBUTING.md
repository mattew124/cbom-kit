# Contributing

1. Branch from `main`; open a pull request. `main` takes pull requests only.
2. Write the failing test first. `make check` runs what CI runs, locally: ruff, shellcheck, the tests on Python 3.13 and on 3.15 (a container), and gitleaks over the history and the working tree.
3. `make hooks` once per clone turns on the pre-commit secret scan (`hooks/pre-commit`, gitleaks, pinned by digest, run from its container if it is not installed). Nothing that looks like a secret, a hostname or an address of a real system belongs in this public repository, including in tests: invent data.
4. Add a line to `CHANGELOG.md` under *Unreleased*. A change to the output for an unchanged project is a minor bump.
5. Actions stay pinned to commits (a comment names the version), permissions least-privilege, and nothing may need paid minutes or a private repository.
6. Merge with `make ship PR=<n>`: it squashes only when every check passed. A check that ran and failed is red, whatever the cause. Only when GitHub never started the checks because of billing does it run `make check` locally on the pull request merged with `main` and accept that.

Releasing: set `VERSION`, move the changelog entry under the version, merge, then tag `vX.Y.Z` on that commit.
