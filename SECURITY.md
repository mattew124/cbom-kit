# Security policy

Report a vulnerability privately through GitHub's "Report a vulnerability" (Security tab), not a public issue. Expect an acknowledgement within a week.

In scope: the kit treats the project's files, SARIF from CodeQL and image-scan output as untrusted data (JSON only; nothing is evaluated or executed from them), and runs only CodeQL, cyclonedx-cli and the container tools its config names. Downloads in CI are checksum-verified and actions are pinned to commits. A finding that the kit *misses* some cryptography is an ordinary issue, not a vulnerability; the README says what scanners cannot see.
