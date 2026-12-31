#!/usr/bin/env bash
# Scans for secrets with gitleaks, pinned to one release (v8.30.1). Uses a gitleaks on PATH if it is that version,
# otherwise its container image, so a workstation and CI scan the same way.
#
#   scripts/secrets.sh staged            what is about to be committed (the pre-commit hook)
#   scripts/secrets.sh history [RANGE]   every commit, or a range such as origin/main..HEAD
#   scripts/secrets.sh tree              the working tree, tracked or not
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
IMAGE="${GITLEAKS_IMAGE:-ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f}"   # v8.30.1
mode="${1:-history}"
case "$mode" in
  staged)  args=(git --pre-commit --staged) ;;
  history) args=(git); [ -z "${2:-}" ] || args+=("--log-opts=$2") ;;
  tree)    args=(dir) ;;
  *) echo "usage: scripts/secrets.sh staged|history [RANGE]|tree" >&2; exit 2 ;;
esac
args+=(--redact --no-banner --verbose)
if command -v gitleaks >/dev/null && gitleaks version | grep -q '8\.30\.1'; then
  exec gitleaks "${args[@]}" .
fi
command -v docker >/dev/null || { echo "secrets: needs gitleaks 8.30.1 or docker" >&2; exit 1; }
# A worktree's repository is outside the folder: without it gitleaks finds no commits, and says "no leaks".
mounts=(-v "$PWD":/repo)
common="$(git rev-parse --path-format=absolute --git-common-dir)"
[ "$common" = "$PWD/.git" ] || mounts+=(-v "$common:$common:ro")
exec docker run --rm --network none --user "$(id -u):$(id -g)" "${mounts[@]}" -w /repo "$IMAGE" "${args[@]}" /repo
