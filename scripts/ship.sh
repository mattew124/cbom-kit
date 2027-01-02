#!/usr/bin/env bash
# Squash-merges a pull request, but only when it is ready.
#
#   scripts/ship.sh PR        (make ship PR=n)
#
# Ready means: open, not a draft, into main, nobody has requested changes, and every check passed. A check that
# ran and failed is red, whatever the cause. One exception: GitHub starts no job when the account's billing is
# blocked, and says so in the check's annotation. Then `make check` runs here, on the pull request merged with
# main in a throwaway worktree, and its result stands in for the checks. Environment: SHIP_WAIT_SECONDS (how long
# pending checks are waited for, default 1800), SHIP_POLL_SECONDS (default 20).
set -Eeuo pipefail

die() { echo "ship: $*" >&2; exit 1; }
if [ $# -ne 1 ] || ! [[ "$1" =~ ^[0-9]+$ ]]; then die "usage: scripts/ship.sh <pull request number>"; fi
pr="$1"
# One merge at a time across checkouts, where the machine has a queue for it.
if [ -z "${SHIP_QUEUED:-}" ] && command -v ship-queue >/dev/null 2>&1; then
    exec ship-queue --dir "$(dirname "$0")" --pr "$pr" -- "$0" "$@"
fi
wait_for="${SHIP_WAIT_SECONDS:-1800}" poll="${SHIP_POLL_SECONDS:-20}"

info="$(gh pr view "$pr" --json state,isDraft,baseRefName,headRefOid,reviewDecision,headRefName)"
field() { jq -r ".$1" <<<"$info"; }
[ "$(field state)" = OPEN ] || die "#$pr is not open"
[ "$(field isDraft)" = false ] || die "#$pr is a draft"
[ "$(field baseRefName)" = main ] || die "#$pr does not target main"
[ "$(field reviewDecision)" != CHANGES_REQUESTED ] || die "#$pr has requested changes"
sha="$(field headRefOid)"

# What the checks say: passed, failed, or still going. Waits while any is pending.
deadline=$((SECONDS + wait_for))
while :; do
  checks="$(gh pr checks "$pr" --json name,bucket,link 2>/dev/null || echo '[]')"
  pending="$(jq '[.[] | select(.bucket == "pending")] | length' <<<"$checks")"
  [ "$pending" -gt 0 ] || break
  [ "$SECONDS" -lt "$deadline" ] || die "checks still running after ${wait_for}s"
  sleep "$poll"
done

failed="$(jq -r '.[] | select(.bucket == "fail" or .bucket == "cancel") | "\(.name)\t\(.link)"' <<<"$checks")"
total="$(jq 'length' <<<"$checks")"

billing_blocked() {   # every failed check carries a billing annotation: no job ever started
  local link id text
  while IFS=$'\t' read -r _ link; do
    id="${link##*/job/}"; id="${id%%[!0-9]*}"
    [ -n "$id" ] || return 1
    text="$(gh api "repos/{owner}/{repo}/check-runs/$id/annotations" -q '.[].message' 2>/dev/null || true)"
    grep -qi -E 'billing|spending limit|payments have failed' <<<"$text" || return 1
  done <<<"$failed"
  return 0
}

local_check() {
  local tmp
  tmp="$(mktemp -d)"
  trap 'git worktree remove --force "$tmp/wt" >/dev/null 2>&1 || true; rm -rf "$tmp"' RETURN
  git fetch -q origin main "pull/$pr/head"
  git worktree add -q --detach "$tmp/wt" origin/main
  (cd "$tmp/wt" && git merge -q --no-edit "$sha" && make check)
}

if [ "$total" -eq 0 ]; then
  die "#$pr has no checks at all; wait for them to start, or find out why they did not"
elif [ -n "$failed" ]; then
  if billing_blocked; then
    echo "ship: GitHub did not start the checks (billing). Running make check on #$pr merged with main."
    local_check || die "make check failed on #$pr merged with main"
  else
    echo "$failed" | cut -f1 | sed 's/^/ship: failed: /' >&2
    die "#$pr is red"
  fi
fi

gh pr merge "$pr" --squash --match-head-commit "$sha"
echo "ship: merged #$pr"
