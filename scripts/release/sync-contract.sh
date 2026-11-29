#!/usr/bin/env bash
# Usage: sync-contract.sh <commit-sha>
# Fetches the API spec at the notified commit, drops the paths under the
# configured prefix, checks it against the copy at the latest release tag,
# writes it to the configured place, runs the configured regenerate command
# and opens (or updates) a sync PR on its own branch.
#
# A clean change arms squash auto-merge. A breaking change, or a first sync with
# no released copy to compare with, leaves auto-merge off, lists what broke in
# the PR body and assigns a maintainer.
#
# Settings (environment):
#   CONTRACT_SYNC_ENABLED  must be "true"; anything else exits 0 before any fetch
#   CONTRACT_SYNC_REPO     repository that holds the spec
#   CONTRACT_SYNC_PATH     spec path inside it
#   CONTRACT_DROP_PREFIX   path prefix removed from the spec
#   CONTRACT_SPEC_DEST     where the filtered spec is written
#   CONTRACT_REGEN_CMD     command that regenerates the client from it
#   CONTRACT_MAINTAINER    user assigned when a person has to look
#   CONTRACT_BASE_BRANCH   branch the PR targets (default main)
#   SOURCE_TOKEN           read token for the spec repository (a secret)
#   APPROVER_TOKEN         optional; approves the PR before auto-merge is armed
# Exit codes: 2 a setting or the input is missing or invalid, 1 a step failed.
set -euo pipefail

if [[ "${CONTRACT_SYNC_ENABLED:-}" != "true" ]]; then
  echo "contract sync is off; nothing to do"
  exit 0
fi

here=$(cd "$(dirname "$0")" && pwd)
sha=${1:-}
branch=chore/contract-sync
base=${CONTRACT_BASE_BRANCH:-main}

if [[ ! "$sha" =~ ^[0-9a-f]{40}$ ]]; then
  echo "::error::the commit to sync from must be a full 40-character commit id"
  exit 2
fi
for name in CONTRACT_SYNC_REPO CONTRACT_SYNC_PATH CONTRACT_DROP_PREFIX CONTRACT_SPEC_DEST CONTRACT_REGEN_CMD; do
  if [[ -z "${!name:-}" ]]; then
    echo "::error::$name is not set; set it as an Actions variable before the sync can run"
    exit 2
  fi
done
if [[ -z "${SOURCE_TOKEN:-}" ]]; then
  echo "::error::SOURCE_TOKEN is empty; store the read token for the spec repository as a repository secret"
  exit 2
fi
dest=$CONTRACT_SPEC_DEST
maintainer=${CONTRACT_MAINTAINER:-}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

GH_TOKEN="$SOURCE_TOKEN" gh api "repos/$CONTRACT_SYNC_REPO/contents/$CONTRACT_SYNC_PATH?ref=$sha" \
  -H "Accept: application/vnd.github.raw" >"$work/fetched" 2>"$work/fetch.err" || {
  echo "::error::could not fetch the spec at $sha"; cat "$work/fetch.err" >&2
  exit 1
}
"$here/filter-spec.sh" "$work/fetched" "$CONTRACT_DROP_PREFIX" >"$work/filtered.json" || {
  echo "::error::the fetched file is not a usable spec"
  exit 2
}

# The last released copy: the file at the newest release tag.
armed=true
breaking=false
report="No breaking changes against the last release."
# Plain vX.Y.Z tags only, as the release workflow reads them.
tag=$( { git tag -l 'v*' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' || true; } | sort -V | tail -n 1)
if [[ -n "$tag" ]] && git show "$tag:$dest" >"$work/released" 2>/dev/null; then
  fence='```'
  code=0
  "$here/check-breaking.sh" "$work/released" "$work/filtered.json" >"$work/check.out" 2>&1 || code=$?
  case $code in
    0) ;;
    3)
      armed=false
      breaking=true
      report=$(printf 'Breaking changes against %s:\n\n%s\n%s\n%s' "$tag" "$fence" "$(cat "$work/check.out")" "$fence")
      ;;
    *)
      echo "::error::the breaking-change check could not run"
      cat "$work/check.out" >&2
      exit 1
      ;;
  esac
else
  armed=false
  report="There is no released copy to compare with, so nothing was checked."
fi

mkdir -p "$(dirname "$dest")"
cp "$work/filtered.json" "$dest"
bash -c "$CONTRACT_REGEN_CMD" || {
  echo "::error::the regenerate command failed"
  exit 1
}

if [[ -z "$(git status --porcelain)" ]]; then
  echo "already in sync; no PR needed"
  exit 0
fi

short=${sha:0:7}
subject="chore: sync OpenAPI spec at $short"
if [[ "$breaking" == true ]]; then
  subject="chore!: sync OpenAPI spec at $short"
fi
msg=$subject
if [[ "$breaking" == true ]]; then
  msg=$(printf '%s\n\nBREAKING CHANGE: the synced spec removes or tightens parts of the released API.' "$subject")
fi
git checkout -B "$branch"
git add -A
git -c user.name="skycloak-releaser-bot[bot]" -c user.email="skycloak-releaser-bot[bot]@users.noreply.github.com" \
  commit -q -m "$msg"
git push -q --force origin "$branch"

{
  echo "Automated sync of the API spec at \`$short\`."
  echo
  echo "$report"
  if [[ "$armed" == true ]]; then
    echo
    echo "Auto-merge is on and waits for the required checks."
  else
    echo
    echo "Auto-merge is off. Merge by hand once the change is reviewed."
    if [[ "$breaking" == true ]]; then
      echo
      echo "BREAKING CHANGE: the synced spec removes or tightens parts of the released API."
    fi
  fi
} >"$work/body.md"

pr=$(gh pr list --head "$branch" --base "$base" --state open --json number --jq '.[0].number // empty')
if [[ -n "$pr" ]]; then
  gh pr edit "$pr" --title "$subject" --body-file "$work/body.md" >/dev/null
else
  url=$(gh pr create --head "$branch" --base "$base" --title "$subject" --body-file "$work/body.md")
  pr=${url##*/}
fi

if [[ "$armed" == true ]]; then
  if [[ -n "${APPROVER_TOKEN:-}" ]]; then
    GH_TOKEN="$APPROVER_TOKEN" gh pr review "$pr" --approve --body "No breaking changes; merging once checks pass."
  fi
  gh pr merge "$pr" --auto --squash
  echo "sync PR #$pr opened with auto-merge armed"
else
  gh pr merge "$pr" --disable-auto || true
  if [[ -n "$maintainer" ]]; then
    gh pr edit "$pr" --add-assignee "$maintainer" >/dev/null
  fi
  echo "sync PR #$pr opened with auto-merge off"
fi
