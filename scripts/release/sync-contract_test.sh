#!/usr/bin/env bash
# Run: bash scripts/release/sync-contract_test.sh
# Needs jq, git and oasdiff on PATH. Runs the sync in a temp repository with a
# bare remote, a stand-in gh and a stand-in regenerate command. The specs are
# made up; nothing is fetched or opened for real.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/sync-contract.sh"
fail=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for tool in jq git oasdiff; do
command -v "$tool" >/dev/null 2>&1 || { echo "FAIL $tool is not installed"; exit 1; }
done

ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

# A stand-in gh: logs its arguments, answers the spec fetch from $FAKE_SPEC,
# keeps the body of a created PR and answers with a PR address.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/gh" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$FAKE_GH_LOG"
case "$1" in
  api) cat "$FAKE_SPEC" ;;
  pr)
    if [[ "$2" == "list" && -n "${FAKE_OPEN_PR:-}" ]]; then echo 7; fi
    if [[ "$2" == "create" ]]; then
      while [[ $# -gt 0 ]]; do
        [[ "$1" == "--body-file" ]] && cp "$2" "$FAKE_GH_BODY"
        shift
      done
      echo "https://example.invalid/o/r/pull/7"
    fi ;;
esac
exit 0
STUB
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH"

# Made-up specs with invented routes. /v1/hidden is the prefix the sync drops.
cat >"$tmp/released.json" <<'J'
{"openapi":"3.0.3","info":{"title":"Sample","version":"1"},
 "paths":{
  "/v1/widgets":{"get":{"operationId":"listWidgets","responses":{"200":{"description":"ok"}}}},
  "/v1/gadgets":{"get":{"operationId":"listGadgets","responses":{"200":{"description":"ok"}}}}}}
J
jq '.paths["/v1/doodads"] = {"get":{"operationId":"listDoodads","responses":{"200":{"description":"ok"}}}}
  | .paths["/v1/hidden/secret-thing"] = {"get":{"operationId":"hiddenThing","responses":{"200":{"description":"ok"}}}}' \
  "$tmp/released.json" >"$tmp/additive.json"
jq 'del(.paths["/v1/gadgets"])' "$tmp/released.json" >"$tmp/breaking.json"

# A fresh checkout with a bare remote; the released copy is tagged when asked.
# new_repo NAME TAGGED
new_repo() {
  local name=$1 tagged=$2
  git init -q --bare "$tmp/$name.git"
  git init -q -b main "$tmp/$name"
  (
    cd "$tmp/$name" || exit 1
    git remote add origin "$tmp/$name.git"
    mkdir -p api
    echo "# sample" >README.md
    if [[ "$tagged" == yes ]]; then
      jq . "$tmp/released.json" >api/spec.json
    fi
    git add -A
    git -c user.name=t -c user.email=t@example.invalid commit -q -m init
    if [[ "$tagged" == yes ]]; then git tag v1.0.0; fi
  )
}

sha=$(printf 'a%.0s' {1..40})

# run NAME SPEC [VAR=VALUE...]: runs the sync in repo NAME with the settings on
# and a stand-in regenerate command; sets $out and $code.
run() {
  local name=$1 spec=$2; shift 2
  : >"$tmp/gh.log"; rm -f "$tmp/body.md" "$tmp/regen.ran"
  out=$(cd "$tmp/$name" && env FAKE_GH_LOG="$tmp/gh.log" FAKE_GH_BODY="$tmp/body.md" \
    FAKE_SPEC="$spec" SOURCE_TOKEN=x CONTRACT_SYNC_ENABLED=true CONTRACT_SYNC_REPO=o/spec \
    CONTRACT_SYNC_PATH=spec.yaml CONTRACT_DROP_PREFIX=/v1/hidden CONTRACT_SPEC_DEST=api/spec.json \
    CONTRACT_REGEN_CMD="touch '$tmp/regen.ran'; echo generated >api/generated.txt" \
    CONTRACT_MAINTAINER=maintainer "$@" "$script" "$sha" 2>&1)
  code=$?
}

# 7: off means off, before any fetch, whatever else is set.
new_repo off yes
for v in "" false; do
  run off "$tmp/additive.json" CONTRACT_SYNC_ENABLED="$v"
  if [[ $code -eq 0 && ! -s "$tmp/gh.log" && ! -e "$tmp/regen.ran" && "$out" != *widgets* && "$out" != *doodads* ]] \
    && [[ -z "$(git -C "$tmp/off.git" branch --list)" ]]; then
    ok "setting '${v:-unset}' exits at once: no fetch, no branch, no spec text"
  else bad "setting '${v:-unset}': exit $code, gh log: $(cat "$tmp/gh.log"), out: $out"; fi
done
env -u CONTRACT_SYNC_ENABLED FAKE_GH_LOG="$tmp/gh.log" "$script" >/dev/null 2>&1
if [[ $? -eq 0 && ! -s "$tmp/gh.log" ]]; then ok "an unset setting exits at once"; else bad "unset setting"; fi

# 10: the destination and the command are settings; empty stops with an error.
new_repo empty yes
for var in CONTRACT_SPEC_DEST CONTRACT_REGEN_CMD CONTRACT_SYNC_REPO CONTRACT_SYNC_PATH CONTRACT_DROP_PREFIX SOURCE_TOKEN; do
  run empty "$tmp/additive.json" "$var="
  if [[ $code -eq 2 && "$out" == *"$var"* && ! -s "$tmp/gh.log" && ! -e "$tmp/regen.ran" ]]; then
    ok "an empty $var stops with a clear error before any fetch"
  else bad "empty $var: exit $code; out: $out"; fi
done
# a commit id that is not a full id is refused
out=$(cd "$tmp/empty" && env FAKE_GH_LOG="$tmp/gh.log" SOURCE_TOKEN=x CONTRACT_SYNC_ENABLED=true "$script" main 2>&1); code=$?
if [[ $code -eq 2 && ! -s "$tmp/gh.log" ]]; then ok "a branch name instead of a commit id is refused"; else bad "bad sha: exit $code"; fi

# 8: a non-breaking spec: PR on its own branch, auto-merge armed.
new_repo clean yes
run clean "$tmp/additive.json"
log=$(cat "$tmp/gh.log")
if [[ $code -eq 0 ]] \
  && git -C "$tmp/clean.git" rev-parse -q --verify refs/heads/chore/contract-sync >/dev/null \
  && [[ -z "$(git -C "$tmp/clean.git" branch --list chore/openapi-sync)" ]] \
  && [[ "$log" == *"pr create --head chore/contract-sync"* && "$log" == *"pr merge 7 --auto --squash"* ]] \
  && [[ "$log" != *"--disable-auto"* && "$log" != *"--add-assignee"* ]]; then
  ok "a non-breaking spec opens a PR on its own branch with auto-merge armed"
else bad "non-breaking: exit $code; log: $log; out: $out"; fi
if [[ -e "$tmp/regen.ran" ]] && git -C "$tmp/clean" show chore/contract-sync:api/generated.txt >/dev/null 2>&1; then
  ok "the regenerate command ran and its output is in the PR commit"
else bad "regenerate command did not run or its output is missing"; fi
written=$(git -C "$tmp/clean" show chore/contract-sync:api/spec.json)
if jq -e '.paths["/v1/doodads"] and (.paths | keys | map(startswith("/v1/hidden")) | any | not)' <<<"$written" >/dev/null; then
  ok "the spec is written filtered, to the configured place"
else bad "written spec wrong: $written"; fi
if [[ "$(git -C "$tmp/clean" log -1 --format=%s chore/contract-sync)" == "chore: sync OpenAPI spec at "* ]]; then
  ok "the commit subject is a spec sync"
else bad "commit subject"; fi
if [[ "$out" != *hidden* && "$(cat "$tmp/body.md")" != *hidden* ]]; then ok "the dropped route is not in the log or the PR body"; else bad "dropped route leaked"; fi

# An approver token adds an approval before auto-merge.
new_repo approve yes
run approve "$tmp/additive.json" APPROVER_TOKEN=y
if grep -q '^pr review 7 --approve' "$tmp/gh.log"; then ok "an approver token approves before auto-merge"; else bad "no approval: $(cat "$tmp/gh.log")"; fi

# 9: a breaking spec: auto-merge off, breaks listed, maintainer assigned.
new_repo breaking yes
run breaking "$tmp/breaking.json"
log=$(cat "$tmp/gh.log")
if [[ $code -eq 0 && "$log" == *"pr create"* && "$log" != *"--auto"* && "$log" == *"pr merge 7 --disable-auto"* \
  && "$log" == *"pr edit 7 --add-assignee maintainer"* && "$(cat "$tmp/body.md")" == *"/v1/gadgets"* \
  && "$(cat "$tmp/body.md")" == *"Auto-merge is off"* ]]; then
  ok "a breaking spec opens a PR with auto-merge off, the breaks listed and a maintainer assigned"
else bad "breaking: exit $code; log: $log; body: $(cat "$tmp/body.md" 2>/dev/null)"; fi
if [[ "$(git -C "$tmp/breaking" log -1 --format=%s chore/contract-sync)" == "chore!: sync OpenAPI spec at "* \
  && "$(git -C "$tmp/breaking" log -1 --format=%B chore/contract-sync)" == *"BREAKING CHANGE:"* \
  && "$log" == *"--title chore!: sync OpenAPI spec"* ]]; then
  ok "a breaking sync is marked breaking in the commit and the PR title"
else bad "breaking marker: $log"; fi

# A pre-release tag newer than the release is not taken as the released copy.
new_repo pre yes
git -C "$tmp/pre" rm -q api/spec.json
git -C "$tmp/pre" -c user.name=t -c user.email=t@example.invalid commit -q -m "drop spec"
git -C "$tmp/pre" tag v2.0.0-rc.1
run pre "$tmp/breaking.json"
if [[ $code -eq 0 && "$(cat "$tmp/body.md")" == *"Breaking changes against v1.0.0"* ]]; then
  ok "a pre-release tag is not taken as the last released copy"
else bad "pre-release tag: exit $code; out: $out"; fi

# No release yet: nothing to compare with, so auto-merge stays off.
new_repo first no
run first "$tmp/additive.json"
log=$(cat "$tmp/gh.log")
if [[ $code -eq 0 && "$log" != *"--auto"* && "$log" == *"--add-assignee maintainer"* && "$(cat "$tmp/body.md")" == *"no released copy"* ]]; then
  ok "with no released copy the first sync leaves auto-merge off"
else bad "first sync: exit $code; log: $log"; fi

# A second run with an open PR updates it instead of creating another.
new_repo again yes
run again "$tmp/additive.json" FAKE_OPEN_PR=1
log=$(cat "$tmp/gh.log")
if [[ $code -eq 0 && "$log" == *"pr edit 7 --title"* && "$log" != *"pr create"* && "$log" == *"pr merge 7 --auto --squash"* ]]; then
  ok "an open sync PR is updated, not duplicated"
else bad "open PR: exit $code; log: $log"; fi

# No change after regeneration: no branch, no PR.
new_repo same yes
run same "$tmp/released.json" CONTRACT_REGEN_CMD=true
if [[ $code -eq 0 && "$out" == *"already in sync"* && "$(grep -c '^pr ' "$tmp/gh.log")" -eq 0 ]]; then
  ok "an unchanged spec opens nothing"
else bad "unchanged: exit $code; out: $out"; fi

# A failing regenerate command stops the sync before any branch or PR.
new_repo regenfail yes
run regenfail "$tmp/additive.json" CONTRACT_REGEN_CMD=false
if [[ $code -ne 0 && "$out" == *"regenerate command failed"* && "$(grep -c '^pr ' "$tmp/gh.log")" -eq 0 \
  && -z "$(git -C "$tmp/regenfail.git" branch --list)" ]]; then
  ok "a failing regenerate command stops before any PR"
else bad "regen failure: exit $code; out: $out"; fi

# Something that is not a spec is refused.
echo 'not a spec' >"$tmp/junk.txt"
new_repo junk yes
run junk "$tmp/junk.txt"
if [[ $code -eq 2 && "$(grep -c '^pr ' "$tmp/gh.log")" -eq 0 && "$out" != *"not a spec"* ]]; then
  ok "a fetched file that is not a spec is refused without echoing it"
else bad "junk: exit $code; out: $out"; fi

exit $fail
