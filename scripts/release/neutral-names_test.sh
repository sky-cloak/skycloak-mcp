#!/usr/bin/env bash
# Run: bash scripts/release/neutral-names_test.sh
# The spec filter and the breaking-change check, their tests and the workflow
# that runs them keep neutral names: no file name, workflow name or line of
# them carries the product word or a route that is not public. The files are
# found from the directory, so a script added later is covered as well.
# The words are assembled from parts so this file does not hold them itself.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
fail=0

word="plat""form"
route="/v1/""staff"

files=()
for f in "$here"/*; do
  case "$(basename "$f")" in
    next-version*|resolve-spec-ref*) ;; # not part of this change
    *) [[ -f "$f" ]] && files+=("$f") ;;
  esac
done
files+=("$root/.github/workflows/test.yml")

if [[ ${#files[@]} -lt 5 ]]; then
  echo "FAIL found only ${#files[@]} files to check"
  exit 1
fi

for f in "${files[@]}"; do
  name=${f#"$root"/}
  if [[ "$(basename "$f")" == *"$word"* || "$(basename "$f")" == *"${word^}"* ]]; then
    echo "FAIL $name: the file name has the product word"; fail=1; continue
  fi
  if grep -qiF -e "$word" -e "$route" "$f"; then
    echo "FAIL $name: line(s) $(grep -niF -e "$word" -e "$route" "$f" | cut -d: -f1 | paste -sd, -)"; fail=1
  else
    echo "ok   $name"
  fi
done
exit $fail
