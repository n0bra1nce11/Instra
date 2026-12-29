#!/usr/bin/env bash
# Runs every fuzz test for FUZZTIME (default 60s), two at a time.
set -euo pipefail
cd "$(dirname "$0")/.."
t=${FUZZTIME:-60s}
grep -rno '^func Fuzz[A-Za-z]*' --include='*_test.go' internal |
  sed -E 's#^(.*)/[^/]*:[0-9]+:func (.*)#./\1 \2#' |
  xargs -P 2 -L 1 bash -c '
    log=$(mktemp)
    if go test "$1" -run "^$" -fuzz "^$2\$" -fuzztime "$0" -parallel 6 >"$log" 2>&1; then
      echo "ok   $2: $(grep -o "execs: [0-9]*" "$log" | tail -1)"; rm "$log"
    else
      echo "FAIL $2"; cat "$log"; rm "$log"; exit 1
    fi' "$t"
