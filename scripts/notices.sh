#!/usr/bin/env bash
# Rebuilds THIRD_PARTY_NOTICES.txt from the licence files of everything that is
# compiled into the executable. Needs bin/instra and web/node_modules.
set -euo pipefail
cd "$(dirname "$0")/.."
out=THIRD_PARTY_NOTICES.txt
section() { printf '\n%s\n%s\n%s\n\n' "$(printf '=%.0s' {1..78})" "$1" "$(printf '=%.0s' {1..78})"; }
add() { # NAME DIRECTORY
  local found=0 f
  section "$1"
  while IFS= read -r f; do found=1; echo "--- ${f##*/}"; cat "$f"; echo; done < <(find -L "$2" -maxdepth 1 -type f \( -iname 'licen[sc]e*' -o -iname 'copying*' -o -iname 'notice*' \) | LC_ALL=C sort)
  [ $found = 1 ] || { echo "no licence file for $1 in $2" >&2; exit 1; }
}
{
  echo "Instra contains the software listed below, under these licences."
  # Distribution packages of Go leave out the licence. The text of x/sys is the same.
  add "Go standard library and runtime, $(go env GOVERSION)" "$(go list -m -f '{{.Dir}}' golang.org/x/sys)"
  go version -m bin/instra | awk '$1=="dep"{print $2, $3}' | while read -r m v; do add "$m $v" "$(go list -m -f '{{.Dir}}' "$m")"; done
  (cd web && npm ls --omit=dev --all --parseable --long) | awk -F: 'NR>1 && NF{print $2, $1}' | LC_ALL=C sort -u | while read -r n d; do add "$n" "$d"; done
  # A build tool, but its base styles are part of the stylesheet.
  add "tailwindcss@$(node -p "require('./web/node_modules/tailwindcss/package.json').version")" web/node_modules/tailwindcss
} >"$out.new"
mv "$out.new" "$out"
grep -c '^====' "$out"
