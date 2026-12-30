#!/usr/bin/env bash
# Installs the release archive into a temporary home as docs/INSTALLATION.md
# describes, runs every command, and removes it again. It uses only fixtures.
set -euo pipefail
cd "$(dirname "$0")/.."
archive=$(ls dist/instra_*_linux_amd64.tar.gz)
work=$(mktemp -d)
ui=
cleanup() { [ -z "$ui" ] || kill "$ui" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT
mkdir -p "$work"/{home,download,root}
chmod 700 "$work/home"
go run ./scripts/fixtures "$work/demo.deb"
cp internal/analyzer/testdata/installer.sh "$work/installer.sh"
cp "$archive" dist/SHA256SUMS "$work/download/"
export HOME=$work/home PATH=$work/home/.local/bin:/usr/bin:/bin
unset XDG_STATE_HOME XDG_CONFIG_HOME XDG_RUNTIME_DIR
cd "$work/download"

# Installation
sha256sum --check --quiet SHA256SUMS
tar -xzf instra_*_linux_amd64.tar.gz
install -D -m 0755 instra_*/instra ~/.local/bin/instra

step() { echo "ok   $*"; }
fail() { echo "FAIL $*"; exit 1; }
expect() { local want=$1 got=0; shift; "$@" >"$work/out" 2>&1 || got=$?; [ "$got" = "$want" ] || { echo "FAIL ($got, not $want): $*"; cat "$work/out"; exit 1; }; step "$(basename "$1") ${*:2}"; }
has() { grep -q -- "$1" "$work/out" || { echo "FAIL: no '$1' in the output"; cat "$work/out"; exit 1; }; }

expect 0 instra version
expect 0 instra --help
expect 0 instra doctor
expect 0 instra config show
expect 0 instra rules list
printf 'schema: 1\nrules:\n  - id: 7\n' >"$work/bad.yaml"
expect 1 instra rules validate "$work/bad.yaml"
expect 0 instra inspect "$work/installer.sh"
expect 0 instra inspect "$work/demo.deb" --json
expect 3 instra inspect "$work/installer.sh" --no-save --fail-on review
expect 2 instra inspect
expect 5 instra assessment show assessment-999
echo old >"$work/root/file"
expect 0 instra snapshot scope --component filesystem --root "$work/root"
expect 0 instra snapshot create --name before --component filesystem --root "$work/root"
echo changed >"$work/root/file"; echo new >"$work/root/new"
expect 0 instra snapshot create --name after --component filesystem --root "$work/root"
expect 0 instra snapshot list
expect 0 instra snapshot show after --items filesystem
has root/new
expect 0 instra diff before after --against assessment-001
expect 0 instra history
expect 0 instra history prune --help
expect 0 instra assessment show assessment-003
for f in json html markdown; do expect 0 instra report export assessment-003 --format "$f" --output "$work/report.$f"; done
[ "$(stat -c %a "$work/report.html")" = 600 ] && [ "$(stat -c %a ~/.local/state/instra)" = 700 ] || fail "private permissions"; step "private permissions"

instra ui --json --address 127.0.0.1:0 >"$work/ui" 2>&1 &
ui=$!
for _ in $(seq 50); do grep -q token "$work/ui" && break; sleep 0.1; done
url=$(grep -o 'http://127.0.0.1:[0-9]*' "$work/ui" | head -1)
curl -fsS --noproxy '*' "$url/" | grep -q '<div id="root">' || fail "workspace page"; step "workspace page"
[ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' "$url/api/v1/overview")" = 401 ] || fail "workspace refuses requests without a session"; step "workspace refuses requests without a session"
[ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -H 'Host: evil.test' "$url/")" = 421 ] || fail "workspace refuses other host names"; step "workspace refuses other host names"
kill -INT "$ui"; wait "$ui" || true; ui=

expect 0 instra assessment delete assessment-003 --yes
expect 0 instra snapshot delete before --yes

# Removal
rm ~/.local/bin/instra
rm -r ~/.local/state/instra
[ -z "$(find ~ -type f)" ] || fail "nothing left after removal"; step "nothing left after removal"
