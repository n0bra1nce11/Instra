#!/usr/bin/env bash
# Builds dist/instra_VERSION_linux_amd64.tar.gz and SHA256SUMS. The same commit
# and Go version always give the same bytes. Run through "make release".
set -euo pipefail
cd "$(dirname "$0")/.."
umask 022
# The bytes depend on the compiler, so releases always use the version in go.mod.
GOTOOLCHAIN=$(sed -n 's/^toolchain //p' go.mod)
export GOTOOLCHAIN
version=$(sed -n 's/^var Version = "\(.*\)"/\1/p' internal/version/version.go)
commit=$(git rev-parse --short=12 HEAD)
if [ -n "$(git status --porcelain)" ]; then commit="$commit-modified"; echo "warning: the working tree has uncommitted changes" >&2; fi
epoch=$(git log -1 --format=%ct)
name="instra_${version}_linux_amd64"
test -f internal/webui/dist/index.html || { echo "build the web workspace first: make web" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/$name" dist
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 GOFLAGS= go build -trimpath -buildvcs=false \
  -ldflags "-s -w -buildid= -X github.com/n0bra1nce11/instra/internal/version.Commit=$commit" \
  -o "$work/$name/instra" ./cmd/instra
cp README.md LICENSE CHANGELOG.md SECURITY.md CONTRIBUTING.md HANDOVER.md THIRD_PARTY_NOTICES.txt "$work/$name/"
cp -r docs "$work/$name/"
chmod -R u=rwX,go=rX "$work/$name"
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner --format=gnu -C "$work" -cf - "$name" |
  gzip -n -9 >"dist/$name.tar.gz"
(cd dist && sha256sum "$name.tar.gz" >SHA256SUMS)
cat dist/SHA256SUMS
