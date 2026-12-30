SHELL := /bin/bash
VERSION ?= $(shell sed -n 's/^var Version = "\(.*\)"/\1/p' internal/version/version.go)
COMMIT ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)$(shell test -z "$$(git status --porcelain 2>/dev/null)" || echo -modified)
LDFLAGS := -s -w -buildid= -X github.com/n0bra1nce11/instra/internal/version.Commit=$(COMMIT)
GOFILES := cmd internal scripts

.PHONY: check fmt-check vet test race web-check web build e2e bench fuzz audit release smoke clean

# Independent targets run in parallel; each keeps its own output together.
check:
	@$(MAKE) --no-print-directory -j4 --output-sync=target fmt-check vet test race web-check

fmt-check:
	@out=$$(gofmt -l $(GOFILES)); test -z "$$out" || { echo "gofmt needed:"; echo "$$out"; exit 1; }

vet:
	go vet ./...

# -count=1 everywhere: a cached result can hide a failure.
test:
	go test -count=1 ./...

race:
	CGO_ENABLED=1 go test -count=1 -race -short ./...

web-check:
	@if [ -d web/node_modules ]; then cd web && npm run --silent check; else echo "web: run 'cd web && npm ci' first"; test ! -f web/package.json; fi

web:
	cd web && npm run build

build: web
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/instra ./cmd/instra

e2e: build
	cd web && npm run e2e

bench:
	scripts/bench.sh

fuzz:
	scripts/fuzz.sh

audit:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
	cd web && npm audit --audit-level=high

release: web
	scripts/package.sh

smoke:
	scripts/smoke.sh

clean:
	rm -rf bin dist
