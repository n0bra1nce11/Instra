#!/usr/bin/env bash
# Measures bin/instra with generated data on the disk that holds this project.
set -euo pipefail
cd "$(dirname "$0")/.."
test -x bin/instra || { echo "run 'make build' first" >&2; exit 1; }
echo "Machine: $(lscpu | sed -n 's/^Model name: *//p'), $(nproc) threads, $(awk '/MemTotal/{printf "%.0f GiB", $2/1048576}' /proc/meminfo) memory"
echo "System: $(. /etc/os-release && echo "$PRETTY_NAME"), kernel $(uname -r), file system $(stat -f -c %T .)"
echo "Build: $(bin/instra version | head -1), $(go version | cut -d' ' -f3)"
echo "Date: $(date -u +%F), load before the run: $(cut -d' ' -f1-3 /proc/loadavg)"
echo
go run ./scripts/bench bin/instra bin
