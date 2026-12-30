#!/usr/bin/env bash
# Docker-first govulncheck: known vulnerabilities in the Go code, its
# libraries and Go itself that this code can reach. A finding blocks a
# release. One in the standard library means the local golang:1.27 image is
# old: `docker pull golang:1.27-alpine`. The tool is pinned; its database is
# always the current one.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/_run.sh"

mkdir -p "$ROOT/.dev/gocache" "$ROOT/.dev/gomodcache"

run_logged vuln docker run --rm \
  --user "$(id -u):$(id -g)" \
  -e HOME=/tmp \
  -e GOCACHE=/cache/go-build \
  -e GOMODCACHE=/cache/gomod \
  -e GOFLAGS=-buildvcs=false \
  -v "$ROOT":/src -w /src \
  -v "$ROOT/.dev/gocache":/cache/go-build \
  -v "$ROOT/.dev/gomodcache":/cache/gomod \
  golang:1.27-alpine \
  go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
exit $?
