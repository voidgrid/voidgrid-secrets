#!/usr/bin/env bash
# Is the SQLite built into the program the newest release? govulncheck and
# grype don't look inside it, so this is the only warning that it is behind.
# If it fails, look for a newer github.com/ncruces/go-sqlite3.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .dev/gocache .dev/gomodcache

ours="$(docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -e GOCACHE=/cache/go-build -e GOMODCACHE=/cache/gomod -e GOFLAGS=-buildvcs=false \
  -v "$PWD":/src -w /src -v "$PWD/.dev/gocache":/cache/go-build -v "$PWD/.dev/gomodcache":/cache/gomod \
  golang:1.27-alpine go run ./cmd/voidgrid-secrets version -sqlite)"
newest="$(git ls-remote --tags --refs https://github.com/sqlite/sqlite 'refs/tags/version-3.*' |
  sed -n 's|.*refs/tags/version-\(3\.[0-9][0-9.]*\)$|\1|p' | sort -V | tail -n 1)"
[ -n "$ours" ] && [ -n "$newest" ] || { echo "sqlite: could not find both versions (ours '$ours', newest '$newest')" >&2; exit 1; }
echo "sqlite: built in $ours, newest release $newest"
[ "$(printf '%s\n' "$ours" "$newest" | sort -V | tail -n 1)" = "$ours" ] || { echo "sqlite: behind" >&2; exit 1; }
