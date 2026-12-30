#!/usr/bin/env bash
# Scan an image for known vulnerabilities with grype: the program as built,
# and everything in its base. Lists every finding, and fails when one that
# is high or critical has a fix. Unlike scripts/vuln.sh it doesn't know
# whether the code can reach a problem; exceptions go in .grype.yaml.
#
#   scripts/scan-image.sh IMAGE              an image in the local Docker
#   scripts/scan-image.sh registry:IMAGE     a published image
#   scripts/scan-image.sh --check-exceptions only check .grype.yaml
#
# Grype is pinned; its database is always the current one.
set -euo pipefail
cd "$(dirname "$0")/.."
config="${GRYPE_CONFIG:-.grype.yaml}"

# Every exception needs a reason and a date that hasn't passed.
today="$(date -u +%F)"
awk -v today="$today" '
  /^[[:space:]]*#/ { next }
  /vulnerability:/ {
    if (!match($0, /# until [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]: [^[:space:]]/)) {
      print "no \"# until YYYY-MM-DD: reason\": " $0; bad = 1; next
    }
    if (substr($0, RSTART + 8, 10) < today) { print "expired: " $0; bad = 1 }
    next
  }
  /^[[:space:]]*-/ { print "an entry must start with \"- vulnerability:\": " $0; bad = 1 }
  END { exit bad }
' "$config" || { echo "scan-image: fix the exceptions in $config" >&2; exit 1; }
[ "${1:-}" = "--check-exceptions" ] && exit 0

image="${1:?usage: scripts/scan-image.sh IMAGE | registry:IMAGE | --check-exceptions}"
mkdir -p .dev/grype
source="$image"
if [ "${image#registry:}" = "$image" ]; then
  tar="$(mktemp .dev/grype/image-XXXXXX)"
  trap 'rm -f "$tar"' EXIT
  docker save "$image" -o "$tar"
  source="docker-archive:/repo/$tar"
fi

grype() {
  docker run --rm --user "$(id -u):$(id -g)" --tmpfs /tmp:mode=1777 \
    -v "$PWD:/repo:ro" -v "$PWD/.dev/grype:/cache" \
    -e HOME=/tmp -e GRYPE_DB_CACHE_DIR=/cache/db -e GRYPE_CHECK_FOR_APP_UPDATE=false \
    anchore/grype:v0.124.0 "$source" --config "/repo/$config" "$@"
}
echo "== everything found in $image"
grype
echo "== high or critical with a fix (these fail the scan)"
grype --only-fixed --fail-on high
