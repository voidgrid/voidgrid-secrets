#!/usr/bin/env bash
# Start each given image in turn on the same data and check what a user
# relies on: health, the built-in commands, and swapping one image for the
# other. Every container is locked down like examples/docker-compose.yml.
#
#   scripts/smoke-images.sh IMAGE [IMAGE...]
#
# Uses throwaway containers and volumes with its own prefix.
set -euo pipefail
[ $# -gt 0 ] || { echo "usage: scripts/smoke-images.sh IMAGE [IMAGE...]" >&2; exit 2; }
id="vgs-smoke-$$"
bin=/usr/local/bin/voidgrid-secrets
cleanup() {
  docker rm -f "$id" >/dev/null 2>&1 || true
  docker volume rm -f "$id-data" "$id-key" "$id-bin" >/dev/null 2>&1 || true
}
trap cleanup EXIT
fail() { echo "FAILED: $*" >&2; docker logs "$id" >&2 2>/dev/null || true; exit 1; }

locked=(--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges)
vols=(-v "$id-data:/data" -v "$id-key:/run/secrets")

docker run --rm "${locked[@]}" "${vols[@]}" "$1" keygen >/dev/null || fail "keygen"
for image in "$@"; do
  echo "== $image"
  [ "$(docker image inspect -f '{{.Config.User}}' "$image")" = 1000:1000 ] || fail "does not run as 1000:1000"

  # Nothing is listening in this container, so the check must fail.
  if docker run --rm "${locked[@]}" "$image" healthcheck 2>/dev/null; then fail "healthcheck passed without a server"; fi
  if docker run --rm "${locked[@]}" "$image" healthcheck -agent 2>/dev/null; then fail "agent healthcheck passed without an agent"; fi

  docker run -d --name "$id" --health-interval 1s "${locked[@]}" "${vols[@]}" "$image" >/dev/null
  state=starting
  for _ in $(seq 40); do
    state="$(docker inspect -f '{{.State.Health.Status}}' "$id")"
    [ "$state" = starting ] || break
    sleep 0.5
  done
  [ "$state" = healthy ] || fail "health is $state"

  # By name, as the docs write it, so PATH is checked too.
  docker exec "$id" voidgrid-secrets check-db || fail "check-db"
  size="$(docker exec "$id" voidgrid-secrets backup | wc -c)"
  [ "$size" -gt 4096 ] || fail "backup wrote $size bytes"

  # The exported program must run in someone else's image.
  docker run --rm "${locked[@]}" -v "$id-bin:/export" "$image" export /export || fail "export"
  docker run --rm --network none -v "$id-bin:/opt/voidgrid:ro" --entrypoint /opt/voidgrid/voidgrid-secrets \
    busybox:1.37 version || fail "the exported program does not run"

  # What containers use: the program and certificate the server publishes. A
  # made-up token must get as far as an answer from the server, which shows
  # the certificate check passed; plain HTTP must not get that far.
  for try in "https:server returned" "http:plain HTTP is refused"; do
    out="$(docker run --rm --network "container:$id" -v "$id-data:/d:ro" --user 1000:1000 -e VOIDGRID_TOKEN=x \
      --entrypoint /d/bin/voidgrid-secrets busybox:1.37 run --timeout 1s --url "${try%%:*}://localhost:8780" -- true 2>&1)" &&
      fail "run worked with a made-up token"
    [[ "$out" = *"${try#*:}"* ]] || fail "run over ${try%%:*}: $out"
  done

  docker stop "$id" >/dev/null
  [ "$(docker inspect -f '{{.State.ExitCode}}' "$id")" = 0 ] || fail "did not stop cleanly"
  docker rm "$id" >/dev/null
  echo "ok"
done
docker run --rm --entrypoint "$bin" "$1" version >/dev/null
