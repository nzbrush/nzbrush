#!/usr/bin/env bash
# Start a built image the way a new user would and check that it comes up healthy,
# prints a random admin key, accepts that key and refuses the old public default.
#
#   docker/smoke-test.sh <image>
set -euo pipefail

IMAGE="${1:?usage: docker/smoke-test.sh <image>}"
PUBLIC_DEFAULT_API_KEY="nzbrush-api-key"
CONTAINERS=()

cleanup() {
    for c in "${CONTAINERS[@]}"; do
        docker rm -f "$c" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

fail() {
    echo "smoke-test: $*" >&2
    for c in "${CONTAINERS[@]}"; do
        echo "--- logs of $c ---" >&2
        docker logs "$c" >&2 2>&1 || true
    done
    exit 1
}

# Wait up to 60 s for the container's own healthcheck command to succeed.
wait_ready() {
    local c="$1"
    for _ in $(seq 1 60); do
        [ "$(docker inspect -f '{{.State.Running}}' "$c")" = "true" ] || fail "$c exited"
        if docker exec "$c" /usr/local/bin/nzbrush healthcheck >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    fail "$c did not pass nzbrush healthcheck within 60 s"
}

api() {
    curl -fsS --max-time 5 "http://${ADDR}/api?mode=$1&output=json&apikey=$2"
}

# A fresh install as root, the default.
c="nzbrush-smoke-$$"
CONTAINERS+=("$c")
docker run -d --name "$c" -p 127.0.0.1::8080 "$IMAGE" >/dev/null
wait_ready "$c"
ADDR="$(docker port "$c" 8080/tcp | head -n1)"

LOGS="$(docker logs "$c" 2>&1)"
KEY="$(sed -n 's/.*Admin API key: \([0-9a-f]\{32\}\).*/\1/p' <<<"$LOGS")"
[ -n "$KEY" ] || fail "the first start did not print a random Admin API key"
[ "$(wc -l <<<"$KEY")" -eq 1 ] || fail "the Admin API key was printed more than once"
grep -q "$KEY" < <(docker exec "$c" cat /data/admin/logs/nzbrush.log 2>/dev/null || true) &&
    fail "the Admin API key reached the log file"
reply="$(api version "$KEY")" || fail "the printed key was refused"
grep -q '"version"' <<<"$reply" || fail "unexpected version reply: $reply"
if api queue "$PUBLIC_DEFAULT_API_KEY" >/dev/null 2>&1; then
    fail "the public default key was accepted"
fi
docker exec "$c" /usr/local/bin/nzbrush version

# Docker's own HEALTHCHECK runs every 30 s, so allow two rounds.
for _ in $(seq 1 75); do
    status="$(docker inspect -f '{{.State.Health.Status}}' "$c")"
    [ "$status" = "healthy" ] && break
    [ "$status" = "unhealthy" ] && fail "Docker reports $c unhealthy"
    sleep 1
done
[ "$status" = "healthy" ] || fail "Docker never reported $c healthy (last: $status)"

# The same, dropping privileges through PUID/PGID.
c="nzbrush-smoke-puid-$$"
CONTAINERS+=("$c")
docker run -d --name "$c" -e PUID=1000 -e PGID=1000 "$IMAGE" >/dev/null
wait_ready "$c"
owner="$(docker exec "$c" stat -c '%u:%g' /data/nzbrush.toml)"
[ "$owner" = "1000:1000" ] || fail "with PUID/PGID the configuration is owned by $owner"

echo "smoke-test: $IMAGE passed"
