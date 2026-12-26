#!/usr/bin/env bash
# Runs the built production images together (PHP-FPM behind Caddy, plus the
# queue worker) against a real Postgres and Redis: migrates, creates the Owner,
# submits a data subject request over HTTPS, signs in and finds it in the admin
# queue, then checks every container shuts down cleanly.
#
# usage: smoke-test.sh <app-image> <web-image>
#
# Needs only Docker, with port 8443 free. Object storage is not started, so
# export bundles are not covered. The containers are removed on exit, after
# their logs are printed.
set -euo pipefail

app="${1:?app image}"
web="${2:?web image}"
network=privacy-forge-smoke
# The site name and certificate authority come from docker/Caddyfile.
host=demo.privacy-forge.example
url="https://$host:8443"
email=smoke@example.com
password=smoke-test-password-not-for-production
jar="$(mktemp)"
containers=(privacy-forge-smoke-web privacy-forge-smoke-worker privacy-forge-smoke-app)
services=(privacy-forge-smoke-db privacy-forge-smoke-redis)

# Database passwords are throwaway values for this test only.
app_env=(
  -e APP_ENV=production -e APP_DEBUG=false -e "APP_URL=$url"
  -e "APP_KEY=base64:$(head -c 32 /dev/urandom | base64)" # new on every run
  -e DB_CONNECTION=pgsql -e DB_HOST=postgres -e DB_DATABASE=privacy_forge
  -e DB_USERNAME=privacy_forge_app -e DB_PASSWORD=privacy_forge_app_smoke
  -e REDIS_CLIENT=predis -e REDIS_HOST=redis
  -e SESSION_DRIVER=redis -e CACHE_STORE=redis -e QUEUE_CONNECTION=redis
  -e "TRUSTED_PROXIES=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
  -e LOG_CHANNEL=stderr
)

cleanup() {
  for c in "${services[@]}" "${containers[@]}"; do
    echo "--- $c logs"
    docker logs "$c" 2>&1 || true
  done
  docker rm -fv "${containers[@]}" "${services[@]}" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  rm -f "$jar"
}
trap cleanup EXIT

fail() {
  echo "::error::$1"
  exit 1
}

# wait_for <command...>: retries for up to a minute.
wait_for() {
  for _ in $(seq 1 30); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 2
  done
  return 1
}

docker network create "$network" >/dev/null
docker run -d --name privacy-forge-smoke-db --network "$network" --network-alias postgres \
  -e POSTGRES_DB=privacy_forge -e POSTGRES_USER=privacy_forge \
  -e POSTGRES_PASSWORD=privacy_forge_owner_smoke \
  mirror.gcr.io/library/postgres:16-alpine >/dev/null
docker run -d --name privacy-forge-smoke-redis --network "$network" --network-alias redis \
  mirror.gcr.io/library/redis:7-alpine >/dev/null
# -h forces TCP: the image's temporary init server listens on a socket only.
wait_for docker exec privacy-forge-smoke-db pg_isready -q -h 127.0.0.1 -U privacy_forge ||
  fail "PostgreSQL never became ready"

# The one-shot migrate job from docker-compose.prod.yml, as the owning role.
docker run --rm --network "$network" --entrypoint php "${app_env[@]}" \
  -e DB_MIGRATE_USERNAME=privacy_forge -e DB_MIGRATE_PASSWORD=privacy_forge_owner_smoke \
  "$app" artisan migrate --database=pgsql_migrate --force

docker run -d --name privacy-forge-smoke-app --network "$network" --network-alias app \
  "${app_env[@]}" "$app" >/dev/null
docker run -d --name privacy-forge-smoke-worker --network "$network" --stop-signal SIGTERM \
  "${app_env[@]}" "$app" php artisan queue:work --tries=3 >/dev/null
docker run -d --name privacy-forge-smoke-web --network "$network" -p 8443:443 "$web" >/dev/null

# -k: the Caddyfile issues this certificate from its own local authority.
request() {
  curl -sS -k --resolve "$host:8443:127.0.0.1" -b "$jar" -c "$jar" "$@"
}
# status <curl arguments...>: prints only the status code.
status() {
  request -o /dev/null -w '%{http_code}' "$@"
}
wait_for request -f "$url/up" || fail "the application never became ready"

# As the running application's database role, the audit log is append-only.
can_update="$(docker exec privacy-forge-smoke-db psql -U privacy_forge -d privacy_forge -tAc \
  "SELECT has_table_privilege('privacy_forge_app', 'audit_log_entries', 'UPDATE')")"
[ "$can_update" = f ] || fail "the application role can rewrite the audit log"

docker exec --user www-data -e HOME=/tmp privacy-forge-smoke-app php artisan db:seed --force
docker exec --user www-data -e HOME=/tmp privacy-forge-smoke-app \
  php artisan privacy-forge:create-owner --name="Smoke Test" --email="$email" \
  --password="$password"

page="$(request -f "$url/login")"
asset="$(grep -o '/build/assets/[^"]*\.js' <<<"$page" | head -n1)"
[ -n "$asset" ] || fail "the login page referenced no built script"
request -f -o /dev/null "$url$asset" || fail "Caddy did not serve $asset"
request -f -o /dev/null "$url/widget.js" || fail "Caddy did not serve the widget bundle"

json=(-H 'Accept: application/json' -H 'Content-Type: application/json')

# A data subject asks for their data, then follows the signed status link.
body="$(request -f "${json[@]}" --data \
  '{"request_type":"access","subject_identifier":"subject@example.com"}' "$url/api/v1/dsar")"
status_url="$(jq -r .status_url <<<"$body")"
[ "$(status -H 'Accept: application/json' "$status_url")" = 200 ] ||
  fail "the status link did not work: $status_url"

code="$(status "${json[@]}" "$url/api/v1/admin/dsar")"
[ "$code" = 401 ] || fail "the admin queue answered $code without a login"

# xsrf: the CSRF token from the cookie jar, URL-decoded.
xsrf() {
  local token
  token="$(awk '$6 == "XSRF-TOKEN" { print $7 }' "$jar")"
  echo "${token//%3D/=}"
}
# login <password>: prints the status code of a JSON login request.
login() {
  status "${json[@]}" -H "X-XSRF-TOKEN: $(xsrf)" \
    --data "{\"email\":\"$email\",\"password\":\"$1\"}" "$url/login"
}
code="$(login wrong-password)"
[ "$code" = 422 ] || fail "a wrong password got $code"
sleep 3 # the failed attempt starts a two-second lockout
code="$(login "$password")"
[ "$code" = 200 ] || fail "login got $code"

queue="$(request -f "${json[@]}" "$url/api/v1/admin/dsar")"
# The list leaves out the subject's identifier. The database starts empty, so
# the one entry is the request submitted above.
jq -e 'length == 1 and .[0].request_type == "access"' <<<"$queue" >/dev/null ||
  fail "the admin queue did not list the request: $queue"
echo "submitted a request over HTTPS and found it in the admin queue"

[ "$(docker inspect -f '{{.State.Running}}' privacy-forge-smoke-worker)" = true ] ||
  fail "the queue worker stopped"

for c in "${containers[@]}"; do
  docker stop --time 20 "$c" >/dev/null
  exit_code=$(docker inspect -f '{{.State.ExitCode}}' "$c")
  [ "$exit_code" = 0 ] || fail "$c exited with code $exit_code on shutdown"
done
