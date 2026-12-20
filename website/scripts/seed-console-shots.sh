#!/usr/bin/env bash
# Starts a dev stack of its own and gives it something to show, for the homepage
# console pictures ("Retaking the console screenshots" in website/README.md).
# Dev only. Needs docker, cargo, python3, curl, psql, redis-cli and mongosh.
#
#   website/scripts/seed-console-shots.sh        # start (or reuse) project limen-shots, then seed it
#   website/scripts/seed-console-shots.sh down   # remove it
#
# Then, from a directory with playwright-core:
#   CONSOLE_URL=https://localhost:53443 CONSOLE_CA=<repo>/deploy/compose/.state/shots/internal-ca.pem \
#     PREP=1 node <repo>/website/scripts/console-shots.mjs <every id but overview>
#   ... the same, without PREP, with `overview` alone (it ends developer's CLI login)
#
# Each person signs in once here: Dex keeps one login per person, and a second would
# lock the first (docs/guides/offboarding.md, "Dex").
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
here="$root/deploy/compose"
export LIMEN_PROJECT=limen-shots LIMEN_IMAGE_TAG=shots LIMEN_STATE_DIR="$here/.state/shots"
export LIMEN_PORT_PROXY=53443 LIMEN_PORT_HEALTH=53444 LIMEN_PORT_DEX=55556 LIMEN_PORT_CP=53081 \
  LIMEN_PORT_POSTGRES=55432 LIMEN_PORT_S3=58333 LIMEN_PORT_KMS=58099
state="$LIMEN_STATE_DIR"
if [ "${1:-}" = down ]; then exec "$here/setup.sh" down --yes; fi
export LIMEN_BIN="$root/target/release/limen" LIMEN_SERVER="localhost:$LIMEN_PORT_PROXY"
export LIMEN_DEX_URL="http://localhost:$LIMEN_PORT_DEX" LIMEN_DEV_CA="$state/internal-ca.pem"
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
fail() { printf '\033[31mFAIL\033[0m %s\n' "$*"; exit 1; }
for t in docker cargo python3 curl psql redis-cli mongosh; do command -v "$t" >/dev/null || fail "$t is required"; done
as() { local who="$1"; shift; LIMEN_HOME="$state/home-$who" "$LIMEN_BIN" "$@"; }
login() { LIMEN_HOME="$state/home-$1" "$here/scripts/dev-login.sh" "$1@example.com" >/dev/null || fail "login $1"; }
pids=()
cleanup() { for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT
# listen <who> <port> <limen args...>: a local listener in the background, until it answers.
listen() {
  local who="$1" port="$2"; shift 2
  # Not through as(): kill would stop that shell and leave limen listening.
  LIMEN_HOME="$state/home-$who" "$LIMEN_BIN" "$@" --listen "127.0.0.1:$port" >"$state/listen-$port.log" 2>&1 &
  pids+=("$!")
  for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && return 0; sleep 0.2; done
  cat "$state/listen-$port.log"; fail "listener on $port"
}

step "Start the stack (ssh, db, redis, mongo, search, bots)"
(cd "$root" && cargo build --release -q -p limen-cli)
if ! curl -sf "http://localhost:$LIMEN_PORT_HEALTH/readyz" >/dev/null; then
  "$here/setup.sh" --yes --stacks ssh,db,redis,mongo,search,bots
fi
rm -rf "$state"/home-*
mkdir -p "$state/shots"

step "Policy: the examples, the access workflows, and a bot"
cat >"$state/shots/incident-agent.yaml" <<'YAML'
kind: bot
version: v1
metadata:
  name: incident-agent
  description: An AI agent that triages incidents from CI (acme/infra, main).
spec:
  join:
    method: github_actions
    issuer: http://fake-ci-issuer:8130
    match: { repository: acme/infra, ref: refs/heads/main }
  roles: [deployer]
  max_ttl: 15m
YAML
login admin
as admin admin apply "$root/examples/policy" "$root/examples/policy-workflows" "$state/shots/incident-agent.yaml" --source-ref console-shots >/dev/null
sleep 11 # proxies and workers refresh policy every 10 s
login developer

step "SQL, Redis, MongoDB and search, including what policy refuses"
listen developer 56432 db connect orders-staging
PGSSLMODE=disable psql -h 127.0.0.1 -p 56432 -U limen_read orders -c "select id, customer_id, total_cents from orders order by id" >/dev/null || true
PGSSLMODE=disable psql -h 127.0.0.1 -p 56432 -U limen_read orders -c "select count(*) from orders where total_cents > 1000" >/dev/null || true
PGSSLMODE=disable psql -h 127.0.0.1 -p 56432 -U limen_read orders -c "delete from orders where total_cents < 1000" >/dev/null 2>&1 || true
listen developer 56379 redis connect cache-staging
redis-cli -p 56379 GET session:42 >/dev/null || true
redis-cli -p 56379 FLUSHALL >/dev/null 2>&1 || true
listen developer 56017 mongo connect catalog-staging
mongosh --quiet "mongodb://127.0.0.1:56017/catalog" --eval 'db.products.find().limit(3).toArray()' >/dev/null 2>&1 || true
listen developer 56920 search connect search-staging
curl -s "http://127.0.0.1:56920/_cat/indices" >/dev/null || true
cleanup; pids=()

step "A bot's session, signed in with a CI token"
issuer="$(cd "$here" && docker compose -p "$LIMEN_PROJECT" port fake-ci-issuer 8130 2>/dev/null || true)"
if [ -n "$issuer" ]; then
  curl -sf "http://$issuer/github?repository=acme/infra&ref=refs/heads/main&run_id=4211&actor=incident-agent" >"$state/shots/bot.jwt"
  as bot --server "$LIMEN_SERVER" login --bot github_actions --token-file "$state/shots/bot.jwt" --ca-file "$LIMEN_DEV_CA" >/dev/null
  as bot ssh web-staging-1 -- uptime >/dev/null 2>&1 || true
  as bot logout >/dev/null 2>&1 || true
else
  echo "  the fake CI issuer publishes no port: skipped (the Sessions picture then has no bot)"
fi

step "SSH: one session with a pause, then the one the replay picture shows (the newest, 100x24)"
python3 - "$LIMEN_BIN" "$state/home-developer" <<'PY'
import fcntl, os, pty, select, struct, sys, termios, time
limen, home = sys.argv[1:]
def session(lines):
    pid, fd = pty.fork()
    if pid == 0:
        os.environ["LIMEN_HOME"] = home
        os.execv(limen, [limen, "ssh", "web-staging-1"])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 100, 0, 0))
    def drain(secs):
        end = time.time() + secs
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.2)
            if r:
                try: os.read(fd, 65536)
                except OSError: return
    drain(4)
    for line, wait in lines:
        for ch in line:
            os.write(fd, ch.encode()); time.sleep(0.06)
        os.write(fd, b"\r"); drain(wait)
    os.write(fd, b"exit\r"); drain(2)
    os.waitpid(pid, 0)
session([("df -h /", 1), ("sleep 5", 7), ("echo done", 1)])
session([("uname -a", 1), ("ls -la /etc/ssh", 1), ("cat /etc/os-release", 1), ("uptime", 1)])
PY

step "An access request, an access review and a self-test"
as developer request orders-prod --for 30m --reason "INC-4211: refunds stuck since 02:10, need to read the payments table" >/dev/null || true
as admin admin review start --name "Q4 access review" >/dev/null || true
as admin admin selftest run >/dev/null || true
for who in admin developer; do as "$who" logout >/dev/null 2>&1 || true; done
printf '\nSeeded. Console: https://localhost:%s/console/ (CA: %s)\n' "$LIMEN_PORT_PROXY" "$LIMEN_DEV_CA"
