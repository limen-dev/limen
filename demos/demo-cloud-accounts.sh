#!/usr/bin/env bash
# Cloud accounts, end to end (ADR-0057, ADR-0058): the real control plane, proxy
# and workers, built from this checkout, find what is in an AWS account, a Google
# Cloud project and an Azure subscription, and it waits for an admin.
#
#   demos/demo-cloud-accounts.sh          # starts its own stack (project limen-cloudsdemo) and removes it after
#   demos/demo-cloud-accounts.sh --keep   # leaves it running (console: https://localhost:43443/console/clouds)
#
# Needs docker, cargo, curl and python3. It runs beside the dev stack on its own
# ports, with `setup.sh --stacks ssh,clouds`: the three accounts are stand-ins
# (Moto for AWS, limen-testkit's fake-clouds for the other two), each scanned by
# a discovery worker of its own, and connected by the documents in
# examples/policy/stacks/clouds, as `limen admin connect` writes them.
#
# Verified against those stand-ins. NOT against real AWS, Google Cloud or Azure.
set -euo pipefail
keep=false
for arg in "$@"; do
  case "$arg" in
    --keep) keep=true ;;
    *) echo "unknown option $arg" >&2; exit 2 ;;
  esac
done

root="$(cd "$(dirname "$0")/.." && pwd)"
here="$root/deploy/compose"
export LIMEN_PROJECT="${LIMEN_PROJECT:-limen-cloudsdemo}" LIMEN_IMAGE_TAG="${LIMEN_IMAGE_TAG:-cloudsdemo}"
export LIMEN_STATE_DIR="${LIMEN_STATE_DIR:-$here/.state/cloudsdemo}"
export LIMEN_PORT_PROXY="${LIMEN_PORT_PROXY:-43443}" LIMEN_PORT_HEALTH="${LIMEN_PORT_HEALTH:-43444}"
export LIMEN_PORT_DEX="${LIMEN_PORT_DEX:-45556}" LIMEN_PORT_CP="${LIMEN_PORT_CP:-43081}"
export LIMEN_PORT_POSTGRES="${LIMEN_PORT_POSTGRES:-45432}" LIMEN_PORT_S3="${LIMEN_PORT_S3:-48333}"
export LIMEN_PORT_KMS="${LIMEN_PORT_KMS:-48099}"
state="$LIMEN_STATE_DIR"
export LIMEN_BIN="${LIMEN_BIN:-$root/target/release/limen}"
export LIMEN_SERVER="localhost:$LIMEN_PORT_PROXY" LIMEN_DEX_URL="http://localhost:$LIMEN_PORT_DEX"
export LIMEN_DEV_CA="$state/internal-ca.pem" LIMEN_HOME="$state/home-admin"
limen() { "$LIMEN_BIN" "$@"; }
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
pass() { printf '\033[32mPASS\033[0m %s\n' "$*"; }
fail() { printf '\033[31mFAIL\033[0m %s\n' "$*"; exit 1; }
for tool in docker cargo curl python3; do command -v "$tool" >/dev/null || fail "$tool is required"; done
signed_in=false
cleanup() {
  # Dex keeps one login per person: never leave the admin signed in.
  ! $signed_in || limen logout >/dev/null 2>&1 || true
  $keep || "$here/setup.sh" down >/dev/null 2>&1 || true
}
trap cleanup EXIT

AWS=aws-123456789012 GCP=gcp-acme-prod AZURE=azure-0a1b2c3d-0000-1111-2222-333344445555
status() { limen admin discovery status --json --color never; }
# found <document>: "source=count ..." for what that document found.
found() {
  status | python3 -c '
import collections, json, sys
n = collections.Counter(i["source"] for i in json.load(sys.stdin) if i["document"] == sys.argv[1])
print(" ".join(f"{s}={c}" for s, c in sorted(n.items())))' "$1"
}
# key <document> <source> <name part>: the key of one found resource.
key() {
  status | python3 -c '
import json, sys
d, s, n = sys.argv[1:]
print(next(i["key"] for i in json.load(sys.stdin) if i["document"] == d and i["source"] == s and n in i["name"]))' "$1" "$2" "$3"
}
state_of() {
  status | python3 -c 'import json, sys; print(next(i["state"] for i in json.load(sys.stdin) if i["key"] == sys.argv[1]))' "$1"
}

step "Build the CLI and start the stack: Limen, an SSH host, and the three stand-in clouds"
(cd "$root" && cargo build --release -q -p limen-cli)
if $keep && curl -sf "http://localhost:$LIMEN_PORT_HEALTH/readyz" >/dev/null; then
  echo "Reusing the running $LIMEN_PROJECT stack."
else
  "$here/setup.sh" --yes --stacks ssh,clouds || fail "setup.sh"
fi
"$here/scripts/dev-login.sh" admin@example.com >/dev/null || fail "admin login"
signed_in=true
pass "stack up, admin signed in"

step "Each account's worker scans it (the first scan starts when the worker gets the policy)"
deadline=$((SECONDS + 420))
until [ "$(found "$AWS")" = "ec2=2 eks=1 elasticache=1 rds=2" ] &&
  [ "$(found "$GCP")" = "cloud_sql=1 gce=2 gke=1 managed_kafka=1 memorystore=1" ] &&
  [ "$(found "$AZURE")" = "aks=1 azure_database=1 azure_redis=1 azure_vm=2 event_hubs=1" ]; do
  [ "$SECONDS" -lt "$deadline" ] || { status | head -c 2000; fail "the scans did not find everything within 7 minutes"; }
  sleep 5
done
for d in "$AWS" "$GCP" "$AZURE"; do printf '  %-46s %s\n' "$d" "$(found "$d")"; done
pass "AWS, Google Cloud and Azure: machines, clusters, databases, caches and brokers, from each account's own worker"

step "Nothing found is reachable until an admin accepts it"
for k in "$(key "$AWS" eks platform)" "$(key "$GCP" gke apps)" "$(key "$AZURE" aks platform)"; do
  [ "$(state_of "$k")" = accepted ] || fail "setup.sh should have accepted $k"
done
billing="$(key "$AWS" rds billing)"
[ "$(state_of "$billing")" = pending ] || fail "the billing database should wait for review"
limen admin discovery accept "$billing" --note "demo: billing" >/dev/null || fail "accept the billing database"
[ "$(state_of "$billing")" = accepted ] || fail "the billing database was not accepted"
pass "setup.sh accepted two of each cloud; the billing database waited, and is a resource once accepted"

step "A machine whose SSH host key is unknown can't be accepted; one can be rejected"
jobs="$(key "$GCP" gce jobs)"
if out="$(limen admin discovery accept "$jobs" 2>&1)"; then fail "accepted a host without a pinned key"; fi
grep -qi "host key" <<<"$out" || { echo "$out"; fail "the refusal should name the host key"; }
echo "  refused: $(head -n 1 <<<"$out")"
vm="$(key "$AZURE" azure_vm worker-1)"
limen admin discovery reject "$vm" --note "demo: not ours" >/dev/null || fail "reject the Azure machine"
[ "$(state_of "$vm")" = rejected ] || fail "the Azure machine was not rejected"
pass "refused with the reason, and rejected stays rejected"

limen logout >/dev/null 2>&1 || true
signed_in=false
if $keep; then
  printf '\nThe stack is still running: https://localhost:%s/console/clouds (stop it with LIMEN_PROJECT=%s LIMEN_STATE_DIR=%s %s/setup.sh down)\n' \
    "$LIMEN_PORT_PROXY" "$LIMEN_PROJECT" "$LIMEN_STATE_DIR" "$here"
fi
printf '\n\033[32mCloud accounts demo passed (stand-ins only).\033[0m\n'
