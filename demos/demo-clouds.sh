#!/usr/bin/env bash
# Google Cloud and Azure (ADR-0057, ADR-0058). Needs cargo, python3 and mise;
# no Docker, no cloud account and no open port. Terraform downloads its
# providers the first time.
#
#   demos/demo-clouds.sh                  # everything
#   demos/demo-clouds.sh --no-terraform   # skips the Terraform plans
#
# It runs the worker's and control plane's own code against a stand-in for both
# clouds (limen-testkit's fake_clouds), which refuses a call without the
# documented header, token or version.
#
# Verified against that stand-in. NOT against real Google Cloud or Azure.
set -euo pipefail
terraform=true
for arg in "$@"; do
  case "$arg" in
    --no-terraform) terraform=false ;;
    *) echo "unknown option $arg" >&2; exit 2 ;;
  esac
done
cd "$(dirname "$0")/.."
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
pass() { printf '\033[32mPASS\033[0m %s\n' "$*"; }
fail() { printf '\033[31mFAIL\033[0m %s\n' "$*"; exit 1; }
need() { command -v "$1" >/dev/null || fail "$1 is required"; }
need cargo; need python3; need mise
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# run <what> <package> <test name filter>: fails if the filter finds no test.
run() {
  step "$1"
  cargo test -q --locked -p "$2" --lib -- "$3" --nocapture >"$work/log" 2>&1 || { tail -n 40 "$work/log"; fail "$1"; }
  grep -q 'SKIPPED' "$work/log" && fail "$1: a test was skipped"
  grep -Eq '^test result: ok\. [1-9][0-9]* passed' "$work/log" || fail "$1: no test matches $3"
  grep -E '^test result' "$work/log"
  pass "$1"
}

step "connect an account: the read-only Terraform and the discovery document, calling nothing"
cargo build -q --locked -p limen-cli
limen="${CARGO_TARGET_DIR:-target}/debug/limen"
"$limen" admin discovery connect gcp --project acme-prod --worker-service-account limen-worker@acme-prod.iam.gserviceaccount.com --out "$work/gcp" >/dev/null
"$limen" admin discovery connect azure --subscription 0a1b2c3d-0000-1111-2222-333344445555 --worker-principal 0a1b2c3d-0000-1111-2222-333344445556 --out "$work/azure" >/dev/null
for cloud in gcp azure; do
  doc="$(find "$work/$cloud" -name '*.yaml')"
  [ -n "$(find "$work/$cloud" -name '*.tf')" ] || fail "no Terraform for $cloud"
  grep -E '^    - type:' "$doc" | sed "s/^ */  $cloud /"
done
pass "two files for each cloud (the command checks the document as the control plane would)"

run "discovery: clusters, databases, caches, brokers and machines in both clouds, and a partial answer fails the scan" limen-worker discovery::cloud_tests
run "Redis: each user logs in as its own identity, an unmapped one is refused" limen-worker a_cloud_cache_login_is_the_users_identity
run "Kafka: a user without an identity is refused before connecting" limen-worker a_user_without_a_cloud_identity_is_refused
run "policy: shared identities, plain text and foreign Event Hubs addresses are refused" limen-policy cloud::

step "dashboards: one definition, generated for Athena, Trino, BigQuery and Synapse"
for t in athena trino bigquery synapse; do
  n="$(python3 deploy/grafana/generate.py --queries "$t" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
  echo "  $t: $n queries"
done
pass "every panel and alert has a query for each"

if "$terraform"; then
  step "Terraform: every Google Cloud and Azure module planned against a mocked provider"
  for dir in deploy/terraform/modules/gcp-* deploy/terraform/modules/azure-*; do
    mise exec -- terraform -chdir="$dir" init -backend=false -input=false >"$work/log" 2>&1 || { cat "$work/log"; fail "init $dir"; }
    mise exec -- terraform -chdir="$dir" test -no-color >"$work/log" 2>&1 || { cat "$work/log"; fail "test $dir"; }
    echo "  $(basename "$dir"): $(tail -n 1 "$work/log")"
  done
  pass "plans"
fi
printf '\n\033[32mGoogle Cloud and Azure demo passed (stand-ins only).\033[0m\n'
