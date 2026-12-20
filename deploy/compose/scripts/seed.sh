# shellcheck shell=bash disable=SC2154
# What setup.sh does for each target stack once it is running: wait until the
# target answers, then create its roles and sample data. Sourced by setup.sh,
# which provides $compose, $here, $LIMEN_ENV and wait_for/fail.

seed_db() {
  wait_for "postgres-target" "${compose[@]}" exec -T postgres-target pg_isready -U postgres
  wait_for "mysql-target" "${compose[@]}" exec -T mysql-target mysqladmin ping -h 127.0.0.1 -uroot -pmysql-target-dev-only --silent
  # A throwaway volume over the worker data dir: the bootstrap is a one-shot, so a saved identity
  # only goes stale (worker certificates last 24 hours) and fails the next day's run.
  local out
  out="$("${compose[@]}" run --rm -v /var/lib/limen/worker db-bootstrap --db-bootstrap-once 2>&1)" || {
    printf '%s\n' "$out" | tail -n 20 >&2
    fail "db bootstrap failed (its output is above)"
  }
}

seed_redis() {
  local cli=(--user write --pass rw-dev-only --no-auth-warning)
  wait_for "redis" "${compose[@]}" exec -T redis-target redis-cli "${cli[@]}" ping
  wait_for "valkey" "${compose[@]}" exec -T valkey-target valkey-cli "${cli[@]}" ping
  "${compose[@]}" exec -T redis-target redis-cli "${cli[@]}" SET app:greeting hello >/dev/null
  "${compose[@]}" exec -T valkey-target valkey-cli "${cli[@]}" SET app:greeting hello-from-valkey >/dev/null
}

seed_mongo() {
  wait_for "mongodb" "${compose[@]}" exec -T mongo-target mongosh --quiet --tls --tlsCAFile /tls/ca.pem --host localhost -u read -p limen-read-dev-only --authenticationDatabase admin orders --eval 'db.customers.countDocuments()'
}

seed_search() {
  wait_for "elasticsearch" "${compose[@]}" exec -T elasticsearch-target curl -sf -u elastic:elastic-dev-only "localhost:9200/_cluster/health?wait_for_status=yellow&timeout=1s"
  wait_for "opensearch" "${compose[@]}" exec -T opensearch-target curl -sf --cacert /usr/share/opensearch/config/root-ca.pem --resolve node-0.example.com:9200:127.0.0.1 -u admin:Dev-only-Opensearch-1 "https://node-0.example.com:9200/_cluster/health?wait_for_status=yellow&timeout=1s"
  already_done search "elasticsearch-search-${LIMEN_ENV}" "opensearch-search-${LIMEN_ENV}" && return 0
  "$here/config/targets/search/provision.sh" "elasticsearch-search-${LIMEN_ENV}" "opensearch-search-${LIMEN_ENV}" >/dev/null || fail "search provisioning failed"
  mark_done search "elasticsearch-search-${LIMEN_ENV}" "opensearch-search-${LIMEN_ENV}"
}

seed_messaging() {
  # Wait for the broker, but stop at once (with its log) if it dies: a crashed
  # container would otherwise just run out the two-minute timeout.
  local up=false
  for _ in $(seq 1 240); do
    if "${compose[@]}" exec -T -u rabbitmq rabbitmq-target rabbitmq-diagnostics -q ping >/dev/null 2>&1; then up=true; break; fi
    if [ -n "$("${compose[@]}" ps -q --status exited rabbitmq-target 2>/dev/null)" ]; then
      "${compose[@]}" logs --tail 20 rabbitmq-target >&2 || true
      fail "rabbitmq exited at start (its log is above)"
    fi
    sleep 0.5
  done
  $up || fail "timed out waiting for rabbitmq"
  already_done kafka "kafka-1-messaging-${LIMEN_ENV}" "kafka-2-messaging-${LIMEN_ENV}" "kafka-3-messaging-${LIMEN_ENV}" && return 0
  "$here/config/targets/messaging/provision.sh" "kafka-1-messaging-${LIMEN_ENV}" >/dev/null || fail "Kafka provisioning failed"
  mark_done kafka "kafka-1-messaging-${LIMEN_ENV}" "kafka-2-messaging-${LIMEN_ENV}" "kafka-3-messaging-${LIMEN_ENV}"
}

# Fills the stand-in AWS account once; fake-clouds reads its world from config/fake-clouds.
seed_clouds() {
  "${compose[@]}" exec -T cloud-aws python - <"$here/config/fake-clouds/seed-aws.py" 2>&1 | grep -v 'already filled' || true
}
