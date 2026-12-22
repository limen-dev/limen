# Monitoring

Every component serves Prometheus metrics, writes logs to stdout, and can send traces to any OpenTelemetry collector.

## Metrics

Scrape `/metrics` on each component's admin port: 3081 for the control plane, 3444 for the proxy, 3090 for the worker (`--admin-listen` changes it). `/healthz` and `/readyz` are there too.

**The admin port has no authentication.** Expose it only to your monitoring network. Metrics never contain user names, resource names or statements.

Start with the rules in [`deploy/prometheus/alerts.yml`](../../deploy/prometheus/alerts.yml), or the Datadog monitors in `deploy/terraform/modules/datadog` (**unverified**). These matter most:

| Metric | Alert when |
|---|---|
| `limen_audit_spool_pending`, `limen_audit_ship_errors_total` | Rising. A [full spool](../runbooks/audit-spool-full.md) stops new sessions |
| `limen_policy_snapshot_age_seconds` | Climbing. The [control plane is unreachable](../runbooks/control-plane-outage.md) |
| `limen_control_plane_replicas` | Below what you run |
| `limen_worker_tunnels_up` | 0. The worker is cut off |
| `limen_worker_sessions_active` / `limen_worker_sessions_max` | Over about 60%. [Add workers](scale-out.md) |
| `limen_proxy_public_cert_expiry_timestamp_seconds` | Less than 14 days away |
| `limen_ca_sign_errors_total` | Rising. Logins and SSH fail |
| `limen_proxy_public_cert_reload_failures_total` | Rising. The proxy can't use the renewed certificate |
| `limen_logins_total{outcome="denied"}` | A spike |
| `limen_policy_shadow_days_left` | Close to 0. After that, [policy changes are refused](../policy.md#shadow-mode) |
| `limen_console_projection_skipped_total` | Any. The console and search miss those events; the audit trail has them |
| `limen_idp_checks_total{outcome="failed"}` | Rising. [Offboarding](offboarding.md) has stopped |
| `limen_selftest_last_run_ok` | 0. A [control failed](controls-report.md) |

<details>
<summary>Other metrics</summary>

| Metric | Labels | Component |
|---|---|---|
| `limen_sessions_active`, `limen_sessions_total` | `kind` | proxy, worker |
| `limen_proxy_tunnels` | | proxy |
| `limen_worker_draining` | | worker |
| `limen_worker_sessions_refused_total`, `limen_proxy_sessions_refused_total` | `reason` | worker, proxy |
| `limen_audit_spool_bytes` | | all |
| `limen_audit_shipped_total` | `consumer` | all |
| `limen_audit_ocsf_events_total`, `limen_audit_ocsf_skipped_total` | | control plane |
| `limen_audit_handoff_records_total` | `direction` | control plane |
| `limen_retention_deleted_total` | `table` | control plane |
| `limen_ca_sign_seconds` | `kind` | control plane |
| `limen_api_request_seconds` | `service` | control plane |
| `limen_policy_shadow_rules` | | control plane |
| `limen_policy_shadow_denies_total` | `role`, `rule` | proxy |
| `limen_policy_shadow_events_dropped_total` | | proxy |
| `limen_policy_replays_total` | | control plane |
| `limen_recordings_pending` | | worker |
| `limen_notifications_total` | `outcome` | control plane |
| `limen_access_requests_total`, `limen_access_decisions_total`, `limen_access_grants_total` | | control plane |
| `limen_audit_searches_total`, `limen_session_watchers` | | control plane |
| `limen_scim_requests_total` | `outcome` | control plane |
| `limen_idp_offboards_total` | | control plane |
| `limen_discovery_scans_total` | `outcome` | worker |
| `limen_discovered_resources`, `limen_discovered_resources_new_total` | `state` | control plane |
| `limen_selftest_last_run_timestamp_seconds` | | control plane |
| `limen_selftest_checks` | `status` | control plane |
| `limen_selftest_check_ok` | `check` | control plane |
| `limen_mongo_commands_total` | `status` | worker |
| `limen_mongo_refused_total` | `reason` | worker |
| `limen_mongo_connect_failures_total`, `limen_mongo_paced_total`, `limen_mongo_command_seconds` | | worker |
| `limen_search_requests_total` | `class`, `result` | worker |
| `limen_search_upstream_seconds` | | worker |
| `limen_broker_refused_total`, `limen_broker_audit_failures_total` | `protocol` | worker |
| `limen_kube_requests_total` | | worker |

</details>

## Logs

| Flag | Default | |
|---|---|---|
| `--log-level` | `info` | `error`, `warn`, `info`, `debug`, `trace`, or a filter such as `info,h2=debug` |
| `--log-format` | `text` | `json` writes one object per line |

A log line written during a session carries its `trace_id`.

## Traces

One session is one trace, across the proxy, worker and control plane. Traces are off until you set a collector on each component:

| Flag | Variable | Meaning |
|---|---|---|
| `--otlp-endpoint` | `LIMEN_OTLP_ENDPOINT` | The collector, such as `http://localhost:4318`. OTLP over HTTP, not gRPC |
| `--otlp-ca-file` | `LIMEN_OTLP_CA_FILE` | A private CA for the collector |
| `--trace-sample-ratio` | `LIMEN_TRACE_SAMPLE_RATIO` | The share of traces to keep, 0 to 1. Default 1 |
| `--trace-environment` | `LIMEN_ENVIRONMENT` | Sets `deployment.environment` |

To authenticate, set the standard `OTEL_EXPORTER_OTLP_HEADERS`. Traces carry only ids and outcomes, never names, statements or tokens.

Try it on the [local stack](../../deploy/compose/README.md), which adds Jaeger:

```sh
deploy/compose/setup.sh --yes --stacks ssh,tracing
```

Then open `http://localhost:16686` and pick the service `limen-proxy`.

### Datadog

**Unverified.** Turn on the Agent's OTLP receiver and point `LIMEN_OTLP_ENDPOINT` at it. For metrics, use the OpenMetrics check:

```yaml
# datadog.yaml
otlp_config:
  receiver:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
```

```yaml
# conf.d/openmetrics.d/conf.yaml
instances:
  - openmetrics_endpoint: http://<component>:<admin-port>/metrics
    namespace: limen
    metrics: [".*"]
    tags: ["env:<environment>"]     # the Terraform monitors filter on this
```

### Grafana Tempo and others

**Unverified.** Turn on the OTLP/HTTP receiver on port 4318 and point Limen at it. For Grafana Cloud, use its OTLP address and put the credentials in `OTEL_EXPORTER_OTLP_HEADERS`.

**Nothing arriving?** Look for `opentelemetry_sdk` warnings in the component's logs, and check that the component itself can reach the collector.
