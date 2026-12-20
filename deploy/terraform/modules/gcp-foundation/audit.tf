# The audit store (ADR-0009, ADR-0057): a bucket the control plane only ever
# adds to, and a BigQuery table over it for the Grafana dashboards.
resource "google_storage_bucket" "audit" {
  project                     = var.project_id
  name                        = coalesce(var.audit.bucket_name, "${var.name}-audit-${var.project_id}")
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  labels                      = var.labels

  retention_policy {
    retention_period = tostring(var.audit.object_lock_days * 86400)
    # A locked policy can never be shortened or removed.
    is_locked = var.audit.lock_retention
  }

  dynamic "lifecycle_rule" {
    for_each = var.audit.retention_days > 0 ? [1] : []
    content {
      action { type = "Delete" }
      condition { age = var.audit.retention_days }
    }
  }
}

locals {
  # Keep the fields in step with the Glue table (../audit/glue.tf).
  strings = [
    "resource", "login", "command", "reason", "action", "kind", "worker_id", "proxy_id", "client_addr",
    "recording_uri", "sha256", "recording_sha256", "login_id", "flow", "cert_serial", "digest", "source_ref",
    "component_id", "actor_type", "method", "bot", "role", "rule",
  ]
  integers = ["duration_ms", "bytes_in", "bytes_out", "bytes", "expires_at", "version"]
  ci = [
    "provider", "repository", "repository_owner", "project_path", "namespace_path", "ref", "ref_type",
    "ref_protected", "environment", "workflow", "job_workflow_ref", "run_id", "run_attempt", "pipeline_id",
    "pipeline_source", "job_id", "event_name", "runner_environment", "sha", "actor", "user_login", "iss", "sub",
  ]
  string_fields = { for set, names in { data = local.strings, ci = local.ci } : set => [for n in names : { name = n, type = "STRING", mode = "NULLABLE" }] }
  schema = concat(
    [{ name = "schema_version", type = "INTEGER", mode = "NULLABLE" }],
    [for n in ["event_id", "kind", "time", "user", "session_id"] : { name = n, type = "STRING", mode = "NULLABLE" }],
    [{
      name = "producer", type = "RECORD", mode = "NULLABLE", fields = [
        { name = "component", type = "STRING", mode = "NULLABLE" },
        { name = "instance_id", type = "STRING", mode = "NULLABLE" },
        { name = "seq", type = "INTEGER", mode = "NULLABLE" },
      ]
    }],
    [{
      name = "data", type = "RECORD", mode = "NULLABLE", fields = concat(
        local.string_fields.data,
        [for n in local.integers : { name = n, type = "INTEGER", mode = "NULLABLE" }],
        [for n in ["roles", "groups"] : { name = n, type = "STRING", mode = "REPEATED" }],
        [{ name = "ci", type = "RECORD", mode = "NULLABLE", fields = local.string_fields.ci }],
      )
    }],
  )
}

resource "google_bigquery_dataset" "audit" {
  project     = var.project_id
  dataset_id  = replace("${var.name}_audit", "-", "_")
  location    = var.region
  description = "Limen audit events"
  labels      = var.labels
}

# Batches are gzipped JSON Lines under events/dt=YYYY-MM-DD/hour=HH/. Fields
# not listed are ignored.
resource "google_bigquery_table" "events" {
  project             = var.project_id
  dataset_id          = google_bigquery_dataset.audit.dataset_id
  table_id            = "events"
  deletion_protection = false # only a definition: the events are in the bucket
  labels              = var.labels

  external_data_configuration {
    autodetect            = false
    source_format         = "NEWLINE_DELIMITED_JSON"
    compression           = "GZIP"
    ignore_unknown_values = true
    source_uris           = ["gs://${google_storage_bucket.audit.name}/events/*"]
    schema                = jsonencode(local.schema)

    hive_partitioning_options {
      mode                     = "CUSTOM"
      source_uri_prefix        = "gs://${google_storage_bucket.audit.name}/events/{dt:STRING}/{hour:STRING}"
      require_partition_filter = true
    }
  }
}

# Grafana: run queries, read this dataset and the files under it. Nothing else.
resource "google_service_account" "grafana" {
  project      = var.project_id
  account_id   = "${var.name}-audit-reader"
  display_name = "Limen audit dashboards (read only)"
}

resource "google_project_iam_member" "grafana_jobs" {
  project = var.project_id
  role    = "roles/bigquery.jobUser"
  member  = google_service_account.grafana.member
}

resource "google_bigquery_dataset_iam_member" "grafana" {
  project    = var.project_id
  dataset_id = google_bigquery_dataset.audit.dataset_id
  role       = "roles/bigquery.dataViewer"
  member     = google_service_account.grafana.member
}

resource "google_storage_bucket_iam_member" "grafana" {
  bucket = google_storage_bucket.audit.name
  role   = "roles/storage.objectViewer"
  member = google_service_account.grafana.member

  # Events only: session recordings are in the same bucket.
  condition {
    title      = "events only"
    expression = "resource.name.startsWith(\"projects/_/buckets/${google_storage_bucket.audit.name}/objects/events/\")"
  }
}
