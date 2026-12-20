# Plans the module with mocked providers: no project and no credentials.
mock_provider "google" {}

variables {
  project_id    = "acme-prod"
  region        = "europe-west1"
  name          = "limen-test"
  network_id    = "projects/acme-prod/global/networks/main"
  oidc          = { issuer = "https://idp.example.com", client_id = "limen" }
  proxy_groups  = ["public"]
  worker_groups = ["prod-db"]
  gke           = {}
}

run "plans_with_safe_defaults" {
  command = plan

  assert {
    condition     = length(google_kms_crypto_key.ca) == 4 && alltrue([for k in google_kms_crypto_key.ca : k.version_template[0].algorithm == "EC_SIGN_P256_SHA256"])
    error_message = "four P-256 signing keys, one per CA"
  }
  assert {
    condition     = toset([for m in google_storage_bucket_iam_member.audit : m.role]) == toset(["roles/storage.objectCreator", "roles/storage.objectViewer"])
    error_message = "the control plane may add and read audit objects, never delete them"
  }
  assert {
    condition     = google_storage_bucket.audit.retention_policy[0].is_locked == false && google_storage_bucket.audit.public_access_prevention == "enforced"
    error_message = "locking is the caller's decision, and the bucket is never public"
  }
  assert {
    condition     = google_sql_database_instance.limen.settings[0].ip_configuration[0].ssl_mode == "ENCRYPTED_ONLY" && !google_sql_database_instance.limen.settings[0].ip_configuration[0].ipv4_enabled
    error_message = "the database is private and wants TLS"
  }
  assert {
    condition     = google_service_account_iam_member.workload_identity["core"].member == "serviceAccount:acme-prod.svc.id.goog[limen/control-plane-core]"
    error_message = "the chart's service account for group core acts as the control plane's"
  }
  assert {
    condition     = length(google_secret_manager_secret_version.this) == 4
    error_message = "database URL, static tokens and one join token per group; nothing for the internal CA yet"
  }
}

run "refuses_a_retention_shorter_than_the_lock" {
  command = plan
  variables {
    audit = { retention_days = 10, object_lock_days = 30 }
  }
  expect_failures = [var.audit]
}
